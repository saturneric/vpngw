//! Decoder for sing-box binary rule-sets (`.srs`).
//!
//! A `.srs` file is `"SRS"` (3 magic bytes) + a 1-byte format version + a zlib stream. The
//! stream is a uvarint rule count followed by that many *headless rules*; each rule is a
//! loop of typed items terminated by a `0xFF` item. We extract the item kinds that map onto
//! vpngw's routing matchers:
//!
//!   * `domain` (item 2) — sing-box's `domain` (exact) + `domain_suffix` matchers, stored
//!     as a compiled succinct-set trie. We enumerate every stored string back out and
//!     surface them as domain **suffixes** (vpngw matches a configured domain as a suffix,
//!     so an exact `domain` entry becomes a slightly-broader suffix — harmless for routing).
//!   * `domain_keyword` (item 3) — substrings, surfaced verbatim (real geosite categories
//!     rarely use these, but we carry them for completeness).
//!   * `domain_regex` (item 4) — regex patterns, surfaced verbatim for the caller to compile.
//!     Common in practice (CDN endpoints like `*.googlevideo.com`, ChatGPT's Azure pub-sub
//!     hosts), so dropping them would leave real gaps.
//!   * `ip_cidr` (item 6) — a compiled range set; we expand each range to minimal CIDR
//!     prefixes.
//!
//! Remaining items (ports, process, wifi, …) have no routing equivalent and are
//! read-and-discarded. Item kinds we can't consume unambiguously (the AdGuard matcher, the
//! version-dependent network items) make the decode fail loudly rather than silently
//! mis-parse.
//!
//! The binary layout mirrors sing-box `common/srs/binary.go` + sing `common/domain/set.go`
//! (the succinct set is "mod from <https://github.com/openacid/succinct>"). See the tests
//! for a round-trip against a real `geosite-openai.srs` fixture.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;

/// The matchers extracted from a rule-set, ready to merge into a routing rule.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Domain **suffixes** (lowercased, dot-trimmed, de-duplicated, sorted).
    pub domains: Vec<String>,
    /// `domain_keyword` substrings (de-duplicated, sorted).
    pub keywords: Vec<String>,
    /// `domain_regex` patterns, verbatim (de-duplicated, sorted; compiled by the caller).
    pub regexes: Vec<String>,
    /// CIDR prefixes as `addr/len` strings (v4 and v6 intermixed, de-duplicated, sorted).
    pub cidrs: Vec<String>,
}

// sing-box rule-item type tags (stable low range; `common/srs/binary.go`). We only branch
// on the ones a domain/IP rule-set carries; everything 0..=15 is read-and-discarded via a
// self-describing reader, and anything else fails the decode.
const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_FINAL: u8 = 0xFF;

/// Resource bounds enforced while decoding.
///
/// A `.srs` is fetched over the network from a URL in the config, so its bytes are not
/// trusted input: a hostile or corrupted file must fail the decode, never exhaust memory or
/// the stack. Every bound here is checked during the parse rather than validated afterwards,
/// so the *peak* cost of a decode is bounded, not just its result.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Cap on the zlib stream's decompressed size. Without this a decompression bomb — a few
    /// KiB expanding to gigabytes — is an OOM rather than an error.
    pub max_decompressed: usize,
    /// Cap on nested `logical` rules. These recurse, so an adversarial file could otherwise
    /// overflow the stack, which aborts the process (a stack overflow is not a catchable
    /// panic). Real rule-sets nest one or two levels.
    pub max_rule_depth: u32,
    /// Cap on succinct-trie depth, which equals the byte length of the longest stored
    /// matcher — the trie walk recurses once per byte. A legal DNS name is at most 253
    /// bytes and sing-box prepends one sentinel, so this is a generous bound that still
    /// keeps the walk's stack depth finite on a crafted file.
    pub max_domain_len: u32,
    /// Cap on the total number of matchers accumulated across every rule in the file.
    pub max_entries: usize,
}

impl Limits {
    /// Bounds for a real rule-set. The largest published geosite categories decompress to a
    /// few MiB and hold low hundreds of thousands of entries, so these leave ample headroom
    /// while keeping a hostile file's cost bounded.
    pub const DEFAULT: Limits = Limits {
        max_decompressed: 64 * 1024 * 1024,
        max_rule_depth: 32,
        max_domain_len: 512,
        max_entries: 2_000_000,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Limits::DEFAULT
    }
}

/// Decode a `.srs` byte buffer into routing-ready domains and CIDRs, under [`Limits::DEFAULT`].
pub fn decode(bytes: &[u8]) -> Result<Decoded> {
    decode_with(bytes, &Limits::DEFAULT)
}

/// Decode under explicit resource [`Limits`]. Exceeding any bound is an `Err`, never a panic,
/// an abort, or unbounded allocation.
pub fn decode_with(bytes: &[u8], limits: &Limits) -> Result<Decoded> {
    if bytes.len() < 4 || &bytes[0..3] != b"SRS" {
        bail!("not a sing-box rule-set (bad magic)");
    }
    let version = bytes[3];
    // We parse by item tag, and the tags we consume (domain=2, ip_cidr=6, final=0xFF) have
    // been stable across every `.srs` version, so we accept any version and let an unknown
    // item — not the version number — be the thing that fails.
    //
    // Read through `take(max + 1)`: hitting the cap means the stream was longer than allowed,
    // and we stop there rather than letting `read_to_end` grow the buffer without limit.
    let cap = limits.max_decompressed;
    let mut z = flate2::read::ZlibDecoder::new(&bytes[4..]).take(cap as u64 + 1);
    let mut body = Vec::new();
    z.read_to_end(&mut body)
        .with_context(|| format!("decompressing rule-set (version {version})"))?;
    if body.len() > cap {
        bail!("rule-set decompresses to more than {cap} bytes; refusing (decompression bomb?)");
    }

    let mut cur = Cursor::new(&body);
    let rule_count = cur.uvarint().context("reading rule count")?;
    let mut acc = Acc::new(limits.max_entries);
    for i in 0..rule_count {
        read_rule(&mut cur, &mut acc, limits, 0).with_context(|| format!("reading rule[{i}]"))?;
    }
    Ok(Decoded {
        domains: acc.domains.into_iter().collect(),
        keywords: acc.keywords.into_iter().collect(),
        regexes: acc.regexes.into_iter().collect(),
        cidrs: acc.cidrs.into_iter().collect(),
    })
}

/// De-duplicating accumulator for the matchers gathered across a rule-set's rules.
///
/// Tracks a running total against [`Limits::max_entries`]: the count is of entries *offered*,
/// not of the de-duplicated result, so a file that repeats one domain a billion times is
/// rejected on cost rather than on its (tiny) output.
#[derive(Default)]
struct Acc {
    domains: BTreeSet<String>,
    keywords: BTreeSet<String>,
    regexes: BTreeSet<String>,
    cidrs: BTreeSet<String>,
    offered: usize,
    max_entries: usize,
}

impl Acc {
    fn new(max_entries: usize) -> Acc {
        Acc { max_entries, ..Acc::default() }
    }

    /// Charge `n` entries against the budget, failing if it is exhausted.
    fn charge(&mut self, n: usize) -> Result<()> {
        self.offered = self.offered.saturating_add(n);
        if self.offered > self.max_entries {
            bail!("rule-set holds more than {} matchers; refusing", self.max_entries);
        }
        Ok(())
    }
}

fn read_rule(cur: &mut Cursor, acc: &mut Acc, limits: &Limits, depth: u32) -> Result<()> {
    // Depth is checked on entry, before any further recursion, so the guard holds however
    // deeply the file nests.
    if depth > limits.max_rule_depth {
        bail!("rule nesting deeper than {} levels; refusing", limits.max_rule_depth);
    }
    match cur.u8().context("rule type")? {
        0 => read_default_rule(cur, acc, limits, depth),
        1 => read_logical_rule(cur, acc, limits, depth),
        other => bail!("unknown rule type {other}"),
    }
}

/// A logical rule is `mode(u8), count(uvarint), sub-rules…, invert(u8)`. We recurse into
/// the sub-rules so an `and`/`or` wrapper around a domain set still yields its domains.
///
/// `depth` bounds that recursion: a file nesting logical rules a million deep would otherwise
/// overflow the stack, which aborts the process rather than raising a catchable panic.
fn read_logical_rule(cur: &mut Cursor, acc: &mut Acc, limits: &Limits, depth: u32) -> Result<()> {
    let _mode = cur.u8().context("logical mode")?;
    let count = cur.uvarint().context("logical sub-rule count")?;
    for i in 0..count {
        read_rule(cur, acc, limits, depth + 1)
            .with_context(|| format!("logical sub-rule[{i}]"))?;
    }
    let _invert = cur.u8().context("logical invert")?;
    Ok(())
}

fn read_default_rule(cur: &mut Cursor, acc: &mut Acc, limits: &Limits, _depth: u32) -> Result<()> {
    loop {
        let item = cur.u8().context("rule item type")?;
        match item {
            ITEM_DOMAIN => {
                let domains = read_domain_matcher(cur, limits)?;
                acc.charge(domains.len())?;
                acc.domains.extend(domains);
            }
            ITEM_DOMAIN_KEYWORD => {
                let list = read_string_list(cur)?;
                acc.charge(list.len())?;
                for k in list {
                    let k = k.trim().to_ascii_lowercase();
                    if !k.is_empty() {
                        acc.keywords.insert(k);
                    }
                }
            }
            ITEM_DOMAIN_REGEX => {
                let list = read_string_list(cur)?;
                acc.charge(list.len())?;
                for r in list {
                    if !r.is_empty() {
                        acc.regexes.insert(r);
                    }
                }
            }
            ITEM_IP_CIDR => {
                let cidrs = read_ip_set(cur, limits).context("ip_cidr")?;
                acc.charge(cidrs.len())?;
                acc.cidrs.extend(cidrs);
            }
            // Source CIDRs don't constrain the *destination* egress, so drop them.
            ITEM_SOURCE_IP_CIDR => {
                read_ip_set(cur, limits).context("source_ip_cidr")?;
            }
            // Self-describing items we have no matcher for: consume and discard.
            ITEM_QUERY_TYPE | ITEM_SOURCE_PORT | ITEM_PORT => {
                read_uint16_list(cur)?;
            }
            ITEM_NETWORK
            | ITEM_SOURCE_PORT_RANGE
            | ITEM_PORT_RANGE
            | ITEM_PROCESS_NAME
            | ITEM_PROCESS_PATH
            | ITEM_PACKAGE_NAME
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID => {
                read_string_list(cur)?;
            }
            ITEM_FINAL => {
                let _invert = cur.u8().context("rule invert")?;
                return Ok(());
            }
            other => bail!(
                "unsupported rule item type {other} (AdGuard/network/regex rule-sets aren't \
                 routable as suffixes or CIDRs)"
            ),
        }
    }
}

// --- item payload readers ----------------------------------------------------

/// `[]string`: `count(uvarint)` then `len(uvarint)+bytes` (UTF-8) per entry.
fn read_string_list(cur: &mut Cursor) -> Result<Vec<String>> {
    let n = cur.uvarint()?;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let len = cur.uvarint()? as usize;
        out.push(String::from_utf8_lossy(cur.take(len)?).into_owned());
    }
    Ok(out)
}

/// `[]uint16`: `count(uvarint)` then `count*2` big-endian bytes. Discard-only.
fn read_uint16_list(cur: &mut Cursor) -> Result<()> {
    let n = cur.uvarint()?;
    cur.skip(n as usize * 2)
}

/// The compiled IP range set (`srs/ip_set.go`): `version(u8)==1`, `len(u64 BE)`, then each
/// range as `fromLen(uvarint)+bytes` / `toLen(uvarint)+bytes` (4-byte v4 or 16-byte v6
/// addresses). Each `[from,to]` range is expanded to minimal CIDR prefixes.
fn read_ip_set(cur: &mut Cursor, limits: &Limits) -> Result<Vec<String>> {
    let version = cur.u8()?;
    if version != 1 {
        bail!("unsupported ip-set version {version}");
    }
    let len = cur.u64_be()?;
    // `len` itself is bounded by the remaining input (every iteration consumes bytes), but a
    // single range expands to up to 2×bits prefixes, so the *output* needs its own cap.
    let mut out = Vec::new();
    for _ in 0..len {
        if out.len() > limits.max_entries {
            bail!("ip-set expands to more than {} prefixes; refusing", limits.max_entries);
        }
        let from_len = cur.uvarint()? as usize;
        let from = cur.take(from_len)?;
        let to_len = cur.uvarint()? as usize;
        let to = cur.take(to_len)?;
        match (addr_from_bytes(from)?, addr_from_bytes(to)?) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                for (net, len) in v4_range_to_prefixes(a.into(), b.into()) {
                    out.push(format!("{}/{}", Ipv4Addr::from(net), len));
                }
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                for (net, len) in range_to_prefixes(u128::from(a), u128::from(b), 128) {
                    out.push(format!("{}/{}", Ipv6Addr::from(net), len));
                }
            }
            _ => bail!("ip-set range mixes v4 and v6 addresses"),
        }
    }
    Ok(out)
}

fn addr_from_bytes(b: &[u8]) -> Result<IpAddr> {
    match b.len() {
        4 => Ok(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Ok(IpAddr::V6(Ipv6Addr::from(a)))
        }
        n => bail!("ip address must be 4 or 16 bytes (got {n})"),
    }
}

// --- succinct-set domain matcher ---------------------------------------------

/// The two sentinel label bytes sing-box prepends before reversing a matcher entry: `\r`
/// marks a `domain_suffix` (dot-prefixed subtree) and `\n` marks a legacy bare suffix.
const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';

/// Read a `domain` item's succinct set and return every stored name as a lowercased,
/// dot-trimmed suffix. sing-box stores each entry reversed with an optional sentinel
/// prefix; we reverse back, strip the sentinel and any leading dot, and de-duplicate — the
/// union of exact `domain` and `domain_suffix` entries, all treated as suffixes by vpngw.
fn read_domain_matcher(cur: &mut Cursor, limits: &Limits) -> Result<Vec<String>> {
    let _set_version = cur.u8().context("succinct set version")?;
    let leaves = cur.u64_slice().context("succinct leaves")?;
    let label_bitmap = cur.u64_slice().context("succinct label bitmap")?;
    let labels = cur.byte_slice().context("succinct labels")?;
    let set = SuccinctSet { leaves, label_bitmap, labels };

    let mut out = Vec::new();
    for key in set.keys(limits)? {
        // `keys()` yields the stored (reversed) form; reverse it back to the marked domain.
        let marked = reverse_utf8(&key);
        let bytes = marked.as_bytes();
        let start = match bytes.first() {
            Some(&PREFIX_LABEL) | Some(&ROOT_LABEL) => 1,
            _ => 0,
        };
        let s = marked[start..].trim_start_matches('.').to_ascii_lowercase();
        if !s.is_empty() {
            out.push(s);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// A LOUDS-encoded succinct trie of byte strings (`sing/common/domain/set.go`). We only
/// need full enumeration (`keys`), so instead of the crate's rank/select lookup tables we
/// precompute a zero-prefix count and per-node block offsets in one linear pass.
///
/// Every index into the three arrays below is derived from values *inside* the file, so on a
/// corrupt or hostile rule-set they can point anywhere. Enumeration therefore treats a
/// malformed trie as a decode error: no unchecked indexing, no unbounded recursion.
struct SuccinctSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
}

impl SuccinctSet {
    fn keys(&self, limits: &Limits) -> Result<Vec<Vec<u8>>> {
        let nbits = self.label_bitmap.len() * 64;
        if nbits == 0 {
            return Ok(Vec::new());
        }
        // zeros_upto[i] = number of 0-bits in label_bitmap[0..i]; countZeros(bm, i).
        // block_start[k] = bit index just past the k-th 1-bit (node k's child block);
        // block_start[0] = 0 (the root). selectIthOne(k-1)+1 in the reference code.
        let mut zeros_upto = vec![0u32; nbits + 1];
        let mut block_start = vec![0usize];
        let mut zeros = 0u32;
        for i in 0..nbits {
            if get_bit(&self.label_bitmap, i) == 0 {
                zeros += 1;
            } else {
                block_start.push(i + 1);
            }
            zeros_upto[i + 1] = zeros;
        }

        let mut ctx = Walk {
            zeros_upto: &zeros_upto,
            block_start: &block_start,
            nbits,
            max_depth: limits.max_domain_len,
            max_keys: limits.max_entries,
            key: Vec::new(),
            out: Vec::new(),
        };
        self.walk(0, 0, 0, &mut ctx)?;
        Ok(ctx.out)
    }

    /// Depth-first enumeration. Returns an error rather than panicking on any index the file
    /// puts out of range, and stops at `max_depth` / `max_keys`.
    fn walk(&self, node_id: usize, start_bm: usize, depth: u32, ctx: &mut Walk) -> Result<()> {
        if depth > ctx.max_depth {
            bail!("succinct trie entry longer than {} bytes; refusing", ctx.max_depth);
        }
        if get_bit(&self.leaves, node_id) != 0 {
            if ctx.out.len() >= ctx.max_keys {
                bail!("succinct trie holds more than {} entries; refusing", ctx.max_keys);
            }
            ctx.out.push(ctx.key.clone());
        }
        let mut bm = start_bm;
        loop {
            // Past the end of the bitmap the reference implementation would read zeros
            // forever; stop instead, so a truncated or crafted bitmap terminates.
            if bm >= ctx.nbits {
                return Ok(());
            }
            if get_bit(&self.label_bitmap, bm) != 0 {
                return Ok(()); // end of this node's child block
            }
            // `bm - node_id` is the reference code's label index; both operands come from the
            // file, so the subtraction can underflow and the result can exceed `labels`.
            let label = bm
                .checked_sub(node_id)
                .and_then(|i| self.labels.get(i))
                .copied()
                .ok_or_else(|| {
                    anyhow::anyhow!("succinct trie label index out of range (corrupt rule-set)")
                })?;
            let next_node = *ctx
                .zeros_upto
                .get(bm + 1)
                .ok_or_else(|| anyhow::anyhow!("succinct trie rank index out of range"))?
                as usize;
            let next_bm = *ctx
                .block_start
                .get(next_node)
                .ok_or_else(|| anyhow::anyhow!("succinct trie child block out of range"))?;
            ctx.key.push(label);
            let r = self.walk(next_node, next_bm, depth + 1, ctx);
            ctx.key.pop();
            r?;
            bm += 1;
        }
    }
}

/// Scratch state threaded through [`SuccinctSet::walk`], kept in one struct so the recursive
/// call stays a two-argument call rather than an eight-argument one.
struct Walk<'a> {
    zeros_upto: &'a [u32],
    block_start: &'a [usize],
    nbits: usize,
    max_depth: u32,
    max_keys: usize,
    key: Vec<u8>,
    out: Vec<Vec<u8>>,
}

/// Bit `i` of a little-endian `[]uint64` bitmap. Out-of-range indices read as 0 (the leaves
/// bitmap is only sized up to the highest leaf node), avoiding a panic on interior nodes.
fn get_bit(bm: &[u64], i: usize) -> u64 {
    match bm.get(i >> 6) {
        Some(w) => (w >> (i & 63)) & 1,
        None => 0,
    }
}

/// Reverse a byte string by UTF-8 runes (matching sing-box's `reverseDomain`). Rule-set
/// domains are ASCII/punycode, so this is a byte reversal in practice; done rune-aware for
/// correctness on any stray multi-byte content.
fn reverse_utf8(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.chars().rev().collect(),
        Err(_) => b.iter().rev().map(|&c| c as char).collect(),
    }
}

// --- CIDR range expansion ----------------------------------------------------

fn v4_range_to_prefixes(from: u32, to: u32) -> Vec<(u32, u8)> {
    range_to_prefixes(from as u128, to as u128, 32)
        .into_iter()
        .map(|(net, len)| (net as u32, len))
        .collect()
}

/// Expand an inclusive `[from, to]` address range into the minimal set of aligned CIDR
/// prefixes. `bits` is the address width (32 or 128). Standard range-to-prefix split: at
/// each step take the largest block that is both aligned to `start` and fits within the
/// remaining range.
fn range_to_prefixes(from: u128, to: u128, bits: u32) -> Vec<(u128, u8)> {
    let mut out = Vec::new();
    if from > to {
        return out;
    }
    let mut start = from;
    loop {
        // Largest block aligned at `start`: number of low zero bits (whole space if start=0).
        let align = if start == 0 { bits } else { start.trailing_zeros().min(bits) };
        // Largest power-of-two block that fits in the remaining count (`to - start + 1`).
        let count = to - start; // size - 1; safe, to >= start
        let size_bits = if count == u128::MAX {
            bits
        } else {
            (128 - (count + 1).leading_zeros()).saturating_sub(1)
        };
        let host = align.min(size_bits);
        out.push((start, (bits - host) as u8));
        if host >= bits {
            break; // covered the whole space
        }
        let block = 1u128 << host;
        let next = start.wrapping_add(block);
        if next == 0 || next > to {
            break; // wrapped past the top, or done
        }
        start = next;
    }
    out
}

// --- byte cursor -------------------------------------------------------------

/// A minimal big-endian byte cursor with Go-compatible uvarint (LEB128) reads.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).context("length overflow")?;
        if end > self.buf.len() {
            bail!("unexpected end of rule-set data");
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u64_be(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    /// Go `binary.ReadUvarint`: 7 bits per byte, low group first, high bit = continue.
    fn uvarint(&mut self) -> Result<u64> {
        let mut x: u64 = 0;
        let mut s: u32 = 0;
        loop {
            let b = self.u8()?;
            if b < 0x80 {
                if s >= 64 || (s == 63 && b > 1) {
                    bail!("uvarint overflows u64");
                }
                return Ok(x | (b as u64) << s);
            }
            // Check the shift *before* performing it. A run of continuation bytes (every byte
            // with the high bit set) drives `s` past 63, and `<<` on a u64 by 64 or more is a
            // panic in debug builds and undefined-ish nonsense in release. Go's reference
            // implementation bails after 10 groups for the same reason; this is the equivalent
            // bound expressed in bits.
            if s >= 64 {
                bail!("uvarint overflows u64");
            }
            x |= ((b & 0x7f) as u64) << s;
            s += 7;
        }
    }

    /// `len(uvarint)` then `len` big-endian u64 words (`readUint64Slice`).
    fn u64_slice(&mut self) -> Result<Vec<u64>> {
        let len = self.uvarint()? as usize;
        // `len` is a file-supplied u64; `len * 8` wraps on 64-bit for a huge value, which
        // would then pass the bounds check below and mis-parse rather than fail.
        let want = len.checked_mul(8).context("u64 slice length overflows")?;
        let bytes = self.take(want)?;
        // `take` yields exactly `want` bytes and `want` is a multiple of 8, so the remainder is
        // empty by construction — `as_chunks` gives fixed-size arrays and drops the runtime
        // length check that `chunks_exact` + `try_into().unwrap()` needed.
        let (words, rest) = bytes.as_chunks::<8>();
        debug_assert!(rest.is_empty(), "take({want}) returned a partial word");
        Ok(words.iter().copied().map(u64::from_be_bytes).collect())
    }

    /// `len(uvarint)` then `len` raw bytes (`readByteSlice`).
    fn byte_slice(&mut self) -> Result<Vec<u8>> {
        let len = self.uvarint()? as usize;
        Ok(self.take(len)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uvarint_matches_go_encoding() {
        // 300 = 0xAC 0x02 in LEB128; 0 is a single byte.
        assert_eq!(Cursor::new(&[0xAC, 0x02]).uvarint().unwrap(), 300);
        assert_eq!(Cursor::new(&[0x00]).uvarint().unwrap(), 0);
        assert_eq!(Cursor::new(&[0x7f]).uvarint().unwrap(), 127);
    }

    #[test]
    fn range_to_prefixes_exact_block() {
        // A perfectly aligned /24.
        assert_eq!(
            v4_range_to_prefixes(u32::from(Ipv4Addr::new(10, 0, 0, 0)), u32::from(Ipv4Addr::new(10, 0, 0, 255))),
            vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 24)]
        );
    }

    #[test]
    fn range_to_prefixes_splits_unaligned() {
        // 10.0.0.1 .. 10.0.0.2 needs two /32s (odd start, then the next single host).
        let p = v4_range_to_prefixes(
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            u32::from(Ipv4Addr::new(10, 0, 0, 2)),
        );
        assert_eq!(
            p,
            vec![
                (u32::from(Ipv4Addr::new(10, 0, 0, 1)), 32),
                (u32::from(Ipv4Addr::new(10, 0, 0, 2)), 32)
            ]
        );
    }

    #[test]
    fn range_to_prefixes_full_v4_space() {
        assert_eq!(v4_range_to_prefixes(0, u32::MAX), vec![(0, 0)]);
    }

    #[test]
    fn range_to_prefixes_covers_and_stays_in_bounds() {
        // Every address in a small awkward range is covered exactly once, nothing outside.
        let (lo, hi) = (
            u32::from(Ipv4Addr::new(192, 168, 1, 5)),
            u32::from(Ipv4Addr::new(192, 168, 1, 20)),
        );
        let prefixes = v4_range_to_prefixes(lo, hi);
        for (net, len) in &prefixes {
            let size = 1u64 << (32 - len);
            assert_eq!(*net as u64 % size, 0, "prefix must be aligned to its size");
            assert!(*net >= lo && *net as u64 + size - 1 <= hi as u64, "prefix must stay within range");
        }
        // Total coverage equals the range size.
        let covered: u64 = prefixes.iter().map(|(_, len)| 1u64 << (32 - len)).sum();
        assert_eq!(covered, (hi - lo) as u64 + 1);
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(decode(b"NOPE....").is_err());
        assert!(decode(b"").is_err());
    }

    /// The committed `geosite-openai.srs` fixture decodes to the OpenAI domain suffixes.
    #[test]
    fn decodes_geosite_openai_fixture() {
        let bytes = include_bytes!("../../tests/fixtures/geosite-openai.srs");
        let decoded = decode(bytes).expect("fixture must decode");
        assert!(decoded.cidrs.is_empty(), "geosite is domain-only");
        // Known members of the openai category.
        for d in ["openai.com", "chatgpt.com", "oaistatic.com"] {
            assert!(decoded.domains.contains(&d.to_string()), "missing {d} in {:?}", decoded.domains);
        }
        // The category carries a `domain_regex` (ChatGPT's Azure pub-sub hosts) that older
        // decoding dropped; it's now surfaced and must be a valid, matching pattern.
        assert!(!decoded.regexes.is_empty(), "openai set has a domain_regex");
        let re = regex::Regex::new(&decoded.regexes[0]).expect("rule-set regex compiles");
        assert!(re.is_match("chatgpt-async-webps-prod-eastus-1.webpubsub.azure.com"));
        // All entries are normalized: lowercase, no leading dot, non-empty.
        for d in &decoded.domains {
            assert_eq!(*d, d.to_ascii_lowercase());
            assert!(!d.starts_with('.') && !d.is_empty());
        }
        // Sorted and de-duplicated.
        let mut sorted = decoded.domains.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, decoded.domains);
    }
}
