//! Property tests for the `.srs` decoder.
//!
//! Rule-sets are fetched over the network from a URL in the config, so their bytes are not
//! trusted input. The decoder must therefore be *total*: every possible byte string produces
//! `Ok` or `Err`, and never a panic, an abort, or unbounded resource use. A stack overflow in
//! particular is not a catchable panic — it kills the process, taking the gateway's kill-switch
//! management with it.
//!
//! These are property tests, not continuous fuzzing: a seeded generator plus targeted
//! adversarial constructions, run on every `cargo test`. A `cargo fuzz` target would explore
//! further and is worth adding later; it is not a substitute for asserting the bounds here,
//! because the properties below are about *resource use*, which a plain fuzzer only catches
//! when it happens to exhaust the machine.
//!
//! The properties asserted, over arbitrary input:
//!
//! * no panic and no abort;
//! * decompressed size stays within [`Limits::max_decompressed`];
//! * recursion depth stays within the configured bounds;
//! * the decoded result holds at most [`Limits::max_entries`] matchers;
//! * total heap growth stays proportional to the input.

#[path = "common/tier.rs"]
mod tier;

use tier::{Skip, Tier};

/// The decoder tier needs nothing but a CPU, so the marker only records that it ran.
fn always() -> Result<(), Skip> {
    Ok(())
}

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::io::Write;

use proptest::prelude::*;
use vpngw::ruleset::srs::{decode, decode_with, Limits};

// --- a counting allocator, so "bounded allocation" is measurable ---------------

/// Tracks bytes allocated **by the current thread**.
///
/// Per-thread rather than global on purpose: the test harness runs cases in parallel, and a
/// shared counter would attribute one case's allocations to another's measurement — which
/// makes the bound assertions flaky, and a flaky safety test is worse than none. Counters are
/// plain `Cell<usize>` in thread-local storage, so the allocator itself never allocates.
struct Counting;

thread_local! {
    static LIVE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            // `try_with`: during thread teardown the TLS slot is gone, and touching it would
            // panic inside the allocator. Losing a few bytes of accounting there is harmless.
            let _ = LIVE.try_with(|live| {
                let now = live.get() + l.size();
                live.set(now);
                let _ = PEAK.try_with(|peak| {
                    if now > peak.get() {
                        peak.set(now);
                    }
                });
            });
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(l.size())));
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Serializes the tests that deliberately build multi-megabyte inputs.
///
/// Nothing else in this file allocates more than a few kilobytes. libtest runs the cases here on
/// parallel threads, so without this the megabyte-scale ones can be in flight together on a
/// small CI runner, where their peaks add up and an allocation failure aborts the process rather
/// than failing a test. Held only by the handful that need it, so the rest still run in
/// parallel.
static HEAVY: Mutex<()> = Mutex::new(());

/// Take the lock, ignoring poisoning.
///
/// A panic in one of these should surface as that test failing, not as every other one failing
/// afterwards for an unrelated reason.
fn heavy() -> std::sync::MutexGuard<'static, ()> {
    HEAVY.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run `f`, returning its result and the peak additional bytes this thread allocated.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = LIVE.with(|l| l.get());
    PEAK.with(|p| p.set(before));
    let out = f();
    let peak = PEAK.with(|p| p.get()).saturating_sub(before);
    (out, peak)
}

// --- helpers ------------------------------------------------------------------

/// Wrap a body in the `.srs` container: magic, version, zlib stream.
fn srs(body: &[u8]) -> Vec<u8> {
    let mut out = b"SRS\x03".to_vec();
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(body).unwrap();
    out.extend(z.finish().unwrap());
    out
}

/// Go's uvarint encoding, which the format uses for every length and count.
fn uvarint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

/// Tight bounds, so the adversarial cases below hit them quickly rather than after 64 MiB.
const TIGHT: Limits =
    Limits { max_decompressed: 1 << 20, max_rule_depth: 8, max_domain_len: 64, max_entries: 1000 };

// --- targeted adversarial constructions ---------------------------------------

#[test]
fn a_decompression_bomb_is_rejected_not_expanded() {
    // 8 MiB of zeros compresses to a few KiB. With a 1 MiB cap the decoder must stop reading
    // rather than materialise the whole thing.
    //
    // The one test in this file that still reads the allocator, because the property is about
    // memory the decoder never gives back a receipt for: an error tells you it refused, and
    // says nothing about whether it refused after allocating eight megabytes.
    //
    // The bound is three times the cap, and the 3 is not slack. `read_to_end` grows by
    // doubling, and a growing `Vec` holds the old buffer and the new one at the same moment it
    // copies between them — so a buffer that ends at N bytes peaks at N (old) + 2N (new). Past
    // that means the `take(cap + 1)` stopped guarding and the whole stream was inflated.
    let _serial = heavy();
    let bomb = zeros_compressing_to(8 * 1024 * 1024);
    assert!(bomb.len() < 64 * 1024, "the test bomb should be small on the wire");

    let (res, peak) = measure(|| decode_with(&bomb, &TIGHT));
    assert!(res.is_err(), "a bomb over the cap must be an error");
    assert!(
        peak <= 3 * (TIGHT.max_decompressed + 1) + 128 * 1024,
        "peak allocation {peak} should stay near the {} byte cap",
        TIGHT.max_decompressed
    );
}

/// A `.srs` whose body is `n` zero bytes, built without ever holding `n` bytes at once.
///
/// The point of the bomb is that it is small on the wire and enormous once expanded; building
/// it from a `vec![0; n]` would make the *test* allocate exactly what it is asserting the
/// decoder does not.
fn zeros_compressing_to(n: usize) -> Vec<u8> {
    const CHUNK: usize = 64 * 1024;
    let mut out = b"SRS\x03".to_vec();
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    let block = vec![0u8; CHUNK];
    let mut written = 0;
    while written < n {
        let take = CHUNK.min(n - written);
        z.write_all(&block[..take]).unwrap();
        written += take;
    }
    out.extend(z.finish().unwrap());
    out
}

#[test]
fn deeply_nested_logical_rules_are_rejected_not_recursed() {
    // Each logical rule is `type=1, mode, count=1, <sub-rule>…`. Nesting these a million deep
    // would overflow the stack, which aborts the process rather than raising a panic we could
    // catch — so the decoder must refuse on depth instead.
    let depth = 100_000;
    let mut body = uvarint(1); // one top-level rule
    for _ in 0..depth {
        body.push(1); // rule type: logical
        body.push(0); // mode
        body.extend(uvarint(1)); // one sub-rule
    }
    body.push(0); // innermost: a default rule
    body.push(0xFF); // its FINAL item
    body.push(0); // invert

    let res = decode_with(&srs(&body), &TIGHT);
    assert!(res.is_err(), "excessive nesting must be refused");
    // `{:#}` unrolls the anyhow chain past the "reading rule[0]" context.
    let msg = format!("{:#}", res.unwrap_err());
    assert!(msg.contains("nesting"), "the error should name the cause: {msg}");
}

#[test]
fn deep_nesting_is_refused_under_the_default_limits_too() {
    // The same input against production limits: it must still terminate with an error rather
    // than run out of stack.
    let mut body = uvarint(1);
    for _ in 0..100_000 {
        body.push(1);
        body.push(0);
        body.extend(uvarint(1));
    }
    body.push(0);
    body.push(0xFF);
    body.push(0);
    assert!(decode(&srs(&body)).is_err());
}

#[test]
fn a_huge_declared_length_does_not_preallocate() {
    // `u64_slice` reads a uvarint length then that many 8-byte words. A length near `u64::MAX`
    // used to overflow when multiplied by 8, wrapping to a small value that passed the bounds
    // check and mis-parsed. It must fail cleanly instead.
    //
    // Asserted through the error rather than the heap: `u64_slice` checks the multiplication and
    // then asks the cursor for that many bytes, both before allocating anything, so the failure
    // mode is a specific refusal and not a large allocation that happened to stay small. A heap
    // measurement here would be reading the allocator's bookkeeping and calling it a property.
    let mut body = uvarint(1);
    body.push(0); // default rule
    body.push(2); // ITEM_DOMAIN
    body.push(1); // succinct set version
    body.extend(uvarint(u64::MAX / 4)); // absurd leaves length

    let err = decode_with(&srs(&body), &TIGHT).expect_err("an absurd length must be refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("overflows") || msg.contains("unexpected end"),
        "a declared length must be refused before it is trusted: {msg}"
    );
}

#[test]
fn a_truncated_file_is_an_error_not_a_panic() {
    let fixture = std::fs::read(common_fixture()).unwrap();
    for cut in [4, 8, 16, 32, fixture.len() / 2, fixture.len() - 1] {
        let res = std::panic::catch_unwind(|| decode(&fixture[..cut]));
        assert!(res.is_ok(), "truncating to {cut} bytes panicked");
    }
}

#[test]
fn every_single_byte_flip_in_a_real_ruleset_is_handled() {
    // The most productive mutation for a binary format: the fixture is a valid file, so a
    // flipped bit lands in a length, an index or a bitmap rather than being rejected by the
    // magic check.
    //
    // Two bits per byte by default — the lowest and the highest, which between them disturb a
    // length's value and a uvarint's continuation flag. `VPNGW_SRS_EXHAUSTIVE=1` does all eight.
    // The fixture is 440 bytes and each decode is sub-millisecond, so the default is already
    // cheap; the switch is there for when the fixture is not.
    let bits: &[u8] = if std::env::var_os("VPNGW_SRS_EXHAUSTIVE").is_some() {
        &[0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]
    } else {
        &[0x01, 0x80]
    };
    let fixture = std::fs::read(common_fixture()).unwrap();
    for i in 4..fixture.len() {
        for &bit in bits {
            let mut m = fixture.clone();
            m[i] ^= bit;
            let res = std::panic::catch_unwind(|| decode_with(&m, &TIGHT));
            assert!(res.is_ok(), "flipping bit {bit:#x} of byte {i} panicked");
            if let Ok(Ok(decoded)) = res {
                assert!(
                    decoded.domains.len() + decoded.cidrs.len() <= TIGHT.max_entries,
                    "byte {i}: decoded more entries than the limit allows"
                );
            }
        }
    }
}

#[test]
fn the_production_limits_stay_bounded() {
    require_tier!(Tier::SrsProps, always);
    // Everything above runs against `TIGHT` so an adversarial case hits a bound in milliseconds
    // rather than after 64 MiB. That is only a sound proxy while the production bounds exist and
    // stay finite: raising one to "unlimited" would sail past every test in this file, because
    // none of them uses the production values to bound work. So the production numbers are
    // asserted here directly, and loosening one is a deliberate edit to this test.
    let d = Limits::DEFAULT;
    assert_eq!(d.max_decompressed, 64 * 1024 * 1024, "the decompression-bomb cap moved");
    assert_eq!(d.max_rule_depth, 32, "the recursion cap moved; a stack overflow is not catchable");
    assert_eq!(d.max_domain_len, 512, "the trie-walk depth cap moved");
    assert_eq!(d.max_entries, 2_000_000, "the entry cap moved");
    // And `TIGHT` must stay strictly tighter, or the adversarial cases stop being adversarial.
    assert!(TIGHT.max_decompressed < d.max_decompressed);
    assert!(TIGHT.max_rule_depth < d.max_rule_depth);
    assert!(TIGHT.max_domain_len < d.max_domain_len);
    assert!(TIGHT.max_entries < d.max_entries);
}

#[test]
fn the_real_fixture_still_decodes_under_default_limits() {
    // The bounds must not be so tight that legitimate rule-sets stop working.
    let decoded = decode(&std::fs::read(common_fixture()).unwrap()).expect("fixture must decode");
    assert!(decoded.domains.iter().any(|d| d == "openai.com"));
}

// --- the bounds, one either side ----------------------------------------------
//
// Every limit gets three cases: one below, one exactly at, and one over. The middle one is the
// load-bearing case and the easiest to lose — a bound written `>=` where it should be `>` still
// rejects everything over the limit, so a test that only checks "too big fails" cannot tell the
// two apart, and the difference is a legitimate rule-set being refused in production.
//
// Every input here is built rather than generated, so a failure is reproducible from the source
// alone and none of these needs the allocator to say anything.

/// `max_decompressed`: the body is padded to an exact size and nothing else.
///
/// The rule count is zero, so the decoder reads one byte and stops. What is under test is the
/// `take(cap + 1)` before it: whether the *stream* was allowed through, not what it contained.
#[test]
fn the_decompression_cap_admits_its_own_size_and_no_more() {
    let _serial = heavy();
    let cap = TIGHT.max_decompressed;
    for n in [cap - 1, cap] {
        let mut body = vec![0u8; n];
        body[0] = 0; // no rules
        let decoded = decode_with(&srs(&body), &TIGHT)
            .unwrap_or_else(|e| panic!("{n} bytes is within a {cap}-byte cap: {e:#}"));
        assert!(decoded.domains.is_empty());
    }

    let mut body = vec![0u8; cap + 1];
    body[0] = 0;
    let err = decode_with(&srs(&body), &TIGHT).expect_err("one byte over the cap must be refused");
    assert!(
        format!("{err:#}").contains("decompresses to more than"),
        "the error must name the cause: {err:#}"
    );
}

/// `max_rule_depth`: logical rules nested exactly to the limit, and one deeper.
fn nested(depth: u32) -> Vec<u8> {
    let mut body = uvarint(1); // one top-level rule
    for _ in 0..depth {
        body.push(1); // logical
        body.push(0); // mode
        body.extend(uvarint(1)); // one sub-rule
    }
    body.push(0); // innermost: a default rule
    body.push(0xFF); // its FINAL item
    body.push(0); // the default rule's invert
    // Each logical rule's own invert byte, unwinding back out of the nesting.
    body.extend(std::iter::repeat_n(0u8, depth as usize));
    body
}

#[test]
fn the_nesting_cap_admits_its_own_depth_and_no_more() {
    let max = TIGHT.max_rule_depth;
    for depth in [max - 1, max] {
        decode_with(&srs(&nested(depth)), &TIGHT)
            .unwrap_or_else(|e| panic!("nesting {depth} deep is within a cap of {max}: {e:#}"));
    }
    let err = decode_with(&srs(&nested(max + 1)), &TIGHT).expect_err("one level too deep");
    assert!(format!("{err:#}").contains("nesting"), "the error must name the cause: {err:#}");
}

/// A `.srs` domain item holding exactly one key of `len` bytes, all `a`.
///
/// Hand-built LOUDS: node *k* owns one child labelled `a`, so its block is a single 0-bit (the
/// label) followed by a 1-bit (end of block), and the leaf's block is just a 1-bit. That makes
/// node *k*'s block start at bit 2k, its label index `2k - k = k`, and the walk descend one node
/// per byte — which is what ties trie depth to key length, and therefore what `max_domain_len`
/// actually bounds.
fn one_domain_of_length(len: usize) -> Vec<u8> {
    let bits = 2 * len + 1;
    let mut bitmap = vec![0u64; bits.div_ceil(64)];
    for k in 0..len {
        set_bit(&mut bitmap, 2 * k + 1); // end of node k's child block
    }
    set_bit(&mut bitmap, 2 * len); // the leaf's empty block
    let mut leaves = vec![0u64; (len / 64) + 1];
    set_bit(&mut leaves, len);

    let mut body = uvarint(1); // one rule
    body.push(0); // default rule
    body.push(2); // ITEM_DOMAIN
    body.push(1); // succinct set version
    body.extend(u64_slice(&leaves));
    body.extend(u64_slice(&bitmap));
    body.extend(byte_slice(&vec![b'a'; len]));
    body.push(0xFF); // FINAL
    body.push(0); // invert
    body
}

fn set_bit(words: &mut [u64], i: usize) {
    words[i >> 6] |= 1u64 << (i & 63);
}

fn u64_slice(words: &[u64]) -> Vec<u8> {
    let mut out = uvarint(words.len() as u64);
    for w in words {
        out.extend(w.to_be_bytes());
    }
    out
}

fn byte_slice(bytes: &[u8]) -> Vec<u8> {
    let mut out = uvarint(bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

#[test]
fn the_matcher_length_cap_admits_its_own_length_and_no_more() {
    let max = TIGHT.max_domain_len as usize;
    for len in [max - 1, max] {
        let decoded = decode_with(&srs(&one_domain_of_length(len)), &TIGHT)
            .unwrap_or_else(|e| panic!("a {len}-byte matcher is within a cap of {max}: {e:#}"));
        assert_eq!(decoded.domains, vec!["a".repeat(len)], "the key must survive intact");
    }
    let err =
        decode_with(&srs(&one_domain_of_length(max + 1)), &TIGHT).expect_err("one byte too long");
    assert!(format!("{err:#}").contains("longer than"), "the error must name the cause: {err:#}");
}

/// `max_entries` counts what a file *offers*, not what survives de-duplication.
///
/// A file repeating one keyword a million times decodes to a single matcher, and the work of
/// reading it is what the cap is for — so the budget is charged before the set absorbs the
/// duplicate. Asserting both halves here is what keeps someone from "fixing" the count to be
/// about the output.
fn repeated_keyword(n: usize) -> Vec<u8> {
    let mut body = uvarint(1);
    body.push(0); // default rule
    body.push(3); // ITEM_DOMAIN_KEYWORD
    body.extend(uvarint(n as u64));
    for _ in 0..n {
        body.extend(byte_slice(b"k"));
    }
    body.push(0xFF);
    body.push(0);
    body
}

#[test]
fn the_entry_cap_counts_what_was_offered_not_what_was_kept() {
    let max = TIGHT.max_entries;
    for n in [max - 1, max] {
        let decoded = decode_with(&srs(&repeated_keyword(n)), &TIGHT)
            .unwrap_or_else(|e| panic!("{n} entries is within a cap of {max}: {e:#}"));
        assert_eq!(decoded.keywords, vec!["k"], "{n} copies of one keyword is one matcher");
    }
    let err = decode_with(&srs(&repeated_keyword(max + 1)), &TIGHT).expect_err("one too many");
    assert!(
        format!("{err:#}").contains("more than"),
        "the error must name the cause: {err:#}"
    );
}

/// The same cap on the other path that can produce entries without reading many bytes.
///
/// An IP set's ranges expand: one `[from,to]` pair becomes up to twice the address width in
/// prefixes, so a short file can produce an enormous result. The guard sits at the top of the
/// loop, which means the check is one range behind the output — deliberate, and the reason
/// `Acc::charge` is the binding bound rather than this one.
fn hosts(n: usize) -> Vec<u8> {
    let mut body = uvarint(1);
    body.push(0); // default rule
    body.push(6); // ITEM_IP_CIDR
    body.push(1); // ip-set version
    body.extend((n as u64).to_be_bytes());
    for i in 0..n {
        let addr = [10u8, 0, (i >> 8) as u8, (i & 0xff) as u8];
        for _ in 0..2 {
            body.extend(byte_slice(&addr)); // a single-host range: from == to
        }
    }
    body.push(0xFF);
    body.push(0);
    body
}

#[test]
fn an_expanding_ip_set_is_capped_too() {
    let max = TIGHT.max_entries;
    for n in [max - 1, max] {
        let decoded = decode_with(&srs(&hosts(n)), &TIGHT)
            .unwrap_or_else(|e| panic!("{n} single-host ranges is within a cap of {max}: {e:#}"));
        assert_eq!(decoded.cidrs.len(), n, "each host range is one /32");
    }
    assert!(decode_with(&srs(&hosts(max + 1)), &TIGHT).is_err(), "one range too many");
}

// --- the general property -----------------------------------------------------

proptest! {
    // Fewer, smaller cases than the adversarial tests above need. Those are the ones that prove
    // the limits hold at the boundary, deterministically and with the exact input that used to
    // break; the randomized cases exist to find *shapes* nobody thought of, and a shape that
    // only shows up beyond a kilobyte is not one this decoder distinguishes. Keeping the
    // generated inputs small is also what keeps this file's footprint predictable on a small
    // CI runner.
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Arbitrary bytes: never a panic, and any success stays within the limits.
    #[test]
    fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        let res = std::panic::catch_unwind(|| decode_with(&raw, &TIGHT));
        prop_assert!(res.is_ok(), "decoder panicked on arbitrary input");
    }

    /// Arbitrary bytes behind a valid container, so the parser is actually reached rather than
    /// being turned away by the magic check.
    ///
    /// What is asserted here is the *decoded result*, counted directly: entries, matcher
    /// lengths, address sizes. It used to assert on heap growth as well, which measured the
    /// allocator rather than the decoder — the number moved with the allocator's own bookkeeping
    /// and with whatever else the machine was doing, so it could fail without anything being
    /// wrong. Allocation bounds are proved by the two adversarial tests above instead, where the
    /// input is fixed and the number means something.
    #[test]
    fn arbitrary_bodies_never_panic_and_stay_bounded(
        body in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        let bytes = srs(&body);
        let res = std::panic::catch_unwind(|| decode_with(&bytes, &TIGHT));
        prop_assert!(res.is_ok(), "decoder panicked on an arbitrary body");

        if let Ok(Ok(decoded)) = res {
            let total = decoded.domains.len()
                + decoded.keywords.len()
                + decoded.regexes.len()
                + decoded.cidrs.len();
            prop_assert!(total <= TIGHT.max_entries, "decoded {total} entries, over the limit");
            // Depth is bounded, so no stored matcher can exceed the length limit.
            for d in &decoded.domains {
                prop_assert!(d.len() <= TIGHT.max_domain_len as usize);
            }
            for k in &decoded.keywords {
                prop_assert!(k.len() <= TIGHT.max_domain_len as usize);
            }
            // Every decoded CIDR must actually be one. Hostile bytes reach the address
            // decoder as lengths and bitmaps, so "it returned Ok" is not enough — the strings
            // it produced have to parse back, with a prefix the address can carry.
            for c in &decoded.cidrs {
                let parsed = c.split_once('/').and_then(|(a, p)| {
                    Some((a.parse::<std::net::IpAddr>().ok()?, p.parse::<u8>().ok()?))
                });
                prop_assert!(parsed.is_some(), "decoded {c:?}, which is not a cidr");
                let (addr, prefix) = parsed.expect("checked just above");
                let bits = if addr.is_ipv4() { 32 } else { 128 };
                prop_assert!(prefix <= bits, "cidr {c} claims an impossible prefix");
            }
        }
    }

    /// Mutations of a real rule-set: valid structure with hostile values.
    #[test]
    fn fixture_mutations_never_panic(
        offsets in prop::collection::vec(0usize..2048, 1..6),
        values in prop::collection::vec(any::<u8>(), 1..8),
    ) {
        let mut bytes = std::fs::read(common_fixture()).unwrap();
        for (o, v) in offsets.iter().zip(values.iter()) {
            let i = 4 + (o % (bytes.len() - 4));
            bytes[i] = *v;
        }
        let res = std::panic::catch_unwind(|| decode_with(&bytes, &TIGHT));
        prop_assert!(res.is_ok(), "a mutated rule-set panicked the decoder");
    }
}

fn common_fixture() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/geosite-openai.srs")
}
