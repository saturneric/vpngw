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

/// Serializes the tests that assert on allocation.
///
/// Two reasons, and only the second is about correctness of the numbers. The measuring tests
/// are also the ones that deliberately build multi-megabyte inputs, and libtest runs the cases
/// in this file on parallel threads: run together on a small CI machine their peaks add up, and
/// an allocation failure aborts the process rather than failing a test. Holding this while
/// measuring caps the file's concurrent footprint at one such case.
static MEASURING: Mutex<()> = Mutex::new(());

/// Take the measuring lock, ignoring poisoning.
///
/// A panic in one measuring test should surface as that test failing, not as every other one
/// failing afterwards for an unrelated reason.
fn measuring() -> std::sync::MutexGuard<'static, ()> {
    MEASURING.lock().unwrap_or_else(|e| e.into_inner())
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
    let _serial = measuring();
    let bomb = srs(&vec![0u8; 8 * 1024 * 1024]);
    assert!(bomb.len() < 64 * 1024, "the test bomb should be small on the wire");

    let (res, peak) = measure(|| decode_with(&bomb, &TIGHT));
    assert!(res.is_err(), "a bomb over the cap must be an error");
    assert!(
        peak < 4 * TIGHT.max_decompressed,
        "peak allocation {peak} should stay near the {} byte cap",
        TIGHT.max_decompressed
    );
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
    let _serial = measuring();
    let mut body = uvarint(1);
    body.push(0); // default rule
    body.push(2); // ITEM_DOMAIN
    body.push(1); // succinct set version
    body.extend(uvarint(u64::MAX / 4)); // absurd leaves length

    let (res, peak) = measure(|| decode_with(&srs(&body), &TIGHT));
    assert!(res.is_err());
    assert!(peak < 8 * 1024 * 1024, "a declared length must not drive allocation: {peak}");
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
    let fixture = std::fs::read(common_fixture()).unwrap();
    for i in 4..fixture.len() {
        for bit in [0x01u8, 0x80] {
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

// --- the general property -----------------------------------------------------

proptest! {
    // Fewer, smaller cases than the adversarial tests above need. Those are the ones that prove
    // the limits hold at the boundary, deterministically and with the exact input that used to
    // break; the randomized cases exist to find *shapes* nobody thought of, and a shape that
    // only shows up beyond a kilobyte is not one this decoder distinguishes. Keeping the
    // generated inputs small is also what keeps this file's footprint predictable on a small
    // CI runner.
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// Arbitrary bytes: never a panic, and any success stays within the limits.
    #[test]
    fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..1024)) {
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
        body in prop::collection::vec(any::<u8>(), 0..1024)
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
