//! Rule-set ingestion: fetch sing-box `.srs` rule-sets and merge them into routing rules.
//!
//! A routing rule can list `rule_sets: [{ url }]`. At startup (and on a periodic refresh)
//! each referenced `.srs` is downloaded, decoded (see [`srs`]), and its domain suffixes /
//! CIDRs are appended to the owning rule — so a curated sing-box category (openai, google,
//! netflix, …) steers the same way a hand-listed `domains:`/`cidrs:` entry would.
//!
//! Fetches are cached under `state_dir/rulesets/`: the ETag is stored alongside the body and
//! sent as `If-None-Match`, and any network failure falls back to the cached copy. This
//! keeps startup working offline — important, because the kill-switch is fail-closed and a
//! network-blocked boot must not wipe the direct carve-outs.

pub mod provenance;
pub mod srs;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use ipnet::IpNet;
use tracing::{debug, info, warn};

use crate::config::{Config, Rule, RuleSetRef};

/// Cap on a single rule-set download (a compiled category is tens–hundreds of KB; this is a
/// runaway guard, not a real limit).
const MAX_DOWNLOAD: u64 = 64 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound the wait on an unreachable mirror so a dead host fails fast and we move on to the
/// next candidate, instead of hanging the whole read timeout on a black-holed connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// A CDN throttles a burst of fetches by answering the tail with an empty-bodied 200 (not a
/// 4xx), and a transient DNS/connection blip can knock out a single request. Sweep all mirror
/// candidates this many times with a growing backoff before falling back to the cache, so a
/// cold-cache boot still fills in.
const FETCH_ATTEMPTS: u32 = 3;
const RETRY_BACKOFF: Duration = Duration::from_millis(300);

/// jsdelivr's own edge hosts, all serving identical `/gh/…@ref/…` content. Used to survive a
/// single-edge outage. Note they share jsdelivr's per-egress-IP rate limiter, so when the VPN
/// exit IP is throttled (empty 200s) these siblings are throttled *too* — [`mirrors`] therefore
/// prefers the independent hosts below before falling back to these.
const JSDELIVR_EDGES: &[&str] =
    &["fastly.jsdelivr.net", "gcore.jsdelivr.net", "testingcf.jsdelivr.net", "cdn.jsdelivr.net"];

/// Whether any routing rule references an external rule-set.
pub fn any_configured(cfg: &Config) -> bool {
    cfg.routing.rules.iter().any(|r| !r.rule_sets.is_empty())
}

/// The tightest refresh cadence across all configured rule-sets, or `None` if there are
/// none. All rule-sets are refreshed together at this cadence.
pub fn min_refresh(cfg: &Config) -> Option<Duration> {
    cfg.routing
        .rules
        .iter()
        .flat_map(|r| r.rule_sets.iter())
        .map(|rs| rs.refresh_hours)
        .min()
        .map(|h| Duration::from_secs(h * 3600))
}

/// Download, decode, and merge every rule-set into its owning rule's `domains`/`cidrs`,
/// in place. Best-effort: a rule-set that can't be fetched *or* served from cache is logged
/// and skipped rather than failing the whole load. Idempotent only against a *fresh* config
/// — call it on a clone of the loaded config, never twice on the same value (it appends).
pub fn resolve_into(cfg: &mut Config) {
    let _ = resolve_into_tracked(cfg);
}

/// As [`resolve_into`], but returning where every merged matcher came from.
///
/// The origin has to be captured *here*. By the time this returns, `extend` has made a rule-set
/// domain byte-identical to a hand-written one and `dedup`'s sort has destroyed even the
/// positional hint — so provenance cannot be reconstructed afterwards, only recorded as it
/// happens.
pub fn resolve_into_tracked(cfg: &mut Config) -> provenance::Provenance {
    use provenance::{MatcherKind as K, Origin, Provenance};
    let mut prov = Provenance::with_rules(cfg.routing.rules.len());
    if !any_configured(cfg) {
        // Nothing merged, but the hand-written matchers still have an origin worth reporting.
        for (i, rule) in cfg.routing.rules.iter().enumerate() {
            let p = prov.rule_mut(i);
            for d in &rule.domains {
                p.note(K::Domain, d, Origin::Config);
            }
            for k in &rule.domain_keywords {
                p.note(K::Keyword, k, Origin::Config);
            }
            for r in &rule.domain_regexes {
                p.note(K::Regex, r, Origin::Config);
            }
            for c in &rule.cidrs {
                p.note(K::Cidr, c, Origin::Config);
            }
        }
        return prov;
    }
    let cache = cache_dir(&cfg.state_dir);
    if let Err(e) = std::fs::create_dir_all(&cache) {
        warn!(dir = %cache.display(), error = %e, "cannot create rule-set cache dir; using network only");
    }

    for (index, rule) in cfg.routing.rules.iter_mut().enumerate() {
        // Disjoint field borrows: iterate `rule_sets` while extending the matcher fields.
        let Rule { to, rule_sets, domains, domain_keywords, domain_regexes, cidrs } = rule;
        let p = prov.rule_mut(index);
        // Everything present before the first merge was written by hand.
        for d in domains.iter() {
            p.note(K::Domain, d, Origin::Config);
        }
        for k in domain_keywords.iter() {
            p.note(K::Keyword, k, Origin::Config);
        }
        for r in domain_regexes.iter() {
            p.note(K::Regex, r, Origin::Config);
        }
        for c in cidrs.iter() {
            p.note(K::Cidr, c, Origin::Config);
        }
        for rs in rule_sets.iter() {
            match load(rs, &cache) {
                Ok(decoded) => {
                    info!(
                        url = %rs.url,
                        to = %to.as_str(),
                        domains = decoded.domains.len(),
                        keywords = decoded.keywords.len(),
                        regexes = decoded.regexes.len(),
                        cidrs = decoded.cidrs.len(),
                        "merged rule-set"
                    );
                    let origin = Origin::RuleSet { url: rs.url.clone() };
                    for d in &decoded.domains {
                        p.note(K::Domain, d, origin.clone());
                    }
                    for k in &decoded.keywords {
                        p.note(K::Keyword, k, origin.clone());
                    }
                    for r in &decoded.regexes {
                        p.note(K::Regex, r, origin.clone());
                    }
                    domains.extend(decoded.domains);
                    domain_keywords.extend(decoded.keywords);
                    domain_regexes.extend(decoded.regexes);
                    // Rule-set CIDRs are remote input and go straight into nftables sets, so
                    // a single malformed entry would make the whole ruleset unappliable —
                    // taking the kill-switch down with it. Drop the bad ones and keep going.
                    let (ok, bad): (Vec<String>, Vec<String>) =
                        decoded.cidrs.into_iter().partition(|c| c.parse::<IpNet>().is_ok());
                    if !bad.is_empty() {
                        warn!(url = %rs.url, count = bad.len(), sample = %bad[0],
                              "dropping unparseable cidrs from rule-set");
                    }
                    for c in &ok {
                        p.note(K::Cidr, c, origin.clone());
                    }
                    cidrs.extend(ok);
                }
                // `{:#}` unrolls the anyhow chain so the log names the *underlying* transport /
                // decode failure, not just the outer "fetching <url>" context.
                Err(e) => warn!(url = %rs.url, error = %format!("{e:#}"), "skipping rule-set (fetch + cache both failed)"),
            }
        }
        // Collapse duplicates the rule-set shares with the hand-listed entries. Order is
        // irrelevant to matching, so a sort+dedup is safe and keeps the sets small.
        dedup(domains);
        dedup(domain_keywords);
        dedup(domain_regexes);
        dedup(cidrs);
    }
    prov
}

fn dedup(v: &mut Vec<String>) {
    v.sort();
    v.dedup();
}

/// The rule-set cache directory: `state_dir/rulesets`.
pub fn cache_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("rulesets")
}

/// Fetch (or read from cache) and decode one rule-set.
fn load(rs: &RuleSetRef, cache: &Path) -> Result<srs::Decoded> {
    let bytes = fetch(&rs.url, cache).with_context(|| format!("fetching {}", rs.url))?;
    srs::decode(&bytes).with_context(|| format!("decoding {}", rs.url))
}

/// Fetch the `.srs` bytes, using the on-disk ETag cache. The configured URL is tried first,
/// then a set of mirror hosts that serve the *identical* file (see [`mirrors`]); a conditional
/// 304, a throttled/empty 200, or any transport error rolls on to the next candidate and,
/// after a full sweep, retries with a growing backoff. Falls back to the cached copy — keyed by
/// the *configured* URL, so a mirror-served body still refreshes it — and errors only when no
/// candidate yields a usable body and there is no cached one. This keeps a cold-cache boot
/// working through a single-CDN outage, and an offline boot working from cache.
fn fetch(url: &str, cache: &Path) -> Result<Vec<u8>> {
    let slug = slug(url);
    let data_path = cache.join(format!("{slug}.srs"));
    let etag_path = cache.join(format!("{slug}.etag"));
    // The ETag is only valid against the configured origin, so it rides on the first candidate
    // only; mirrors do an unconditional GET.
    let mut etag = std::fs::read_to_string(&etag_path).ok();
    let candidates = mirrors(url);

    let agent = ureq::builder()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout(FETCH_TIMEOUT)
        .build();
    let mut last_err: Option<String> = None;
    for attempt in 0..FETCH_ATTEMPTS {
        for (i, cand) in candidates.iter().enumerate() {
            let mut req = agent.get(cand);
            // Conditional request only against the configured origin (i == 0).
            if let (0, Some(tag)) = (i, &etag) {
                req = req.set("If-None-Match", tag.trim());
            }

            match req.call() {
                // Not modified: serve the cached body — unless an earlier bug cached an empty
                // one, in which case drop the ETag and force a full re-download next sweep.
                // ureq 2 only turns a status >= 400 into an error, so a 304 arrives here as a
                // success with an empty body. Matched as `Err(Status(304, _))` it never fired:
                // every refresh read the empty body as a throttled response and re-downloaded
                // the whole set from a mirror instead.
                Ok(resp) if resp.status() == 304 => match serve_cache(&data_path) {
                    Ok(buf) => return Ok(buf),
                    Err(_) => {
                        warn!(url = %cand, "cached rule-set is empty; dropping ETag and refetching");
                        let _ = std::fs::remove_file(&etag_path);
                        etag = None;
                    }
                },
                Ok(resp) => {
                    let new_etag = resp.header("ETag").map(str::to_string);
                    let mut buf = Vec::new();
                    if let Err(e) = resp.into_reader().take(MAX_DOWNLOAD).read_to_end(&mut buf) {
                        last_err = Some(format!("reading {cand}: {e}"));
                        warn!(url = %cand, error = %e, "error reading rule-set body");
                        continue;
                    }
                    // An empty/short body is a CDN throttling the burst, not a rule-set: never
                    // cache it (that would poison the ETag cache into serving 0 bytes on every
                    // later 304). Roll on to the next candidate / retry sweep.
                    if looks_like_srs(&buf) {
                        // Cache is best-effort: a write failure doesn't invalidate the fresh bytes.
                        if let Err(e) = std::fs::write(&data_path, &buf) {
                            warn!(path = %data_path.display(), error = %e, "could not cache rule-set body");
                        } else if i == 0 {
                            // Only persist the ETag when it came from the configured origin, so a
                            // later conditional 304 can't be answered with a mirror's stale ETag.
                            match new_etag {
                                Some(tag) => { let _ = std::fs::write(&etag_path, tag); }
                                None => { let _ = std::fs::remove_file(&etag_path); }
                            }
                        }
                        if i == 0 {
                            info!(url = %cand, bytes = buf.len(), "downloaded rule-set");
                        } else {
                            info!(url = %cand, bytes = buf.len(), "downloaded rule-set from mirror");
                        }
                        return Ok(buf);
                    }
                    last_err = Some(format!("{cand} returned a {}-byte non-rule-set body", buf.len()));
                    // A throttled/empty 200 here just means we roll on to the next mirror, which
                    // usually succeeds — so this is expected noise, not a failure. The real
                    // failure (every candidate on every sweep exhausted) is surfaced by the
                    // `with_context` on `serve_cache` below at WARN via `resolve_into`.
                    // Losing the configured origin is worth seeing, though: it means every byte
                    // of this rule-set now comes from a host the operator never named.
                    if i == 0 {
                        info!(url = %cand, bytes = buf.len(), attempt, "configured origin returned no rule-set; trying mirrors");
                    } else {
                        debug!(url = %cand, bytes = buf.len(), attempt, "non-rule-set response; trying next candidate (throttled?)");
                    }
                }
                // Any other status or transport error: record it and try the next candidate.
                Err(e) => {
                    last_err = Some(format!("{cand}: {e}"));
                    warn!(url = %cand, error = %e, attempt, "fetch failed; trying next candidate");
                }
            }
        }
        std::thread::sleep(RETRY_BACKOFF * (attempt + 1));
    }

    // Exhausted every candidate on every sweep: last good cache, or a clean error naming the
    // last failure so the log points at the real cause.
    serve_cache(&data_path).with_context(|| {
        let reason = last_err.unwrap_or_else(|| "no usable response".to_string());
        format!("all {} candidate(s) failed over {FETCH_ATTEMPTS} attempts ({reason})", candidates.len())
    })
}

/// The configured URL followed by mirror URLs that serve the *identical* bytes, in priority
/// order and de-duplicated. For a recognized GitHub-backed URL the fallbacks are, in order:
/// statically.io and ghproxy.net (both **independent** of jsdelivr, so a jsdelivr rate-limit on
/// the VPN exit IP rolls over to a different backend rather than another throttled sibling),
/// then jsdelivr's own edges, then direct GitHub raw (often blocked on the networks that need
/// these rule-sets, but a harmless fast-failing last resort). An unrecognized URL yields just
/// itself.
fn mirrors(url: &str) -> Vec<String> {
    let mut out = vec![url.to_string()];
    if let Some(gh) = GhFile::parse(url) {
        out.push(gh.gh_cdn("cdn.statically.io"));
        out.push(gh.ghproxy());
        for host in JSDELIVR_EDGES {
            out.push(gh.gh_cdn(host));
        }
        out.push(gh.githubusercontent());
    }
    // Preserve order while dropping the configured URL's own duplicate among the derived forms.
    let mut seen = std::collections::HashSet::new();
    out.retain(|u| seen.insert(u.clone()));
    out
}

/// A GitHub-hosted file, reachable through several CDN front-ends that all serve identical bytes.
struct GhFile {
    owner: String,
    repo: String,
    reference: String,
    path: String,
}

impl GhFile {
    /// Parse the `(owner, repo, ref, path)` out of a CDN `…/gh/owner/repo@ref/path` URL (jsdelivr,
    /// statically) or a `raw.githubusercontent.com/owner/repo/ref/path` URL (incl. a ghproxy-
    /// wrapped one). `None` for any other shape.
    fn parse(url: &str) -> Option<GhFile> {
        // `/gh/owner/repo@ref/path` — the `@` distinguishes it from a plain path segment.
        if let Some(idx) = url.find("/gh/") {
            let rest = &url[idx + "/gh/".len()..];
            let mut it = rest.splitn(3, '/');
            if let (Some(owner), Some(repo_ref), Some(path)) = (it.next(), it.next(), it.next()) {
                if let Some((repo, reference)) = repo_ref.split_once('@') {
                    return GhFile::new(owner, repo, reference, path);
                }
            }
        }
        // `raw.githubusercontent.com/owner/repo/ref/path` — `rfind` unwraps a ghproxy prefix.
        if let Some(idx) = url.rfind("raw.githubusercontent.com/") {
            let rest = &url[idx + "raw.githubusercontent.com/".len()..];
            let mut it = rest.splitn(4, '/');
            if let (Some(owner), Some(repo), Some(reference), Some(path)) =
                (it.next(), it.next(), it.next(), it.next())
            {
                return GhFile::new(owner, repo, reference, path);
            }
        }
        None
    }

    /// Build a `GhFile`, rejecting any empty component (a malformed URL).
    fn new(owner: &str, repo: &str, reference: &str, path: &str) -> Option<GhFile> {
        if owner.is_empty() || repo.is_empty() || reference.is_empty() || path.is_empty() {
            return None;
        }
        Some(GhFile {
            owner: owner.into(),
            repo: repo.into(),
            reference: reference.into(),
            path: path.into(),
        })
    }

    /// A `/gh/owner/repo@ref/path` URL on `host` — the shared form of jsdelivr and statically.io.
    fn gh_cdn(&self, host: &str) -> String {
        format!("https://{host}/gh/{}/{}@{}/{}", self.owner, self.repo, self.reference, self.path)
    }

    /// The ghproxy.net front-end wrapping the GitHub raw URL — an independent GitHub proxy that
    /// stays reachable on networks that block `raw.githubusercontent.com` directly.
    fn ghproxy(&self) -> String {
        format!("https://ghproxy.net/{}", self.githubusercontent())
    }

    fn githubusercontent(&self) -> String {
        format!(
            "https://raw.githubusercontent.com/{}/{}/{}/{}",
            self.owner, self.repo, self.reference, self.path
        )
    }
}

/// A response or cached body is only a usable rule-set if it carries the `.srs` magic
/// (`"SRS"` + a version byte). An empty or truncated body — github's throttle response, or a
/// previously-poisoned 0-byte cache entry — must never be cached, served, or decoded.
fn looks_like_srs(buf: &[u8]) -> bool {
    buf.len() >= 4 && &buf[0..3] == b"SRS"
}

/// Read the last good cached body, treating an empty/invalid cache file as absent.
fn serve_cache(data_path: &Path) -> Result<Vec<u8>> {
    let buf = std::fs::read(data_path)?;
    if looks_like_srs(&buf) {
        Ok(buf)
    } else {
        Err(anyhow::anyhow!("cached rule-set is empty/invalid"))
    }
}

/// A stable, human-readable cache filename stem for a URL: the trailing path segment plus a
/// short hash of the full URL (so two categories with the same basename don't collide).
fn slug(url: &str) -> String {
    let base: String = url
        .rsplit('/')
        .next()
        .unwrap_or("ruleset")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .take(48)
        .collect();
    let base = if base.is_empty() { "ruleset".to_string() } else { base };
    format!("{base}.{:016x}", fnv1a(url))
}

/// 64-bit FNV-1a — a tiny, dependency-free, deterministic hash for cache-file naming.
fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_is_readable_and_url_specific() {
        let a = slug("https://example.com/rule-set/geosite-openai.srs");
        assert!(a.starts_with("geosite-openai.srs."), "got {a}");
        // Same basename, different path → different slug (hash differs).
        let b = slug("https://other.example/geosite-openai.srs");
        assert!(b.starts_with("geosite-openai.srs."));
        assert_ne!(a, b);
    }

    #[test]
    fn slug_sanitizes_and_is_deterministic() {
        assert_eq!(slug("https://x/a b/../weird?.srs"), slug("https://x/a b/../weird?.srs"));
        // No path separators or query junk leak into the filename stem.
        let s = slug("https://x/a b/../weird?.srs");
        assert!(!s.contains('/') && !s.contains('?') && !s.contains(' '));
    }

    #[test]
    fn mirrors_prioritize_independent_backends_for_jsdelivr_gh() {
        let m = mirrors("https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-openai.srs");
        // Configured URL stays first with no duplicate of it.
        assert_eq!(m[0], "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-openai.srs");
        assert_eq!(m.iter().filter(|u| *u == &m[0]).count(), 1, "configured URL deduped: {m:?}");
        // Independent CDNs (statically, ghproxy) come *before* the correlated jsdelivr siblings.
        let pos = |needle: &str| m.iter().position(|u| u.contains(needle)).unwrap_or(usize::MAX);
        assert!(pos("statically.io") < pos("fastly.jsdelivr.net"), "{m:?}");
        assert!(pos("ghproxy.net") < pos("fastly.jsdelivr.net"), "{m:?}");
        // All the expected backends are present, GitHub raw last.
        assert!(m.iter().any(|u| u == "https://cdn.statically.io/gh/SagerNet/sing-geosite@rule-set/geosite-openai.srs"));
        assert!(m.iter().any(|u| u == "https://ghproxy.net/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"));
        assert_eq!(m.last().unwrap(), "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs");
    }

    #[test]
    fn mirrors_derive_siblings_for_github_raw() {
        let m = mirrors("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs");
        assert_eq!(m[0], "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs");
        assert!(m.iter().any(|u| u == "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-openai.srs"));
        assert!(m.iter().any(|u| u == "https://cdn.statically.io/gh/SagerNet/sing-geosite@rule-set/geosite-openai.srs"));
    }

    #[test]
    fn mirrors_unwrap_ghproxy_wrapped_url() {
        let m = mirrors("https://ghproxy.net/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs");
        // The wrapped raw URL is parsed out, so jsdelivr/statically fallbacks are still derived.
        assert!(m.iter().any(|u| u == "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-openai.srs"));
    }

    #[test]
    fn mirrors_leave_unknown_urls_alone() {
        let m = mirrors("https://example.com/private/geosite-openai.srs");
        assert_eq!(m, vec!["https://example.com/private/geosite-openai.srs".to_string()]);
    }

    #[test]
    fn min_refresh_none_without_rule_sets() {
        let cfg = Config::load(std::path::Path::new("config.example.yaml")).unwrap();
        assert!(!any_configured(&cfg));
        assert!(min_refresh(&cfg).is_none());
    }

    /// An origin that answers our `If-None-Match` with 304 must be served from the cache, on
    /// the first request. ureq hands a 304 back as a success with an empty body, which the fetch
    /// loop used to read as a throttled response: it retried every sweep and finally fell back
    /// to the cache, and for a GitHub-backed URL it re-downloaded the set from a mirror first —
    /// which is how production revalidated nothing on every refresh. The result alone cannot
    /// tell the two apart (both end in the cached bytes), so the server counts the requests.
    #[test]
    fn not_modified_is_served_from_the_cache() {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let url = format!("http://{addr}/geosite-x.srs");
        let server = std::thread::spawn(move || {
            let mut requests = 0;
            let mut conditional = 0;
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept");
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut request_line = String::new();
                reader.read_line(&mut request_line).expect("read");
                if request_line.starts_with("GET /stop") {
                    break;
                }
                requests += 1;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).expect("read") == 0 || line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("if-none-match: \"v1\"") {
                        conditional += 1;
                    }
                }
                stream
                    .write_all(b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\n\r\n")
                    .expect("write");
            }
            (requests, conditional)
        });

        let dir = tempfile::TempDir::new().expect("tempdir");
        let cached = b"SRS\x01cached body".to_vec();
        let stem = slug(&url);
        std::fs::write(dir.path().join(format!("{stem}.srs")), &cached).expect("seed body");
        std::fs::write(dir.path().join(format!("{stem}.etag")), "\"v1\"").expect("seed etag");

        let got = fetch(&url, dir.path()).expect("a 304 is a cache hit, not a failure");

        std::net::TcpStream::connect(addr)
            .and_then(|mut s| s.write_all(b"GET /stop HTTP/1.1\r\n\r\n"))
            .expect("stop the server");
        let (requests, conditional) = server.join().expect("server");
        assert_eq!(got, cached);
        assert_eq!((requests, conditional), (1, 1), "one conditional request, answered from the cache");
        assert!(
            dir.path().join(format!("{stem}.etag")).exists(),
            "a good cache keeps its ETag for the next revalidation"
        );
    }
}

#[cfg(test)]
mod provenance_tests {
    use super::provenance::{MatcherKind as K, Origin};
    use super::*;
    use crate::config::{EgressTarget, Rule, RuleSetRef};

    fn cfg_with(rule: Rule) -> Config {
        let mut cfg: Config = serde_yaml::from_str(
            "server:\n  wg:\n    interface: wg0\n    address: 10.8.0.0/24\n    listen_port: 51820\n\
             \n    private_key: auto\n    public_endpoint: e\nupstreams: []\nrouting:\n  default: direct\n\
             dns:\n  upstreams: [\"https://1.1.1.1/dns-query\"]\n",
        )
        .expect("config parses");
        cfg.routing.rules = vec![rule];
        cfg
    }

    /// With no rule-sets there is nothing to merge, but a matcher still has an origin — and
    /// "written by hand" is the answer an operator most often needs.
    #[test]
    fn hand_written_matchers_are_attributed_to_the_config() {
        let mut cfg = cfg_with(Rule {
            to: EgressTarget::Direct,
            cidrs: vec!["10.0.0.0/8".into()],
            domains: vec!["bank.example".into()],
            domain_keywords: vec![],
            domain_regexes: vec![],
            rule_sets: vec![],
        });
        let prov = resolve_into_tracked(&mut cfg);
        assert_eq!(prov.origins(0, K::Domain, "bank.example"), vec![Origin::Config]);
        assert_eq!(prov.origins(0, K::Cidr, "10.0.0.0/8"), vec![Origin::Config]);
    }

    /// The case that cannot be reconstructed afterwards.
    ///
    /// Once a rule-set is merged, `extend` has made its domains byte-identical to hand-written
    /// ones and `dedup`'s sort has destroyed even the positional hint that they arrived later.
    /// Nothing downstream can tell them apart — which is exactly why the index is built during
    /// the merge and not derived from the result.
    #[test]
    fn a_merged_matcher_is_attributed_to_the_ruleset_it_came_from() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let url = "https://example.invalid/geosite-openai.srs";

        // Seed the on-disk cache so the merge runs offline: `fetch` falls back to a cached body
        // when no candidate answers, and the test wants the merge path, not the network.
        let cache = cache_dir(dir.path());
        std::fs::create_dir_all(&cache).expect("mkdir");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/geosite-openai.srs");
        std::fs::copy(&fixture, cache.join(format!("{}.srs", slug(url)))).expect("seed cache");

        let mut cfg = cfg_with(Rule {
            to: EgressTarget::Direct,
            cidrs: vec![],
            // Shares one name with the rule-set, so the merged-and-hand-written case is covered.
            domains: vec!["openai.com".into(), "bank.example".into()],
            domain_keywords: vec![],
            domain_regexes: vec![],
            rule_sets: vec![RuleSetRef { url: url.to_string(), refresh_hours: 24 }],
        });
        cfg.state_dir = dir.path().to_path_buf();

        let prov = resolve_into_tracked(&mut cfg);
        let merged = &cfg.routing.rules[0].domains;
        assert!(merged.len() > 2, "the rule-set should have contributed names: {}", merged.len());
        assert!(merged.windows(2).all(|w| w[0] <= w[1]), "merged lists are sorted");

        // Hand-written only.
        assert_eq!(prov.origins(0, K::Domain, "bank.example"), vec![Origin::Config]);

        // A name in both is one matcher with two origins — not two entries, and not a coin
        // flip about which source gets the credit.
        let both = prov.origins(0, K::Domain, "openai.com");
        assert!(both.contains(&Origin::Config), "{both:?}");
        assert!(
            both.iter().any(|o| matches!(o, Origin::RuleSet { url: u } if u == url)),
            "{both:?}"
        );

        // And something only the rule-set knows about.
        let only_merged = merged
            .iter()
            .find(|d| prov.origins(0, K::Domain, d) == vec![Origin::RuleSet { url: url.into() }]);
        assert!(only_merged.is_some(), "some names come from the rule-set alone");
    }
}
