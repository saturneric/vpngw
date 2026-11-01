//! DNS server: route-tag -> DoH forward.
//!
//! For each query it: (1) forwards over DoH, and (2) for `direct_domains`, feeds the
//! answer IPs into the nftables `direct` sets so those flows egress directly instead of
//! via the VPN.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use hickory_proto::op::{Header, MessageType, ResponseCode};
use hickory_proto::rr::{RData, Record};
use hickory_resolver::config::{NameServerConfig, NameServerConfigGroup, ResolverConfig};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::Resolver;
use hickory_server::authority::MessageResponseBuilder;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::ServerFuture;
use tracing::{debug, info, warn};

use vpngw_evidence::schema::{DynamicSteerApplied, Event as TraceEvent, Origin};
use vpngw_evidence::sink::TraceSink;

use crate::config::{Config, EgressTarget};
use crate::net::authority::MutationAuthority;
use crate::trace::Tracker;

type Res = Resolver<TokioConnectionProvider>;

/// Where a steered answer's IPs are published.
///
/// In production this is the kernel: the resolver pushes each answer's A/AAAA records into
/// the nftables set for that egress, which is how a `domains:` rule turns into actual packet
/// steering. Behind a trait so that path is observable in tests without a kernel — it is the
/// hinge between the resolver and traffic planes, and was previously only reachable by
/// running a real DNS query against a real `nft`.
pub trait EgressSink: Send + Sync + 'static {
    /// Pin `ips` to `target` for `ttl`, on behalf of `host`.
    ///
    /// `host` is carried because the kernel set cannot: an element is an address with a timeout
    /// and no idea which name put it there. Without the name a re-seed after a firewall re-apply
    /// cannot tell whether an address is still justified, and one name expiring would withdraw
    /// an address other names are still entitled to.
    fn steer(&self, host: &str, target: &EgressTarget, ips: &[IpAddr], ttl: Duration);
}

/// The production sink: add the IPs to the egress's nftables set.
///
/// This is the daemon's one kernel mutation outside the controller, and it is legitimate: the
/// plan says a dynamic set must *exist*, never what is in it, because its contents are answers
/// the resolver learned at query time. It carries its own [`MutationAuthority`] saying exactly
/// that — resolver scope, one named set, element writes only — so it is accounted for without
/// being mistaken for reconciliation.
pub struct NftSink {
    trace: Arc<dyn TraceSink>,
    /// What has been steered and until when, so the sets can be rebuilt after a re-apply.
    registry: Arc<crate::dns::steer::SteerRegistry>,
}

impl NftSink {
    pub fn new(trace: Arc<dyn TraceSink>, registry: Arc<crate::dns::steer::SteerRegistry>) -> NftSink {
        NftSink { trace, registry }
    }
}

impl EgressSink for NftSink {
    fn steer(&self, host: &str, target: &EgressTarget, ips: &[IpAddr], ttl: Duration) {
        // Remembered before the write, so what we believe is steered can never claim more than
        // what we tried to program. Only what the set lacks, or holds with less than half its
        // life left, is written; the rest is already there.
        let ips = self.registry.record(host, target, ips, ttl);
        if ips.is_empty() {
            return;
        }
        let registry = self.registry.clone();
        let target = target.clone();
        let trace = self.trace.clone();
        let set = crate::net::firewall::domain_set_label(&target);
        let _ = trace.emit(
            Origin::Resolver,
            None,
            TraceEvent::DynamicSteerApplied(DynamicSteerApplied {
                set: set.clone(),
                target: crate::verify::convert::egress(&target),
                ips: ips.clone(),
                ttl_secs: ttl.as_secs(),
                host: Some(host.to_ascii_lowercase()),
            }),
        );
        // `nft` is a blocking subprocess; keep it off the resolver's runtime threads.
        tokio::task::spawn_blocking(move || {
            let auth = MutationAuthority::resolver(set, trace);
            if let Err(e) = crate::net::firewall::add_domain_ips(&auth, &target, &ips, ttl) {
                warn!(error = %e, "failed to add steered IPs to nftables");
                registry.forget(&target, &ips);
            }
        });
    }
}

/// How a [`Route`] matches a query name. The name is lowercased once before matching, so
/// every matcher works case-insensitively (matching sing-box, which lowercases too).
enum Matcher {
    /// Exact name, or a dot-boundary subdomain of the suffix (`domain`/`domain_suffix`).
    Suffix(String),
    /// A substring appearing anywhere in the name (`domain_keyword`).
    Keyword(String),
    /// A regex over the whole name (`domain_regex`).
    Regex(regex::Regex),
}

impl Matcher {
    fn matches(&self, name: &str) -> bool {
        match self {
            Matcher::Suffix(s) => suffix_matches(name, s),
            Matcher::Keyword(k) => name.contains(k.as_str()),
            Matcher::Regex(re) => re.is_match(name),
        }
    }
}

/// One domain-steering entry: how to match a query name, and where matches egress.
pub struct Route {
    matcher: Matcher,
    target: EgressTarget,
}

impl Route {
    pub fn target(&self) -> &EgressTarget {
        &self.target
    }

    /// Which kind of matcher this is, for a diagnostic view.
    pub fn matcher_kind(&self) -> &'static str {
        match self.matcher {
            Matcher::Suffix(_) => "domain",
            Matcher::Keyword(_) => "keyword",
            Matcher::Regex(_) => "regex",
        }
    }

    /// The matcher's text, as written in config.
    pub fn pattern(&self) -> String {
        match &self.matcher {
            Matcher::Suffix(s) => s.clone(),
            Matcher::Keyword(k) => k.clone(),
            Matcher::Regex(re) => re.as_str().to_string(),
        }
    }

    pub fn matches(&self, lowercased: &str) -> bool {
        self.matcher.matches(lowercased)
    }
}

/// One route that accepted a name, and where it sits in evaluation order.
#[derive(Debug, Clone)]
pub struct RouteHit {
    /// Position in the table. Order *is* the policy here — the first hit wins — so this is the
    /// number that explains an outcome, not a priority anyone assigned.
    pub order: usize,
    pub kind: &'static str,
    pub pattern: String,
    pub target: EgressTarget,
}

/// Every route that accepts `fqdn`, best first.
///
/// [`match_route`] answers *where*; this answers *why*, and why not the others. The first entry
/// is the winner under [`match_route`]'s precedence — the longest matching suffix, then the
/// first keyword or regex — and `order` still says where each sits in the table. That is not
/// how the same question resolves at the packet layer, where every matching set fires and the
/// last write wins; showing the runners-up is what lets an operator see the difference.
pub fn explain_domain(routes: &[Route], fqdn: &str) -> Vec<RouteHit> {
    let name = fqdn.to_ascii_lowercase();
    let mut hits: Vec<(usize, &Route)> =
        routes.iter().enumerate().filter(|(_, r)| r.matches(&name)).collect();
    hits.sort_by_key(|(order, r)| (precedence(r), *order));
    hits.into_iter()
        .map(|(order, r)| RouteHit {
            order,
            kind: r.matcher_kind(),
            pattern: r.pattern(),
            target: r.target.clone(),
        })
        .collect()
}

/// Sort key for one accepting route: suffixes before anything else, longer before shorter.
fn precedence(r: &Route) -> (u8, std::cmp::Reverse<usize>) {
    match &r.matcher {
        Matcher::Suffix(s) => (0, std::cmp::Reverse(s.len())),
        _ => (1, std::cmp::Reverse(0)),
    }
}

/// The domain → egress steering table. See [`match_route`] for how it is decided.
pub type Routes = Vec<Route>;

/// A hot-swappable handle to the steering table. The DNS handler reads it per query; the
/// rule-set refresh task swaps in a freshly-built table without a restart. Cheap: a read
/// takes an uncontended lock and clones an `Arc`.
pub type RouteHandle = Arc<RwLock<Arc<Routes>>>;

/// The request handler holding shared resolver + routing state.
#[derive(Clone)]
pub struct Handler {
    resolver: Arc<Res>,
    /// Domain-suffix → egress steering. Built from the `direct` rules' domains first, then
    /// the upstream rules', so a domain listed under both resolves to direct. Swappable so
    /// rule-set refreshes take effect live.
    routes: RouteHandle,
    /// Live traffic-attribution store: every resolved query is recorded here against the
    /// requesting device, and its answer IPs are cached for labelling connection flows.
    tracker: Arc<Tracker>,
    /// Floor lifetime for a domain-steered IP in the dynamic nftables set (`routing.
    /// steer_ttl_secs`). Decoupled from the DNS record TTL so a short-TTL CDN answer still
    /// keeps new connections on the right egress; see [`Handler::mark_route`].
    steer_ttl: Duration,
    /// Where steered answer IPs are published (the kernel in production).
    sink: Arc<dyn EgressSink>,
}

/// Build the domain→egress steering table from config: all of the `direct` rules' matchers
/// first (so they win ties between equally specific suffixes), then each upstream's, in
/// upstream declaration order. Each
/// target contributes its suffixes, then keywords, then regexes. Invalid regexes are logged
/// and skipped rather than dropping the whole table.
pub fn build_routes(cfg: &Config) -> Routes {
    let mut routes: Routes = Vec::new();
    push_routes(&mut routes, cfg, EgressTarget::Direct);
    for up in &cfg.upstreams {
        push_routes(&mut routes, cfg, EgressTarget::Upstream(up.name.clone()));
    }
    routes
}

fn push_routes(routes: &mut Routes, cfg: &Config, target: EgressTarget) {
    for d in cfg.routing.domains_to(target.clone()) {
        routes.push(Route { matcher: Matcher::Suffix(normalize_suffix(d)), target: target.clone() });
    }
    for k in cfg.routing.keywords_to(target.clone()) {
        let k = k.trim().to_ascii_lowercase();
        if !k.is_empty() {
            routes.push(Route { matcher: Matcher::Keyword(k), target: target.clone() });
        }
    }
    for r in cfg.routing.regexes_to(target.clone()) {
        match regex::Regex::new(r) {
            Ok(re) => routes.push(Route { matcher: Matcher::Regex(re), target: target.clone() }),
            Err(e) => warn!(regex = %r, error = %e, "skipping invalid domain_regex"),
        }
    }
}

/// Build the resolver + handler and start the DNS server on the configured address
/// (UDP + TCP). Returns a [`RouteHandle`] so the caller can hot-swap the steering table
/// when rule-sets refresh.
pub async fn spawn(
    cfg: &Config,
    tracker: Arc<Tracker>,
    trace: Arc<dyn TraceSink>,
    registry: Arc<crate::dns::steer::SteerRegistry>,
) -> Result<RouteHandle> {
    spawn_with_sink(cfg, tracker, Arc::new(NftSink::new(trace, registry))).await
}

/// As [`spawn`], but with an explicit [`EgressSink`]. Lets tests observe exactly which IPs
/// the resolver steers, and where, without a kernel.
pub async fn spawn_with_sink(
    cfg: &Config,
    tracker: Arc<Tracker>,
    sink: Arc<dyn EgressSink>,
) -> Result<RouteHandle> {
    let resolver = Arc::new(build_resolver(&cfg.dns.upstreams).context("building DNS resolver")?);

    let routes: RouteHandle = Arc::new(RwLock::new(Arc::new(build_routes(cfg))));

    let handler = Handler {
        resolver,
        routes: routes.clone(),
        tracker,
        steer_ttl: Duration::from_secs(cfg.routing.steer_ttl_secs.max(1) as u64),
        sink,
    };

    let mut server = ServerFuture::new(handler);
    let listen = cfg.dns_listen();
    let udp = tokio::net::UdpSocket::bind(listen)
        .await
        .with_context(|| format!("binding DNS UDP {listen}"))?;
    server.register_socket(udp);
    let tcp = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding DNS TCP {listen}"))?;
    server.register_listener(tcp, Duration::from_secs(5));

    // Also serve the gateway's IPv6 address (same port), so v6 client queries the firewall
    // redirects to the resolver reach it. Without this, redirected v6 DNS would be refused.
    if let Some(listen6) = cfg.dns_listen6() {
        let udp6 = tokio::net::UdpSocket::bind(listen6)
            .await
            .with_context(|| format!("binding DNS UDP {listen6}"))?;
        server.register_socket(udp6);
        let tcp6 = tokio::net::TcpListener::bind(listen6)
            .await
            .with_context(|| format!("binding DNS TCP {listen6}"))?;
        server.register_listener(tcp6, Duration::from_secs(5));
        info!(listen = %listen6, "resolver also serving IPv6");
    }

    tokio::spawn(async move {
        if let Err(e) = server.block_until_done().await {
            warn!(error = %e, "DNS server exited");
        }
    });
    info!(listen = %listen, "resolver plane up");
    Ok(routes)
}

#[async_trait::async_trait]
impl RequestHandler for Handler {
    async fn handle_request<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        match self.respond(request, response_handle).await {
            Ok(info) => info,
            Err(_) => {
                // Fall back to a SERVFAIL header on any internal error.
                let mut header = Header::response_from_request(request.header());
                header.set_response_code(ResponseCode::ServFail);
                header.into()
            }
        }
    }
}

impl Handler {
    async fn respond<R: ResponseHandler>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> Result<ResponseInfo> {
        let info = request.request_info()?;
        let src_ip = info.src.ip();
        let name = info.query.name().to_string();
        let qtype = info.query.query_type();
        let fqdn = name.trim_end_matches('.').to_string();

        // 1. Forward over DoH.
        let lookup = self.resolver.lookup(fqdn.clone(), qtype).await;
        let records: Vec<Record> = match lookup {
            Ok(l) => l.records().to_vec(),
            Err(e) => {
                debug!(name = %fqdn, error = %e, "upstream lookup failed");
                let (code, authority) = negative_answer(&e);
                self.tracker.record_failure(src_ip, &fqdn, &qtype.to_string(), &code.to_string());
                let mut header = Header::response_from_request(request.header());
                header.set_message_type(MessageType::Response);
                header.set_recursion_available(true);
                header.set_response_code(code);
                let empty: Vec<Record> = Vec::new();
                let builder = MessageResponseBuilder::from_message_request(request);
                let msg = builder.build(header, &empty, &authority, &empty, &empty);
                return Ok(response_handle.send_response(msg).await?);
            }
        };

        // 2. Attribution: record the query against the requesting device and cache its
        //    answer IPs so live connection flows to them can be labelled with the host.
        self.record_trace(src_ip, &fqdn, &qtype.to_string(), &records);

        // 3. Steering: mark answer IPs into the egress set for this domain, if any.
        if let Some(target) = self.route_for(&fqdn) {
            self.mark_route(&fqdn, target, &records);
        }

        let mut header = Header::response_from_request(request.header());
        header.set_message_type(MessageType::Response);
        header.set_recursion_available(true);
        let empty: Vec<Record> = Vec::new();
        let builder = MessageResponseBuilder::from_message_request(request);
        let msg = builder.build(header, &records, &empty, &empty, &empty);
        Ok(response_handle.send_response(msg).await?)
    }

    /// The egress a domain is steered to, if any (first suffix match wins). Reads the
    /// current steering table through the swappable handle and returns an owned target.
    fn route_for(&self, fqdn: &str) -> Option<EgressTarget> {
        // Never panic here: this runs on every query, so a poisoned lock would take the whole
        // resolver plane down permanently rather than degrade one lookup. Recover the guard
        // and carry on — the table behind it is an immutable `Arc` that a panicking writer
        // cannot have left half-updated. (The refresh task already handles poisoning too.)
        let routes = match self.routes.read() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        match_route(&routes, fqdn).cloned()
    }

    /// Record this query in the live traffic tracker: attribute it to the requesting
    /// device and cache its answer IPs (with the record's TTL) for flow labelling.
    fn record_trace(&self, src_ip: IpAddr, fqdn: &str, qtype: &str, records: &[Record]) {
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut min_ttl = u32::MAX;
        for r in records {
            match r.data() {
                RData::A(a) => ips.push(IpAddr::V4(a.0)),
                RData::AAAA(a) => ips.push(IpAddr::V6(a.0)),
                _ => continue,
            }
            min_ttl = min_ttl.min(r.ttl());
        }
        let ttl = Duration::from_secs(if min_ttl == u32::MAX { 0 } else { min_ttl as u64 });
        self.tracker.record_query(src_ip, fqdn, qtype, &ips, ttl);
    }

    /// Publish the A/AAAA answer IPs to the egress set for `target` (best-effort).
    fn mark_route(&self, host: &str, target: EgressTarget, records: &[Record]) {
        if let Some((ips, ttl)) = steer_plan(records, self.steer_ttl) {
            self.sink.steer(host, &target, &ips, ttl);
        }
    }
}

/// The response code and authority section to answer with when the upstream lookup failed.
///
/// Every failure used to become NXDOMAIN, which is the one answer a client is entitled to
/// generalise: RFC 8020 says no name exists *under* it either, and stub resolvers cache it for
/// the whole name. So a name with an A record and no AAAA — answered NODATA upstream — told the
/// client the name did not exist at all, as did every upstream timeout and every reply dropped
/// as malformed. On the production gateway 45% of answers were NXDOMAIN, and more of them in
/// quiet seconds than busy ones: systematic, not load.
///
/// * A negative answer from upstream is passed through with its own code — NoError (NODATA) or
///   NXDOMAIN — and its SOA, so the client can cache it for the right time.
/// * Anything else means we do not know, which is SERVFAIL: retryable, and never cached as a
///   statement about the name.
pub fn negative_answer(e: &hickory_resolver::ResolveError) -> (ResponseCode, Vec<Record>) {
    use hickory_proto::ProtoErrorKind;
    match e.proto().map(|p| p.kind()) {
        Some(ProtoErrorKind::NoRecordsFound { response_code, soa, .. }) => {
            let authority = soa
                .as_ref()
                .map(|s| vec![s.as_ref().clone().into_record_of_rdata()])
                .unwrap_or_default();
            (*response_code, authority)
        }
        _ => (ResponseCode::ServFail, Vec::new()),
    }
}

/// The A/AAAA addresses in an answer and how long they should stay pinned to their egress —
/// `None` when there is nothing to steer. Pure, so the TTL policy is directly testable.
///
/// The lifetime is `max(steer_ttl, longest record TTL)`: `steer_ttl` is a *floor*, not a cap.
/// The IP→egress mapping outlives the short TTL a CDN hands out, and a client that cached the
/// answer keeps connecting to that IP, so a longer element lifetime keeps *new* connections
/// landing on the right egress. A longer record TTL is honored as-is. Established flows are
/// already conntrack-pinned, so this only governs fresh connections to a cached IP.
pub fn steer_plan(records: &[Record], steer_ttl: Duration) -> Option<(Vec<IpAddr>, Duration)> {
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut max_ttl = 0u32;
    for r in records {
        let ip = match r.data() {
            RData::A(a) => IpAddr::V4(a.0),
            RData::AAAA(a) => normalize(IpAddr::V6(a.0)),
            // CNAMEs and everything else carry no address to steer. The resolver returns the
            // whole chain, so the A/AAAA at the end of a CNAME is still picked up here.
            _ => continue,
        };
        // Nothing the kernel would forward. A blocking upstream answers `0.0.0.0`/`::` for every
        // name it refuses, so each blocked name under a direct domain used to put the
        // unspecified address into the direct set — along with the odd loopback answer from a
        // misconfigured record. None of it can match a forwarded packet.
        if crate::net::sim::is_martian(ip) {
            continue;
        }
        ips.push(ip);
        max_ttl = max_ttl.max(r.ttl());
    }
    if ips.is_empty() {
        return None;
    }
    Some((ips, steer_ttl.max(Duration::from_secs(max_ttl as u64))))
}

/// Collapse an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to its IPv4 form.
///
/// An AAAA answer can legitimately carry a mapped address. Steered as-is it would go into the
/// *v6* nftables set, while the packet the client actually sends is IPv4 and is matched against
/// the *v4* set — so the steering silently never fires. Normalising on ingest puts it in the
/// set that will actually be consulted.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// Core steering: which egress a name resolves to. Pure, so it's unit-tested and benchmarked
/// directly.
///
/// The **most specific domain suffix wins**, whichever egress it belongs to; among equally long
/// suffixes the earlier route wins, and `build_routes` puts direct first. Only when no suffix
/// accepts the name are keywords and regexes consulted, first match winning.
///
/// It used to be first-match-wins over a table with every direct matcher ahead of every upstream
/// one, which made an exception impossible to express: geosite-apple sends `icloud.com` direct,
/// and an upstream rule for `mask.icloud.com` — iCloud Private Relay's ingress — could never
/// beat it, so every Apple device's relay traffic left the uplink instead of the tunnel.
pub fn match_route<'a>(routes: &'a [Route], fqdn: &str) -> Option<&'a EgressTarget> {
    let name = fqdn.to_ascii_lowercase();
    let mut best: Option<(usize, &Route)> = None; // (suffix length, route)
    let mut first_other: Option<&Route> = None;
    for r in routes {
        match &r.matcher {
            Matcher::Suffix(s) => {
                if suffix_matches(&name, s) {
                    // The name itself is the longest suffix there can be, and an earlier one
                    // would already have returned: nothing later can beat it.
                    if s.len() == name.len() {
                        return Some(&r.target);
                    }
                    if best.is_none_or(|(len, _)| s.len() > len) {
                        best = Some((s.len(), r));
                    }
                }
            }
            m => {
                if first_other.is_none() && m.matches(&name) {
                    first_other = Some(r);
                }
            }
        }
    }
    best.map(|(_, r)| r).or(first_other).map(|r| &r.target)
}

/// Exact match, or a dot-boundary suffix match — `github.com` matches `github.com` and
/// `api.github.com`, but not `notgithub.com` or `kit.edu.evil.com`. `name` is already
/// lowercased and `suf` is normalized; allocation-free (runs on every steered DNS answer).
fn suffix_matches(name: &str, suf: &str) -> bool {
    if name == suf {
        return true;
    }
    name.len() > suf.len()
        && name.ends_with(suf)
        && name.as_bytes()[name.len() - suf.len() - 1] == b'.'
}

/// Lowercase a domain suffix and strip a trailing dot for consistent matching.
fn normalize_suffix(suffix: &str) -> String {
    suffix.trim_end_matches('.').to_ascii_lowercase()
}

/// Build a forwarding resolver from a list of upstreams. Each entry is either a
/// `https://host/dns-query` DoH URL or a plain `host[:port]` Do53 target (e.g. a local
/// AdGuard Home / Pi-hole at `127.0.0.1:5353`). Every host is bootstrap-resolved to IPs
/// via the system resolver at startup.
fn build_resolver(upstreams: &[String]) -> Result<Res> {
    let mut servers: Vec<NameServerConfig> = Vec::new();
    for url in upstreams {
        if url.starts_with("https://") {
            let host = doh_host(url)?;
            let ips = bootstrap_ips(&host)
                .with_context(|| format!("bootstrap-resolving DoH host {host}"))?;
            let group = NameServerConfigGroup::from_ips_https(&ips, 443, host.clone(), true);
            servers.extend(group.iter().cloned());
            info!(host, ips = ips.len(), "configured DoH upstream");
        } else {
            let (host, port) = plain_hostport(url)?;
            let ips = bootstrap_ips(&host)
                .with_context(|| format!("resolving DNS upstream host {host}"))?;
            let group = NameServerConfigGroup::from_ips_clear(&ips, port, true);
            servers.extend(group.iter().cloned());
            info!(host, port, ips = ips.len(), "configured plain DNS (Do53) upstream");
        }
    }
    if servers.is_empty() {
        anyhow::bail!("no usable DNS upstreams");
    }
    let group = NameServerConfigGroup::from(servers);
    let config = ResolverConfig::from_parts(None, vec![], group);
    let mut builder = Resolver::builder_with_config(config, TokioConnectionProvider::default());
    // hickory leaves EDNS0 off by default, which caps every UDP answer at 512 bytes. A DKIM key
    // or an HTTPS record carrying ECH config does not fit: the upstream truncated it mid-record,
    // hickory dropped the reply as malformed ("rdata length too large"), and the client got an
    // error for a name that resolves perfectly well — every one of the gateway's malformed-reply
    // warnings followed a large TXT lookup.
    builder.options_mut().edns0 = true;
    Ok(builder.build())
}

/// Extract the host from a `https://host[/path]` DoH URL.
fn doh_host(url: &str) -> Result<String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("DoH upstream must start with https:// : {url}"))?;
    let host = rest.split('/').next().unwrap_or(rest);
    let host = host.split(':').next().unwrap_or(host); // strip any :port
    if host.is_empty() {
        anyhow::bail!("could not parse host from DoH url {url}");
    }
    Ok(host.to_string())
}

/// Parse a plain Do53 upstream `host[:port]` (default port 53). Supports bracketed IPv6
/// literals (`[fd00::1]:53` / `[fd00::1]`) and bare hosts; a scheme-less bare IPv6 literal
/// (multiple `:`) is taken as a host with the default port. Any explicit `scheme://` other
/// than the DoH `https://` (handled by the caller) is rejected — no silent mishandling.
fn plain_hostport(s: &str) -> Result<(String, u16)> {
    if s.contains("://") {
        anyhow::bail!(
            "unsupported DNS upstream {s:?} (use https://<host>/dns-query for DoH, or <host>[:port] for plain DNS)"
        );
    }
    if let Some(rest) = s.strip_prefix('[') {
        // Bracketed IPv6 literal: [addr] or [addr]:port.
        let (addr, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("unterminated IPv6 literal in DNS upstream {s:?}"))?;
        if addr.is_empty() {
            anyhow::bail!("empty host in DNS upstream {s:?}");
        }
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().with_context(|| format!("invalid port in DNS upstream {s:?}"))?,
            None if tail.is_empty() => 53,
            None => anyhow::bail!("trailing junk after IPv6 literal in DNS upstream {s:?}"),
        };
        return Ok((addr.to_string(), port));
    }
    // Non-bracketed: only treat a lone `:` as a host/port split, so a bare IPv6 literal
    // (which has several colons) is preserved as a host and defaults to port 53.
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !h.contains(':') => {
            let port = p.parse().with_context(|| format!("invalid port in DNS upstream {s:?}"))?;
            Ok((h.to_string(), port))
        }
        _ if s.is_empty() => anyhow::bail!("empty DNS upstream"),
        _ => Ok((s.to_string(), 53)),
    }
}

/// Resolve a hostname to IPs using the system resolver (used once, at startup).
fn bootstrap_ips(host: &str) -> Result<Vec<IpAddr>> {
    let addrs: Vec<IpAddr> = (host, 443u16)
        .to_socket_addrs()
        .with_context(|| format!("resolving {host}"))?
        .map(|s| s.ip())
        .collect();
    if addrs.is_empty() {
        anyhow::bail!("{host} resolved to no addresses");
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes(pairs: &[(&str, EgressTarget)]) -> Vec<Route> {
        pairs
            .iter()
            .map(|(s, t)| Route { matcher: Matcher::Suffix(normalize_suffix(s)), target: t.clone() })
            .collect()
    }

    fn keyword_route(keyword: &str, target: EgressTarget) -> Route {
        Route { matcher: Matcher::Keyword(keyword.to_ascii_lowercase()), target }
    }

    fn regex_route(pattern: &str, target: EgressTarget) -> Route {
        Route { matcher: Matcher::Regex(regex::Regex::new(pattern).unwrap()), target }
    }

    #[test]
    fn normalize_suffix_lowercases_and_strips_dot() {
        assert_eq!(normalize_suffix("Example.COM."), "example.com");
        assert_eq!(normalize_suffix("kit.edu"), "kit.edu");
    }

    #[test]
    fn match_route_exact_and_subdomain() {
        let r = routes(&[("github.com", EgressTarget::Direct)]);
        assert_eq!(match_route(&r, "github.com"), Some(&EgressTarget::Direct));
        assert_eq!(match_route(&r, "api.github.com"), Some(&EgressTarget::Direct));
        assert_eq!(match_route(&r, "a.b.github.com"), Some(&EgressTarget::Direct));
    }

    #[test]
    fn match_route_is_case_insensitive() {
        let r = routes(&[("github.com", EgressTarget::Direct)]);
        assert_eq!(match_route(&r, "API.GitHub.COM"), Some(&EgressTarget::Direct));
    }

    #[test]
    fn match_route_requires_dot_boundary() {
        let r = routes(&[("kit.edu", EgressTarget::Direct)]);
        // "notkit.edu" must NOT match "kit.edu" (no dot boundary).
        assert_eq!(match_route(&r, "notkit.edu"), None);
        // A domain that merely contains the suffix mid-string doesn't match either.
        assert_eq!(match_route(&r, "kit.edu.evil.com"), None);
    }

    #[test]
    fn match_route_no_match_returns_none() {
        let r = routes(&[("github.com", EgressTarget::Direct)]);
        assert_eq!(match_route(&r, "example.org"), None);
    }

    #[test]
    fn an_equally_specific_suffix_tie_goes_direct() {
        // Handler builds direct entries first so a domain listed under both wins to direct.
        let r = routes(&[
            ("stream.example", EgressTarget::Direct),
            ("stream.example", EgressTarget::Upstream("us".into())),
        ]);
        assert_eq!(match_route(&r, "cdn.stream.example"), Some(&EgressTarget::Direct));
    }

    #[test]
    fn a_more_specific_upstream_suffix_beats_a_broader_direct_one() {
        // The exception that used to be inexpressible: direct `icloud.com` from geosite-apple,
        // upstream `mask.icloud.com` for Private Relay. Direct is listed first, as built.
        let r = routes(&[
            ("icloud.com", EgressTarget::Direct),
            ("mask.icloud.com", EgressTarget::Upstream("airvpn".into())),
        ]);
        let vpn = Some(&EgressTarget::Upstream("airvpn".into()));
        assert_eq!(match_route(&r, "mask.icloud.com"), vpn);
        assert_eq!(match_route(&r, "x.mask.icloud.com"), vpn);
        assert_eq!(match_route(&r, "www.icloud.com"), Some(&EgressTarget::Direct));

        // And the explanation agrees with the decision, naming the winner first.
        let hits = explain_domain(&r, "mask.icloud.com");
        assert_eq!(hits[0].pattern, "mask.icloud.com");
        assert_eq!(hits[1].pattern, "icloud.com");
    }

    #[test]
    fn a_suffix_beats_a_keyword_whichever_comes_first() {
        let r = vec![
            keyword_route("openai", EgressTarget::Direct),
            Route { matcher: Matcher::Suffix("openai.com".into()), target: EgressTarget::Upstream("us".into()) },
        ];
        assert_eq!(match_route(&r, "api.openai.com"), Some(&EgressTarget::Upstream("us".into())));
        assert_eq!(match_route(&r, "openai.dev"), Some(&EgressTarget::Direct), "keyword still catches the rest");
    }

    #[test]
    fn match_route_picks_upstream_when_only_upstream_listed() {
        let r = routes(&[("netflix.com", EgressTarget::Upstream("us".into()))]);
        assert_eq!(match_route(&r, "www.netflix.com"), Some(&EgressTarget::Upstream("us".into())));
    }

    // --- keyword + regex matchers -------------------------------------------

    #[test]
    fn match_route_keyword_is_substring_and_case_insensitive() {
        let r = vec![keyword_route("openai", EgressTarget::Direct)];
        assert_eq!(match_route(&r, "api.openai.com"), Some(&EgressTarget::Direct));
        assert_eq!(match_route(&r, "chat.OpenAI.example"), Some(&EgressTarget::Direct)); // query cased
        assert_eq!(match_route(&r, "myopenairplane.net"), Some(&EgressTarget::Direct)); // substring anywhere
        assert_eq!(match_route(&r, "example.com"), None);
    }

    #[test]
    fn match_route_regex_matches_name() {
        let r = vec![regex_route(r"^.*\.cdn[0-9]+\.example$", EgressTarget::Upstream("us".into()))];
        assert_eq!(match_route(&r, "a.cdn7.example"), Some(&EgressTarget::Upstream("us".into())));
        assert_eq!(match_route(&r, "a.cdn.example"), None);
    }

    #[test]
    fn match_route_first_matcher_wins_across_kinds() {
        // A suffix (direct) precedes a keyword (upstream); direct is emitted first so it wins.
        let r = vec![
            Route { matcher: Matcher::Suffix("openai.com".into()), target: EgressTarget::Direct },
            keyword_route("openai", EgressTarget::Upstream("us".into())),
        ];
        assert_eq!(match_route(&r, "api.openai.com"), Some(&EgressTarget::Direct));
        // A name only the keyword catches still routes to the upstream.
        assert_eq!(match_route(&r, "openai.dev"), Some(&EgressTarget::Upstream("us".into())));
    }

    #[test]
    fn build_routes_orders_direct_first_and_skips_bad_regex() {
        use crate::config::Rule;
        let mut cfg = Config::load(std::path::Path::new("config.example.yaml")).unwrap();
        cfg.routing.rules.push(Rule {
            to: EgressTarget::Direct,
            cidrs: vec![],
            domains: vec![],
            domain_keywords: vec!["openai".into()],
            domain_regexes: vec![r"^good\.example$".into(), "(unclosed".into()], // second is invalid
            rule_sets: vec![],
        });
        let routes = build_routes(&cfg);
        // The keyword and the one valid regex made it in; the invalid regex was dropped.
        assert_eq!(match_route(&routes, "x.openai.dev"), Some(&EgressTarget::Direct));
        assert_eq!(match_route(&routes, "good.example"), Some(&EgressTarget::Direct));
    }

    // --- DoH URL parsing ----------------------------------------------------

    #[test]
    fn doh_host_extracts_hostname() {
        assert_eq!(doh_host("https://cloudflare-dns.com/dns-query").unwrap(), "cloudflare-dns.com");
        assert_eq!(doh_host("https://dns10.quad9.net/dns-query").unwrap(), "dns10.quad9.net");
    }

    #[test]
    fn doh_host_strips_port_and_bare_host() {
        assert_eq!(doh_host("https://dns.example:8443/dns-query").unwrap(), "dns.example");
        assert_eq!(doh_host("https://dns.example").unwrap(), "dns.example");
    }

    #[test]
    fn doh_host_rejects_non_https() {
        assert!(doh_host("http://dns.example/dns-query").is_err());
        assert!(doh_host("tls://dns.example").is_err());
    }

    #[test]
    fn doh_host_rejects_empty_host() {
        assert!(doh_host("https:///dns-query").is_err());
    }

    // --- plain Do53 upstream parsing ----------------------------------------

    #[test]
    fn plain_hostport_defaults_and_explicit_port() {
        assert_eq!(plain_hostport("127.0.0.1:5353").unwrap(), ("127.0.0.1".into(), 5353));
        assert_eq!(plain_hostport("adguard").unwrap(), ("adguard".into(), 53));
        assert_eq!(plain_hostport("dns.example:5300").unwrap(), ("dns.example".into(), 5300));
    }

    #[test]
    fn plain_hostport_ipv6_bracketed_and_bare() {
        // Bracketed with and without a port.
        assert_eq!(plain_hostport("[fd00::1]:53").unwrap(), ("fd00::1".into(), 53));
        assert_eq!(plain_hostport("[fd00::1]").unwrap(), ("fd00::1".into(), 53));
        // A bare IPv6 literal keeps all its colons and takes the default port.
        assert_eq!(plain_hostport("fd00::1").unwrap(), ("fd00::1".into(), 53));
    }

    #[test]
    fn plain_hostport_rejects_other_schemes_and_bad_ports() {
        assert!(plain_hostport("tls://dns.example").is_err());
        assert!(plain_hostport("udp://1.2.3.4:53").is_err());
        assert!(plain_hostport("host:notaport").is_err());
        assert!(plain_hostport("").is_err());
    }
}
