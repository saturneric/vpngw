//! Resolver-plane tests: the DNS → packet-steering bridge.
//!
//! A `domains:` routing rule only works because the resolver watches every answer, matches
//! the queried name against the steering table, and publishes that answer's IPs into the
//! egress's nftables set. That hinge between the resolver and traffic planes was previously
//! reachable only by running a real query against a real kernel, so none of it was tested.
//!
//! These tests run the actual `dns::spawn` server end to end — real UDP sockets, real
//! hickory resolver — against an in-process upstream authority, with a recording
//! [`EgressSink`] standing in for the kernel. No DoH, no `nft`, no root.

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::example;
use hickory_proto::op::{Header, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_server::authority::MessageResponseBuilder;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::ServerFuture;
use vpngw::config::{Config, EgressTarget, Rule};
use vpngw::dns::server::{spawn_with_sink, EgressSink};
use vpngw::trace::Tracker;

// --- a recording sink in place of the kernel ---------------------------------

#[derive(Default)]
struct Recorder {
    /// Host as well as egress: the name is what makes a re-seed able to tell whether an address
    /// is still justified, so it is worth asserting the resolver actually passes it.
    calls: Mutex<Vec<(String, Vec<IpAddr>, Duration)>>,
    hosts: Mutex<Vec<String>>,
}

/// Newtype so the trait impl is local to this crate.
struct RecSink(Arc<Recorder>);

impl EgressSink for RecSink {
    fn steer(&self, host: &str, target: &EgressTarget, ips: &[IpAddr], ttl: Duration) {
        self.0.hosts.lock().unwrap().push(host.to_string());
        self.0.calls.lock().unwrap().push((target.as_str().to_string(), ips.to_vec(), ttl));
    }
}

impl Recorder {
    fn hosts(&self) -> Vec<String> {
        self.hosts.lock().unwrap().clone()
    }
    fn calls(&self) -> Vec<(String, Vec<IpAddr>, Duration)> {
        self.calls.lock().unwrap().clone()
    }
    /// The single steer recorded for `expected_egress`, or a readable failure.
    fn only(&self) -> (String, Vec<IpAddr>, Duration) {
        let c = self.calls();
        assert_eq!(c.len(), 1, "expected exactly one steer, got {c:?}");
        c.into_iter().next().unwrap()
    }
}

// --- an in-process upstream authority -----------------------------------------

/// Canned zone: name → (records to answer with).
#[derive(Clone)]
struct Zone(Arc<HashMap<String, Vec<Record>>>);

#[async_trait::async_trait]
impl RequestHandler for Zone {
    async fn handle_request<R: ResponseHandler>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let name = request.request_info().unwrap().query.name().to_string();
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        let empty: Vec<Record> = Vec::new();
        let answers = self.0.get(&key).unwrap_or(&empty);

        let mut header = Header::response_from_request(request.header());
        header.set_message_type(MessageType::Response);
        header.set_authoritative(true);
        if answers.is_empty() {
            header.set_response_code(ResponseCode::NXDomain);
        }
        let builder = MessageResponseBuilder::from_message_request(request);
        let msg = builder.build(header, answers, &empty, &empty, &empty);
        response_handle.send_response(msg).await.unwrap()
    }
}

fn record(name: &str, ttl: u32, data: RData) -> Record {
    Record::from_rdata(Name::parse(name, Some(&Name::root())).unwrap(), ttl, data)
}

/// Start the canned authority on an ephemeral loopback port and return its address.
async fn start_authority(zone: Vec<(&str, Vec<Record>)>) -> SocketAddr {
    let map: HashMap<String, Vec<Record>> =
        zone.into_iter().map(|(n, r)| (n.to_string(), r)).collect();
    let sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = sock.local_addr().unwrap();
    let mut server = ServerFuture::new(Zone(Arc::new(map)));
    server.register_socket(sock);
    tokio::spawn(async move {
        let _ = server.block_until_done().await;
    });
    addr
}

// --- the gateway under test ---------------------------------------------------

/// A config whose resolver binds loopback and forwards to `upstream`.
///
/// `server.wg.address: 127.0.0.0/24` makes the gateway address — and therefore
/// `dns_listen()` — resolve to `127.0.0.1`, so the real server can be started unprivileged.
fn resolver_cfg(upstream: SocketAddr, port: u16) -> Config {
    let mut cfg = example();
    cfg.server.wg.address = "127.0.0.0/24".into();
    cfg.server.wg.address6 = None; // no v6 loopback range to bind
    cfg.dns.port = port;
    cfg.dns.upstreams = vec![upstream.to_string()];
    cfg
}

fn direct_rule(domains: &[&str]) -> Rule {
    rule_to(EgressTarget::Direct, domains, &[], &[])
}

fn rule_to(to: EgressTarget, domains: &[&str], keywords: &[&str], regexes: &[&str]) -> Rule {
    Rule {
        to,
        cidrs: vec![],
        domains: domains.iter().map(|s| s.to_string()).collect(),
        domain_keywords: keywords.iter().map(|s| s.to_string()).collect(),
        domain_regexes: regexes.iter().map(|s| s.to_string()).collect(),
        rule_sets: vec![],
    }
}

/// Free ephemeral port for the gateway resolver to bind.
fn free_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Boot the gateway resolver with a recording sink, send one query, return the recorder.
async fn query_through_gateway(
    mut cfg_fixup: impl FnMut(&mut Config),
    zone: Vec<(&str, Vec<Record>)>,
    qname: &str,
    qtype: RecordType,
) -> Arc<Recorder> {
    let upstream = start_authority(zone).await;
    let port = free_port();
    let mut cfg = resolver_cfg(upstream, port);
    cfg_fixup(&mut cfg);
    cfg.validate().expect("test config must validate");

    let recorder = Arc::new(Recorder::default());
    spawn_with_sink(&cfg, Tracker::new(), Arc::new(RecSink(recorder.clone()))).await.unwrap();

    send_query(SocketAddr::from((Ipv4Addr::LOCALHOST, port)), qname, qtype).await;
    recorder
}

/// Send a single A query and wait for the reply, so the steer has certainly happened.
async fn send_query(server: SocketAddr, qname: &str, qtype: RecordType) {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::serialize::binary::BinEncodable;

    let mut msg = Message::new();
    msg.set_id(0x4242)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::parse(qname, Some(&Name::root())).unwrap(), qtype));

    let sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    sock.send_to(&msg.to_bytes().unwrap(), server).await.unwrap();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("gateway must answer within 5s")
        .unwrap();
    // The steer is dispatched before the response is sent, so it is already recorded.
}

// --- tests --------------------------------------------------------------------

#[tokio::test]
async fn a_direct_domain_answer_is_steered_direct() {
    let rec = query_through_gateway(
        |cfg| {
            cfg.routing.rules = vec![direct_rule(&["example.test"])];
        },
        vec![(
            "example.test",
            vec![record("example.test.", 300, RData::A(A(Ipv4Addr::new(93, 184, 216, 34))))],
        )],
        "example.test",
        RecordType::A,
    )
    .await;

    let (egress, ips, _ttl) = rec.only();
    assert_eq!(egress, "direct");
    assert_eq!(ips, vec![IpAddr::from([93, 184, 216, 34])]);

    // The name travels with the answer. A kernel set element is an address and a timeout with
    // no idea which name put it there, so without this a re-seed after a firewall rebuild
    // cannot tell whether an address is still justified by some other live name.
    assert_eq!(rec.hosts(), vec!["example.test".to_string()]);
}

#[tokio::test]
async fn an_upstream_domain_answer_is_steered_to_that_upstream() {
    let rec = query_through_gateway(
        |cfg| {
            let mut us = cfg.upstreams[0].clone();
            us.name = "us".into();
            us.interface = "wgvpn1".into();
            cfg.upstreams.push(us);
            cfg.routing.rules =
                vec![rule_to(EgressTarget::Upstream("us".into()), &["netflix.test"], &[], &[])];
        },
        vec![(
            "netflix.test",
            vec![record("netflix.test.", 60, RData::A(A(Ipv4Addr::new(198, 51, 100, 9))))],
        )],
        "netflix.test",
        RecordType::A,
    )
    .await;

    let (egress, ips, _) = rec.only();
    assert_eq!(egress, "us");
    assert_eq!(ips, vec![IpAddr::from([198, 51, 100, 9])]);
}

#[tokio::test]
async fn a_domain_listed_under_both_egresses_resolves_direct() {
    // `build_routes` emits every direct matcher before any upstream matcher, and the first
    // match wins — so a name claimed by both carve-outs must come out direct. Otherwise a
    // broad upstream rule-set could capture a domain the user explicitly pinned direct.
    let rec = query_through_gateway(
        |cfg| {
            let mut us = cfg.upstreams[0].clone();
            us.name = "us".into();
            us.interface = "wgvpn1".into();
            cfg.upstreams.push(us);
            cfg.routing.rules = vec![
                rule_to(EgressTarget::Upstream("us".into()), &["both.test"], &[], &[]),
                direct_rule(&["both.test"]),
            ];
        },
        vec![("both.test", vec![record("both.test.", 300, RData::A(A(Ipv4Addr::new(10, 9, 9, 9))))])],
        "both.test",
        RecordType::A,
    )
    .await;

    assert_eq!(rec.only().0, "direct");
}

#[tokio::test]
async fn subdomains_of_a_steered_suffix_are_steered_too() {
    let rec = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["example.test"])],
        vec![(
            "api.example.test",
            vec![record("api.example.test.", 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))))],
        )],
        "api.example.test",
        RecordType::A,
    )
    .await;

    assert_eq!(rec.only().0, "direct");
}

#[tokio::test]
async fn a_name_merely_ending_in_the_suffix_is_not_steered() {
    // `notexample.test` must not match the `example.test` suffix — matching has to respect
    // the dot boundary, or an attacker-registered lookalike inherits the carve-out.
    let rec = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["example.test"])],
        vec![(
            "notexample.test",
            vec![record("notexample.test.", 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))))],
        )],
        "notexample.test",
        RecordType::A,
    )
    .await;

    assert!(rec.calls().is_empty(), "must not steer: {:?}", rec.calls());
}

#[tokio::test]
async fn keyword_and_regex_matchers_steer_too() {
    let rec = query_through_gateway(
        |cfg| {
            cfg.routing.rules =
                vec![rule_to(EgressTarget::Direct, &[], &["steamcontent"], &[])];
        },
        vec![(
            "cache1.steamcontent.test",
            vec![record("cache1.steamcontent.test.", 300, RData::A(A(Ipv4Addr::new(5, 6, 7, 8))))],
        )],
        "cache1.steamcontent.test",
        RecordType::A,
    )
    .await;
    assert_eq!(rec.only().0, "direct", "keyword matcher must steer");

    let rec = query_through_gateway(
        |cfg| {
            cfg.routing.rules =
                vec![rule_to(EgressTarget::Direct, &[], &[], &[r"^r[0-9]+---sn-.*\.video\.test$"])];
        },
        vec![(
            "r12---sn-abc.video.test",
            vec![record("r12---sn-abc.video.test.", 300, RData::A(A(Ipv4Addr::new(9, 9, 9, 9))))],
        )],
        "r12---sn-abc.video.test",
        RecordType::A,
    )
    .await;
    assert_eq!(rec.only().0, "direct", "regex matcher must steer");
}

#[tokio::test]
async fn a_cname_chain_still_steers_the_final_address() {
    // The answer carries the CNAME plus the address it resolves to. Only the A/AAAA can be
    // steered, and it must be — otherwise every CDN-fronted domain silently loses its
    // carve-out.
    let rec = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["example.test"])],
        vec![(
            "example.test",
            vec![
                record(
                    "example.test.",
                    300,
                    RData::CNAME(CNAME(Name::parse("cdn.other.test.", None).unwrap())),
                ),
                record("cdn.other.test.", 300, RData::A(A(Ipv4Addr::new(7, 7, 7, 7)))),
            ],
        )],
        "example.test",
        RecordType::A,
    )
    .await;

    let (egress, ips, _) = rec.only();
    assert_eq!(egress, "direct");
    assert_eq!(ips, vec![IpAddr::from([7, 7, 7, 7])], "the CNAME target's address is steered");
}

#[tokio::test]
async fn an_answer_with_no_addresses_steers_nothing() {
    let rec = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["example.test"])],
        vec![(
            "example.test",
            vec![record(
                "example.test.",
                300,
                RData::CNAME(CNAME(Name::parse("nowhere.test.", None).unwrap())),
            )],
        )],
        "example.test",
        RecordType::A,
    )
    .await;

    assert!(rec.calls().is_empty(), "nothing to steer: {:?}", rec.calls());
}

#[tokio::test]
async fn an_unsteered_domain_reaches_no_sink() {
    let rec = query_through_gateway(
        |cfg| cfg.routing.rules = vec![],
        vec![("plain.test", vec![record("plain.test.", 300, RData::A(A(Ipv4Addr::new(1, 1, 1, 1))))])],
        "plain.test",
        RecordType::A,
    )
    .await;

    assert!(rec.calls().is_empty(), "{:?}", rec.calls());
}

#[tokio::test]
async fn aaaa_answers_are_steered_as_well_as_a() {
    // A dual-stack client sends A and AAAA as separate queries, and the resolver forwards
    // whichever qtype it was asked for. Both must steer, or a carve-out silently applies
    // over IPv4 only — the gateway hands out an IPv6 range, so that half would leak past
    // the carve-out and take the default egress.
    let zone = || {
        vec![(
            "dual.test",
            vec![
                record("dual.test.", 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4)))),
                record("dual.test.", 300, RData::AAAA(AAAA("2001:db8::1".parse().unwrap()))),
            ],
        )]
    };

    let v4 = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["dual.test"])],
        zone(),
        "dual.test",
        RecordType::A,
    )
    .await;
    let (egress, ips, _) = v4.only();
    assert_eq!(egress, "direct");
    assert_eq!(ips, vec![IpAddr::from([1, 2, 3, 4])]);

    let v6 = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["dual.test"])],
        zone(),
        "dual.test",
        RecordType::AAAA,
    )
    .await;
    let (egress, ips, _) = v6.only();
    assert_eq!(egress, "direct");
    assert_eq!(ips, vec![IpAddr::from_str("2001:db8::1").unwrap()], "the AAAA must steer too");
}

#[tokio::test]
async fn an_ipv4_mapped_aaaa_answer_is_steered_as_ipv4() {
    // A resolver may answer AAAA with `::ffff:a.b.c.d`. Steered verbatim it would go into the
    // v6 nftables set, while the packet the client sends is IPv4 and is matched against the v4
    // set — so the carve-out would silently never apply.
    let rec = query_through_gateway(
        |cfg| cfg.routing.rules = vec![direct_rule(&["mapped.test"])],
        vec![(
            "mapped.test",
            vec![record(
                "mapped.test.",
                300,
                RData::AAAA(AAAA("::ffff:140.82.121.4".parse().unwrap())),
            )],
        )],
        "mapped.test",
        RecordType::AAAA,
    )
    .await;

    let (egress, ips, _) = rec.only();
    assert_eq!(egress, "direct");
    assert_eq!(
        ips,
        vec![IpAddr::from([140, 82, 121, 4])],
        "a mapped address must be steered in its IPv4 form"
    );
}

// --- the TTL policy, unit-tested directly -------------------------------------

mod ttl {
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record};
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use vpngw::dns::server::steer_plan;

    fn a(ttl: u32) -> Record {
        Record::from_rdata(
            Name::parse("x.test.", None).unwrap(),
            ttl,
            RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
        )
    }

    #[test]
    fn steer_ttl_is_a_floor_not_a_cap() {
        // A CDN's 30s TTL must not let the steering element lapse in 30s: the IP→egress
        // mapping outlives the record, and a client that cached the answer keeps using it.
        let (_, ttl) = steer_plan(&[a(30)], Duration::from_secs(7200)).unwrap();
        assert_eq!(ttl, Duration::from_secs(7200), "short record TTL is floored");

        // A longer record TTL is honored as-is rather than clamped down.
        let (_, ttl) = steer_plan(&[a(86400)], Duration::from_secs(7200)).unwrap();
        assert_eq!(ttl, Duration::from_secs(86400), "long record TTL is honored");
    }

    #[test]
    fn the_longest_record_ttl_in_the_answer_wins() {
        let (_, ttl) = steer_plan(&[a(60), a(9000), a(120)], Duration::from_secs(10)).unwrap();
        assert_eq!(ttl, Duration::from_secs(9000));
    }

    #[test]
    fn nothing_to_steer_is_none_not_an_empty_write() {
        assert!(steer_plan(&[], Duration::from_secs(60)).is_none());
    }
}
