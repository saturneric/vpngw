//! Live flow reader: parses `/proc/net/nf_conntrack` into per-connection records.
//!
//! The kernel forwards our clients' packets, so userspace never sees them — but the
//! conntrack table holds every active flow with its 5-tuple and (when accounting is on)
//! per-direction byte/packet counters. The original-direction `src` is the device's
//! tunnel IP, so a flow attributes straight to a device; the reply direction is the
//! download side (its addresses are NAT-translated and not otherwise useful here).
//!
//! Byte/packet counters require `net.netfilter.nf_conntrack_acct=1`; without it the
//! counters read as 0 but flows are still listed. That sysctl is enabled by Docker's
//! compose `sysctls:` block (the daemon can't set it: `/proc/sys` is read-only under
//! Docker even with `NET_ADMIN`).

use std::fs;
use std::net::IpAddr;

/// One active connection as seen by conntrack, from the original (device→dest) view.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RawFlow {
    /// Transport protocol name (`tcp`, `udp`, `icmp`, …).
    pub proto: String,
    /// Original-direction source = the device (its tunnel IP).
    pub src: IpAddr,
    /// Original-direction destination = the real remote address.
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    /// Bytes sent by the device (original direction). 0 if accounting is off.
    pub up_bytes: u64,
    /// Bytes received by the device (reply direction). 0 if accounting is off.
    pub down_bytes: u64,
    pub up_packets: u64,
    pub down_packets: u64,
    /// TCP state (`ESTABLISHED`, …) when applicable.
    pub state: Option<String>,
    /// conntrack mark (`ct mark`), if the ruleset stamps the egress path onto it.
    pub mark: u32,
}

/// Read and parse all active flows. Returns an empty vec if the conntrack file is
/// absent (module not loaded / no privilege) — tracing degrades, it doesn't fail.
pub fn flows() -> Vec<RawFlow> {
    match fs::read_to_string("/proc/net/nf_conntrack") {
        Ok(s) => parse(&s),
        Err(_) => Vec::new(),
    }
}

fn parse(contents: &str) -> Vec<RawFlow> {
    contents.lines().filter_map(parse_line).collect()
}

/// Parse a single conntrack line. The layout is a leading set of positional tokens
/// (`ipv4 2 tcp 6 <timeout> [STATE]`) followed by two `key=value` tuple blocks — the
/// first is the original direction, the second the reply — plus trailing flags and
/// `mark=`/`use=`. We split the two blocks at the second `src=` we encounter.
fn parse_line(line: &str) -> Option<RawFlow> {
    let mut proto: Option<String> = None;
    let mut state: Option<String> = None;
    let mut mark: u32 = 0;

    // original / reply key-value accumulators
    let mut o = Tuple::default();
    let mut r = Tuple::default();
    let mut src_seen = 0u8;

    for tok in line.split_whitespace() {
        match tok.split_once('=') {
            Some((k, v)) => {
                if k == "src" {
                    src_seen += 1;
                }
                if k == "mark" {
                    mark = v.parse().unwrap_or(0);
                    continue;
                }
                let t = if src_seen <= 1 { &mut o } else { &mut r };
                t.set(k, v);
            }
            None => {
                // Positional token: proto name, l3/l4 numbers, TCP state, or flags.
                if proto.is_none() && is_proto(tok) {
                    proto = Some(tok.to_string());
                } else if state.is_none() && is_state(tok) {
                    state = Some(tok.to_string());
                }
            }
        }
    }

    Some(RawFlow {
        proto: proto?,
        src: o.src?,
        dst: o.dst?,
        sport: o.sport.unwrap_or(0),
        dport: o.dport.unwrap_or(0),
        up_bytes: o.bytes.unwrap_or(0),
        down_bytes: r.bytes.unwrap_or(0),
        up_packets: o.packets.unwrap_or(0),
        down_packets: r.packets.unwrap_or(0),
        state,
        mark,
    })
}

#[derive(Default)]
struct Tuple {
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    sport: Option<u16>,
    dport: Option<u16>,
    bytes: Option<u64>,
    packets: Option<u64>,
}

impl Tuple {
    fn set(&mut self, k: &str, v: &str) {
        match k {
            "src" => self.src = v.parse().ok(),
            "dst" => self.dst = v.parse().ok(),
            "sport" => self.sport = v.parse().ok(),
            "dport" => self.dport = v.parse().ok(),
            "bytes" => self.bytes = v.parse().ok(),
            "packets" => self.packets = v.parse().ok(),
            _ => {}
        }
    }
}

fn is_proto(tok: &str) -> bool {
    matches!(
        tok,
        "tcp" | "udp" | "icmp" | "icmpv6" | "udplite" | "dccp" | "sctp" | "gre"
    )
}

/// A TCP-state token: all uppercase letters/underscores, and not a bracketed flag like
/// `[ASSURED]` / `[UNREPLIED]` (those retain their brackets from the raw line).
fn is_state(tok: &str) -> bool {
    !tok.is_empty()
        && !tok.starts_with('[')
        && tok.chars().all(|c| c.is_ascii_uppercase() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_with_accounting() {
        let line = "ipv4     2 tcp      6 431999 ESTABLISHED \
            src=10.8.0.2 dst=140.82.112.3 sport=54321 dport=443 packets=10 bytes=1200 \
            src=140.82.112.3 dst=203.0.113.5 sport=443 dport=54321 packets=8 bytes=8000 \
            [ASSURED] mark=16 use=1";
        let f = parse_line(line).unwrap();
        assert_eq!(f.proto, "tcp");
        assert_eq!(f.src, "10.8.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(f.dst, "140.82.112.3".parse::<IpAddr>().unwrap());
        assert_eq!(f.dport, 443);
        assert_eq!(f.up_bytes, 1200);
        assert_eq!(f.down_bytes, 8000);
        assert_eq!(f.up_packets, 10);
        assert_eq!(f.down_packets, 8);
        assert_eq!(f.state.as_deref(), Some("ESTABLISHED"));
        assert_eq!(f.mark, 16);
    }

    #[test]
    fn parses_udp_without_accounting() {
        // No packets=/bytes= tokens (acct off); still a valid flow with zero counters.
        let line = "ipv4     2 udp      17 29 \
            src=10.8.0.3 dst=8.8.8.8 sport=1234 dport=53 \
            src=8.8.8.8 dst=203.0.113.5 sport=53 dport=1234 mark=0 use=1";
        let f = parse_line(line).unwrap();
        assert_eq!(f.proto, "udp");
        assert_eq!(f.src, "10.8.0.3".parse::<IpAddr>().unwrap());
        assert_eq!(f.dport, 53);
        assert_eq!(f.up_bytes, 0);
        assert_eq!(f.down_bytes, 0);
        assert_eq!(f.state, None);
    }

    #[test]
    fn parses_ipv6() {
        let line = "ipv6     10 tcp      6 300 ESTABLISHED \
            src=fd00:8::2 dst=2606:4700::1111 sport=40000 dport=443 packets=3 bytes=300 \
            src=2606:4700::1111 dst=fd00:8::2 sport=443 dport=40000 packets=2 bytes=400 \
            [ASSURED] mark=0 use=1";
        let f = parse_line(line).unwrap();
        assert_eq!(f.src, "fd00:8::2".parse::<IpAddr>().unwrap());
        assert_eq!(f.dst, "2606:4700::1111".parse::<IpAddr>().unwrap());
        assert_eq!(f.down_bytes, 400);
    }

    #[test]
    fn skips_unparseable_lines() {
        assert!(parse_line("").is_none());
        assert!(parse_line("garbage without kv pairs").is_none());
        // A conntrack line still assembling (no dst yet) is dropped.
        assert!(parse_line("ipv4 2 tcp 6 120 SYN_SENT src=10.8.0.2 sport=1 [UNREPLIED]").is_none());
    }

    #[test]
    fn parse_collects_multiple_lines() {
        let text = "ipv4 2 tcp 6 431999 ESTABLISHED src=10.8.0.2 dst=1.1.1.1 sport=1 dport=443 packets=1 bytes=1 src=1.1.1.1 dst=2.2.2.2 sport=443 dport=1 packets=1 bytes=1 mark=0 use=1\n\
                    garbage\n\
                    ipv4 2 udp 17 29 src=10.8.0.3 dst=8.8.8.8 sport=2 dport=53 src=8.8.8.8 dst=2.2.2.2 sport=53 dport=2 mark=0 use=1\n";
        assert_eq!(parse(text).len(), 2);
    }
}
