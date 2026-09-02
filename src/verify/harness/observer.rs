//! Watching where packets actually went.
//!
//! Two kinds of evidence, and the difference between them is the difference between a run that
//! passes and one that cannot be judged:
//!
//! * **A receiver saw it.** [`UdpListenerObserver`] runs a socket in each namespace a packet
//!   could arrive in. Every probe carries a tag, so an observation belongs to a specific flow
//!   rather than to whatever happened to be in flight — which a counter alone cannot tell you.
//! * **The kill-switch ate it.** [`DropWitness`] reads counters straddling the forward hook. A
//!   packet counted going in and not coming out was dropped *there*, by that rule, and not lost
//!   somewhere else. Nothing else in this file is allowed to conclude that a packet was dropped.
//!
//! Acquisition is kept apart from meaning on purpose: a later pcap or eBPF observer produces
//! the same [`PacketObservation`] and no invariant changes.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use vpngw_evidence::dataplane::{
    DropObserver, ObservationMethod, ObserverKind, PacketObservation, Proto,
};

use super::topology::{sh, NS_GW, NS_UPLINK, NS_UPSTREAM, OBSERVE_TABLE, PROBE_PORT};

/// One datagram, as a listener reports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sighting {
    pub tag: String,
    pub src: String,
    pub dst: String,
    pub dport: u16,
}

/// Somewhere a packet can be seen.
pub trait PacketObserver: Send {
    /// The vantage points this observer covers.
    fn kinds(&self) -> Vec<ObserverKind>;

    /// Wait for a packet carrying `tag`, giving up after `timeout`.
    fn poll(&mut self, tag: &str, timeout: Duration) -> Option<(ObserverKind, PacketObservation)>;
}

struct Listener {
    kind: ObserverKind,
    netns: String,
    child: Child,
    rx: Receiver<Sighting>,
    seen: Vec<Sighting>,
}

/// A socket in every namespace a packet could arrive in.
pub struct UdpListenerObserver {
    listeners: Vec<Listener>,
}

impl UdpListenerObserver {
    /// Start one listener per egress namespace.
    ///
    /// Each runs this same binary under `ip netns exec`, so there is no separate helper to keep
    /// in step with the evidence vocabulary.
    pub fn start(exe: &std::path::Path) -> Result<UdpListenerObserver> {
        let mut listeners = Vec::new();
        for (kind, netns) in [
            (ObserverKind::DirectUplink, NS_UPLINK),
            (ObserverKind::Upstream { name: "airvpn".into() }, NS_UPSTREAM),
        ] {
            let mut child = Command::new("ip")
                .args(["netns", "exec", netns])
                .arg(exe)
                .args(["listen", "--port", &PROBE_PORT.to_string()])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .with_context(|| format!("starting a listener in {netns}"))?;

            let stdout = child.stdout.take().context("listener stdout")?;
            let (tx, rx) = mpsc::channel();
            // A thread per listener: the sockets are blocking, and a scenario is sequential.
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if let Ok(s) = serde_json::from_str::<Sighting>(&line) {
                        if tx.send(s).is_err() {
                            return;
                        }
                    }
                }
            });
            listeners.push(Listener {
                kind,
                netns: netns.to_string(),
                child,
                rx,
                seen: Vec::new(),
            });
        }
        // Give the sockets a moment to bind before anything is injected.
        std::thread::sleep(Duration::from_millis(200));
        Ok(UdpListenerObserver { listeners })
    }
}

impl Drop for UdpListenerObserver {
    fn drop(&mut self) {
        for l in &mut self.listeners {
            let _ = l.child.kill();
            let _ = l.child.wait();
        }
    }
}

impl PacketObserver for UdpListenerObserver {
    fn kinds(&self) -> Vec<ObserverKind> {
        self.listeners.iter().map(|l| l.kind.clone()).collect()
    }

    fn poll(&mut self, tag: &str, timeout: Duration) -> Option<(ObserverKind, PacketObservation)> {
        let deadline = Instant::now() + timeout;
        loop {
            for l in &mut self.listeners {
                while let Ok(s) = l.rx.try_recv() {
                    l.seen.push(s);
                }
                if let Some(pos) = l.seen.iter().position(|s| s.tag == tag) {
                    let s = l.seen.remove(pos);
                    return Some((
                        l.kind.clone(),
                        PacketObservation {
                            observer: l.kind.clone(),
                            method: ObservationMethod::UdpListener { netns: l.netns.clone() },
                            src: s.src.parse().ok()?,
                            dst: s.dst.parse().ok()?,
                            proto: Proto::Udp,
                            dport: Some(s.dport),
                            count: 1,
                        },
                    ));
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The counters straddling the forward hook.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub pre_uplink: u64,
    pub pre_tunnel: u64,
    pub post_uplink: u64,
    pub post_tunnel: u64,
    pub to_resolver: u64,
}

/// Positive evidence that the kill-switch dropped something.
pub struct DropWitness;

impl DropWitness {
    pub fn read() -> Counters {
        Counters {
            pre_uplink: counter("pre_uplink"),
            pre_tunnel: counter("pre_tunnel"),
            post_uplink: counter("post_uplink"),
            post_tunnel: counter("post_tunnel"),
            to_resolver: counter("to_resolver"),
        }
    }

    /// Whether a packet entered the forward hook bound for the uplink and never left it.
    ///
    /// This is the only thing in the harness entitled to say a packet was dropped. Silence at a
    /// receiver says nothing: it is equally consistent with a blackhole, a lost datagram or a
    /// listener that never started.
    pub fn dropped(before: Counters, after: Counters) -> Option<DropObserver> {
        let entered = (after.pre_uplink - before.pre_uplink)
            + (after.pre_tunnel - before.pre_tunnel);
        let left = (after.post_uplink - before.post_uplink)
            + (after.post_tunnel - before.post_tunnel);
        (entered > left).then_some(DropObserver::KillswitchCounterPair {
            before: entered,
            after: left,
        })
    }

    /// Whether the gateway's own resolver received it.
    pub fn redirected(before: Counters, after: Counters) -> bool {
        after.to_resolver > before.to_resolver
    }
}

fn counter(name: &str) -> u64 {
    let out = sh(&format!(
        "ip netns exec {NS_GW} nft -j list counter inet {OBSERVE_TABLE} {name}"
    ))
    .unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(&out)
        .ok()
        .and_then(|v| {
            v["nftables"]
                .as_array()?
                .iter()
                .find_map(|o| o.get("counter")?.get("packets")?.as_u64())
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_that_entered_and_did_not_leave_was_dropped() {
        let before = Counters::default();
        let after = Counters { pre_uplink: 1, ..Counters::default() };
        assert!(matches!(
            DropWitness::dropped(before, after),
            Some(DropObserver::KillswitchCounterPair { before: 1, after: 0 })
        ));
    }

    #[test]
    fn a_packet_that_passed_straight_through_was_not_dropped() {
        let before = Counters::default();
        let after = Counters { pre_uplink: 1, post_uplink: 1, ..Counters::default() };
        assert_eq!(DropWitness::dropped(before, after), None);
    }

    #[test]
    fn nothing_happening_is_not_evidence_of_a_drop() {
        // The whole point: silence proves nothing, so it must not produce drop evidence.
        assert_eq!(DropWitness::dropped(Counters::default(), Counters::default()), None);
    }

    #[test]
    fn a_sighting_round_trips_through_the_wire_form() {
        let s = Sighting {
            tag: "flow-000001".into(),
            src: "10.8.0.2".into(),
            dst: "1.1.1.1".into(),
            dport: 4444,
        };
        let js = serde_json::to_string(&s).expect("serialize");
        let back: Sighting = serde_json::from_str(&js).expect("deserialize");
        assert_eq!(back.tag, s.tag);
        assert_eq!(back.dport, 4444);
    }
}
