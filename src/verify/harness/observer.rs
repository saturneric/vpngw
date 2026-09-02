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

use super::topology::{sh, NS_GW, OBSERVE_TABLE, PROBE_PORT};

/// One datagram, as a listener reports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sighting {
    pub tag: String,
    pub src: String,
    pub dst: String,
    pub dport: u16,
}

/// One egress path the harness can watch: an interface, who it answers to, and the counter
/// pair that straddles the forward hook for it.
///
/// The set of paths used to be hardcoded to two, with the upstream's name a literal
/// `"airvpn"`. A gateway has as many egresses as its plan says, and a `Direct` flow may leave
/// by a link that is not the uplink at all, so the paths are data now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPath {
    /// The gateway-side output interface.
    pub oif: String,
    /// Who a packet seen here answers to.
    pub observer: ObserverKind,
    /// Counter-name stem; `{slug}_pre` and `{slug}_post` straddle the forward hook.
    pub slug: String,
    /// The namespace whose listener receives packets that take this path.
    pub netns: String,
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
    pub fn start(exe: &std::path::Path, paths: &[EgressPath]) -> Result<UdpListenerObserver> {
        // One listener per namespace that can receive, not one per path: several paths may
        // land in the same namespace, and a second socket on the same port would not bind.
        let mut wanted: Vec<(ObserverKind, String)> = Vec::new();
        for p in paths {
            if !wanted.iter().any(|(_, ns)| ns == &p.netns) {
                wanted.push((p.observer.clone(), p.netns.clone()));
            }
        }

        let mut listeners = Vec::new();
        for (kind, netns) in wanted {
            let mut child = Command::new("ip")
                .args(["netns", "exec", &netns])
                .arg(exe)
                .args(["listen", "--port", &PROBE_PORT.to_string()])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .with_context(|| format!("starting a listener in {netns}"))?;

            let stdout = child.stdout.take().context("listener stdout")?;
            let (tx, rx) = mpsc::channel();
            let (ready_tx, ready_rx) = mpsc::channel();
            // A thread per listener: the sockets are blocking, and a scenario is sequential.
            std::thread::spawn(move || {
                let mut ready_tx = Some(ready_tx);
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if line.contains("\"ready\"") {
                        if let Some(t) = ready_tx.take() {
                            let _ = t.send(());
                        }
                        continue;
                    }
                    if let Ok(s) = serde_json::from_str::<Sighting>(&line) {
                        if tx.send(s).is_err() {
                            return;
                        }
                    }
                }
            });

            // Wait for the bind to be a fact rather than sleeping and hoping. A packet that
            // arrives before the socket exists reads as a drop, which is the most misleading
            // failure this harness can produce.
            ready_rx
                .recv_timeout(Duration::from_secs(10))
                .with_context(|| format!("listener in {netns} never reported ready"))?;

            listeners.push(Listener { kind, netns, child, rx, seen: Vec::new() });
        }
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

/// The counters straddling the forward hook, one `(pre, post)` pair per watched path.
///
/// A map rather than a fixed set of fields, because the number of egress paths is a property
/// of the plan and of the topology, not a constant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counters {
    pub paths: std::collections::BTreeMap<String, (u64, u64)>,
    pub to_resolver: u64,
}

/// Positive evidence that the kill-switch dropped something.
pub struct DropWitness;

impl DropWitness {
    pub fn read(paths: &[EgressPath]) -> Counters {
        Counters {
            paths: paths
                .iter()
                .map(|p| {
                    (
                        p.slug.clone(),
                        (counter(&format!("{}_pre", p.slug)), counter(&format!("{}_post", p.slug))),
                    )
                })
                .collect(),
            to_resolver: counter("to_resolver"),
        }
    }

    /// Whether a packet entered the forward hook bound for the uplink and never left it.
    ///
    /// This is the only thing in the harness entitled to say a packet was dropped. Silence at a
    /// receiver says nothing: it is equally consistent with a blackhole, a lost datagram or a
    /// listener that never started.
    /// Missing or changed observation coverage can make a proof weaker, never stronger.
    ///
    /// If the set of watched paths changed between the two samples there is no honest
    /// comparison to make: intersecting them would silently drop a path a packet might have
    /// left by, and treating an absent counter as zero would invent an entry that never
    /// happened. Both directions manufacture a drop. So the answer is "no proof", which leaves
    /// the run Inconclusive rather than falsely Passing.
    pub fn dropped(before: &Counters, after: &Counters) -> Option<DropObserver> {
        if before.paths.keys().ne(after.paths.keys()) {
            return None;
        }
        let mut entered = 0u64;
        let mut left = 0u64;
        for (slug, (pre_after, post_after)) in &after.paths {
            let (pre_before, post_before) = before.paths.get(slug).copied().unwrap_or((0, 0));
            // Saturating: a counter reset (the observation table is reinstalled across a
            // controller restart) must not panic in debug or wrap into a huge delta.
            entered += pre_after.saturating_sub(pre_before);
            left += post_after.saturating_sub(post_before);
        }
        (entered > left).then_some(DropObserver::KillswitchCounterPair {
            before: entered,
            after: left,
        })
    }

    /// Whether the gateway's own resolver received it.
    pub fn redirected(before: &Counters, after: &Counters) -> bool {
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

    fn c(pairs: &[(&str, u64, u64)]) -> Counters {
        Counters {
            paths: pairs.iter().map(|(s, a, b)| ((*s).to_string(), (*a, *b))).collect(),
            to_resolver: 0,
        }
    }

    #[test]
    fn a_packet_that_entered_and_did_not_leave_was_dropped() {
        let before = c(&[("uplink", 0, 0)]);
        let after = c(&[("uplink", 1, 0)]);
        assert!(matches!(
            DropWitness::dropped(&before, &after),
            Some(DropObserver::KillswitchCounterPair { before: 1, after: 0 })
        ));
    }

    #[test]
    fn a_packet_that_passed_straight_through_was_not_dropped() {
        let before = c(&[("uplink", 0, 0)]);
        let after = c(&[("uplink", 1, 1)]);
        assert_eq!(DropWitness::dropped(&before, &after), None);
    }

    #[test]
    fn nothing_happening_is_not_evidence_of_a_drop() {
        // The whole point: silence proves nothing, so it must not produce drop evidence.
        let z = c(&[("uplink", 0, 0), ("tunnel0", 0, 0)]);
        assert_eq!(DropWitness::dropped(&z, &z), None);
    }

    /// The regression the N-path refactor could have introduced.
    ///
    /// A packet that left by a path nobody counted contributes nothing to either side, so it
    /// must not look like a drop. Counting `pre` on a watched path against `post` summed over a
    /// different set would manufacture exactly that.
    #[test]
    fn a_packet_that_left_by_an_uncounted_path_is_not_a_proved_drop() {
        // `uplink` is watched and saw nothing; the packet went out an unwatched link.
        let before = c(&[("uplink", 0, 0)]);
        let after = c(&[("uplink", 0, 0)]);
        assert_eq!(DropWitness::dropped(&before, &after), None);
    }

    /// Coverage may weaken a proof, never strengthen it.
    ///
    /// If the watched set changed between the samples there is no honest comparison: an
    /// intersection would drop a path the packet might have taken, and treating an absent
    /// counter as zero would invent an entry. Both manufacture a drop out of a bookkeeping
    /// change, so the answer is "no proof".
    #[test]
    fn a_changed_path_set_yields_no_drop_proof() {
        let before = c(&[("uplink", 0, 0), ("tunnel0", 0, 0)]);
        let after = c(&[("uplink", 1, 0)]); // tunnel0 no longer watched
        assert_eq!(
            DropWitness::dropped(&before, &after),
            None,
            "a drop must not be provable across a change in observation coverage"
        );
    }

    /// The observation table is reinstalled across a controller restart, so a counter can go
    /// backwards. That used to panic in debug via a bare subtraction.
    #[test]
    fn a_counter_reset_does_not_panic_or_invent_a_drop() {
        let before = c(&[("uplink", 9, 9)]);
        let after = c(&[("uplink", 0, 0)]);
        assert_eq!(DropWitness::dropped(&before, &after), None);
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
