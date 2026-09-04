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

/// One arrival, as a listener reports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sighting {
    pub tag: String,
    pub src: String,
    pub dst: String,
    pub dport: u16,
    /// Which transport carried it. Defaults to UDP so an older listener's line still parses —
    /// and reported rather than assumed, because an observation that says `udp` about a TCP
    /// connection is a record that quietly disagrees with the flow it belongs to.
    #[serde(default)]
    pub tcp: bool,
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
    /// One child per transport in this namespace. TCP and UDP port spaces are disjoint, so both
    /// bind 4444; a flow is attributed by the tag in its payload either way.
    children: Vec<Child>,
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
            let (tx, rx) = mpsc::channel();
            let mut children = Vec::new();
            // Both transports, in every receiving namespace. A connection-oriented flow is the
            // only kind that can be *held open* while the policy changes under it, and without a
            // TCP listener every such flow is refused at connect and recorded as unobserved —
            // which reads exactly like the kill-switch working.
            for proto in ["udp", "tcp"] {
                let mut child = Command::new("ip")
                    .args(["netns", "exec", &netns])
                    .arg(exe)
                    .args(["listen", "--port", &PROBE_PORT.to_string(), "--proto", proto])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .with_context(|| format!("starting a {proto} listener in {netns}"))?;

                let stdout = child.stdout.take().context("listener stdout")?;
                let tx = tx.clone();
                let (ready_tx, ready_rx) = mpsc::channel();
                // A thread per socket: the sockets are blocking, and a scenario is sequential.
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
                ready_rx.recv_timeout(Duration::from_secs(10)).with_context(|| {
                    format!("the {proto} listener in {netns} never reported ready")
                })?;
                children.push(child);
            }
            listeners.push(Listener { kind, netns, children, rx, seen: Vec::new() });
        }
        Ok(UdpListenerObserver { listeners })
    }
}

impl Drop for UdpListenerObserver {
    fn drop(&mut self) {
        for l in &mut self.listeners {
            for c in &mut l.children {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

impl UdpListenerObserver {
    /// Collect everything that has arrived, waiting up to `timeout` for stragglers.
    ///
    /// [`PacketObserver::poll`] waits *per tag*, which is right for one probe and quadratic for
    /// five hundred: a batch where nothing arrives would spend five hundred timeouts finding
    /// that out, and by then the window the scenario was testing is long over. This waits once,
    /// for everybody, and then [`Self::seen`] answers without waiting at all.
    ///
    /// The wait is a *failure bound*, never a synchronisation device — the load driver's `done`
    /// line is what says the sending is finished. This only covers the flight time between the
    /// last send and its arrival.
    pub fn settle(&mut self, timeout: Duration) {
        self.settle_for(&[], timeout)
    }

    /// The same, stopping as soon as every tag in `want` has been seen.
    ///
    /// The timeout stays a failure bound: it is what a *missing* flow costs, not what a present
    /// one does. Waiting the full deadline on every batch would add ten seconds a scenario to a
    /// job that already runs single-threaded, all of it spent after the last packet had already
    /// landed. An empty `want` waits the whole time, because then there is nothing to be
    /// complete about.
    pub fn settle_for(&mut self, want: &[String], timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let mut arrived = false;
            for l in &mut self.listeners {
                while let Ok(s) = l.rx.try_recv() {
                    l.seen.push(s);
                    arrived = true;
                }
            }
            if !want.is_empty() && want.iter().all(|t| self.listeners.iter().any(|l| l.seen.iter().any(|s| &s.tag == t))) {
                return;
            }
            if Instant::now() >= deadline {
                return;
            }
            // Keep going while packets are still landing; a fixed sleep would either be too
            // short for a large batch or wasted on an empty one.
            std::thread::sleep(Duration::from_millis(if arrived { 5 } else { 20 }));
        }
    }

    /// Where a tag was seen, from what has already been collected. Does not wait.
    ///
    /// Non-consuming, unlike `poll`: a tag seen on two different paths is a finding in its own
    /// right, and removing the first sighting would hide half of it.
    pub fn seen(&self, tag: &str) -> Option<(ObserverKind, PacketObservation)> {
        for l in &self.listeners {
            if let Some(s) = l.seen.iter().find(|s| s.tag == tag) {
                return Some((
                    l.kind.clone(),
                    PacketObservation {
                        observer: l.kind.clone(),
                        method: ObservationMethod::UdpListener { netns: l.netns.clone() },
                        src: s.src.parse().ok()?,
                        dst: s.dst.parse().ok()?,
                        proto: if s.tcp { Proto::Tcp } else { Proto::Udp },
                        dport: Some(s.dport),
                        count: 1,
                    },
                ));
            }
        }
        None
    }

    /// What each listener is and how much it has seen. Diagnostics only.
    ///
    /// The question this answers is the one that is otherwise unanswerable from a failed run: a
    /// listener that has seen nothing *ever* is in the wrong namespace or was never reached,
    /// while one that has seen plenty and missed this flow is a routing question. Those need
    /// completely different fixes and look identical in the evidence.
    pub fn describe(&self) -> String {
        self.listeners
            .iter()
            .map(|l| format!("{} in {} ({} seen)", l.kind, l.netns, l.seen.len()))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Every path a tag was seen on.
    ///
    /// One flow arriving at two observers is not a duplicate to be deduplicated: it means the
    /// packet took a path nobody expected as well as, or instead of, the one it should have. A
    /// caller that only ever asks [`Self::seen`] would never find out.
    pub fn seen_on(&self, tag: &str) -> Vec<ObserverKind> {
        self.listeners
            .iter()
            .filter(|l| l.seen.iter().any(|s| s.tag == tag))
            .map(|l| l.kind.clone())
            .collect()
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
                            proto: if s.tcp { Proto::Tcp } else { Proto::Udp },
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
            tcp: true,
        };
        let js = serde_json::to_string(&s).expect("serialize");
        let back: Sighting = serde_json::from_str(&js).expect("deserialize");
        assert_eq!(back.tag, s.tag);
        assert_eq!(back.dport, 4444);
        assert!(back.tcp);
    }

    /// A line without the transport still parses, as UDP.
    ///
    /// The listener and the observer are separate processes and the harness re-executes whatever
    /// binary it was given. A field added on one side must not make the other side stop reading
    /// its lines — a sighting that fails to parse is silently *no sighting*, which reads as a
    /// packet that never arrived.
    #[test]
    fn a_sighting_without_a_transport_reads_as_udp() {
        let back: Sighting = serde_json::from_str(
            r#"{"tag":"flow-000002","src":"10.8.0.2","dst":"1.1.1.1","dport":4444}"#,
        )
        .expect("an older listener's line still parses");
        assert!(!back.tcp);
    }
}
