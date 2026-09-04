//! Execution profiles: the same engine, three budgets.
//!
//! A profile does not change what a scenario *proves*. It changes how much of it there is, and
//! therefore how long a job takes and how much confidence a green run carries. That separation is
//! deliberate: a property that only held at one scale would be a property about the scale.
//!
//! # Why the numbers are configuration and not constants
//!
//! "Forty flows per group" is not a fact about the gateway. It is a statement about what a CI job
//! can afford, and the moment it is a constant somebody has to argue about it in a code review
//! rather than set it in the job that runs. [`Workload`] carries every knob the brief names, with
//! per-profile defaults and an environment override for each — so a soak run asks for more of
//! exactly the same thing rather than running different code.
//!
//! What a profile must never do is weaken an *assertion*. `flows_unauthorized == 0` is the same
//! rule at forty flows and at four thousand; the larger run simply gives it more chances to fail.

use serde::{Deserialize, Serialize};

/// Which budget a run is executing under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Small, ordered scenarios. Semantic correctness and temporal properties.
    Functional,
    /// Bounded load: many flows coexisting, bursts, restarts under traffic.
    Concurrency,
    /// The same scenarios, repeated and larger, looking for what accumulates.
    Soak,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Functional => "functional",
            Profile::Concurrency => "concurrency",
            Profile::Soak => "soak",
        }
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every knob that decides how much work a scenario does.
///
/// Serializable, because a run's scale is part of what makes it reproducible: a bundle that says
/// "no unauthorized flows" means something different at forty flows than at four thousand, and
/// the number belongs beside the verdict rather than in whoever's memory ran it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    pub profile: Profile,
    /// Flows created per group, per `OpenFlows` step.
    pub flows_per_group: u32,
    /// Flows created at once by a `BurstFlows` step.
    pub burst: u32,
    /// How many flows a load process keeps in flight at a time.
    pub concurrency: usize,
    /// Packets per long-lived flow, and the gap between them.
    pub packets_per_flow: u32,
    pub interval_ms: u32,
    /// How many times a soak run repeats the whole scenario set.
    pub cycles: u32,
}

impl Workload {
    /// The defaults for a profile, before any environment override.
    ///
    /// Functional carries load numbers too, small ones: a functional scenario that opens flows
    /// should still open a handful rather than branch on the profile, because a code path only
    /// exercised by the concurrency job is a code path the fast job cannot break.
    pub fn for_profile(profile: Profile) -> Workload {
        match profile {
            Profile::Functional => Workload {
                profile,
                flows_per_group: 8,
                burst: 16,
                concurrency: 8,
                packets_per_flow: 2,
                interval_ms: 20,
                cycles: 1,
            },
            Profile::Concurrency => Workload {
                profile,
                flows_per_group: 40,
                burst: 120,
                concurrency: 32,
                packets_per_flow: 4,
                interval_ms: 40,
                cycles: 1,
            },
            // Bigger, and repeated. Deliberately not enormous by default: a soak run that cannot
            // finish is a soak run nobody schedules, and the environment override is there for
            // the operator who wants an overnight one.
            Profile::Soak => Workload {
                profile,
                flows_per_group: 120,
                burst: 400,
                concurrency: 64,
                packets_per_flow: 6,
                interval_ms: 20,
                cycles: 3,
            },
        }
    }

    /// The profile's defaults, with each knob overridable by its own variable.
    ///
    /// One variable per knob rather than a single scale factor: the knobs are not proportional to
    /// each other — raising the flow count stresses attribution, raising the packet count
    /// stresses how long a flow stays alive, and a single multiplier would conflate them.
    pub fn from_env(profile: Profile) -> Workload {
        let mut w = Workload::for_profile(profile);
        fn env<T: std::str::FromStr>(name: &str, slot: &mut T) {
            if let Some(v) = std::env::var(name).ok().and_then(|v| v.parse().ok()) {
                *slot = v;
            }
        }
        env("VPNGW_E3_FLOWS", &mut w.flows_per_group);
        env("VPNGW_E3_BURST", &mut w.burst);
        env("VPNGW_E3_CONCURRENCY", &mut w.concurrency);
        env("VPNGW_E3_PACKETS", &mut w.packets_per_flow);
        env("VPNGW_E3_INTERVAL_MS", &mut w.interval_ms);
        env("VPNGW_E3_CYCLES", &mut w.cycles);
        w
    }

    /// One line, for the log and for `scenario.json`.
    pub fn human(&self) -> String {
        format!(
            "profile={} flows/group={} burst={} concurrency={} packets={} interval={}ms cycles={}",
            self.profile,
            self.flows_per_group,
            self.burst,
            self.concurrency,
            self.packets_per_flow,
            self.interval_ms,
            self.cycles,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scale grows with the profile, and every profile still does some load.
    ///
    /// The second half matters more than the first: a functional profile that opened zero flows
    /// would leave the whole flow path untested by the job most people actually run, and the
    /// first anyone would hear of a break is the privileged one.
    #[test]
    fn every_profile_carries_load_and_soak_carries_the_most() {
        let f = Workload::for_profile(Profile::Functional);
        let c = Workload::for_profile(Profile::Concurrency);
        let s = Workload::for_profile(Profile::Soak);
        for w in [f, c, s] {
            assert!(w.flows_per_group > 0, "{}", w.human());
            assert!(w.burst > 0, "{}", w.human());
            assert!(w.concurrency > 0, "{}", w.human());
            assert!(w.cycles > 0, "{}", w.human());
        }
        assert!(f.flows_per_group < c.flows_per_group);
        assert!(c.flows_per_group < s.flows_per_group);
        assert!(c.cycles < s.cycles);
    }

    /// A knob set in the environment wins, and only that knob moves.
    #[test]
    fn an_override_moves_one_knob_and_leaves_the_rest() {
        // Not run in parallel with anything that reads the same variable: `--test-threads` is 1
        // for the kernel tiers, and this test only touches a name nothing else uses.
        let key = "VPNGW_E3_FLOWS";
        let before = std::env::var(key).ok();
        std::env::set_var(key, "7");
        let w = Workload::from_env(Profile::Concurrency);
        assert_eq!(w.flows_per_group, 7);
        assert_eq!(w.burst, Workload::for_profile(Profile::Concurrency).burst);
        match before {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }

    /// The scale is recorded, because a verdict means something different at each of them.
    #[test]
    fn a_workload_serializes_with_its_profile() {
        let json = serde_json::to_string(&Workload::for_profile(Profile::Soak)).expect("serializes");
        assert!(json.contains("\"soak\""), "{json}");
        assert!(json.contains("flows_per_group"), "{json}");
    }
}
