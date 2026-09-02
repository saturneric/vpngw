//! One coherent answer to "what routing is actually in force".
//!
//! The pieces that decide where a packet goes are updated together but *lived* apart: the merged
//! configuration, the compiled [`PolicyPlan`], the resolver's domain steering table, and now the
//! provenance index. Read separately they can disagree — and did. `spawn_ruleset_refresh`
//! hot-swapped the steering table and handed the controller a new plan but never replaced the
//! `Arc<Config>` the API was serving, so after the first refresh `/api/rules` described a routing
//! table the daemon had already stopped using, and said so in its own doc comment.
//!
//! So the static half is published as one immutable value. A reader takes one `Arc` and every
//! answer it gives comes from the same generation; a refresh builds a whole new one and swaps it
//! in a single write. There is no window in which half the routing is new.
//!
//! Dynamic steering deliberately stays outside it. Resolver-learned addresses change on every
//! query rather than on every generation, and folding them in would mean rebuilding this — and
//! bumping its generation — thousands of times an hour for something that is not a config change
//! at all. It is reported beside this with its own revision, so a reader can see which half moved.

use std::sync::{Arc, RwLock};

use crate::config::Config;
use crate::dns::server::Routes;
use crate::net::plan::PolicyPlan;
use crate::ruleset::provenance::Provenance;

/// The compiled routing state of one generation.
pub struct EffectiveRules {
    /// The plan generation this was compiled for. `0` before a controller exists.
    pub generation: u64,
    /// The configuration *after* rule-set merging — what the matchers were built from.
    pub config: Arc<Config>,
    /// The compiled desired state: fwmarks, table ids, set names and steering order.
    ///
    /// `None` under `--no-kernel`, where no plan is built at all — there are no marks or table
    /// ids to show, and inventing preview ones would present placeholders as live allocations.
    pub plan: Option<Arc<PolicyPlan>>,
    /// The domain steering table, in evaluation order.
    pub routes: Arc<Routes>,
    /// Where each matcher came from.
    pub provenance: Arc<Provenance>,
}

/// A slot holding the current [`EffectiveRules`].
///
/// `RwLock<Arc<_>>` rather than a channel, matching `RouteHandle`: readers clone an `Arc` and let
/// go of the lock immediately, so a refresh never blocks an API request for longer than a
/// pointer copy.
#[derive(Clone)]
pub struct RulesHandle(Arc<RwLock<Arc<EffectiveRules>>>);

impl RulesHandle {
    pub fn new(initial: EffectiveRules) -> RulesHandle {
        RulesHandle(Arc::new(RwLock::new(Arc::new(initial))))
    }

    /// The current snapshot. Everything derived from it is internally consistent.
    pub fn current(&self) -> Arc<EffectiveRules> {
        // A poisoned lock is recovered rather than propagated: the value behind it is an
        // immutable `Arc` that a panicking reader cannot have left half-written.
        match self.0.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Replace the snapshot. One write, so no reader ever sees a mixture of generations.
    pub fn publish(&self, next: EffectiveRules) {
        let next = Arc::new(next);
        match self.0.write() {
            Ok(mut g) => *g = next,
            Err(p) => *p.into_inner() = next,
        }
    }
}
