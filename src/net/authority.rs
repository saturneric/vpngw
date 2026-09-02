//! Authority to change kernel state.
//!
//! Every function in this daemon that writes to the kernel — netlink, nftables, WireGuard —
//! takes a [`MutationAuthority`]. It is not a logging handle. It is the answer to "who
//! permitted this change", and because it is a required argument, that question always has an
//! answer. A mutation with no authority does not compile.
//!
//! There are exactly four kinds of authority, and the differences between them are the
//! architecture:
//!
//! * **An action.** The controller decided the kernel had drifted, chose a repair, and is
//!   carrying it out. Only the executor can mint one of these, so a stray call site cannot
//!   claim to be reconciliation.
//! * **The resolver.** A steered DNS answer publishes its addresses into a dynamic set. This is
//!   legitimate and deliberately outside the controller: the plan describes that the set must
//!   *exist*, never what is in it. The authority is narrowed to element writes on one named
//!   set, so "the resolver owns set contents" cannot widen into "the resolver owns sets".
//! * **Teardown.** Removing what we installed, on the way out.
//! * **A harness.** A test building or perturbing a scenario. The daemon never mints this.
//!
//! Holding an authority also records the write, which is how the verifier later checks that
//! observed changes in kernel state were ones somebody was entitled to make.

use std::sync::Arc;

use anyhow::{Context, Result};
use vpngw_evidence::control::{ActorKind, MutationScope, WriteOp, WriteTarget};
use vpngw_evidence::ids::ActionId;
use vpngw_evidence::schema::{Event, KernelWrite, Origin};
use vpngw_evidence::sink::TraceSink;

/// Permission to change kernel state, and the obligation to record having done so.
#[derive(Clone)]
pub struct MutationAuthority {
    scope: MutationScope,
    actor: Option<ActorKind>,
    origin: Origin,
    sink: Arc<dyn TraceSink>,
}

impl std::fmt::Debug for MutationAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MutationAuthority")
            .field("scope", &self.scope)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

impl MutationAuthority {
    /// Reconciliation authority.
    ///
    /// `pub(crate)` and used only by `controller::executor`, so the sole route to an action
    /// scope is a decision that actually planned that action.
    pub(crate) fn for_action(
        action: ActionId,
        actor: ActorKind,
        sink: Arc<dyn TraceSink>,
    ) -> MutationAuthority {
        MutationAuthority {
            scope: MutationScope::Action { action },
            actor: Some(actor),
            origin: Origin::Controller,
            sink,
        }
    }

    /// The resolver publishing a steered answer into one dynamic set.
    pub fn resolver(set: impl Into<String>, sink: Arc<dyn TraceSink>) -> MutationAuthority {
        MutationAuthority {
            scope: MutationScope::Resolver { set: set.into() },
            actor: Some(ActorKind::Firewall),
            origin: Origin::Resolver,
            sink,
        }
    }

    /// Removing what we installed.
    pub fn teardown(sink: Arc<dyn TraceSink>) -> MutationAuthority {
        MutationAuthority {
            scope: MutationScope::Teardown,
            actor: None,
            origin: Origin::Controller,
            sink,
        }
    }

    /// A test harness building or perturbing a scenario. Never used by the daemon.
    pub fn harness(sink: Arc<dyn TraceSink>) -> MutationAuthority {
        MutationAuthority {
            scope: MutationScope::Harness,
            actor: None,
            origin: Origin::TestHarness,
            sink,
        }
    }

    pub fn scope(&self) -> &MutationScope {
        &self.scope
    }

    pub fn sink(&self) -> &Arc<dyn TraceSink> {
        &self.sink
    }

    /// Record a write that is about to happen.
    ///
    /// Called *before* the change, and its failure aborts the change. That ordering is the
    /// whole point: a mutation that happened but was not recorded is indistinguishable from
    /// tampering, so if the record cannot be made, the mutation must not be either.
    pub fn record(&self, op: WriteOp, target: WriteTarget) -> Result<()> {
        self.record_with(op, target, None)
    }

    /// As [`MutationAuthority::record`], with low-level detail attached.
    ///
    /// Diagnostics are for a human reading a failure. The verifier never looks at them, so the
    /// exact netlink or nft payload can change freely without touching the contract.
    pub fn record_with(
        &self,
        op: WriteOp,
        target: WriteTarget,
        diagnostics: Option<serde_json::Value>,
    ) -> Result<()> {
        let event = Event::KernelWrite(KernelWrite {
            mutation_id: self.sink.alloc_mutation(),
            scope: self.scope.clone(),
            actor: self.actor,
            op,
            target,
            diagnostics,
        });
        self.sink
            .emit(self.origin, None, event)
            .map(|_| ())
            .context("recording a kernel write; refusing to make an unrecorded change")
    }
}
