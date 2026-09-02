//! Subsystem actors: the only code that touches the kernel.
//!
//! Each actor owns exactly one subsystem and does exactly two things for it: `observe` it into
//! the controller's snapshot, and `perform` an [`Action`] the controller decided on. Actors
//! never interpret [`Config`](crate::config::Config), never decide global policy, and never
//! schedule themselves — that is the controller's job. Conversely the controller holds no
//! `nft`, netlink or WireGuard detail; it only orders actions.
//!
//! Actors converge *incrementally*. Given "one policy rule is missing", the routing actor adds
//! that rule; it does not purge and rebuild the rule set. Given "the static firewall policy
//! differs", the firewall actor updates the static objects in place and leaves the resolver's
//! dynamic sets alone. Resetting a subsystem is reserved for the case where it is genuinely
//! absent.

pub mod firewall;
pub mod routing;
pub mod upstream;
pub mod wireguard;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use async_trait::async_trait;

use vpngw_evidence::schema::SnapshotPurpose;

use crate::controller::diff::Action;
use crate::controller::executor::ActionCtx;
use crate::controller::state::KernelSnapshot;
use crate::net::authority::MutationAuthority;
use crate::net::plan::PolicyPlan;

/// The controller's window onto the machine.
///
/// A trait so tests can drive full convergence against an in-memory kernel: the controller
/// logic, the ordering and the fail-closed guarantees are then exercised without root, netlink
/// or `nft`.
#[async_trait]
pub trait Kernel: Send + Sync + 'static {
    /// Read current state. Must not mutate anything.
    ///
    /// `purpose` says which observation within a pass this is. A real kernel ignores it — the
    /// answer to "what does the machine look like" cannot depend on why you asked, and one that
    /// did would be unverifiable. It is here because an in-memory kernel used for testing has to
    /// be able to fail *a particular* observation (the one after acting, say) to reproduce a
    /// controller bug, and counting calls stopped being a reliable way to identify which is
    /// which once a pass could take three.
    async fn observe(
        &self,
        plan: &PolicyPlan,
        purpose: SnapshotPurpose,
    ) -> Result<KernelSnapshot>;

    /// Carry out one action. Should be the smallest safe change that satisfies it.
    ///
    /// The [`ActionCtx`] is the actor's permission to touch the kernel at all, and only
    /// [`crate::controller::executor`] can produce one. An actor that wanted to mutate outside
    /// a planned action would have nothing to pass to the helpers that do the mutating.
    async fn perform(&self, ctx: &ActionCtx, action: &Action, plan: &PolicyPlan) -> Result<()>;

    /// Remove everything we installed, in the order that never opens a leak.
    async fn teardown(&self, auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()>;
}

/// The real kernel, composed of the four subsystem actors.
pub struct RealKernel {
    /// Set by the resolver task once its sockets are bound. Reading a flag beats opening a TCP
    /// connection to ourselves on every health check.
    pub resolver_up: Arc<AtomicBool>,
    /// What the resolver has steered, so a full firewall re-apply can put it back.
    pub steer: Arc<crate::dns::steer::SteerRegistry>,
}

impl RealKernel {
    pub fn new(
        resolver_up: Arc<AtomicBool>,
        steer: Arc<crate::dns::steer::SteerRegistry>,
    ) -> RealKernel {
        RealKernel { resolver_up, steer }
    }
}

#[async_trait]
impl Kernel for RealKernel {
    async fn observe(
        &self,
        plan: &PolicyPlan,
        _purpose: SnapshotPurpose,
    ) -> Result<KernelSnapshot> {
        Ok(KernelSnapshot {
            taken_at: Instant::now(),
            firewall: firewall::observe(plan).await,
            routing: routing::observe(plan).await?,
            device: wireguard::observe(plan).await,
            upstreams: upstream::observe(plan).await,
            resolver_listening: self.resolver_up.load(Ordering::Relaxed),
        })
    }

    async fn perform(&self, ctx: &ActionCtx, action: &Action, plan: &PolicyPlan) -> Result<()> {
        let auth = ctx.authority();
        match action.subsystem() {
            crate::controller::diff::Subsystem::Firewall => {
                firewall::perform(&auth, action, plan).await?;
                // A full re-apply resets the table, taking every resolver-learned element with
                // it. Put back whatever is still justified — with the *resolver's* authority,
                // not this action's: these elements are answers the resolver learned, and
                // laundering them through reconciliation authority would misdescribe who owns
                // them and quietly widen what a reconciliation is allowed to write.
                if matches!(action, Action::RestoreFirewallTable) {
                    firewall::reseed(auth.sink().clone(), &self.steer).await;
                }
                Ok(())
            }
            // Both go to the routing actor; they differ only in when they run.
            crate::controller::diff::Subsystem::Routing
            | crate::controller::diff::Subsystem::EgressRoutes => {
                routing::perform(&auth, action, plan).await
            }
            crate::controller::diff::Subsystem::Upstream => {
                upstream::perform(&auth, action, plan).await
            }
            crate::controller::diff::Subsystem::Device => {
                wireguard::perform(&auth, action, plan).await
            }
        }
    }

    async fn teardown(&self, auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
        // Device first: with `wg0` gone nothing can enter, so the kill-switch and policy rules
        // can come down behind it without ever exposing a forwarding path. The reverse order
        // would open exactly the leak this teardown exists to avoid.
        let mut first_err = None;
        for r in [
            wireguard::teardown(auth, plan).await,
            firewall::teardown(auth).await,
            routing::teardown(auth, plan).await,
        ] {
            if let Err(e) = r {
                tracing::warn!(error = %e, "teardown step failed");
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}
