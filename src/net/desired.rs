//! Where desired state comes from: the configuration plus the mutable store.
//!
//! [`effective`](super::effective) is what the daemon publishes about the generation in force;
//! this is what it builds to *get* there. Both were once inline in `main.rs`, which meant the
//! only [`PolicyPlan`] source the daemon actually runs was the one no test could reach — every
//! test builder was a trivial closure over a pre-made plan, so the panic that killed the
//! controller on the first peer added to a live gateway was invisible to the whole suite.
//!
//! The two entry points differ in one deliberate way. [`rebuild`] re-derives the uplink, marks
//! and table ids from the store, which is right for a rule-set refresh: the configuration under
//! it has genuinely changed. [`builder`] captures the ones resolved at startup, because a peer
//! change must not re-detect the uplink (a transient failure there would lose a generation for a
//! reason that has nothing to do with peers) and must never renumber a live egress.

use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Mutex;

use crate::config::Config;
use crate::controller::PlanBuilder;
use crate::net::marks::Marks;
use crate::net::plan::PolicyPlan;
use crate::net::tables::Tables;
use crate::state::Store;

/// Rebuild the desired state from a merged config, reusing the marks and table ids already
/// persisted for this gateway so a refresh never renumbers a live egress.
pub fn rebuild(cfg: &Config, generation: u64, store: &Store) -> Result<PolicyPlan> {
    let uplink = crate::net::routing::uplink(cfg)?;
    let marks = Marks::from_store(cfg, store)?;
    let tables = Tables::from_store(cfg, store)?;
    let key = store.server_private_key(cfg)?;
    let peers = store.list_peers()?;
    PolicyPlan::from_config(cfg, &uplink, &marks, &tables, &key, &peers, generation)
}

/// The [`PlanBuilder`] the daemon hands the controller: desired state is rebuilt from the store
/// on demand, so a peer change becomes a new generation the controller converges on — not a
/// side-channel poke at the kernel.
///
/// Synchronous and blocking, which is the contract [`PlanBuilder`] states: the store is SQLite
/// behind an async mutex, and the controller calls this on a blocking thread. Taking the lock
/// with `blocking_lock` is therefore correct here and *only* here — on a runtime worker it is an
/// unconditional panic.
pub fn builder(
    cfg: Arc<Config>,
    uplink: String,
    marks: Marks,
    tables: Tables,
    store: Arc<Mutex<Store>>,
) -> PlanBuilder {
    Arc::new(move |generation| {
        let store = store.blocking_lock();
        let key = store.server_private_key(&cfg)?;
        let peers = store.list_peers()?;
        PolicyPlan::from_config(&cfg, &uplink, &marks, &tables, &key, &peers, generation)
    })
}
