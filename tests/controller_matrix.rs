//! The E0 matrix: every starting condition and every lie, one row each.
//!
//! See `common::matrix` for what a row is and why the table exists. This file is the table.

mod common;
#[path = "common/tier.rs"]
mod tier;

use common::matrix::{check, describe, rows, run_scenario};
use tempfile::TempDir;
use tier::{Skip, Tier};

/// E0 needs nothing, so the marker only records that the binary ran.
///
/// Worth recording anyway: the failure it guards against is not "this machine cannot", it is a
/// CI step whose filter stopped matching and quietly ran no tests at all.
fn always() -> Result<(), Skip> {
    Ok(())
}

#[tokio::test]
async fn print_the_matrix() {
    if std::env::var_os("VPNGW_MATRIX_PRINT").is_none() {
        return;
    }
    for s in rows() {
        let d = TempDir::new().expect("tempdir");
        let started = run_scenario(d.path(), &s).await;
        println!("{}", describe(d.path(), &s, started));
    }
}

#[tokio::test]
async fn every_row_holds() {
    require_tier!(Tier::E0, always);
    for s in rows() {
        let d = TempDir::new().expect("tempdir");
        let started = run_scenario(d.path(), &s).await;
        check(d.path(), &s, started);
    }
}
