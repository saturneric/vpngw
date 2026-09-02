//! Kernel dataplane: policy routing and the nftables firewall.
//!
//! [`plan`] holds the desired state ([`plan::PolicyPlan`]) that [`firewall`] and [`routing`]
//! render into the kernel; [`sim`] replays that same plan to answer "where does this packet
//! go?" without touching the kernel at all.

pub mod authority;
pub mod desired;
pub mod effective;
pub mod firewall;
pub mod marks;
pub mod plan;
pub mod routing;
pub mod sim;
pub mod tables;
