//! The education domain's seats in the permissionless role registry.
//!
//! A sponsor and a research contributor bond, leave and are slashed through the
//! role door every other registry role uses. What they publish is an ordinary
//! B.U.D. object: there is no registry of its own for it.

use crate::registry::role::RoleId;

/// Industry sponsor permissionless role id. It was 10, the id of the work
/// lane validator (`roles::WORK_VALIDATOR`), so a sponsor read as one
/// everywhere a role is shown or looked up.
pub const ROLE_INDUSTRY_SPONSOR: RoleId = RoleId(12);
/// Research contributor permissionless role id.
pub const ROLE_RESEARCH_CONTRIBUTOR: RoleId = RoleId(11);
