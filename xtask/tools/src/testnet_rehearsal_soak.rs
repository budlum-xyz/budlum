//! The long run of the local rehearsal (`--local --soak`).

use super::{Backend, Verdict, Wallets};

type Step = fn(&mut Backend<'_>, &Wallets) -> Result<String, String>;

pub(super) const STEPS: [(&str, Step); 0] = [];

pub(super) fn run(_: &mut Backend<'_>, _: &Wallets, _: &mut Vec<Verdict>) {}
