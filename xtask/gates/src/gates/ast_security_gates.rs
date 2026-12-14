//! `syn`-based AST security gates.
//!
//! Substring and brace-walk gates (`zero_address_sender_is_verified`,
//! `gov_slash_evidence_is_validator_only`)
//! could not model parser-level reasoning: each round found a new
//! variant (closure, nested helper, nested conditional, move closure,
//! collection item). This module verifies the same three guards on a REAL Rust AST;
//! function bodies are walked with `syn::visit`, and closures
//! and nested blocks are distinguished as AST nodes.
//!
//! Guards:
//!   1. zero-address: inside `validate_transaction_with_context`, success in the zero-address
//!      branch (`Ok(())` / `return Ok(())`) must be DIRECTLY inside the `if tx.verify()`
//!      block (not in a closure, nested fn item, nested if, match
//!      arm or loop), and the path after the verify block must be fail-closed
//!      (`return Err` / an `Err` tail).
//!   2. No TEE trust path: no item in the wallet or the account layer is
//!      named after a trusted execution environment. Security never rests on
//!      a hardware enclave's word, so there is nothing such an item could do.
//!   3. gov-slash: in the `SlashValidator` branch of `execute_proposal` the digest
//!      comparison must drive the success: either a DIRECT `return true;` in the
//!      `if digest == evidence_hash` block, or as the TAIL expression of the
//!      `.any(|..| { ..; digest == hash })` closure.
//!
//! Hardening note: the later review findings
//! (nested conditional `return true`, nested-item `Ok(())`, nested conditional
//! (`return Err`, closure decoy) were closed at AST level too; each visitor
//! carries a nesting counter and counts only the checks that are DIRECT members of the
//! target block.

use quote::ToTokens;
use std::path::Path;
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, ExprReturn, Stmt};

/// Whitespace-compact token text: drops the spaces in the token stream so
/// comparisons become formatting independent.
fn compact<T: ToTokens>(t: &T) -> String {
    t.to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Extra nesting overrides shared by the three direct-member visitors: code
/// under `while`, `for`, an async block, a nested method or a labelled block
/// may never run, so it is not a direct member.
macro_rules! more_nesting {
    () => {
        fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
            self.nesting += 1;
            visit::visit_expr_while(self, node);
            self.nesting -= 1;
        }

        fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
            self.nesting += 1;
            visit::visit_expr_for_loop(self, node);
            self.nesting -= 1;
        }

        fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
            self.nesting += 1;
            visit::visit_expr_async(self, node);
            self.nesting -= 1;
        }

        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            self.nesting += 1;
            visit::visit_impl_item_fn(self, node);
            self.nesting -= 1;
        }

        fn visit_expr_block(&mut self, node: &'ast syn::ExprBlock) {
            let labelled = node.label.is_some();
            if labelled {
                self.nesting += 1;
            }
            visit::visit_expr_block(self, node);
            if labelled {
                self.nesting -= 1;
            }
        }
    };
}

/// Is it an `Ok(())` call? The last path segment is `Ok` and the single argument is the empty tuple.
fn is_ok_unit_call(node: &ExprCall) -> bool {
    matches!(node.func.as_ref(), Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "Ok"))
        && node.args.len() == 1
        && matches!(&node.args[0], Expr::Tuple(t) if t.elems.is_empty())
}

/// Is it an `Err(...)` call? (For the tail fail-closed form.)
fn is_err_call(node: &ExprCall) -> bool {
    matches!(node.func.as_ref(), Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "Err"))
}

/// Is the expression a call of `Err(..)`? Parentheses are looked through.
fn expr_is_err_call(e: &Expr) -> bool {
    match e {
        Expr::Call(c) => is_err_call(c),
        Expr::Paren(p) => expr_is_err_call(&p.expr),
        _ => false,
    }
}

/// Walk the inside of the `if tx.verify() { .. }` block; success counts only as a direct
/// (nesting == 0) `Ok(())` / `return Ok(())`. An `Ok(())` inside a closure, nested
/// fn item, nested if, match arm or loop is a decoy (
/// CWE-697: nested helper and nested-item decoys).
#[derive(Default)]
struct VerifySuccess {
    found: bool,
    nesting: usize,
}

impl<'ast> Visit<'ast> for VerifySuccess {
    more_nesting!();

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.nesting == 0 && is_ok_unit_call(node) {
            self.found = true;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast ExprReturn) {
        if self.nesting == 0 {
            if let Some(expr) = &node.expr {
                if matches!(expr.as_ref(), Expr::Call(c) if is_ok_unit_call(c)) {
                    self.found = true;
                }
            }
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        self.nesting += 1;
        visit::visit_expr_closure(self, node);
        self.nesting -= 1;
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.nesting += 1;
        visit::visit_item_fn(self, node);
        self.nesting -= 1;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.nesting += 1;
        visit::visit_expr_if(self, node);
        self.nesting -= 1;
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.nesting += 1;
        visit::visit_expr_match(self, node);
        self.nesting -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.nesting += 1;
        visit::visit_expr_loop(self, node);
        self.nesting -= 1;
    }
}

/// Walk the zero-address branch in order: find `if tx.verify()`, check its inside
/// with `VerifySuccess`, and verify that the following expressions are
/// fail-closed.
#[derive(Default)]
struct ZeroBlockCheck {
    guarded_success: bool,
    after_verify_has_success: bool,
}

/// Is the expression after the verify block fail-closed? Only `return Err`,
/// an `Err(...)` tail or a bare `return;` counts; a helper call, a macro
/// or a value expression could leak success outwards (CWE-697:
/// helper and tail success).
fn stmt_fails_closed(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Expr(Expr::Return(ret), _) => match &ret.expr {
            None => true,
            Some(e) => expr_is_err_call(e),
        },
        Stmt::Expr(Expr::Call(call), None) => is_err_call(call),
        _ => false,
    }
}

/// Does the expression contain any `Ok(())`? (Catches unguarded success before
/// the verify.)
fn stmt_contains_unit_ok(stmt: &Stmt) -> bool {
    struct UnitOkFinder {
        found: bool,
    }
    impl<'ast> Visit<'ast> for UnitOkFinder {
        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if is_ok_unit_call(node) {
                self.found = true;
            }
            visit::visit_expr_call(self, node);
        }
    }
    let mut f = UnitOkFinder { found: false };
    f.visit_stmt(stmt);
    f.found
}

impl<'ast> Visit<'ast> for ZeroBlockCheck {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        let mut after_verify = false;
        for stmt in &node.stmts {
            if let Stmt::Expr(Expr::If(ifn), _) = stmt {
                let cond = compact(&ifn.cond);
                if !after_verify && !cond.starts_with('!') && cond.contains("tx.verify") {
                    let mut vs = VerifySuccess::default();
                    vs.visit_block(&ifn.then_branch);
                    self.guarded_success = vs.found;
                    // Success in the else branch is not guarded by the verify.
                    if let Some((_, else_expr)) = &ifn.else_branch {
                        if let Expr::Block(else_block) = else_expr.as_ref() {
                            let mut evs = VerifySuccess::default();
                            evs.visit_block(&else_block.block);
                            if evs.found {
                                self.after_verify_has_success = true;
                            }
                        }
                    }
                    after_verify = true;
                    continue;
                }
            }
            if after_verify && !stmt_fails_closed(stmt) {
                self.after_verify_has_success = true;
            }
            if !after_verify && stmt_contains_unit_ok(stmt) {
                // Success before the verify is unguarded success (for example
                // `if !tx.verify() { return Ok(()); }`).
                self.after_verify_has_success = true;
            }
        }
    }
}

/// Anchors on the `validate_transaction_with_context` function; finds the zero-address
/// branch and verifies it with `ZeroBlockCheck`.
#[derive(Default)]
struct ZeroAddressFinder {
    result: Option<ZeroBlockCheck>,
    in_validate: bool,
}

impl<'ast> Visit<'ast> for ZeroAddressFinder {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if node.sig.ident == "validate_transaction_with_context" {
            let prev = self.in_validate;
            self.in_validate = true;
            visit::visit_item_fn(self, node);
            self.in_validate = prev;
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if node.sig.ident == "validate_transaction_with_context" {
            let prev = self.in_validate;
            self.in_validate = true;
            visit::visit_impl_item_fn(self, node);
            self.in_validate = prev;
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.in_validate && self.result.is_none() {
            let cond = compact(&node.cond);
            if cond.contains("Address::zero") {
                let mut check = ZeroBlockCheck::default();
                check.visit_block(&node.then_branch);
                self.result = Some(check);
                return;
            }
        }
        visit::visit_expr_if(self, node);
    }
}

/// Finds items named after a trusted execution environment: `Tee…` types
/// and traits, and functions or modules with a `tee` word in their name.
#[derive(Default)]
struct TeeItemFinder {
    found: Vec<String>,
}

fn names_a_tee(ident: &str) -> bool {
    let camel = ident
        .strip_prefix("Tee")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_uppercase()));
    camel
        || ident
            .split('_')
            .any(|word| word.eq_ignore_ascii_case("tee"))
}

impl TeeItemFinder {
    fn note(&mut self, ident: &syn::Ident) {
        let name = ident.to_string();
        if names_a_tee(&name) {
            self.found.push(name);
        }
    }
}

impl<'ast> Visit<'ast> for TeeItemFinder {
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        self.note(&node.ident);
        visit::visit_item_struct(self, node);
    }
    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.note(&node.ident);
        visit::visit_item_enum(self, node);
    }
    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.note(&node.ident);
        visit::visit_item_trait(self, node);
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.note(&node.sig.ident);
        visit::visit_item_fn(self, node);
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.note(&node.sig.ident);
        visit::visit_impl_item_fn(self, node);
    }
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.note(&node.ident);
        visit::visit_item_mod(self, node);
    }
    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        self.note(&node.ident);
        visit::visit_item_type(self, node);
    }
}

/// Walk the inside of the `if digest == evidence_hash { .. }` block; `return true;`
/// counts only when direct (nesting == 0) (CWE-697:
/// nested conditional `return true` decoy).
#[derive(Default)]
struct TopLevelTrue {
    found: bool,
    nesting: usize,
}

impl<'ast> Visit<'ast> for TopLevelTrue {
    more_nesting!();

    fn visit_expr_return(&mut self, node: &'ast ExprReturn) {
        if self.nesting == 0 {
            if let Some(expr) = &node.expr {
                if compact(expr) == "true" {
                    self.found = true;
                }
            }
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        self.nesting += 1;
        visit::visit_expr_closure(self, node);
        self.nesting -= 1;
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.nesting += 1;
        visit::visit_item_fn(self, node);
        self.nesting -= 1;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.nesting += 1;
        visit::visit_expr_if(self, node);
        self.nesting -= 1;
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.nesting += 1;
        visit::visit_expr_match(self, node);
        self.nesting -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.nesting += 1;
        visit::visit_expr_loop(self, node);
        self.nesting -= 1;
    }
}

/// Is the tail expression of the `.any(|..| { .. })` closure the digest comparison?
/// A trailing expression with `;` or a value such as `true` does not drive the
/// comparison (CWE-697: overriding the tail form).
fn closure_tail_is_digest_cmp(body: &Expr) -> bool {
    let last: Option<&Expr> = match body {
        Expr::Block(b) => match b.block.stmts.last() {
            Some(Stmt::Expr(e, None)) => Some(e),
            _ => None,
        },
        other => Some(other),
    };
    last.is_some_and(is_digest_eq)
}

/// Is the expression exactly `<x> == <y>` with `evidence_hash` on one side?
///
/// `a == evidence_hash || true` is an `||` expression and does not count,
/// and neither does `!=`.
fn is_digest_eq(e: &Expr) -> bool {
    match e {
        Expr::Paren(p) => is_digest_eq(&p.expr),
        Expr::Binary(b) => {
            matches!(b.op, syn::BinOp::Eq(_))
                && (compact(&b.left).contains("evidence_hash")
                    || compact(&b.right).contains("evidence_hash"))
        }
        _ => false,
    }
}

/// Does the closure body contain any digest comparison? (Enough for
/// `has_digest_condition` even when not in tail position; `digest_guards_return`
/// only accepts the tail form.)
fn closure_has_digest_cmp(body: &Expr) -> bool {
    compact(body).contains("evidence_hash")
}

#[allow(clippy::struct_excessive_bools)]
struct GovSlashVisitor {
    in_execute_proposal: bool,
    in_slash_validator: bool,
    has_digest_condition: bool,
    digest_guards_return: bool,
    /// A digest condition was seen that does not drive the success. It is
    /// sticky: a later good `if` cannot clear it.
    digest_weak: bool,
}

impl GovSlashVisitor {
    fn new() -> Self {
        Self {
            in_execute_proposal: false,
            in_slash_validator: false,
            has_digest_condition: false,
            digest_guards_return: false,
            digest_weak: false,
        }
    }
}

impl<'ast> Visit<'ast> for GovSlashVisitor {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if node.sig.ident == "execute_proposal" {
            let prev = self.in_execute_proposal;
            self.in_execute_proposal = true;
            visit::visit_item_fn(self, node);
            self.in_execute_proposal = prev;
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if node.sig.ident == "execute_proposal" {
            let prev = self.in_execute_proposal;
            self.in_execute_proposal = true;
            visit::visit_impl_item_fn(self, node);
            self.in_execute_proposal = prev;
        }
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if self.in_execute_proposal {
            let scrut = node.expr.to_token_stream().to_string();
            if scrut.contains("p_type") {
                for arm in &node.arms {
                    let pat = arm.pat.to_token_stream().to_string();
                    if pat.contains("SlashValidator") {
                        let prev = self.in_slash_validator;
                        self.in_slash_validator = true;
                        visit::visit_expr(self, &arm.body);
                        self.in_slash_validator = prev;
                        return;
                    }
                }
            }
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if self.in_slash_validator {
            let cond = compact(&node.cond);
            if cond.contains("evidence_hash") {
                self.has_digest_condition = true;
                let mut v = TopLevelTrue::default();
                v.visit_block(&node.then_branch);
                if v.found && is_digest_eq(&node.cond) {
                    self.digest_guards_return = true;
                } else {
                    self.digest_weak = true;
                }
                return;
            }
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if self.in_slash_validator && node.method == "any" {
            for arg in &node.args {
                if let Expr::Closure(c) = arg {
                    if closure_has_digest_cmp(&c.body) {
                        self.has_digest_condition = true;
                        if closure_tail_is_digest_cmp(&c.body) {
                            self.digest_guards_return = true;
                        } else {
                            self.digest_weak = true;
                        }
                    }
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

/// Which guards to look for in this file.
#[derive(Clone, Copy)]
struct Checks {
    zero_address: bool,
    tee: bool,
    gov_slash: bool,
}

fn judge_file(src: &str, checks: Checks) -> Vec<String> {
    let mut problems = Vec::new();
    let ast: syn::File = match syn::parse_file(src) {
        Ok(f) => f,
        Err(e) => {
            problems.push(format!("parse error: {e}"));
            return problems;
        }
    };

    if checks.zero_address {
        let mut finder = ZeroAddressFinder::default();
        finder.visit_file(&ast);
        match &finder.result {
            Some(check) => {
                if !check.guarded_success || check.after_verify_has_success {
                    problems.push(String::from(
                        "AST: no real guarded success in the zero-address branch of validate_transaction_with_context: Ok(()) must be directly inside the tx.verify() block (not in a closure, nested fn, nested if, match arm or loop) and the path after verify must be fail-closed (return Err / Err). The CWE-306 guard could not be verified.",
                    ));
                }
            }
            None => {
                problems.push(String::from(
                    "AST: no Address::zero branch found in validate_transaction_with_context; the CWE-306 guard is missing.",
                ));
            }
        }
    }

    if checks.tee {
        let mut finder = TeeItemFinder::default();
        finder.visit_file(&ast);
        for name in finder.found {
            problems.push(format!(
                "AST: `{name}` is a TEE trust path; security never rests on an enclave's word."
            ));
        }
    }

    if checks.gov_slash {
        let mut gs = GovSlashVisitor::new();
        gs.visit_file(&ast);
        if !gs.has_digest_condition {
            problems.push(String::from(
                "AST: no digest condition in the SlashValidator branch (neither if digest == evidence_hash nor an .any closure tail).",
            ));
        } else if !gs.digest_guards_return || gs.digest_weak {
            problems.push(String::from(
                "AST: the digest condition in the SlashValidator branch does not drive the success: there is no direct return true in the if block, or the .any closure tail is not the digest comparison.",
            ));
        }
    }

    problems
}

/// # Errors
///
/// AST-based findings.
pub fn run(root: &Path) -> Result<String, String> {
    let mut problems = Vec::new();
    let plan: &[(&str, Checks)] = &[
        (
            "src/core/account.rs",
            Checks {
                zero_address: true,
                tee: false,
                gov_slash: true,
            },
        ),
        (
            "crates/wallet-core/src/lib.rs",
            Checks {
                zero_address: false,
                tee: true,
                gov_slash: false,
            },
        ),
        (
            "src/account_abstraction/mod.rs",
            Checks {
                zero_address: false,
                tee: true,
                gov_slash: false,
            },
        ),
        (
            "src/security/alarm_effects.rs",
            Checks {
                zero_address: false,
                tee: true,
                gov_slash: false,
            },
        ),
    ];
    for (rel, checks) in plan {
        let p = root.join(rel);
        let src = match std::fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) => {
                problems.push(format!("cannot read {}: {e}", p.display()));
                continue;
            }
        };
        problems.extend(judge_file(&src, *checks));
    }

    if problems.is_empty() {
        return Ok(String::from(
            "AST security gates OK: zero-address, no TEE trust path and gov-slash evidence are enforced on the real Rust AST.",
        ));
    }
    Err(problems.join("\n"))
}

// Self-test canaries: each is a source tree the gate must refuse or accept.
// Keeping them as consts keeps self_test short.
const GOOD_TREE: &str = r#"
fn validate_transaction_with_context(&self, tx: &Transaction) -> Result<(), String> {
    if tx.from == Address::zero() {
        if tx.verify() {
            return Ok(());
        }
        return Err("x".into());
    }
    Ok(())
}
fn execute_proposal(&mut self, proposal: &Proposal) {
    match &proposal.p_type {
        ProposalType::SlashValidator { address, evidence_hash } => {
            if sha2::Sha256::digest(&bytes).as_slice() == evidence_hash {
                return true;
            }
        }
    }
}
"#;
const GOOD_ANY_TREE: &str = r#"
fn execute_proposal(&mut self, proposal: &Proposal) {
    match &proposal.p_type {
        ProposalType::SlashValidator { address, evidence_hash } => {
            let evidence_matches = records.iter().any(|record| {
                if record.report.role != crate::registry::role::roles::VALIDATOR {
                    return false;
                }
                let bytes = bincode::serialize(&record.report).expect("x");
                sha2::Sha256::digest(&bytes).as_slice() == evidence_hash
            });
        }
    }
}
"#;
const ZA_BAD: &str = "\nfn validate_transaction_with_context(&self, tx: &Transaction) -> Result<(), String> {\n    if tx.from == Address::zero() {\n        return Ok(());\n    }\n    Ok(())\n}\n";
const ZA_NESTED_ITEM: &str = "\nfn validate_transaction_with_context(&self, tx: &Transaction) -> Result<(), String> {\n    if tx.from == Address::zero() {\n        if tx.verify() {\n            fn decoy() -> Result<(), String> { Ok(()) }\n        }\n        return helper_accepting_zero_address(tx);\n    }\n    Ok(())\n}\n";
const ZA_CLOSURE_DECOY: &str = "\nfn validate_transaction_with_context(&self, tx: &Transaction) -> Result<(), String> {\n    if tx.from == Address::zero() {\n        if tx.verify() {\n            let _d = || { return Ok(()); };\n        }\n        return Err(\"x\".into());\n    }\n    Ok(())\n}\n";
const ZA_FAILED_VERIFY: &str = "\nfn validate_transaction_with_context(&self, tx: &Transaction) -> Result<(), String> {\n    if tx.from == Address::zero() {\n        if !tx.verify() {\n            return Ok(());\n        }\n        return Err(\"x\".into());\n    }\n    Ok(())\n}\n";
const TEE_TRAIT: &str = r"
pub trait TeeQuoter {
    fn quote(&self, report_data: [u8; 32]) -> Vec<u8>;
}
";
const TEE_FN: &str = r"
impl Wallet {
    fn sign_with_tee_shortcut(&self) -> [u8; 64] {
        [0u8; 64]
    }
}
";
const TEE_MOD: &str = r"
pub mod tee_attestation {}
";
const NOT_A_TEE: &str = r"
pub struct Teeth;
fn steeped_teapot() {}
fn guarantee() {}
";
const GOV_NESTED_CONDITIONAL: &str = r"
fn execute_proposal(&mut self, proposal: &Proposal) {
    match &proposal.p_type {
        ProposalType::SlashValidator { address, evidence_hash } => {
            if sha2::Sha256::digest(&bytes).as_slice() == evidence_hash {
                if false { return true; }
            }
            true
        }
    }
}
";
const GOV_NON_TAIL: &str = r"
fn execute_proposal(&mut self, proposal: &Proposal) {
    match &proposal.p_type {
        ProposalType::SlashValidator { address, evidence_hash } => {
            let ok = records.iter().any(|record| {
                sha2::Sha256::digest(&bytes).as_slice() == evidence_hash;
                true
            });
        }
    }
}
";

/// # Errors
///
/// Canaries.
fn expect_problem(
    problems: &mut Vec<String>,
    src: &str,
    checks: Checks,
    needle: &str,
    vacuous: &str,
) {
    let finds = judge_file(src, checks);
    if !finds.iter().any(|p| p.contains(needle)) {
        problems.push(format!("VACUOUS: {vacuous} (got {finds:?})"));
    }
}

fn expect_clean(problems: &mut Vec<String>, src: &str, checks: Checks, broken: &str) {
    let finds = judge_file(src, checks);
    if !finds.is_empty() {
        problems.push(format!("BROKEN: {broken}: {finds:?}"));
    }
}

/// # Errors
///
/// Canaries.
pub fn self_test() -> Result<String, String> {
    let mut problems = Vec::new();
    let all = Checks {
        zero_address: true,
        tee: true,
        gov_slash: true,
    };
    let za_only = Checks {
        zero_address: true,
        tee: false,
        gov_slash: false,
    };
    let tee_only = Checks {
        zero_address: false,
        tee: true,
        gov_slash: false,
    };
    let gov_only = Checks {
        zero_address: false,
        tee: false,
        gov_slash: true,
    };

    // Good trees: the correct shape of all three guards.
    expect_clean(&mut problems, GOOD_TREE, all, "good tree rejected");
    expect_clean(
        &mut problems,
        GOOD_ANY_TREE,
        gov_only,
        "good .any tail tree rejected",
    );

    // Zero-address: unguarded, nested-item, closure-decoy, failed-verify.
    expect_problem(
        &mut problems,
        ZA_BAD,
        za_only,
        "zero-address",
        "unguarded zero-address success accepted",
    );
    expect_problem(
        &mut problems,
        ZA_NESTED_ITEM,
        za_only,
        "zero-address",
        "nested-item Ok(()) decoy with a tail helper success accepted",
    );
    expect_problem(
        &mut problems,
        ZA_CLOSURE_DECOY,
        za_only,
        "zero-address",
        "closure-decoy Ok(()) accepted as guarded success",
    );
    expect_problem(
        &mut problems,
        ZA_FAILED_VERIFY,
        za_only,
        "zero-address",
        "failed-verify branch success accepted",
    );

    // TEE: a trait, a method and a module named after an enclave; words
    // that only contain the letters stay clean.
    expect_clean(
        &mut problems,
        NOT_A_TEE,
        tee_only,
        "ordinary words flagged as TEE",
    );
    for (src, what) in [
        (TEE_TRAIT, "a Tee trait"),
        (TEE_FN, "a tee shortcut method"),
        (TEE_MOD, "a tee module"),
    ] {
        expect_problem(
            &mut problems,
            src,
            tee_only,
            "TEE trust path",
            &format!("{what} was accepted"),
        );
    }
    // Gov-slash: nested conditional return true, non-tail closure.
    expect_problem(
        &mut problems,
        GOV_NESTED_CONDITIONAL,
        gov_only,
        "does not drive the success",
        "gov-slash nested conditional return true accepted",
    );
    expect_problem(
        &mut problems,
        GOV_NON_TAIL,
        gov_only,
        "does not drive the success",
        "gov-slash non-tail .any closure accepted",
    );

    if !problems.is_empty() {
        return Err(problems.join("\n  "));
    }
    Ok(String::from(
        "AST security gates self-test OK: good tree passes, decoy variants rejected.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEE_ONLY: Checks = Checks {
        zero_address: false,
        tee: true,
        gov_slash: false,
    };

    #[test]
    fn enclave_names_are_found() {
        for name in [
            "Tee",
            "TeeQuoter",
            "TeeAttestation",
            "tee",
            "kq_wallet_tee_shortcut",
            "tee_attestation",
        ] {
            assert!(names_a_tee(name), "{name} names an enclave");
        }
    }

    #[test]
    fn words_that_only_contain_the_letters_are_clean() {
        for name in [
            "Teeth",
            "guarantee",
            "steeped_teapot",
            "Committee",
            "committee_root",
        ] {
            assert!(!names_a_tee(name), "{name} is not an enclave");
        }
        assert!(judge_file(NOT_A_TEE, TEE_ONLY).is_empty());
    }

    #[test]
    fn a_tee_item_anywhere_in_the_file_is_refused() {
        assert!(!judge_file(TEE_TRAIT, TEE_ONLY).is_empty());
        assert!(!judge_file(TEE_FN, TEE_ONLY).is_empty());
        assert!(!judge_file(TEE_MOD, TEE_ONLY).is_empty());
    }

    const GOV_ONLY: Checks = Checks {
        zero_address: false,
        tee: false,
        gov_slash: true,
    };

    fn gov_src(body: &str) -> String {
        format!(
            "fn execute_proposal() {{ match p.p_type {{ ProposalType::SlashValidator {{ evidence_hash }} => {{ {body} }} }} }}"
        )
    }

    #[test]
    fn gov_digest_forms() {
        let good = "let ok = h.iter().any(|r| { let d = f(r); d == evidence_hash });";
        assert!(judge_file(&gov_src(good), GOV_ONLY).is_empty());
        let or_true = "let ok = h.iter().any(|r| { let d = f(r); d == evidence_hash || true });";
        assert!(!judge_file(&gov_src(or_true), GOV_ONLY).is_empty());
        let inverted = "if d != evidence_hash { return true; }";
        assert!(!judge_file(&gov_src(inverted), GOV_ONLY).is_empty());
        let good_if = "if d == evidence_hash { return true; }";
        assert!(judge_file(&gov_src(good_if), GOV_ONLY).is_empty());
    }

    #[test]
    fn gov_weak_condition_is_sticky() {
        let both = "if d == evidence_hash { return true; } if d != evidence_hash { return true; }";
        assert!(!judge_file(&gov_src(both), GOV_ONLY).is_empty());
    }
}
