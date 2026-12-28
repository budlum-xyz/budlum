//! Pollen sells permission. B.U.D. serves bytes. An object listed for sale
//! must not become free through a second path: declared public, published by
//! an endpoint, or handed to an AI request.
//!
//! Ported from `scripts/check-paid-content-cannot-be-read-for-free.sh`.
//!
//! # What is checked
//!
//! 1. An AI request that names an asset is refused without a live grant for
//!    that asset and that requester (`validate_ai_read_ref`), and the executor
//!    asks before it takes the request.
//! 2. Protected content can never be declared public
//!    (`ProtectedCannotBePublic` in `check_may_be_public`).
//! 3. The binding is one-way: no `bindings.remove/clear/retain` and no
//!    `fn unbind/unprotect/release_content`.
//! 4. `protected_content` is hashed into the registry root.
//! 5. The declaration path actually calls `check_content_may_be_public`.
//! 6. Every RPC endpoint that publishes a shard id asks Pollen first.
//! 7. The AI runtime cannot reach storage bytes except through Pollen.
//! 8. The gateway asks Pollen before it serves a name.

use std::fmt::Write as _;
use std::path::Path;

/// Blank line comments, mirroring `sed 's://.*::'` and `re.sub("//[^\n]*")`.
fn strip_line_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let Some(pos) = line.find("//") else {
            out.push_str(line);
            continue;
        };
        out.push_str(&line[..pos]);
        for c in line[pos..].chars() {
            out.push(if c == '\n' { '\n' } else { ' ' });
        }
    }
    out
}

/// The lines from the first line containing `start` through the line equal to
/// `end`, mirroring awk's `/start/,/^end$/` range.
fn awk_range(src: &str, start: &str, end: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut s = None;
    let mut e = None;
    for (i, line) in lines.iter().enumerate() {
        if s.is_none() && line.contains(start) {
            s = Some(i);
        }
        if s.is_some() && *line == end {
            e = Some(i);
            break;
        }
    }
    let Some(s) = s else {
        return String::new();
    };
    let e = e.unwrap_or(lines.len().saturating_sub(1));
    lines[s..=e].join("\n")
}

/// `grep -cE 'needle'` over an awk range: the number of matching lines.
fn count_in_range(src: &str, start: &str, end: &str, needle: &str) -> usize {
    awk_range(src, start, end)
        .lines()
        .filter(|l| l.contains(needle))
        .count()
}

/// Lines matching `bindings\.(remove|clear|retain)|fn (unbind|unprotect|release_content)`
/// after comments are stripped.
fn unbind_lines(src: &str) -> Vec<(usize, String)> {
    let stripped = strip_line_comments(src);
    let mut out = Vec::new();
    for (i, line) in stripped.lines().enumerate() {
        let l = line;
        let binding_hit = ["remove", "clear", "retain"]
            .iter()
            .any(|op| l.contains(&format!("bindings.{op}")));
        let fn_hit = ["unbind", "unprotect", "release_content"]
            .iter()
            .any(|n| l.contains(&format!("fn {n}")));
        if binding_hit || fn_hit {
            out.push((i + 1, line.to_string()));
        }
    }
    out
}

/// Endpoint names whose body emits a shard id without a Pollen check.
/// Names of `*_to_json` helpers in `src` whose own body emits a shard id.
///
/// An endpoint that calls a serialiser publishes whatever that serialiser
/// publishes, so the indirection has to be followed. Treating *every*
/// `_to_json(&` call as a shard-id emission was the blunt version of this
/// check: it flagged endpoints serialising something else entirely (an
/// account proof, a block header), which teaches a reader that the gate
/// cries wolf. Following the call keeps the check strict where it matters.
fn shard_emitting_helpers(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inbody = false;
    let mut emits = false;
    let mut name = String::new();
    for line in src.lines() {
        if inbody {
            if line.contains("\"shardId\":") {
                emits = true;
            }
            if line == "    }" {
                if emits {
                    out.push(name.clone());
                }
                inbody = false;
            }
        } else if let Some(rest) = line.trim_start().strip_prefix("fn ") {
            let candidate = rest.split('(').next().unwrap_or("").trim();
            if candidate.ends_with("_to_json") {
                name = candidate.to_string();
                inbody = true;
                emits = false;
            }
        }
    }
    out
}

/// The name of the `*_to_json` helper called on `line`, if any.
fn called_serialiser(line: &str) -> Option<String> {
    let head = line.split("_to_json(&").next()?;
    let ident: String = head
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if ident.is_empty() {
        None
    } else {
        Some(format!("{ident}_to_json"))
    }
}

fn unguarded_endpoints(src: &str) -> Vec<String> {
    let shard_helpers = shard_emitting_helpers(src);
    let mut out = Vec::new();
    let mut inbody = false;
    let mut emits = false;
    let mut guards = false;
    let mut name = String::new();
    for line in src.lines() {
        if inbody {
            if line.contains("\"shardId\":") {
                emits = true;
            }
            if line.contains("_to_json(&") {
                // An unresolvable serialiser is assumed to emit: the gate
                // must not go quiet because it could not find the callee.
                match called_serialiser(line) {
                    None => emits = true,
                    Some(called) => {
                        let defined = src.contains(&format!("fn {called}("));
                        if !defined || shard_helpers.contains(&called) {
                            emits = true;
                        }
                    }
                }
            }
            if line.contains("pollen_asset_for_content") {
                guards = true;
            }
            if line == "    }" {
                if emits && !guards {
                    out.push(name.clone());
                }
                inbody = false;
            }
        } else if let Some(rest) = line
            .strip_prefix("    async fn ")
            .or_else(|| line.strip_prefix("    pub async fn "))
        {
            name = rest.split('(').next().unwrap_or("").trim().to_string();
            inbody = true;
            emits = false;
            guards = false;
        }
    }
    out
}

/// The calls that hand out stored object bytes or the records that locate
/// them: the chain's object record and name resolution, the RPC paid path,
/// the network symbol fetch, every `view_*` decoder and every opener of a
/// sealed object.
///
/// The names are whole calls, not the `bud` prefix: `bud_vm` and `bud_isa`
/// are the proof VM, a gas `budget` is arithmetic, and a type imported from
/// `crate::bud` (a manifest, an object key) carries no bytes.
const STORAGE_READS: &[&str] = &[
    "bud_object_record",
    "bns_resolve_content",
    "paid_public_content",
    "fetch_symbol_bundle",
    "view_from_network",
    "view_public",
    "view_sealed",
    "view_derived",
    "bud_volume_work",
    "open_blocks",
    "read_carried",
    "read_from_object",
    "view_stream",
    "open_view_stream",
    "open_view_derived",
    "open_sealed_object",
    "open_sealed_chunk",
    "open_released",
    "decode_bud_paid_content",
];

fn line_reaches_storage(line: &str) -> bool {
    STORAGE_READS.iter().any(|name| {
        line.match_indices(name).any(|(at, _)| {
            let before = line[..at].chars().next_back();
            let after = line[at + name.len()..].chars().next();
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            !before.is_some_and(ident) && !after.is_some_and(ident)
        })
    })
}

fn walk_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(p_kind) = e.file_type() else {
            continue;
        };
        let p = e.path();
        if p_kind.is_dir() {
            walk_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Files under `dir` that reach storage without mentioning Pollen, as
/// `path:line:text` lines.
fn ai_storage_reach(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    let mut files = Vec::new();
    walk_rs(dir, &mut files);
    files.sort();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        if !text.lines().any(line_reaches_storage) {
            continue;
        }
        // A mention in a comment does not make the file go through Pollen.
        let lower = strip_line_comments(&text).to_lowercase();
        let mentions_pollen = lower.contains("pollen") || lower.contains("data_market");
        if mentions_pollen {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            if line_reaches_storage(line) {
                out.push(format!("{}:{}:{line}", f.display(), i + 1));
            }
        }
    }
    out
}

/// Calls of the gateway Pollen guard in a source text, comments stripped.
/// The definition line (`fn refuse_if_pollen_protected`) is not a call.
fn gateway_guard_calls(text: &str) -> usize {
    strip_line_comments(text)
        .lines()
        .filter(|l| l.contains("refuse_if_pollen_protected(") && !l.contains("fn "))
        .count()
}

/// The gateway serves a name through one path, the B.U.D. view fetch. It
/// must call the guard, and the guard must consult Pollen.
const GATEWAY_MIN_GUARD_CALLS: usize = 1;

/// Lines that call `name` in the file with comments stripped; `0` when the
/// file is absent.
fn call_count(door: &Path, name: &str) -> usize {
    let Ok(text) = std::fs::read_to_string(door) else {
        return 0;
    };
    let stripped = strip_line_comments(&text);
    stripped.lines().filter(|l| l.contains(name)).count()
}

/// What `validate_ai_read_ref` has to check of the grant a request names.
const GRANT_CHECKS: &[&str] = &[
    "AccessGrant not found",
    "grant.asset_id != reference.asset_id",
    "!grant.is_active_for(requester, current_block)",
];

/// The first of [`GRANT_CHECKS`] the AI read path leaves out, if any.
fn missing_grant_check(offers_src: &str) -> Option<&'static str> {
    GRANT_CHECKS
        .iter()
        .copied()
        .find(|check| count_in_range(offers_src, "fn validate_ai_read_ref", "    }", check) == 0)
}

/// A binding must never be removable.
fn check_no_unbind(gate_src: &str) -> Result<(), String> {
    let mut unbind = unbind_lines(gate_src);
    // A call that rustfmt wrapped (`self.bindings\n    .remove(`) has no
    // single-line match; the whitespace-free text still shows it.
    let squeezed: String = gate_src.chars().filter(|c| !c.is_whitespace()).collect();
    if unbind.is_empty()
        && ["remove", "clear", "retain"]
            .iter()
            .any(|op| squeezed.contains(&format!("bindings.{op}(")))
    {
        unbind.push((0, String::from("a wrapped `bindings.<op>(` call")));
    }
    if !unbind.is_empty() {
        let mut msg = String::new();
        for (nr, line) in &unbind {
            let _ = writeln!(msg, "{nr}:{line}");
        }
        msg.push_str(
            "FAIL: a binding can be removed: an owner could take payment then free \
             the bytes",
        );
        return Err(msg);
    }
    Ok(())
}

/// Every RPC endpoint that publishes a shard id asks Pollen first.
fn check_rpc_endpoints(root: &Path) -> Result<(), String> {
    // A moved file must not skip the step: the file is required.
    let rpc = root.join("src/rpc/server.rs");
    let rpc_src = std::fs::read_to_string(&rpc)
        .map_err(|e| format!("FAIL: cannot read {}: {e}", rpc.display()))?;
    let unguarded = unguarded_endpoints(&rpc_src);
    if !unguarded.is_empty() {
        let mut msg = String::new();
        for u in &unguarded {
            let _ = writeln!(msg, "{u}");
        }
        msg.push_str(
            "FAIL: RPC endpoint(s) publish shard ids without asking Pollen: the \
             handles for fetching paid bytes are served to anyone",
        );
        return Err(msg);
    }
    Ok(())
}

/// # Errors
///
/// An AI read that needs no live grant, protected content that can be declared
/// public, a removable binding, a registry that hides the map from its root,
/// an uncalled refusal, an unguarded shard-id endpoint, or an AI path reaching
/// storage directly.
pub fn run(root: &Path) -> Result<String, String> {
    let gate = root.join("src/data_market/content_gate.rs");
    let offers = root.join("src/data_market/offers.rs");
    if !gate.is_file() {
        return Err(format!("FAIL: missing {}", gate.display()));
    }
    if !offers.is_file() {
        return Err(format!("FAIL: missing {}", offers.display()));
    }
    // Comments are stripped: a refusal named only in prose is no refusal.
    let gate_src = strip_line_comments(
        &std::fs::read_to_string(&gate)
            .map_err(|e| format!("FAIL: cannot read {}: {e}", gate.display()))?,
    );
    let offers_src = strip_line_comments(
        &std::fs::read_to_string(&offers)
            .map_err(|e| format!("FAIL: cannot read {}: {e}", offers.display()))?,
    );

    // 1. An AI request reads an asset with a live grant for that asset and
    //    that requester, and the executor asks.
    if let Some(missing) = missing_grant_check(&offers_src) {
        return Err(format!(
            "FAIL: validate_ai_read_ref does not check `{missing}`: an AI request \
             reads paid content without a live grant for it"
        ));
    }

    // 2. The public-class check refuses protected content.
    if count_in_range(
        &gate_src,
        "fn check_may_be_public",
        "    }",
        "ProtectedCannotBePublic",
    ) == 0
    {
        return Err(String::from(
            "FAIL: check_may_be_public does not refuse protected content: paid data \
             would be deduplicated",
        ));
    }

    // 3. No unbind.
    check_no_unbind(&gate_src)?;

    // 4. The registry hashes the binding map into its root.
    if count_in_range(&offers_src, "pub fn root(", "    }", "protected_content") == 0 {
        return Err(String::from(
            "FAIL: protected_content is not hashed into the registry root",
        ));
    }

    // 5. The declaration path actually calls the refusal. Registration is the
    //    in-block B.U.D. `RegisterObject` door in the executor.
    let door = root.join("src/execution/executor.rs");
    if call_count(&door, "validate_ai_read_ref(") == 0 {
        return Err(String::from(
            "FAIL: nothing in the executor calls validate_ai_read_ref: an AI request \
             names paid content and nobody asks for its grant",
        ));
    }
    if call_count(&door, "check_content_may_be_public") == 0 {
        return Err(String::from(
            "FAIL: nothing calls check_content_may_be_public on the declaration \
             path: paid content can register as plaintext and be deduplicated, \
             which is the leak the refusal exists to prevent",
        ));
    }

    // 6. Every RPC endpoint that publishes a shard id asks Pollen first.
    check_rpc_endpoints(root)?;

    // 7. The AI runtime cannot reach storage bytes except through Pollen.
    let reach = ai_storage_reach(&root.join("src/ai"));
    if !reach.is_empty() {
        let mut msg = String::new();
        for r in &reach {
            let _ = writeln!(msg, "{r}");
        }
        msg.push_str(
            "FAIL: the AI runtime reaches storage without going through Pollen: a \
             request with no Pollen prefix would read protected bytes",
        );
        return Err(msg);
    }

    // 8. The gateway serves names only after the Pollen guard.
    let gateway = root.join("src/rpc/server.rs");
    let gateway_src = std::fs::read_to_string(&gateway).map_err(|e| {
        format!(
            "FAIL: cannot read {}: {e}; the gateway read path is outside the gate",
            gateway.display()
        )
    })?;
    if gateway_guard_calls(&gateway_src) < GATEWAY_MIN_GUARD_CALLS
        || !strip_line_comments(&gateway_src).contains("pollen_asset_for_content")
    {
        return Err(String::from(
            "FAIL: the gateway serves or renders storage bytes without asking Pollen \
             on every path: paid content is readable for free through a name",
        ));
    }

    Ok(String::from(
        "OK: paid content needs a live grant, stays out of the public class, and is \
         bound permanently",
    ))
}

// ---------------------------------------------------------------------------
// Self-test: the canaries.
// ---------------------------------------------------------------------------

const C1: &str = "    pub fn validate_ai_read_ref(&self, r: &[u8], requester: &Address, current_block: u64) -> Result<Option<GrantId>, String> {\n        Ok(None)\n    }\n";
const C2: &str = "    pub fn validate_ai_read_ref(&self, r: &[u8], requester: &Address, current_block: u64) -> Result<Option<GrantId>, String> {\n        let grant = self.access_grants.get(&reference.grant_id).ok_or(\"AccessGrant not found\")?;\n        if grant.asset_id != reference.asset_id { return Err(e); }\n        if !grant.is_active_for(requester, current_block) { return Err(e); }\n        Ok(Some(reference.grant_id))\n    }\n";
const C3: &str = "    pub fn check_may_be_public(&self, id: &ContentId) -> Result<(), E> {\n        Ok(())\n    }\n";
const C4: &str =
    "    pub fn unbind(&mut self, id: &ContentId) {\n        self.bindings.remove(id);\n    }\n";
const C5: &str = "    pub fn prune(&mut self, keep: usize) {\n        self.bindings.retain(|_, _| keep > 0);\n    }\n";
const C6: &str = "    // There is no unbind: bindings.remove would let an owner take payment\n    // and then release the bytes into the free path.\n    pub fn asset_for(&self, id: &ContentId) -> Option<AssetId> { self.bindings.get(id).copied() }\n";
const C7: &str = "    pub fn root(&self) -> [u8; 32] {\n        hasher.update(b\"offers\");\n        hasher.finalize().into()\n    }\n";
const C8: &str = "    fn helper(x: u64) -> u64 { x + 1 }\n";
const C9: &str = "    async fn leaky(&self, id: String) -> Result<Value, E> {\n        Ok(json!({ \"shardId\": hex::encode(s.shard_id.0) }))\n    }\n";
const C10: &str = "    async fn guarded(&self, id: String) -> Result<Value, E> {\n        let protecting_asset = self.chain.pollen_asset_for_content(id).await;\n        let shards = if protecting_asset.is_some() { vec![] } else {\n            vec![json!({ \"shardId\": hex::encode(s.shard_id.0) })]\n        };\n        Ok(json!({ \"shards\": shards }))\n    }\n";
const C11: &str = "    async fn unrelated(&self) -> Result<Value, E> {\n        Ok(json!({ \"height\": 1 }))\n    }\n";
/// An endpoint calling a serialiser that itself emits a shard id: the
/// indirection must not hide the leak.
const C13: &str = "    fn deal_to_json(d: &Deal) -> Value {\n        json!({ \"shardId\": hex::encode(d.shard_id.0) })\n    }\n\n    async fn indirect_leak(&self, id: String) -> Result<Value, E> {\n        Ok(Self::deal_to_json(&d))\n    }\n";
/// An endpoint calling a serialiser that emits no shard id: nothing to guard.
const C14: &str = "    fn header_to_json(h: &Header) -> Value {\n        json!({ \"height\": h.height })\n    }\n\n    async fn innocent(&self, id: String) -> Result<Value, E> {\n        Ok(Self::header_to_json(&h))\n    }\n";
/// A serialiser the gate cannot find: it assumes the worst, it does not go quiet.
const C15: &str = "    async fn unknown_helper(&self, id: String) -> Result<Value, E> {\n        Ok(Self::mystery_to_json(&x))\n    }\n";
const AI_REACH: &str = "    let record = chain.bud_object_record(key).await;\n";
const AI_MEDIATED: &str = "    let ok = pollen.validate_ai_read_ref(&input_ref, &who, block)?;\n    let record = chain.bud_object_record(key).await;\n";
const AI_CLEAN: &str = "    let out = model.infer(&request.input_ref);\n";
const AI_VM_AND_TYPES: &str = "use bud_isa::{Instruction, Opcode};\nuse crate::bud::seal::SealedObjectManifest;\n    let mut vm = bud_vm::Vm::with_gas_limit(64, 10_000);\n    validate_gas_budget(&spec, 1024)?;\n";
const AI_VIEW: &str =
    "    let bytes = crate::bud::pipeline::view_sealed(&record, symbols, &key)?;\n";
const UNCALLED: &str = "fn register_object(state: &mut AccountState, record: &ObjectRecord) -> Result<(), E> {\n    check_placement(record)?;\n    state.bud.register(record)\n}\n";
const GW_UNGUARDED: &str = "    async fn refuse_if_pollen_protected(&self) {}\n    // self.refuse_if_pollen_protected(&r).await?;\n    let data = self.chain.bns_resolve_content(name).await;\n";
const GW_GUARDED: &str = "    async fn refuse_if_pollen_protected(&self) {}\n    self.refuse_if_pollen_protected(&r).await?;\n";
const CALLED: &str = "if record.content_id.kind == ContentIdKind::Public {\n    state\n        .marketplace\n        .check_content_may_be_public(&record.content_id)\n        .map_err(|e| BudlumError::validation(\"bud_refused\", e))?;\n}\n";

/// Write `content` to a temp file under `sub` and return the directory.
fn temp_file(sub: &str, name: &str, content: &str) -> Result<std::path::PathBuf, String> {
    let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-paid")?;
    let path = dir.join(sub);
    let _ = std::fs::create_dir_all(&path);
    std::fs::write(path.join(name), content).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn expect_bool(cond: bool, label: &str, canaries: &mut usize) -> Result<(), String> {
    if cond {
        *canaries += 1;
        Ok(())
    } else {
        Err(format!("canary failed: {label}"))
    }
}

fn canaries_strings(canaries: &mut usize) -> Result<(), String> {
    // 1. An AI read that asks for no grant is caught, and so is one that takes
    //    a grant for another asset or of another requester.
    expect_bool(
        missing_grant_check(C1).is_some(),
        "an AI read without a grant was not detected",
        canaries,
    )?;
    for check in GRANT_CHECKS {
        expect_bool(
            missing_grant_check(&C2.replace(check, "true")) == Some(*check),
            "an AI read that skips one of the grant checks was not detected",
            canaries,
        )?;
    }

    // 2. An honest one passes, so the check is not rejecting everything.
    expect_bool(
        missing_grant_check(C2).is_none(),
        "an honest AI read must pass",
        canaries,
    )?;

    // 3. A public check that never refuses is caught.
    expect_bool(
        count_in_range(
            C3,
            "fn check_may_be_public",
            "    }",
            "ProtectedCannotBePublic",
        ) == 0,
        "a check_may_be_public that never refuses was not detected",
        canaries,
    )?;

    // 4. An unbind method is caught.
    expect_bool(
        !unbind_lines(C4).is_empty(),
        "an unbind method was not detected",
        canaries,
    )?;

    // 5. A retain that quietly drops bindings is caught too.
    expect_bool(
        !unbind_lines(C5).is_empty(),
        "a retain that drops bindings was not detected",
        canaries,
    )?;

    // 6. Prose about unbinding must NOT be flagged.
    expect_bool(
        unbind_lines(C6).is_empty(),
        "prose explaining the absence of unbind was flagged",
        canaries,
    )?;

    // 7. A root that omits the binding map is caught.
    expect_bool(
        count_in_range(C7, "pub fn root(", "    }", "protected_content") == 0,
        "a root omitting protected_content was not detected",
        canaries,
    )?;

    // 8. A clean file trips nothing.
    expect_bool(
        unbind_lines(C8).is_empty(),
        "a clean file was flagged",
        canaries,
    )?;

    // 9. An endpoint printing shard ids with no Pollen check is caught.
    expect_bool(
        !unguarded_endpoints(C9).is_empty(),
        "an endpoint publishing shard ids with no Pollen check was not detected",
        canaries,
    )?;

    // 10. One that does ask must pass.
    expect_bool(
        unguarded_endpoints(C10).is_empty(),
        "a guarded endpoint must pass",
        canaries,
    )?;

    // 11. An endpoint touching no shard id is not asked to guard.
    expect_bool(
        unguarded_endpoints(C11).is_empty(),
        "an endpoint with no shard id was flagged",
        canaries,
    )?;

    // 13. A shard id reached through a serialiser is still a shard id.
    expect_bool(
        !unguarded_endpoints(C13).is_empty(),
        "a shard id published through a *_to_json helper was not detected",
        canaries,
    )?;

    // 14. A serialiser emitting no shard id does not make an endpoint guilty.
    expect_bool(
        unguarded_endpoints(C14).is_empty(),
        "an endpoint serialising something other than a shard id was flagged",
        canaries,
    )?;

    // 15. An unresolvable serialiser is assumed to emit: the gate stays loud.
    expect_bool(
        !unguarded_endpoints(C15).is_empty(),
        "an unresolvable serialiser silenced the gate",
        canaries,
    )?;
    Ok(())
}

fn canaries_files(canaries: &mut usize) -> Result<(), String> {
    // 12. An AI module reaching storage directly is caught.
    let dir = temp_file("ai12", "m.rs", AI_REACH)?;
    let reach = ai_storage_reach(&dir.join("ai12"));
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        !reach.is_empty(),
        "an AI module reaching storage was not detected",
        canaries,
    )?;

    // 13. Reaching it through Pollen is allowed.
    let dir = temp_file("ai13", "m.rs", AI_MEDIATED)?;
    let reach = ai_storage_reach(&dir.join("ai13"));
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        reach.is_empty(),
        "a Pollen-mediated storage read must be allowed",
        canaries,
    )?;

    // 14. An AI module touching no storage at all is clean.
    let dir = temp_file("ai14", "m.rs", AI_CLEAN)?;
    let reach = ai_storage_reach(&dir.join("ai14"));
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        reach.is_empty(),
        "an AI module with no storage reach was flagged",
        canaries,
    )?;

    // 14b. The proof VM, a gas budget and a type imported from B.U.D. read no
    // stored bytes.
    let dir = temp_file("ai14b", "m.rs", AI_VM_AND_TYPES)?;
    let reach = ai_storage_reach(&dir.join("ai14b"));
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        reach.is_empty(),
        "the proof VM, a gas budget or a B.U.D. type was taken for a storage read",
        canaries,
    )?;

    // 14c. A sealed view decoded in the AI runtime without the Data Market is caught.
    let dir = temp_file("ai14c", "m.rs", AI_VIEW)?;
    let reach = ai_storage_reach(&dir.join("ai14c"));
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        !reach.is_empty(),
        "a sealed view decoded without the Data Market was not detected",
        canaries,
    )?;

    // 15. The refusal exists but nothing on the declaration path calls it.
    let dir = temp_file("", "uncalled.rs", UNCALLED)?;
    let count = call_count(&dir.join("uncalled.rs"), "check_content_may_be_public");
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        count == 0,
        "a declaration path that never calls the refusal was not detected",
        canaries,
    )?;

    // 16. The healthy shape must pass.
    let dir = temp_file("", "called.rs", CALLED)?;
    let count = call_count(&dir.join("called.rs"), "check_content_may_be_public");
    let _ = std::fs::remove_dir_all(&dir);
    expect_bool(
        count != 0,
        "a declaration path that does call the refusal was rejected",
        canaries,
    )?;

    // 17. A gateway whose guard is only defined or commented out is caught.
    expect_bool(
        gateway_guard_calls(GW_UNGUARDED) < GATEWAY_MIN_GUARD_CALLS,
        "a gateway with no live guard call was not detected",
        canaries,
    )?;

    // 18. A gateway that guards its serving path passes.
    expect_bool(
        gateway_guard_calls(GW_GUARDED) >= GATEWAY_MIN_GUARD_CALLS,
        "a gateway guarding its serving path was rejected",
        canaries,
    )?;
    Ok(())
}

/// # Errors
///
/// The canaries that did not behave.
pub fn self_test() -> Result<String, String> {
    let mut canaries = 0usize;
    canaries_strings(&mut canaries)?;
    canaries_files(&mut canaries)?;
    Ok(format!(
        "paid content gate self-test OK: {canaries} canaries"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pub_async_endpoints_are_scanned() {
        let src = "impl X {\n    pub async fn leak(&self) -> V {\n        json!({\"shardId\": 1})\n    }\n}\n";
        assert_eq!(unguarded_endpoints(src), vec![String::from("leak")]);
    }

    #[test]
    fn a_comment_does_not_satisfy_a_range_count() {
        let src = strip_line_comments("fn root() {\n    // protected_content\n    ok\n    }\n");
        assert_eq!(
            count_in_range(&src, "fn root(", "    }", "protected_content"),
            0
        );
    }
}
