//! The `OpenRPC` document of the node's JSON-RPC surface.
//!
//! The document is read from the trait declaration in `api.rs` when the node
//! is built (`include_str!`), so it cannot drift from what the node serves:
//! every `#[method]` and `#[subscription]` becomes a method with its
//! parameters, their JSON types, its result type and its doc comment, and
//! each method carries its listener and effect class from
//! `method_class::METHOD_CLASSES` as `x-listener` and `x-effect`. A
//! subscription also lists its notification method and its unsubscribe door.
//!
//! The node answers `rpc.discover` (the `OpenRPC` service discovery method)
//! with this document, `budlum-core --print-openrpc` prints it, and
//! `docs/openrpc.json` is the committed copy SDK generators read. A test holds
//! the copy to the generated document.

use serde_json::{json, Map, Value};

/// The trait declaration the document is read from.
const API_SOURCE: &str = include_str!("api.rs");

/// The `OpenRPC` specification version the document follows.
/// exposed for: clients and tests that check which version a node answers.
pub const OPENRPC_VERSION: &str = "1.3.2";

/// Where the committed copy of the document lives, from the repository root.
/// exposed for: the test that holds the copy to the generated document and
/// for tooling that regenerates it.
pub const COMMITTED_PATH: &str = "docs/openrpc.json";

/// One method as the trait declares it.
struct Declared {
    name: String,
    docs: Vec<String>,
    params: Vec<(String, String)>,
    result: String,
    /// The notification method and the unsubscribe door of a subscription.
    subscription: Option<(String, String)>,
}

/// The text between `marker` and the next `"` in `line`.
fn quoted_after(line: &str, marker: &str) -> String {
    line.split_once(marker)
        .and_then(|(_, rest)| rest.split('"').next())
        .unwrap_or_default()
        .to_string()
}

/// Split `text` at `sep` where no bracket is open.
fn split_top(text: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0u32;
    let mut current = String::new();
    for c in text.chars() {
        match c {
            '(' | '<' | '[' => depth = depth.saturating_add(1),
            ')' | '>' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if c == sep && depth == 0 {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    parts.push(current);
    parts
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// The parameters and result type of one `async fn` declaration.
fn signature(sig: &str) -> (Vec<(String, String)>, String) {
    let Some((_, after_open)) = sig.split_once('(') else {
        return (Vec::new(), String::new());
    };
    let mut depth = 0u32;
    let mut close = after_open.len();
    for (at, c) in after_open.char_indices() {
        match c {
            '(' | '<' | '[' => depth = depth.saturating_add(1),
            ')' if depth == 0 => {
                close = at;
                break;
            }
            ')' | '>' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let inside = after_open.get(..close).unwrap_or_default();
    let tail = after_open.get(close..).unwrap_or_default();
    let params = split_top(inside, ',')
        .into_iter()
        .filter(|p| !p.starts_with('&') && p != "self" && p != "mut self")
        .filter_map(|p| {
            let (name, ty) = p.split_once(':')?;
            let name = name.trim().trim_start_matches("mut ").trim();
            Some((
                name.trim_start_matches('_').to_string(),
                ty.trim().to_string(),
            ))
        })
        .collect();
    let result = tail
        .split_once("->")
        .map(|(_, r)| r.trim().trim_end_matches(';').trim().to_string())
        .unwrap_or_default();
    let result = match result.strip_prefix("Result<") {
        Some(inner) => split_top(inner.strip_suffix('>').unwrap_or(inner), ',')
            .into_iter()
            .next()
            .unwrap_or_default(),
        None => result,
    };
    (params, result)
}

/// Every method of `source`, in declaration order.
fn declarations(source: &str) -> Vec<Declared> {
    let mut out = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let t = line.trim();
        if let Some(doc) = t.strip_prefix("///") {
            docs.push(doc.strip_prefix(' ').unwrap_or(doc).to_string());
            continue;
        }
        let (name, subscription) = if t.starts_with("#[method(name = \"") {
            (quoted_after(t, "name = \""), None)
        } else if t.starts_with("#[subscription(name = \"") {
            (
                quoted_after(t, "name = \""),
                Some((
                    quoted_after(t, "=> \""),
                    quoted_after(t, "unsubscribe = \""),
                )),
            )
        } else {
            if !t.starts_with("#[") {
                docs.clear();
            }
            continue;
        };
        let mut sig = String::new();
        for next in lines.by_ref() {
            let n = next.trim();
            if n.starts_with("#[") || n.starts_with("//") {
                continue;
            }
            sig.push_str(n);
            sig.push(' ');
            if n.ends_with(';') {
                break;
            }
        }
        let (params, result) = signature(&sig);
        out.push(Declared {
            name,
            docs: std::mem::take(&mut docs),
            params,
            result,
            subscription,
        });
    }
    out
}

/// The last path segment of a type and the text inside its outer `<>`.
fn head_and_args(ty: &str) -> (&str, Option<&str>) {
    let (head, args) = match ty.split_once('<') {
        Some((head, rest)) => (head, rest.strip_suffix('>')),
        None => (ty, None),
    };
    (head.rsplit("::").next().unwrap_or(head).trim(), args)
}

/// The JSON schema of a Rust type, and whether a parameter of it is
/// required.
fn schema(ty: &str) -> (Value, bool) {
    let ty = ty.trim().trim_start_matches('&').trim();
    if ty.starts_with('(') {
        return (json!({ "type": "array" }), true);
    }
    if ty.starts_with('[') {
        return (
            json!({ "type": "array", "items": { "type": "integer" } }),
            true,
        );
    }
    let (head, args) = head_and_args(ty);
    let value = match (head, args) {
        ("Option", Some(inner)) => return (schema(inner).0, false),
        ("Vec", Some(inner)) => json!({ "type": "array", "items": schema(inner).0 }),
        ("HashMap" | "BTreeMap", _) => json!({ "type": "object" }),
        ("String" | "str", _) => json!({ "type": "string" }),
        ("u8" | "u16" | "u32" | "u64" | "u128" | "usize", _) => {
            json!({ "type": "integer", "minimum": 0 })
        }
        ("i8" | "i16" | "i32" | "i64" | "i128" | "isize", _) => json!({ "type": "integer" }),
        ("bool", _) => json!({ "type": "boolean" }),
        ("Value", _) => json!({}),
        ("SubscriptionResult", _) => json!({ "type": "string" }),
        (other, _) => json!({ "type": "object", "title": other }),
    };
    (value, true)
}

/// The listener and effect class of `name`, as `x-` fields.
fn class_fields(name: &str, fields: &mut Map<String, Value>) {
    use crate::rpc::method_class::{Effect, Listener, METHOD_CLASSES};
    let Some(row) = METHOD_CLASSES.iter().find(|row| row.name == name) else {
        return;
    };
    let listener = match row.listener {
        Listener::Public => "public",
        Listener::Operator => "operator",
    };
    let effect = match row.effect {
        Effect::Read => "read",
        Effect::TxSubmit => "tx-submit",
        Effect::LocalAdmin => "local-admin",
        Effect::Refused => "refused",
    };
    fields.insert("x-listener".into(), json!(listener));
    fields.insert("x-effect".into(), json!(effect));
}

/// The first sentence of a doc comment's first paragraph, its wrapped lines
/// joined.
fn summary_of(docs: &[String]) -> Option<String> {
    let paragraph = docs
        .iter()
        .map(|line| line.trim())
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let sentence = match paragraph.find(". ") {
        Some(at) => paragraph.get(..=at).unwrap_or(&paragraph).to_string(),
        None => paragraph,
    };
    (!sentence.is_empty()).then_some(sentence)
}

/// The `OpenRPC` method objects one declaration yields: the method, and for a
/// subscription its unsubscribe door too.
fn method_objects(declared: Declared) -> Vec<Value> {
    let params: Vec<Value> = declared
        .params
        .iter()
        .map(|(name, ty)| {
            let (schema, required) = schema(ty);
            json!({ "name": name, "required": required, "schema": schema })
        })
        .collect();
    let summary = summary_of(&declared.docs).unwrap_or_else(|| declared.name.clone());
    let mut description = declared.docs.join("\n").trim().to_string();
    let mut out = Vec::new();
    let mut method = Map::new();
    method.insert("name".into(), json!(declared.name));
    method.insert("summary".into(), json!(summary));
    method.insert("paramStructure".into(), json!("by-position"));
    method.insert("params".into(), Value::Array(params));
    match &declared.subscription {
        Some((notification, unsubscribe)) => {
            if !description.is_empty() {
                description.push_str("\n\n");
            }
            description.push_str(&format!(
                "A subscription: the result is its id, notifications arrive as `{notification}`, and `{unsubscribe}` ends it."
            ));
            method.insert(
                "result".into(),
                json!({ "name": "subscription", "schema": { "type": "string" } }),
            );
            method.insert("x-notification".into(), json!(notification));
        }
        None => {
            method.insert(
                "result".into(),
                json!({ "name": "result", "schema": schema(&declared.result).0 }),
            );
        }
    }
    if !description.is_empty() {
        method.insert("description".into(), json!(description));
    }
    class_fields(&declared.name, &mut method);
    out.push(Value::Object(method));
    if let Some((_, unsubscribe)) = declared.subscription {
        let mut door = Map::new();
        door.insert("name".into(), json!(unsubscribe));
        door.insert(
            "summary".into(),
            json!(format!("End a `{}` subscription.", declared.name)),
        );
        door.insert("paramStructure".into(), json!("by-position"));
        door.insert(
            "params".into(),
            json!([{ "name": "subscription", "required": true, "schema": { "type": "string" } }]),
        );
        door.insert(
            "result".into(),
            json!({ "name": "result", "schema": { "type": "boolean" } }),
        );
        class_fields(&unsubscribe, &mut door);
        out.push(Value::Object(door));
    }
    out
}

/// The `OpenRPC` document of every method the node declares.
#[must_use]
pub fn document() -> Value {
    let methods: Vec<Value> = declarations(API_SOURCE)
        .into_iter()
        .flat_map(method_objects)
        .collect();
    json!({
        "openrpc": OPENRPC_VERSION,
        "info": {
            "title": "Budlum node JSON-RPC",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Every method a Budlum node declares, read from its trait declaration. `x-listener` says which listener serves a method (an `operator` method is refused on the public listener) and `x-effect` what a successful call does: `read`, `tx-submit` (a signed transaction handed to the mempool), `local-admin` (node-local work) or `refused` (the method names the door to use instead).",
        },
        "methods": methods,
    })
}

/// The document as the committed file holds it: pretty JSON, one trailing
/// newline.
///
/// # Errors
///
/// When the document does not encode. A lone newline in its place would read
/// as a document that describes no method.
pub fn document_text() -> Result<String, serde_json::Error> {
    let mut text = serde_json::to_string_pretty(&document())?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_lists_every_classified_method_once() {
        let doc = document();
        let names: Vec<&str> = doc["methods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap())
            .collect();
        let unique: std::collections::BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len(), "a method is listed twice");
        let classified: std::collections::BTreeSet<&str> = crate::rpc::method_class::METHOD_CLASSES
            .iter()
            .map(|row| row.name)
            .collect();
        assert_eq!(unique, classified);
        for method in doc["methods"].as_array().unwrap() {
            assert!(method["x-listener"].is_string(), "{method}");
            assert!(method["x-effect"].is_string(), "{method}");
        }
    }

    #[test]
    fn parameters_and_results_carry_their_json_types() {
        let doc = document();
        let find = |name: &str| {
            doc["methods"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["name"] == name)
                .cloned()
                .unwrap()
        };
        let by_number = find("bud_getBlockByNumber");
        assert_eq!(by_number["params"][0]["name"], "number");
        assert_eq!(by_number["params"][0]["schema"]["type"], "integer");
        assert_eq!(by_number["params"][0]["required"], true);
        let balance = find("bud_getBalance");
        assert_eq!(balance["result"]["schema"]["type"], "string");
        assert_eq!(balance["x-listener"], "public");
        assert_eq!(balance["x-effect"], "read");
        let subscribe = find("bud_subscribe");
        assert_eq!(subscribe["x-notification"], "bud_subscription");
        assert_eq!(subscribe["params"][1]["required"], false);
        assert_eq!(
            find("bud_unsubscribe")["result"]["schema"]["type"],
            "boolean"
        );
        assert!(find("bud_getAccountProof")["description"]
            .as_str()
            .unwrap()
            .contains("light client"));
    }

    #[test]
    fn rust_types_map_to_json_schemas() {
        assert_eq!(schema("Option<String>"), (json!({"type": "string"}), false));
        assert_eq!(
            schema("Vec<u64>"),
            (
                json!({"type": "array", "items": {"type": "integer", "minimum": 0}}),
                true
            )
        );
        assert_eq!(schema("serde_json::Value"), (json!({}), true));
        assert_eq!(
            schema("crate::core::transaction::Transaction").0["title"],
            "Transaction"
        );
        let (params, result) =
            signature("async fn f(&self, a: u64, b: Option<Vec<String>>) -> Result<bool, E>;");
        assert_eq!(
            params,
            vec![
                ("a".to_string(), "u64".to_string()),
                ("b".to_string(), "Option<Vec<String>>".to_string())
            ]
        );
        assert_eq!(result, "bool");
    }

    /// `docs/openrpc.json` is the generated document. After changing the
    /// trait, regenerate it with `budlum-core --print-openrpc > docs/openrpc.json`.
    #[test]
    fn the_committed_document_is_the_generated_one() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(COMMITTED_PATH);
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} must exist: {e}", path.display()));
        assert!(
            committed == document_text().expect("the document encodes"),
            "{COMMITTED_PATH} is stale: run `budlum-core --print-openrpc > {COMMITTED_PATH}`"
        );
    }
}
