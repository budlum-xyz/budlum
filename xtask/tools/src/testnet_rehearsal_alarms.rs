//! The Prometheus that watches a rehearsal.
//!
//! A run with drills (`--network`, `--doors`, `--soak`) is scraped by a real
//! Prometheus with the settings and the rules an operator starts from:
//! `ops/monitoring/testnet-local-prometheus.yml`, with the addresses of this
//! stack in it, and `ops/monitoring/alerts.yml` as it is. A drill then asks
//! what an operator would have seen: the alarm it causes has to ring, and on
//! a network that is well nothing rings.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::{log_tail, wait_for, LocalStack, FAUCET_PORT, LOCAL_VAL_METRICS_BASE, PAUSE, RPC_NODE};
use crate::json::{self, Value};
use crate::rpc;

const PORT: u16 = 28990;
const SETTINGS: &str = "ops/monitoring/testnet-local-prometheus.yml";
const RULES: &str = "ops/monitoring/alerts.yml";
/// Where the settings of the containers look for the rules.
const RULES_IN_CONTAINER: &str = "/etc/prometheus/alerts.yml";

/// No `node_exporter` runs beside a rehearsal, so this alarm rings in every
/// one of them. It is no finding, and it shows that the rules are evaluated.
const NO_MACHINE_METRICS: &str = "BudlumNodeExporterUnavailable";
/// A port nobody listens on: the machine metrics the rehearsal has not.
const NOBODY: u16 = 28991;

/// The settings `text` with the addresses of the native stack.
fn native_settings(text: &str, rules: &Path) -> Result<String, String> {
    let mut places: Vec<(String, u16)> = Vec::new();
    // Two seats share a container: 1 to 4 on the first port, 5 to 8 on the
    // second one.
    for seat in 1..=8u16 {
        let container = (seat - 1) % 4 + 1;
        let port = 9090 + (seat - 1) / 4;
        places.push((
            format!("validator{container}:{port}"),
            LOCAL_VAL_METRICS_BASE + seat,
        ));
    }
    places.push(("rpc:9090".into(), RPC_NODE.metrics));
    places.push(("faucet:18600".into(), FAUCET_PORT));
    places.push(("host.docker.internal:9100".into(), NOBODY));
    let mut out = text.to_string();
    let mut put = |from: &str, to: &str| {
        if out.matches(from).count() != 1 {
            return Err(format!("{SETTINGS} does not name {from} once"));
        }
        out = out.replace(from, to);
        Ok(())
    };
    for (container, port) in places {
        put(
            &format!("\"{container}\""),
            &format!("\"127.0.0.1:{port}\""),
        )?;
    }
    put(RULES_IN_CONTAINER, &rules.display().to_string())?;
    Ok(out)
}

/// Start `program` over the nodes of `stack`.
pub(super) fn spawn(root: &Path, stack: &LocalStack, program: &Path) -> Result<Child, String> {
    let settings = fs::read_to_string(root.join(SETTINGS))
        .map_err(|e| format!("cannot read {SETTINGS}: {e}"))?;
    let rules = root
        .join(RULES)
        .canonicalize()
        .map_err(|e| format!("cannot find {RULES}: {e}"))?;
    let home = stack.work_dir.join("prometheus");
    fs::create_dir_all(&home).map_err(|e| format!("cannot create {}: {e}", home.display()))?;
    let file = home.join("prometheus.yml");
    fs::write(&file, native_settings(&settings, &rules)?)
        .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    let log_path = stack.work_dir.join("logs/prometheus.log");
    let log = fs::File::create(&log_path)
        .map_err(|e| format!("cannot create {}: {e}", log_path.display()))?;
    let child = Command::new(program)
        .arg(format!("--config.file={}", file.display()))
        .arg(format!(
            "--storage.tsdb.path={}",
            home.join("data").display()
        ))
        .arg(format!("--web.listen-address=127.0.0.1:{PORT}"))
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    wait_for(30, || {
        rpc::request("GET", PORT, "/-/ready", None, Duration::from_secs(5))
            .ok()
            .filter(rpc::Reply::is_success)
    })
    .ok_or_else(|| {
        format!(
            "Prometheus was not ready within 60 s; its log ends:\n{}",
            log_tail(&log_path, 10)
        )
    })?;
    Ok(child)
}

/// The names in the answer `body` of an instant query.
fn alarm_names(body: &str) -> Result<BTreeSet<String>, String> {
    let answer = json::parse(body)?;
    let rows = answer
        .get("data")
        .and_then(|data| data.get("result"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("Prometheus answered {body}"))?;
    Ok(rows
        .iter()
        .filter_map(|row| row.get("metric")?.get("alertname")?.as_str())
        .filter(|name| *name != NO_MACHINE_METRICS)
        .map(str::to_string)
        .collect())
}

fn ask(query: &str) -> Result<BTreeSet<String>, String> {
    let mut path = String::from("/api/v1/query?query=");
    for byte in query.bytes() {
        if byte.is_ascii_alphanumeric() {
            path.push(char::from(byte));
        } else {
            let _ = write!(path, "%{byte:02X}");
        }
    }
    let reply = rpc::request("GET", PORT, &path, None, Duration::from_secs(10))?;
    if !reply.is_success() {
        return Err(format!(
            "Prometheus answered HTTP {}: {}",
            reply.status, reply.body
        ));
    }
    alarm_names(&reply.body)
}

/// The alarms that ring now.
pub(super) fn ringing() -> Result<BTreeSet<String>, String> {
    ask("ALERTS{alertstate=\"firing\"}")
}

/// Every alarm that rang since the stack started.
pub(super) fn heard() -> Result<BTreeSet<String>, String> {
    ask("max_over_time(ALERTS{alertstate=\"firing\"}[1d])")
}

/// Wait up to `secs` seconds until the alarms of `names` ring at the same
/// time; how long that took.
pub(super) fn ringing_all(names: &[&str], secs: u64) -> Result<String, String> {
    let started = Instant::now();
    let mut seen = Ok(BTreeSet::new());
    wait_for(tries(secs), || {
        seen = ringing();
        let seen = seen.as_ref().ok()?;
        names.iter().all(|name| seen.contains(*name)).then_some(())
    })
    .ok_or_else(|| format!("of the alarms {names:?} an operator hears {seen:?} after {secs} s"))?;
    Ok(format!(
        "{} rang {} s later",
        names.join(", "),
        started.elapsed().as_secs()
    ))
}

/// Wait up to `secs` seconds until no alarm rings but those of `known`.
pub(super) fn silent(known: &[&str], secs: u64) -> Result<(), String> {
    let mut left = Ok(BTreeSet::new());
    wait_for(tries(secs), || {
        left = ringing().map(|names| {
            names
                .into_iter()
                .filter(|name| !known.contains(&name.as_str()))
                .collect()
        });
        matches!(&left, Ok(names) if names.is_empty()).then_some(())
    })
    .ok_or_else(|| format!("alarms still ring after {secs} s: {left:?}"))
}

fn tries(secs: u64) -> u32 {
    u32::try_from(secs / PAUSE.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operators_settings_watch_the_native_stack() {
        let text = include_str!("../../../ops/monitoring/testnet-local-prometheus.yml");
        let native = native_settings(text, Path::new("/repo/ops/monitoring/alerts.yml")).unwrap();
        for port in (29101..=29108).chain([29090, 28600]) {
            assert!(native.contains(&format!("\"127.0.0.1:{port}\"")), "{port}");
        }
        for left in [
            "validator1:",
            "rpc:9090",
            "faucet:18600",
            "/etc/",
            "docker.internal:9100",
        ] {
            assert!(!native.contains(left), "{left}");
        }
        assert!(native_settings("scrape_configs: []", Path::new("/r")).is_err());
    }

    #[test]
    fn a_drill_names_only_alarms_of_the_rule_file() {
        let rules = include_str!("../../../ops/monitoring/alerts.yml");
        let named = super::super::network::ALARMS
            .iter()
            .chain(super::super::life::ALARMS)
            .chain(&[NO_MACHINE_METRICS]);
        for name in named {
            assert!(rules.contains(&format!("- alert: {name}\n")), "{name}");
        }
    }

    #[test]
    fn the_answer_of_a_query_names_the_alarms() {
        let body = r#"{"status":"success","data":{"resultType":"vector","result":[
            {"metric":{"__name__":"ALERTS","alertname":"BudlumLockLagHigh","node":"rpc"},"value":[1,"1"]},
            {"metric":{"alertname":"BudlumLockLagHigh","node":"validator1"},"value":[1,"1"]},
            {"metric":{"alertname":"BudlumNodeExporterUnavailable"},"value":[1,"1"]}]}}"#;
        assert_eq!(
            alarm_names(body).unwrap(),
            BTreeSet::from(["BudlumLockLagHigh".to_string()])
        );
        assert!(alarm_names(r#"{"status":"error"}"#).is_err());
        assert!(alarm_names("not json").is_err());
    }
}
