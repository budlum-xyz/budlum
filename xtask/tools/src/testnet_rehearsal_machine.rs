//! The machine a `--local` stack runs on, sampled while it runs.
//!
//! Every node of the local stack and every `bud` command share one machine.
//! When the nodes stop answering each other, their own logs cannot say
//! whether the processor, the memory or the disk ran out: each node only
//! sees its requests time out. [`MachineWatch`] appends one line per
//! [`INTERVAL`] to `machine.log` beside the node logs, so a kept log set
//! carries the machine's side of the same minutes.
//!
//! Every figure is read from `/proc` (and `df` for the free space); a field
//! that cannot be read is left out of its line rather than guessed.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time between two lines of `machine.log`.
const INTERVAL: Duration = Duration::from_secs(15);

/// How often the sampler checks whether it was asked to stop.
const STOP_POLL: Duration = Duration::from_millis(250);

/// One reading of the counters that only mean something as a difference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counters {
    /// Aggregate `cpu` line of `/proc/stat`: every field summed.
    cpu_total: u64,
    /// Its `idle` field.
    cpu_idle: u64,
    /// Its `iowait` field.
    cpu_iowait: u64,
    /// The largest `io_ticks` (milliseconds spent doing I/O) of any block
    /// device in `/proc/diskstats`.
    io_ticks_ms: u64,
}

/// The aggregate CPU ticks of `/proc/stat`: `(total, idle, iowait)`.
fn cpu_ticks(stat: &str) -> Option<(u64, u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let idle = *fields.get(3)?;
    let iowait = *fields.get(4)?;
    Some((fields.iter().sum(), idle, iowait))
}

/// Processes blocked on I/O right now (`procs_blocked` of `/proc/stat`).
fn procs_blocked(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|l| l.strip_prefix("procs_blocked "))
        .and_then(|v| v.trim().parse().ok())
}

/// One field of `/proc/meminfo`, in KiB.
fn meminfo_kib(meminfo: &str, key: &str) -> Option<u64> {
    meminfo.lines().find_map(|line| {
        let rest = line.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// The largest `io_ticks` of any device in `/proc/diskstats` but loop and
/// RAM devices: the busiest disk's time spent doing I/O, in milliseconds.
fn busiest_io_ticks(diskstats: &str) -> Option<u64> {
    diskstats
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let name = fields.get(2)?;
            if name.starts_with("loop") || name.starts_with("ram") {
                return None;
            }
            fields.get(12)?.parse::<u64>().ok()
        })
        .max()
}

/// The free KiB of the filesystem holding `dir`, from `df -kP`.
fn free_kib(dir: &Path) -> Option<u64> {
    let out = Command::new("df").arg("-kP").arg(dir).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()
}

/// Resident KiB summed over the processes whose `comm` is `name`.
fn rss_of(name: &str) -> u64 {
    let Ok(entries) = fs::read_dir("/proc") else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
        })
        .filter(|e| {
            fs::read_to_string(e.path().join("comm")).is_ok_and(|comm| comm.trim_end() == name)
        })
        .filter_map(|e| {
            let status = fs::read_to_string(e.path().join("status")).ok()?;
            meminfo_kib(&status, "VmRSS")
        })
        .sum()
}

/// The name a node of the local stack runs under: the directory holding its
/// `--db-path` (`validator3`, `rpc`). Every node is started with one.
fn node_label(cmdline: &str) -> Option<String> {
    cmdline
        .split('\0')
        .find_map(|arg| arg.strip_prefix("--db-path="))
        .and_then(|db| Path::new(db).parent()?.file_name())
        .map(|dir| dir.to_string_lossy().into_owned())
}

/// Resident and swapped KiB of each `budlum-core` process, by node, in name
/// order. The sum says the nodes outgrew the machine; this says which one.
pub(super) fn node_memory() -> Vec<(String, u64, u64)> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut nodes: Vec<(String, u64, u64)> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            fs::read_to_string(e.path().join("comm"))
                .is_ok_and(|comm| comm.trim_end() == "budlum-core")
        })
        .filter_map(|e| {
            let cmdline = fs::read_to_string(e.path().join("cmdline")).ok()?;
            let status = fs::read_to_string(e.path().join("status")).ok()?;
            Some((
                node_label(&cmdline)?,
                meminfo_kib(&status, "VmRSS").unwrap_or_default(),
                meminfo_kib(&status, "VmSwap").unwrap_or_default(),
            ))
        })
        .collect();
    nodes.sort();
    nodes
}

fn read_counters() -> Counters {
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    let (cpu_total, cpu_idle, cpu_iowait) = cpu_ticks(&stat).unwrap_or_default();
    let io_ticks_ms = fs::read_to_string("/proc/diskstats")
        .ok()
        .and_then(|d| busiest_io_ticks(&d))
        .unwrap_or_default();
    Counters {
        cpu_total,
        cpu_idle,
        cpu_iowait,
        io_ticks_ms,
    }
}

/// Percent of `part` in `whole`, one decimal; `None` when nothing elapsed.
fn percent(part: u64, whole: u64) -> Option<String> {
    (whole > 0).then(|| {
        let tenths = u128::from(part) * 1000 / u128::from(whole);
        format!("{}.{}", tenths / 10, tenths % 10)
    })
}

/// The gauges read at the moment a line is written.
#[derive(Debug, Default, Clone)]
struct Gauges {
    mem_available_kib: Option<u64>,
    swap_used_kib: Option<u64>,
    dirty_kib: Option<u64>,
    writeback_kib: Option<u64>,
    load1: Option<String>,
    blocked: Option<u64>,
    free_kib: Option<u64>,
    rss_nodes_kib: u64,
    rss_bud_kib: u64,
    /// `(node, resident KiB, swapped KiB)` for each node.
    nodes: Vec<(String, u64, u64)>,
}

fn read_gauges(watched: &Path) -> Gauges {
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let swap_used_kib = meminfo_kib(&meminfo, "SwapTotal")
        .zip(meminfo_kib(&meminfo, "SwapFree"))
        .map(|(total, free)| total.saturating_sub(free));
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    Gauges {
        mem_available_kib: meminfo_kib(&meminfo, "MemAvailable"),
        swap_used_kib,
        dirty_kib: meminfo_kib(&meminfo, "Dirty"),
        writeback_kib: meminfo_kib(&meminfo, "Writeback"),
        load1: fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|l| l.split_whitespace().next().map(str::to_string)),
        blocked: procs_blocked(&stat),
        free_kib: free_kib(watched),
        rss_nodes_kib: rss_of("budlum-core"),
        rss_bud_kib: rss_of("bud"),
        nodes: node_memory(),
    }
}

/// One line of `machine.log`: the time, what the counters did between
/// `before` and `after` over `elapsed_ms`, and the gauges now. Sizes are in
/// MiB; a field that could not be read is left out.
fn line(unix_secs: u64, before: Counters, after: Counters, elapsed_ms: u64, g: &Gauges) -> String {
    let mut out = format!("t={unix_secs}");
    let cpu = after.cpu_total.saturating_sub(before.cpu_total);
    let idle = after.cpu_idle.saturating_sub(before.cpu_idle);
    let iowait = after.cpu_iowait.saturating_sub(before.cpu_iowait);
    if let Some(p) = percent(cpu.saturating_sub(idle).saturating_sub(iowait), cpu) {
        let _ = write!(out, " cpu_busy%={p}");
    }
    if let Some(p) = percent(iowait, cpu) {
        let _ = write!(out, " iowait%={p}");
    }
    if let Some(p) = percent(idle, cpu) {
        let _ = write!(out, " idle%={p}");
    }
    let io = after.io_ticks_ms.saturating_sub(before.io_ticks_ms);
    if let Some(p) = percent(io.min(elapsed_ms), elapsed_ms) {
        let _ = write!(out, " disk_busy%={p}");
    }
    let mib = |kib: u64| kib / 1024;
    for (name, value) in [
        ("mem_available_mib", g.mem_available_kib),
        ("swap_used_mib", g.swap_used_kib),
        ("dirty_mib", g.dirty_kib),
        ("writeback_mib", g.writeback_kib),
        ("free_disk_mib", g.free_kib),
    ] {
        if let Some(kib) = value {
            let _ = write!(out, " {name}={}", mib(kib));
        }
    }
    if let Some(load) = &g.load1 {
        let _ = write!(out, " load1={load}");
    }
    if let Some(blocked) = g.blocked {
        let _ = write!(out, " blocked={blocked}");
    }
    let _ = write!(
        out,
        " rss_nodes_mib={} rss_bud_mib={}",
        mib(g.rss_nodes_kib),
        mib(g.rss_bud_kib)
    );
    if !g.nodes.is_empty() {
        let field = |pick: fn(&(String, u64, u64)) -> u64| {
            g.nodes
                .iter()
                .map(|node| format!("{}:{}", node.0, mib(pick(node))))
                .collect::<Vec<_>>()
                .join(",")
        };
        let _ = write!(
            out,
            " node_rss_mib={} node_swap_mib={}",
            field(|n| n.1),
            field(|n| n.2)
        );
    }
    out
}

/// Samples the machine into a log file until dropped.
pub(super) struct MachineWatch {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MachineWatch {
    /// Start appending a line to `log` every [`INTERVAL`], with the free
    /// space of the filesystem holding `watched`.
    pub(super) fn start(log: PathBuf, watched: PathBuf) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("machine-watch".into())
            .spawn(move || {
                let mut before = read_counters();
                let mut since = std::time::Instant::now();
                // Each pass waits, then writes: the last pass, cut short by
                // the stop, still records the minutes up to the teardown.
                loop {
                    let mut waited = Duration::ZERO;
                    while waited < INTERVAL && !flag.load(Ordering::Relaxed) {
                        std::thread::sleep(STOP_POLL);
                        waited += STOP_POLL;
                    }
                    let after = read_counters();
                    let elapsed_ms = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX);
                    since = std::time::Instant::now();
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let text = line(now, before, after, elapsed_ms, &read_gauges(&watched));
                    before = after;
                    if let Ok(mut file) =
                        fs::OpenOptions::new().create(true).append(true).open(&log)
                    {
                        let _ = writeln!(file, "{text}");
                    }
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                }
            })
            .ok();
        Self { stop, handle }
    }
}

impl Drop for MachineWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cpu_line_sums_every_field_and_names_idle_and_iowait() {
        let stat = "cpu  100 5 50 800 40 3 2 0 0 0\ncpu0 1 2 3 4 5 6 7 8 9 10\nprocs_blocked 7\n";
        assert_eq!(cpu_ticks(stat), Some((1000, 800, 40)));
        assert_eq!(procs_blocked(stat), Some(7));
        assert_eq!(cpu_ticks("intr 1 2 3\n"), None);
    }

    #[test]
    fn a_meminfo_field_is_read_by_its_exact_name() {
        let meminfo = "MemTotal:       16000000 kB\nMemAvailable:    1234567 kB\n\
                       SwapTotal:       4194300 kB\nSwapFree:        4000000 kB\n";
        assert_eq!(meminfo_kib(meminfo, "MemAvailable"), Some(1_234_567));
        assert_eq!(meminfo_kib(meminfo, "MemTotal"), Some(16_000_000));
        assert_eq!(meminfo_kib(meminfo, "Mem"), None);
        assert_eq!(meminfo_kib(meminfo, "Dirty"), None);
    }

    #[test]
    fn the_busiest_disk_leaves_loop_and_ram_devices_out() {
        let diskstats = "   7       0 loop0 1 0 2 3 0 0 0 0 0 99999 0\n\
                         259       0 nvme0n1 10 0 20 30 40 0 50 60 0 4321 70\n\
                           8       0 sda 10 0 20 30 40 0 50 60 0 1234 70\n\
                           1       0 ram0 1 0 2 3 0 0 0 0 0 88888 0\n";
        assert_eq!(busiest_io_ticks(diskstats), Some(4321));
        assert_eq!(busiest_io_ticks(""), None);
    }

    #[test]
    fn a_line_turns_counter_deltas_into_percentages_and_sizes_into_mib() {
        let before = Counters {
            cpu_total: 1000,
            cpu_idle: 800,
            cpu_iowait: 0,
            io_ticks_ms: 100,
        };
        let after = Counters {
            cpu_total: 2000,
            cpu_idle: 900,
            cpu_iowait: 600,
            io_ticks_ms: 15_100,
        };
        let gauges = Gauges {
            mem_available_kib: Some(2048 * 1024),
            swap_used_kib: Some(0),
            dirty_kib: None,
            writeback_kib: Some(10 * 1024),
            load1: Some("9.50".into()),
            blocked: Some(6),
            free_kib: Some(512 * 1024),
            rss_nodes_kib: 3 * 1024 * 1024,
            rss_bud_kib: 200 * 1024,
            nodes: vec![
                ("rpc".into(), 2048 * 1024, 0),
                ("validator1".into(), 1024 * 1024, 300 * 1024),
            ],
        };
        assert_eq!(
            line(42, before, after, 15_000, &gauges),
            "t=42 cpu_busy%=30.0 iowait%=60.0 idle%=10.0 disk_busy%=100.0 \
             mem_available_mib=2048 swap_used_mib=0 writeback_mib=10 free_disk_mib=512 \
             load1=9.50 blocked=6 rss_nodes_mib=3072 rss_bud_mib=200 \
             node_rss_mib=rpc:2048,validator1:1024 node_swap_mib=rpc:0,validator1:300"
        );
    }

    #[test]
    fn a_node_is_named_by_the_directory_of_its_database() {
        let cmdline = "/x/budlum-core\0--rpc-port=1\0--db-path=/tmp/work/validator3/db\0";
        assert_eq!(node_label(cmdline).as_deref(), Some("validator3"));
        assert_eq!(node_label("/x/budlum-core\0--rpc-port=1\0"), None);
    }

    #[test]
    fn a_watch_writes_lines_until_it_is_dropped() {
        let dir = std::env::temp_dir().join(format!(
            "machine-watch-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create the test directory");
        let log = dir.join("machine.log");
        let watch = MachineWatch::start(log.clone(), dir.clone());
        drop(watch);
        let text = fs::read_to_string(&log).expect("a dropped watch writes its last line");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "one line per stop: {text}");
        assert!(lines[0].starts_with("t="), "{text}");
        assert!(lines[0].contains(" rss_nodes_mib="), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }
}
