//! The `budlum-core` binary: [`budlum_core::node_entry::run`] with the process
//! arguments, stopped by Ctrl-C.

/// Minimum worker thread stack size (8 MiB) enforced on both the Tokio async
/// runtime and the global Rayon pool so recursive Plonky3 STARK/FRI/Merkle
/// verification never overflows small platform defaults such as Alpine `musl`
/// (128 KiB default `pthread` stack).
const WORKER_THREAD_STACK_BYTES: usize = budlum_core::node_entry::WORKER_THREAD_STACK_BYTES;

fn build_tokio_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_THREAD_STACK_BYTES)
        .build()
}

fn main() {
    // Configure the global Rayon pool with an explicit 8 MiB stack before any
    // parallel proof or erasure-coding task spawns worker threads.
    let _ = rayon::ThreadPoolBuilder::new()
        .stack_size(WORKER_THREAD_STACK_BYTES)
        .build_global();

    let runtime = match build_tokio_runtime() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Fatal: failed to initialize Tokio runtime: {err}");
            std::process::exit(1);
        }
    };
    // The Semgrep rule `rust.lang.security.args.args` targets using argv[0] -
    // the executable path, which an attacker can set freely - as the basis of a
    // security decision. argv[0] is never read: subcommand parsing starts at
    // index 1, and no authority or identity decision depends on this vector.
    // nosemgrep: rust.lang.security.args.args
    let args: Vec<String> = std::env::args().collect(); // nosemgrep: rust.lang.security.args.args
    runtime.block_on(budlum_core::node_entry::run(args, async {
        let _ = tokio::signal::ctrl_c().await;
    }));
}
