//! blackbox: una caja negra para servidores Linux.
mod analyze;
mod cli;
mod ebpf;
mod fswatch;
mod install;
mod logs;
mod model;
mod procconn;
mod procfs;
mod recorder;
mod redact;
mod store;
mod util;
mod web;
mod world;

fn main() {
    // `blackbox events | head` no debe acabar en panic.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    if let Err(e) = cli::main() {
        eprintln!("blackbox: {e}");
        std::process::exit(1);
    }
}
