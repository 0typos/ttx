//! Test helper: serve an empty live model on the socket given as the only
//! argument, with no eBPF, until killed.

// The helper uses only the server and an empty model; the rest of the
// live module is dead code here by design.
#[allow(dead_code)]
#[path = "../live.rs"]
mod live;
#[allow(dead_code)]
#[path = "../server.rs"]
mod server;
#[allow(dead_code)]
#[path = "../sockets.rs"]
mod sockets;

use std::sync::{Arc, Mutex};

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("socket path");
    let live = Arc::new(Mutex::new(live::Live::default()));
    server::spawn(std::path::Path::new(&path), live, None)?;
    loop {
        std::thread::park();
    }
}
