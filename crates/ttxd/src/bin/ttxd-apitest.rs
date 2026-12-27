//! Test helper: serve an empty live model on the socket given as the only
//! argument, with no eBPF, until killed.

// The helper uses only the server and an empty model; the rest of the
// live module is dead code here by design.
#[path = "../addr_map.rs"]
mod addr_map;
#[allow(dead_code)]
#[path = "../bell.rs"]
mod bell;
#[allow(dead_code)]
#[path = "../config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../container.rs"]
mod container;
#[allow(dead_code)]
#[path = "../delete.rs"]
mod delete;
#[allow(dead_code)]
#[path = "../grants.rs"]
mod grants;
#[allow(dead_code)]
#[path = "../health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../indexer.rs"]
mod indexer;
#[allow(dead_code)]
#[path = "../keys.rs"]
mod keys;
#[allow(dead_code)]
#[path = "../labels.rs"]
mod labels;
#[allow(dead_code)]
#[path = "../live.rs"]
mod live;
#[allow(dead_code)]
#[path = "../losses.rs"]
mod losses;
#[allow(dead_code)]
#[path = "../marks.rs"]
mod marks;
#[allow(dead_code)]
#[path = "../mute.rs"]
mod mute;
#[allow(dead_code)]
#[path = "../observed.rs"]
mod observed;
#[allow(dead_code)]
#[path = "../owned.rs"]
mod owned;
#[allow(dead_code)]
#[path = "../program.rs"]
mod program;
#[allow(dead_code)]
#[path = "../proxyctl.rs"]
mod proxyctl;
#[allow(dead_code)]
#[path = "../reach.rs"]
mod reach;
#[allow(dead_code)]
#[path = "../rebuild.rs"]
mod rebuild;
#[allow(dead_code)]
#[path = "../reset.rs"]
mod reset;
#[allow(dead_code)]
#[path = "../retention_policy.rs"]
mod retention_policy;
#[allow(dead_code)]
#[path = "../rules.rs"]
mod rules;
#[allow(dead_code)]
#[path = "../server.rs"]
mod server;
#[allow(dead_code)]
#[path = "../settings.rs"]
mod settings;
#[allow(dead_code)]
#[path = "../sockets.rs"]
mod sockets;

use std::sync::{Arc, Mutex};

fn main() -> anyhow::Result<()> {
    indexer::enter();
    let path = std::env::args().nth(1).expect("socket path");
    let live = Arc::new(Mutex::new(live::Live::default()));
    let grants = Arc::new(Mutex::new(grants::Grants::default()));
    // `--grant NAME`: issue a test grant any proxy of this uid may check
    // (the daemon itself never issues one), and print its token.
    let args: Vec<String> = std::env::args().collect();
    // `--ttl SECS`: the test grant's lifetime (default an hour).
    let ttl: u32 = args
        .iter()
        .position(|a| a == "--ttl")
        .and_then(|i| args.get(i + 1))
        .map_or(Ok(3600), |t| t.parse())?;
    // `--bits BITS`: the test grant's bits in the wire letters (default rx),
    // as the CLI's --bits takes them.
    let bits = args
        .iter()
        .position(|a| a == "--bits")
        .and_then(|i| args.get(i + 1))
        .map_or("rx", String::as_str);
    if let Some(name) = args
        .iter()
        .position(|a| a == "--grant")
        .and_then(|i| args.get(i + 1))
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let (_, token) = grants
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned"))?
            .issue_for_tests(
                // SAFETY: getuid cannot fail.
                unsafe { libc::getuid() },
                name,
                bits,
                ttl,
                u64::try_from(now)?,
            )
            .map_err(anyhow::Error::msg)?;
        println!("{token}");
    }
    // `--key NAME [--key-holder UID] [--key-may-request]`: a service key on
    // one made-up session (this server sees none), its secret printed after
    // any grant's token.
    let keys = Arc::new(Mutex::new(keys::Keys::default()));
    if let Some(name) = args
        .iter()
        .position(|a| a == "--key")
        .and_then(|i| args.get(i + 1))
    {
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        let holder = args
            .iter()
            .position(|a| a == "--key-holder")
            .and_then(|i| args.get(i + 1))
            .map_or(Ok(me), |u| u.parse())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let (_, secret) = keys
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned"))?
            .create(
                keys::NewKey {
                    owner: me,
                    name: name.clone(),
                    sessions: vec![(ttx_id::Id::try_now()?, "rx".into())],
                    groups: Vec::new(),
                    follow: false,
                    bits: "rx".into(),
                    ttl_secs: 3600,
                    holder,
                    may_request: args.iter().any(|a| a == "--key-may-request"),
                    created_by: "test".into(),
                },
                u64::try_from(now)?,
            )
            .map_err(anyhow::Error::msg)?;
        println!("{secret}");
    }
    server::spawn(std::path::Path::new(&path), live, None, grants, keys, None)?;
    loop {
        std::thread::park();
    }
}
