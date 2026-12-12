//! Standalone out-of-process evidential daemon binary (`I-WG-01`) for `quadratic-agi`.
//!
//! Designed to run under a dedicated OS user/group via `systemd` or a container
//! sidecar so operational processes hold no direct access to the `ML-DSA-65`
//! private key, WAL file, or checkpoint anchor file.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arkhe_wormgraph::{
    generate_and_save_keypair, load_signing_keypair, ExternalCheckpointAnchor,
    FileCheckpointAnchor, IsolatedEvidentialDaemon, PeerCredPolicy,
};

struct CliConfig {
    socket: PathBuf,
    wal: PathBuf,
    anchor: PathBuf,
    key: PathBuf,
    anchor_every: u64,
    allowed_uids: Vec<u32>,
    init_key: bool,
    print_public_key: bool,
}

fn parse_args() -> Result<CliConfig, String> {
    let mut socket = PathBuf::from("/run/arkhe-evidence/evidential.sock");
    let mut wal = PathBuf::from("/var/lib/arkhe-evidence/evidential.wal.jsonl");
    let mut anchor = PathBuf::from("/var/lib/arkhe-evidence/anchor.jsonl");
    let mut key = PathBuf::from("/var/lib/arkhe-evidence/ml-dsa-65.key.json");
    let mut anchor_every: u64 = 1;
    let mut allowed_uids: Vec<u32> = Vec::new();
    let mut init_key = false;
    let mut print_public_key = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                socket = PathBuf::from(args.next().ok_or("--socket requires a path")?);
            }
            "--wal" => {
                wal = PathBuf::from(args.next().ok_or("--wal requires a path")?);
            }
            "--anchor" => {
                anchor = PathBuf::from(args.next().ok_or("--anchor requires a path")?);
            }
            "--key" => {
                key = PathBuf::from(args.next().ok_or("--key requires a path")?);
            }
            "--anchor-every" => {
                let raw = args.next().ok_or("--anchor-every requires a u64")?;
                anchor_every = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --anchor-every '{raw}': {e}"))?;
            }
            "--allowed-uid" => {
                let raw = args.next().ok_or("--allowed-uid requires a u32")?;
                let uid = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --allowed-uid '{raw}': {e}"))?;
                allowed_uids.push(uid);
            }
            "--init-key" => {
                init_key = true;
            }
            "--print-public-key" => {
                print_public_key = true;
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: arkhe-evidential-daemon [OPTIONS]\n\
                     Options:\n\
                       --socket <PATH>          Unix domain socket path (0660 in 0750 dir)\n\
                       --wal <PATH>             Append-only WAL JSONL path (0600)\n\
                       --anchor <PATH>          External checkpoint anchor path (0600)\n\
                       --key <PATH>             Persistent ML-DSA-65 keypair path (0600)\n\
                       --anchor-every <N>       Anchor cadence in records (default: 1)\n\
                       --allowed-uid <UID>      Authorized peer UID (repeatable; fail-closed if omitted)\n\
                       --init-key               Generate persistent 0600 keypair at --key if absent\n\
                       --print-public-key       Print pinned public key hex and exit"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(CliConfig {
        socket,
        wal,
        anchor,
        key,
        anchor_every,
        allowed_uids,
        init_key,
        print_public_key,
    })
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("arkhe-evidential-daemon: {e}");
            return ExitCode::from(2);
        }
    };

    if cfg.init_key && !cfg.key.exists() {
        if let Err(e) = generate_and_save_keypair(&cfg.key) {
            eprintln!("arkhe-evidential-daemon: failed to generate keypair: {e}");
            return ExitCode::FAILURE;
        }
    }

    let (pinned_pk, _) = match load_signing_keypair(&cfg.key) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("arkhe-evidential-daemon: failed to load persistent keypair: {e}");
            return ExitCode::FAILURE;
        }
    };

    if cfg.print_public_key {
        println!("{pinned_pk}");
        return ExitCode::SUCCESS;
    }

    if cfg.allowed_uids.is_empty() {
        eprintln!(
            "arkhe-evidential-daemon: at least one --allowed-uid is required (fail-closed SO_PEERCRED policy)"
        );
        return ExitCode::from(2);
    }

    let anchor: Arc<dyn ExternalCheckpointAnchor> =
        Arc::new(FileCheckpointAnchor::new(&cfg.anchor, pinned_pk));
    let daemon = match IsolatedEvidentialDaemon::open(&cfg.wal, &cfg.key, anchor, cfg.anchor_every)
    {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("arkhe-evidential-daemon: failed to open daemon state: {e}");
            return ExitCode::FAILURE;
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_watcher = Arc::clone(&stop);
    let sock_for_signal = cfg.socket.clone();
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
    std::thread::spawn(move || {
        while !STOP_FLAG.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        stop_watcher.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&sock_for_signal);
    });

    let policy = PeerCredPolicy::allow_uids(cfg.allowed_uids);
    if let Err(e) = daemon.serve_unix(&cfg.socket, policy, stop) {
        eprintln!("arkhe-evidential-daemon: server error: {e}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
