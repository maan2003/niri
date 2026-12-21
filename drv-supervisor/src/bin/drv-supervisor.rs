//! The supervisor: forks the trusted set, each as its own user with its peers already in
//! hand, and restarts the whole set when any of it dies (see the crate docs). Every
//! connection between two members is a socketpair made here, before either exists.
//!
//! Supports both drv 1.0 (default: `drv-appd`, `drv-forker`, FUSE docs, Dom0 `drv-agent` +
//! `drv-fido`) and pure drv 2.0 (`--drv2`: `drv-vmd`, `drv-net-broker`, reflink docs,
//! `SOCK_STREAM` doors, `agent-ask` / `fido-ask` listeners for `sys-vault`). Completely
//! systemd-independent in both modes.

use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

use clap::Parser;
use drv_os::fds::{seqpacket_pair, stream_pair};
use drv_os::{user_groups, user_ids};
use drv_supervisor::{capability, start_service, Cgroups, Service};
use rustix::thread::CapabilitySet;

#[derive(Parser)]
#[command(name = "drv-supervisor", about = "Start and wire the trusted set")]
struct Args {
    /// Pure drv 2.0 mode: replaces `drv-appd`, `drv-forker`, FUSE docs, and Dom0
    /// `drv-agent`/`drv-fido` with `drv-vmd`, `drv-net-broker`, reflink grants, and
    /// `SOCK_STREAM` doors + `agent-ask`/`fido-ask` listeners for `sys-vault`.
    #[arg(long)]
    drv2: bool,

    // ------------------------------------------------------------ drv 1.0 only
    /// drv-appd's public socket, world-connectable: lookups only, gated inside (drv 1.0).
    #[arg(long, default_value = "/run/drv/appd.sock")]
    socket: PathBuf,
    /// System user drv-appd runs as (drv 1.0).
    #[arg(long, default_value = "drv-appd")]
    appd_user: String,
    /// drv-appd's command line, whitespace-separated (required in drv 1.0).
    #[arg(long)]
    appd_exec: Option<String>,
    /// An entry under `/run` drv-appd sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "appd-expose")]
    appd_expose: Vec<PathBuf>,
    /// System user drv-forker runs as (required in drv 1.0).
    #[arg(long)]
    forker_user: Option<String>,
    /// drv-forker's command line, whitespace-separated (required in drv 1.0).
    #[arg(long)]
    forker_exec: Option<String>,
    /// An entry under `/run` drv-forker sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "forker-expose")]
    forker_expose: Vec<PathBuf>,
    /// A capability drv-forker keeps, by name (`setuid`, `setgid`, `setpcap`, `sys_admin`,
    /// `chown` for the UID switch, the sandbox and the apps' directories). Repeatable.
    #[arg(long = "forker-cap")]
    forker_caps: Vec<String>,
    /// `PATH:MODE` (octal): a directory drv-forker owns (the apps' runtime and home parents),
    /// created before it starts.
    #[arg(long = "forker-dir")]
    forker_dirs: Vec<String>,
    /// System user the ssh agent runs as (required in drv 1.0; lives in `sys-vault` in drv 2.0).
    #[arg(long)]
    agent_user: Option<String>,
    /// The agent's command line, whitespace-separated (`drv-agent serve ...`, required in drv 1.0).
    #[arg(long)]
    agent_exec: Option<String>,
    /// The agent's door, world-connectable (drv 1.0).
    #[arg(long, default_value = "/run/drv/agent")]
    agent_socket: PathBuf,
    /// An entry under `/run` the agent sees (udev's database, for the authenticators). Repeatable.
    #[arg(long = "agent-expose")]
    agent_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in the agent's environment. Repeatable; it gets nothing else.
    #[arg(long = "agent-env")]
    agent_env: Vec<String>,
    /// System user the FIDO door runs as (required in drv 1.0; lives in `sys-vault` in drv 2.0).
    #[arg(long)]
    fido_user: Option<String>,
    /// The FIDO door's command line, whitespace-separated (`drv-fido`, required in drv 1.0).
    #[arg(long)]
    fido_exec: Option<String>,
    /// The FIDO door (`SOCK_SEQPACKET`), world-connectable (drv 1.0).
    #[arg(long, default_value = "/run/drv/fido")]
    fido_socket: PathBuf,
    /// An entry under `/run` the FIDO door sees (udev's database, for the authenticators).
    /// Repeatable.
    #[arg(long = "fido-expose")]
    fido_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in the FIDO door's environment. Repeatable; it gets nothing else.
    #[arg(long = "fido-env")]
    fido_env: Vec<String>,
    /// Where the documents FUSE mount goes (drv 1.0 only; drv 2.0 uses reflink grants).
    #[arg(long, default_value = "/run/drv/doc")]
    docs: PathBuf,
    /// The compositor's shared Wayland socket for apps (drv 1.0 only; drv 2.0 uses per-VM listeners).
    #[arg(long, default_value = "/run/drv/wayland")]
    apps_socket: PathBuf,

    // ------------------------------------------------------------ drv 2.0 only
    /// Path for `niri`'s drv 2.0 admin socket (`--drv2-admin-sock` / `DRV2_NIRI_ADMIN_SOCK`).
    #[arg(long, default_value = "/run/drv2/niri-admin.sock")]
    niri_admin_sock: PathBuf,
    /// Path for `drv-vmd`'s control socket (`DRV2_VMD_SOCK`).
    #[arg(long, default_value = "/run/drv2/vmd.sock")]
    vmd_sock: PathBuf,
    /// `SOCK_STREAM` listener for `sys-vault`'s `drv-agent` ask prompts (`drv-shell` fd `agent-ask`).
    #[arg(long, default_value = "/run/drv/agent-ask.sock")]
    agent_ask_socket: PathBuf,
    /// `SOCK_STREAM` listener for `sys-vault`'s `drv-fido` ask prompts (`drv-shell` fd `fido-ask`).
    #[arg(long, default_value = "/run/drv/fido-ask.sock")]
    fido_ask_socket: PathBuf,
    /// System user `drv-vmd` runs as (required with `--drv2`).
    #[arg(long)]
    vmd_user: Option<String>,
    /// `drv-vmd`'s command line, whitespace-separated (required with `--drv2`).
    #[arg(long)]
    vmd_exec: Option<String>,
    /// A capability `drv-vmd` keeps, by name. Repeatable.
    #[arg(long = "vmd-cap")]
    vmd_caps: Vec<String>,
    /// `PATH:MODE` (octal): a directory `drv-vmd` owns. Repeatable.
    #[arg(long = "vmd-dir")]
    vmd_dirs: Vec<String>,
    /// An entry under `/run` `drv-vmd` sees. Repeatable.
    #[arg(long = "vmd-expose")]
    vmd_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in `drv-vmd`'s environment. Repeatable.
    #[arg(long = "vmd-env")]
    vmd_env: Vec<String>,
    /// System user `drv-net-broker` runs as (optional with `--drv2`).
    #[arg(long)]
    net_broker_user: Option<String>,
    /// `drv-net-broker`'s command line, whitespace-separated (optional with `--drv2`).
    #[arg(long)]
    net_broker_exec: Option<String>,
    /// A capability `drv-net-broker` keeps, by name (e.g. `net_admin`). Repeatable.
    #[arg(long = "net-broker-cap")]
    net_broker_caps: Vec<String>,
    /// `PATH:MODE` (octal): a directory `drv-net-broker` owns. Repeatable.
    #[arg(long = "net-broker-dir")]
    net_broker_dirs: Vec<String>,
    /// An entry under `/run` `drv-net-broker` sees. Repeatable.
    #[arg(long = "net-broker-expose")]
    net_broker_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in `drv-net-broker`'s environment. Repeatable.
    #[arg(long = "net-broker-env")]
    net_broker_env: Vec<String>,

    // ------------------------------------------------------------ shared Dom0 services
    /// System user the auth daemon runs as.
    #[arg(long)]
    authd_user: String,
    /// The auth daemon's command line, whitespace-separated.
    #[arg(long)]
    authd_exec: String,
    /// An entry under `/run` the auth daemon sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "authd-expose")]
    authd_expose: Vec<PathBuf>,
    /// `PATH:MODE` (octal): a directory the auth daemon owns, created before it starts.
    #[arg(long = "authd-dir")]
    authd_dirs: Vec<String>,
    /// System user the seat daemon runs as (groups video, input, tty for the devices it opens).
    #[arg(long)]
    seatd_user: String,
    /// The seat daemon's command line, whitespace-separated.
    #[arg(long)]
    seatd_exec: String,
    /// An entry under `/run` the seat daemon sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "seatd-expose")]
    seatd_expose: Vec<PathBuf>,
    /// A capability the seat daemon keeps, by name (`sys_tty_config` for the VT ioctls).
    /// Repeatable.
    #[arg(long = "seatd-cap")]
    seatd_caps: Vec<String>,
    /// `NAME=VALUE` in the seat daemon's environment. Repeatable.
    #[arg(long = "seatd-env")]
    seatd_env: Vec<String>,
    /// System user the compositor runs as.
    #[arg(long)]
    compositor_user: String,
    /// The compositor's command line, whitespace-separated.
    #[arg(long)]
    compositor_exec: String,
    /// An entry under `/run` the compositor sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "compositor-expose")]
    compositor_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in the compositor's environment. Repeatable; it gets nothing else.
    #[arg(long = "compositor-env")]
    compositor_env: Vec<String>,
    /// `PATH:MODE` (octal): a directory the compositor owns, created before it starts.
    #[arg(long = "compositor-dir")]
    compositor_dirs: Vec<String>,
    /// System user the GPU process runs as (`render` group for Mesa's render nodes).
    #[arg(long)]
    gpu_user: String,
    /// The GPU process's command line, whitespace-separated (`niri gpu-process --mode drm`).
    #[arg(long)]
    gpu_exec: String,
    /// An entry under `/run` the GPU process sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "gpu-expose")]
    gpu_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in the GPU process's environment. Repeatable; it gets nothing else.
    #[arg(long = "gpu-env")]
    gpu_env: Vec<String>,
    /// System user the shell (lock screen, menu, prompts, notifications) runs as.
    #[arg(long)]
    shell_user: String,
    /// The shell's command line, whitespace-separated (`drv-shell`).
    #[arg(long)]
    shell_exec: String,
    /// An entry under `/run` the shell sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "shell-expose")]
    shell_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in the shell's environment. Repeatable; it gets nothing else.
    #[arg(long = "shell-env")]
    shell_env: Vec<String>,
    /// The shell's notification socket, world-connectable: every connection is keyed on the
    /// peer UID.
    #[arg(long, default_value = "/run/drv/notify.sock")]
    notify_socket: PathBuf,
    /// System user the media keys service runs as (groups pipewire and video).
    #[arg(long)]
    keys_user: String,
    /// The media keys service's command line, whitespace-separated (`drv-keys --wpctl ...`).
    #[arg(long)]
    keys_exec: String,
    /// An entry under `/run` the media keys service sees (PipeWire's socket). Repeatable.
    #[arg(long = "keys-expose")]
    keys_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in the media keys service's environment. Repeatable; it gets nothing else.
    #[arg(long = "keys-env")]
    keys_env: Vec<String>,
    /// System user PipeWire runs as (group audio for the sound devices).
    #[arg(long)]
    pipewire_user: String,
    /// PipeWire's command line, whitespace-separated (`pipewire`).
    #[arg(long)]
    pipewire_exec: String,
    /// An entry under `/run` PipeWire sees (its sockets' lock files). Repeatable.
    #[arg(long = "pipewire-expose")]
    pipewire_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in PipeWire's environment. Repeatable; it gets nothing else.
    #[arg(long = "pipewire-env")]
    pipewire_env: Vec<String>,
    /// A capability PipeWire keeps, by name (`sys_nice` for its realtime threads). Repeatable.
    #[arg(long = "pipewire-cap")]
    pipewire_caps: Vec<String>,
    /// A socket PipeWire serves, bound here and world-connectable: who gets in is its
    /// directory's mode or, for the apps' door, PipeWire's access rules on the peer UID.
    /// PipeWire takes the fd by its path (`LISTEN_FDS`); it still locks `PATH.lock`, which
    /// it cannot make, so an empty one is made here. Repeatable.
    #[arg(long = "pipewire-socket")]
    pipewire_sockets: Vec<PathBuf>,
    /// System user WirePlumber runs as (group audio for the sound devices, and the group
    /// that reaches PipeWire's sockets).
    #[arg(long)]
    wireplumber_user: String,
    /// WirePlumber's command line, whitespace-separated (`wireplumber -p main-systemwide`).
    #[arg(long)]
    wireplumber_exec: String,
    /// An entry under `/run` WirePlumber sees (PipeWire's sockets). Repeatable.
    #[arg(long = "wireplumber-expose")]
    wireplumber_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in WirePlumber's environment. Repeatable; it gets nothing else.
    #[arg(long = "wireplumber-env")]
    wireplumber_env: Vec<String>,
    /// `PATH:MODE` (octal): a directory WirePlumber owns (its state: volumes, default
    /// devices), created before it starts.
    #[arg(long = "wireplumber-dir")]
    wireplumber_dirs: Vec<String>,
    /// System user drv-files (file chooser and documents mount) runs as.
    #[arg(long)]
    files_user: String,
    /// drv-files' command line, whitespace-separated (`drv-files --files DIR`).
    #[arg(long)]
    files_exec: String,
    /// An entry under `/run` drv-files sees (its `/run` holds nothing else). Repeatable.
    #[arg(long = "files-expose")]
    files_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in drv-files' environment. Repeatable; it gets nothing else.
    #[arg(long = "files-env")]
    files_env: Vec<String>,
    /// `PATH:MODE` (octal): a directory drv-files owns (the person's files), created before
    /// it starts and in its root.
    #[arg(long = "files-dir")]
    files_dirs: Vec<String>,
    /// drv-files' socket, world-connectable: every connection is keyed on the peer UID.
    #[arg(long, default_value = "/run/drv/files.sock")]
    files_socket: PathBuf,
    /// System user drv-cast (screencasts, cameras, microphones) runs as.
    #[arg(long)]
    cast_user: String,
    /// drv-cast's command line, whitespace-separated (`drv-cast`).
    #[arg(long)]
    cast_exec: String,
    /// An entry under `/run` drv-cast sees (PipeWire's sockets). Repeatable.
    #[arg(long = "cast-expose")]
    cast_expose: Vec<PathBuf>,
    /// `NAME=VALUE` in drv-cast's environment. Repeatable; it gets nothing else.
    #[arg(long = "cast-env")]
    cast_env: Vec<String>,
    /// drv-cast's socket, world-connectable: every connection is keyed on the peer UID.
    #[arg(long, default_value = "/run/drv/cast.sock")]
    cast_socket: PathBuf,
}

fn main() -> ExitCode {
    match supervise(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            drv_os::say!("drv-supervisor: {err}");
            ExitCode::FAILURE
        }
    }
}

/// `PATH` and backtraces: what our own children get on top of what is listed for them.
fn base_env() -> Vec<(String, String)> {
    let mut env = Vec::new();
    if let Ok(path) = std::env::var("PATH") {
        env.push(("PATH".to_owned(), path));
    }
    env.push(("RUST_BACKTRACE".to_owned(), "1".to_owned()));
    env
}

fn require_arg<'a>(val: &'a Option<String>, flag: &str, mode: &str) -> Result<&'a str, String> {
    val.as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{flag} is required in {mode} mode"))
}

fn ensure_flag(argv: &mut Vec<String>, flag: &str, value: &str) {
    let eq = format!("{flag}=");
    if argv.iter().any(|a| a == flag || a.starts_with(&eq)) {
        return;
    }
    argv.push(flag.to_owned());
    argv.push(value.to_owned());
}

fn ensure_env(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    if env.iter().any(|(k, _)| k == key) {
        return;
    }
    env.push((key.to_owned(), value.to_owned()));
}

/// The drv 1.0 set, in start order.
struct Set {
    seatd: Service,
    authd: Service,
    gpu: Service,
    compositor: Service,
    files: Service,
    forker: Service,
    appd: Service,
    shell: Service,
    cast: Service,
    agent: Service,
    fido: Service,
    keys: Service,
    pipewire: Service,
    wireplumber: Service,
}

/// The pure drv 2.0 set, in start order.
struct SetDrv2 {
    seatd: Service,
    authd: Service,
    gpu: Service,
    compositor: Service,
    files: Service,
    shell: Service,
    cast: Service,
    keys: Service,
    pipewire: Service,
    wireplumber: Service,
    net_broker: Option<Service>,
    vmd: Service,
}

fn supervise(args: Args) -> Result<(), String> {
    if args.drv2 {
        supervise_drv2(args)
    } else {
        supervise_drv1(args)
    }
}

fn build_shared_services(
    args: &Args,
) -> Result<
    (
        Service,
        Service,
        Service,
        Service,
        Service,
        Service,
        Service,
        Service,
        Service,
        Service,
    ),
    String,
> {
    Ok((
        service(
            "drv-seatd",
            &args.seatd_user,
            &args.seatd_exec,
            &args.seatd_env,
            &[],
            &args.seatd_caps,
            &args.seatd_expose,
        )?,
        service(
            "drv-authd",
            &args.authd_user,
            &args.authd_exec,
            &[],
            &args.authd_dirs,
            &[],
            &args.authd_expose,
        )?,
        service(
            "compositor-gpu",
            &args.gpu_user,
            &args.gpu_exec,
            &args.gpu_env,
            &[],
            &[],
            &args.gpu_expose,
        )?,
        service(
            "compositor",
            &args.compositor_user,
            &args.compositor_exec,
            &args.compositor_env,
            &args.compositor_dirs,
            &[],
            &args.compositor_expose,
        )?,
        service(
            "drv-shell",
            &args.shell_user,
            &args.shell_exec,
            &args.shell_env,
            &[],
            &[],
            &args.shell_expose,
        )?,
        service(
            "drv-files",
            &args.files_user,
            &args.files_exec,
            &args.files_env,
            &args.files_dirs,
            &[],
            &args.files_expose,
        )?,
        service(
            "drv-cast",
            &args.cast_user,
            &args.cast_exec,
            &args.cast_env,
            &[],
            &[],
            &args.cast_expose,
        )?,
        service(
            "drv-keys",
            &args.keys_user,
            &args.keys_exec,
            &args.keys_env,
            &[],
            &[],
            &args.keys_expose,
        )?,
        service(
            "pipewire",
            &args.pipewire_user,
            &args.pipewire_exec,
            &args.pipewire_env,
            &[],
            &args.pipewire_caps,
            &args.pipewire_expose,
        )?,
        service(
            "wireplumber",
            &args.wireplumber_user,
            &args.wireplumber_exec,
            &args.wireplumber_env,
            &args.wireplumber_dirs,
            &[],
            &args.wireplumber_expose,
        )?,
    ))
}

fn apply_drv2_wiring(
    compositor: &mut Service,
    shell: &mut Service,
    files: &mut Service,
    cast: &mut Service,
    vmd: &mut Service,
    niri_admin_sock: &Path,
    vmd_sock: &Path,
) {
    let admin = niri_admin_sock.to_string_lossy();
    let vmd_s = vmd_sock.to_string_lossy();

    ensure_flag(&mut compositor.argv, "--drv2-admin-sock", &admin);
    ensure_env(&mut compositor.env, "DRV2_NIRI_ADMIN_SOCK", &admin);
    ensure_env(&mut compositor.env, "DRV2_VMD_SOCK", &vmd_s);

    ensure_flag(&mut shell.argv, "--vmd-sock", &vmd_s);
    ensure_env(&mut shell.env, "DRV2_VMD_SOCK", &vmd_s);

    ensure_flag(&mut files.argv, "--mode", "reflink");
    ensure_flag(&mut files.argv, "--vmd-sock", &vmd_s);
    ensure_env(&mut files.env, "DRV2_FILES_MODE", "reflink");
    ensure_env(&mut files.env, "DRV2_VMD_SOCK", &vmd_s);

    ensure_env(&mut cast.env, "DRV2_VMD_SOCK", &vmd_s);

    ensure_env(&mut vmd.env, "DRV2_VMD_SOCK", &vmd_s);
    ensure_env(&mut vmd.env, "DRV2_NIRI_ADMIN_SOCK", &admin);
}

fn supervise_drv1(args: Args) -> Result<(), String> {
    let (seatd, authd, gpu, compositor, shell, files, cast, keys, pipewire, wireplumber) =
        build_shared_services(&args)?;
    let appd_exec = require_arg(&args.appd_exec, "--appd-exec", "drv 1.0")?;
    let forker_user = require_arg(&args.forker_user, "--forker-user", "drv 1.0")?;
    let forker_exec = require_arg(&args.forker_exec, "--forker-exec", "drv 1.0")?;
    let agent_user = require_arg(&args.agent_user, "--agent-user", "drv 1.0")?;
    let agent_exec = require_arg(&args.agent_exec, "--agent-exec", "drv 1.0")?;
    let fido_user = require_arg(&args.fido_user, "--fido-user", "drv 1.0")?;
    let fido_exec = require_arg(&args.fido_exec, "--fido-exec", "drv 1.0")?;

    let mut set = Set {
        seatd,
        authd,
        gpu,
        compositor,
        shell,
        files,
        cast,
        agent: service(
            "drv-agent",
            agent_user,
            agent_exec,
            &args.agent_env,
            &[],
            &[],
            &args.agent_expose,
        )?,
        fido: service(
            "drv-fido",
            fido_user,
            fido_exec,
            &args.fido_env,
            &[],
            &[],
            &args.fido_expose,
        )?,
        keys,
        pipewire,
        wireplumber,
        forker: service(
            "drv-forker",
            forker_user,
            forker_exec,
            &[],
            &args.forker_dirs,
            &args.forker_caps,
            &args.forker_expose,
        )?,
        appd: service(
            "drv-appd",
            &args.appd_user,
            appd_exec,
            &[],
            &[],
            &[],
            &args.appd_expose,
        )?,
    };
    // The apps' cgroups live under ours; the subtree is the forker's across restarts, the
    // kill switches stay ours. That chown was the only one: CHOWN goes, for good.
    // The forker sees the person's files (drv-files' tree): an app's `folders` are idmapped
    // binds of subdirectories of it.
    set.forker.binds = set.files.dirs.iter().map(|(d, _)| d.clone()).collect();
    let cgroups = Cgroups::create(set.forker.uid, set.forker.gid)?;
    drv_os::creds::drop_for_good(CapabilitySet::CHOWN)?;

    let listener = listen(&args.socket)?;
    // Datagrams with fds: the apps' shims speak each service's `wire`, not a stream.
    let doors = Doors {
        files: listen_seqpacket(&args.files_socket)?,
        cast: listen_seqpacket(&args.cast_socket)?,
        notify: listen_seqpacket(&args.notify_socket)?,
        agent: listen(&args.agent_socket)?,
        fido: listen_seqpacket(&args.fido_socket)?,
        apps: listen(&args.apps_socket)?,
        pipewire: args
            .pipewire_sockets
            .iter()
            .map(|path| listen_locked(path))
            .collect::<Result<_, _>>()?,
    };

    supervise_loop(&cgroups, || {
        start_set(&set, &cgroups, &listener, &doors, &args.docs)
    })
}

fn supervise_drv2(args: Args) -> Result<(), String> {
    let (
        seatd,
        authd,
        gpu,
        mut compositor,
        mut shell,
        mut files,
        mut cast,
        keys,
        pipewire,
        wireplumber,
    ) = build_shared_services(&args)?;
    let vmd_user = require_arg(&args.vmd_user, "--vmd-user", "drv 2.0")?;
    let vmd_exec = require_arg(&args.vmd_exec, "--vmd-exec", "drv 2.0")?;
    let mut vmd = service(
        "drv-vmd",
        vmd_user,
        vmd_exec,
        &args.vmd_env,
        &args.vmd_dirs,
        &args.vmd_caps,
        &args.vmd_expose,
    )?;
    let net_broker = match (&args.net_broker_user, &args.net_broker_exec) {
        (Some(user), Some(exec)) => Some(service(
            "drv-net-broker",
            user,
            exec,
            &args.net_broker_env,
            &args.net_broker_dirs,
            &args.net_broker_caps,
            &args.net_broker_expose,
        )?),
        (None, None) => None,
        _ => {
            return Err(
                "--net-broker-user and --net-broker-exec must be provided together".to_owned(),
            );
        }
    };

    apply_drv2_wiring(
        &mut compositor,
        &mut shell,
        &mut files,
        &mut cast,
        &mut vmd,
        &args.niri_admin_sock,
        &args.vmd_sock,
    );
    // `drv-vmd` sees the person's files tree so virtiofsd can expose `<files>/.docs/<app>`
    // reflink grants to each VM.
    vmd.binds = files.dirs.iter().map(|(d, _)| d.clone()).collect();

    let set = SetDrv2 {
        seatd,
        authd,
        gpu,
        compositor,
        files,
        shell,
        cast,
        keys,
        pipewire,
        wireplumber,
        net_broker,
        vmd,
    };

    let cgroups = Cgroups::create(set.vmd.uid, set.vmd.gid)?;
    drv_os::creds::drop_for_good(CapabilitySet::CHOWN)?;

    // All drv 2.0 doors and `sys-vault` ask endpoints are `SOCK_STREAM` listeners so they
    // bridge natively over Cloud Hypervisor `vsock` without any proxy translation.
    let doors = DoorsDrv2 {
        files: listen(&args.files_socket)?,
        cast: listen(&args.cast_socket)?,
        notify: listen(&args.notify_socket)?,
        agent_ask: listen(&args.agent_ask_socket)?,
        fido_ask: listen(&args.fido_ask_socket)?,
        pipewire: args
            .pipewire_sockets
            .iter()
            .map(|path| listen_locked(path))
            .collect::<Result<_, _>>()?,
    };

    supervise_loop(&cgroups, || start_set_drv2(&set, &cgroups, &doors))
}

fn supervise_loop(
    cgroups: &Cgroups,
    mut start: impl FnMut() -> Result<Group, String>,
) -> Result<(), String> {
    // A set that keeps dying is not restarted for good: drv-seatd takes the VT on every start,
    // which would leave the console unusable.
    const DEATHS: usize = 5;
    const WINDOW: Duration = Duration::from_secs(60);
    let mut deaths: Vec<Instant> = Vec::new();
    loop {
        match start() {
            Ok(children) => {
                let gone = wait_first(&children);
                drv_os::say!("drv-supervisor: {gone} exited; restarting the set");
                stop_set(cgroups, children);
            }
            Err(err) => drv_os::say!("drv-supervisor: {err}"),
        }
        let now = Instant::now();
        deaths.retain(|t| now.duration_since(*t) < WINDOW);
        deaths.push(now);
        if deaths.len() >= DEATHS {
            return Err(format!(
                "the set died {DEATHS} times within {}s; giving up",
                WINDOW.as_secs()
            ));
        }
        thread::sleep(Duration::from_secs(1));
    }
}

/// A world-connectable `SOCK_STREAM` socket for a member that keys every connection on the peer UID.
fn listen(path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let _ = fs::remove_file(path);
    let listener =
        UnixListener::bind(path).map_err(|e| format!("listen on {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    Ok(listener)
}

/// The app-facing sockets of the services in drv 1.0, bound here so an app started early
/// waits in a backlog instead of finding no socket.
struct Doors {
    files: UnixListener,
    cast: UnixListener,
    notify: UnixListener,
    agent: UnixListener,
    fido: UnixListener,
    apps: UnixListener,
    /// PipeWire's sockets, named by their file names.
    pipewire: Vec<(String, UnixListener)>,
}

/// The `SOCK_STREAM` sockets bound by the supervisor in pure drv 2.0 mode.
struct DoorsDrv2 {
    files: UnixListener,
    cast: UnixListener,
    notify: UnixListener,
    agent_ask: UnixListener,
    fido_ask: UnixListener,
    /// PipeWire's sockets, named by their file names.
    pipewire: Vec<(String, UnixListener)>,
}

/// Like `listen`, for PipeWire: the fd's name is the socket's file name, and `PATH.lock` is
/// there, empty, for PipeWire to open read-only and lock.
fn listen_locked(path: &Path) -> Result<(String, UnixListener), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: no file name", path.display()))?
        .to_owned();
    let listener = listen(path)?;
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    // Ours afresh, like the socket: one left by a PipeWire that bound for itself is its own.
    let _ = fs::remove_file(&lock);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .map_err(|e| format!("{}: {e}", Path::new(&lock).display()))?;
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod {}: {e}", Path::new(&lock).display()))?;
    Ok((name, listener))
}

/// Like `listen`, a `SOCK_SEQPACKET` listener.
fn listen_seqpacket(path: &Path) -> Result<UnixListener, String> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let _ = fs::remove_file(path);
    let sock = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("socket: {e}"))?;
    let addr = SocketAddrUnix::new(path).map_err(|e| format!("{}: {e}", path.display()))?;
    rustix::net::bind(&sock, &addr).map_err(|e| format!("bind {}: {e}", path.display()))?;
    rustix::net::listen(&sock, 64).map_err(|e| format!("listen on {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    Ok(UnixListener::from(sock))
}

/// The documents mount, fresh for this set: a FUSE connection whose serving end goes to
/// drv-files as fd `fuse` (drv 1.0 only).
fn mount_docs(at: &Path, uid: u32, gid: u32) -> Result<OwnedFd, String> {
    let target = CString::new(at.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: a NUL-terminated path; a stale mount from the last set is the expected case.
    unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
    fs::create_dir_all(at).map_err(|e| format!("mkdir {}: {e}", at.display()))?;
    let fuse = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .map_err(|e| format!("open /dev/fuse: {e}"))?;
    let data = CString::new(format!(
        "fd={},rootmode=40000,user_id={uid},group_id={gid},allow_other,default_permissions",
        fuse.as_raw_fd()
    ))
    .map_err(|e| e.to_string())?;
    // SAFETY: NUL-terminated strings, flags and data as mount(2) wants them.
    let rc = unsafe {
        libc::mount(
            c"drv-doc".as_ptr(),
            target.as_ptr(),
            c"fuse".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            data.as_ptr().cast(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "mount fuse on {}: {}",
            at.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(OwnedFd::from(fuse))
}

/// Every link is a socketpair made here; each member gets its ends by name (drv 1.0).
struct Links {
    compositor_seat: (OwnedFd, OwnedFd),
    compositor_auth: (OwnedFd, OwnedFd),
    compositor_gpu: (OwnedFd, OwnedFd),
    compositor_appd: (OwnedFd, OwnedFd),
    /// The compositor's poke line to the shell: a byte per `show-launcher`.
    compositor_menu: (OwnedFd, OwnedFd),
    /// The compositor's key line to drv-keys: a line per media key.
    compositor_keys: (OwnedFd, OwnedFd),
    /// The cast line: drv-cast starts and stops what the person consented to.
    compositor_cast: (OwnedFd, OwnedFd),
    /// The shell's Wayland connection: session-lock and layer-shell.
    shell_client: (OwnedFd, OwnedFd),
    /// The shell's launch channel: the menu starts apps.
    shell_appd: (OwnedFd, OwnedFd),
    /// The shell's line to drv-authd: the lock screen's PIN goes there.
    shell_auth: (OwnedFd, OwnedFd),
    /// drv-cast asks the person at the shell: screen picks, device consent.
    cast_shell: (OwnedFd, OwnedFd),
    /// The ssh agent asks the person at the shell: the authenticator's PIN and touch.
    agent_shell: (OwnedFd, OwnedFd),
    /// The FIDO door asks the same way.
    fido_shell: (OwnedFd, OwnedFd),
    /// drv-files' Wayland connection: layer-shell for the chooser.
    files_client: (OwnedFd, OwnedFd),
    appd_forker: (OwnedFd, OwnedFd),
}

impl Links {
    fn make() -> Result<Self, String> {
        let seq = || seqpacket_pair().map_err(|e| format!("socketpair: {e}"));
        let stream = || stream_pair().map_err(|e| format!("socketpair: {e}"));
        Ok(Self {
            compositor_seat: seq()?,
            compositor_auth: seq()?,
            compositor_gpu: stream()?,
            compositor_appd: stream()?,
            compositor_menu: stream()?,
            compositor_keys: stream()?,
            compositor_cast: seq()?,
            shell_client: stream()?,
            shell_appd: stream()?,
            shell_auth: seq()?,
            cast_shell: seq()?,
            agent_shell: seq()?,
            fido_shell: seq()?,
            files_client: stream()?,
            appd_forker: seq()?,
        })
    }
}

/// Dom0 internal socketpairs for pure drv 2.0 mode (no `appd`, `forker`, `agent`, or `fido` pairs).
struct LinksDrv2 {
    compositor_seat: (OwnedFd, OwnedFd),
    compositor_auth: (OwnedFd, OwnedFd),
    compositor_gpu: (OwnedFd, OwnedFd),
    compositor_menu: (OwnedFd, OwnedFd),
    compositor_keys: (OwnedFd, OwnedFd),
    compositor_cast: (OwnedFd, OwnedFd),
    shell_client: (OwnedFd, OwnedFd),
    shell_auth: (OwnedFd, OwnedFd),
    cast_shell: (OwnedFd, OwnedFd),
    files_client: (OwnedFd, OwnedFd),
}

impl LinksDrv2 {
    fn make() -> Result<Self, String> {
        let seq = || seqpacket_pair().map_err(|e| format!("socketpair: {e}"));
        let stream = || stream_pair().map_err(|e| format!("socketpair: {e}"));
        Ok(Self {
            compositor_seat: seq()?,
            compositor_auth: seq()?,
            compositor_gpu: stream()?,
            compositor_menu: stream()?,
            compositor_keys: stream()?,
            compositor_cast: seq()?,
            shell_client: stream()?,
            shell_auth: seq()?,
            cast_shell: seq()?,
            files_client: stream()?,
        })
    }
}

type Group = Vec<(&'static str, Child)>;

fn spawn_members<'a>(
    cgroups: &Cgroups,
    members: Vec<(&'static str, &'a Service, Vec<(&'a str, BorrowedFd<'a>)>)>,
) -> Result<Group, String> {
    let mut children: Group = Vec::new();
    for (name, service, fds) in members {
        match start_service(service, &fds, &cgroups.set_procs) {
            Ok(child) => {
                drv_os::say!(
                    "drv-supervisor: {name} running as uid {}, pid {}",
                    service.uid,
                    child.id()
                );
                children.push((name, child));
            }
            Err(err) => {
                stop_set(cgroups, children);
                return Err(err);
            }
        }
    }
    Ok(children)
}

/// Starts the drv 1.0 set in order; a member that fails to start takes the ones already up down.
fn start_set(
    set: &Set,
    cgroups: &Cgroups,
    listener: &UnixListener,
    doors: &Doors,
    docs: &Path,
) -> Result<Group, String> {
    let l = Links::make()?;
    let fuse = mount_docs(docs, set.files.uid, set.files.gid)?;
    let members: Vec<(&'static str, &Service, Vec<(&str, BorrowedFd<'_>)>)> = vec![
        (
            "drv-seatd",
            &set.seatd,
            vec![("compositor", l.compositor_seat.1.as_fd())],
        ),
        (
            "drv-authd",
            &set.authd,
            vec![
                ("compositor", l.compositor_auth.1.as_fd()),
                ("locker", l.shell_auth.1.as_fd()),
            ],
        ),
        (
            "compositor-gpu",
            &set.gpu,
            vec![("compositor", l.compositor_gpu.1.as_fd())],
        ),
        (
            "compositor",
            &set.compositor,
            vec![
                ("seat", l.compositor_seat.0.as_fd()),
                ("auth", l.compositor_auth.0.as_fd()),
                ("gpu", l.compositor_gpu.0.as_fd()),
                ("appd", l.compositor_appd.0.as_fd()),
                ("menu", l.compositor_menu.0.as_fd()),
                ("keys", l.compositor_keys.0.as_fd()),
                ("shell-client", l.shell_client.0.as_fd()),
                ("files-client", l.files_client.0.as_fd()),
                ("cast", l.compositor_cast.0.as_fd()),
                ("apps", doors.apps.as_fd()),
            ],
        ),
        // drv-files serves the documents mount: anything that touches it (the forker,
        // cloning the doors for an app's root) blocks until it answers, so it comes first.
        (
            "drv-files",
            &set.files,
            vec![
                ("wayland", l.files_client.1.as_fd()),
                ("fuse", fuse.as_fd()),
                ("listener", doors.files.as_fd()),
            ],
        ),
        // The forker and drv-appd before the services that ask drv-appd who their callers
        // are.
        (
            "drv-forker",
            &set.forker,
            vec![("channel", l.appd_forker.1.as_fd())],
        ),
        (
            "drv-appd",
            &set.appd,
            vec![
                ("listener", listener.as_fd()),
                ("channel", l.appd_forker.0.as_fd()),
                ("compositor", l.compositor_appd.1.as_fd()),
                ("shell", l.shell_appd.1.as_fd()),
            ],
        ),
        (
            "drv-shell",
            &set.shell,
            vec![
                ("wayland", l.shell_client.1.as_fd()),
                ("auth", l.shell_auth.0.as_fd()),
                ("appd", l.shell_appd.0.as_fd()),
                ("poke", l.compositor_menu.1.as_fd()),
                ("cast", l.cast_shell.1.as_fd()),
                ("agent", l.agent_shell.1.as_fd()),
                ("fido", l.fido_shell.1.as_fd()),
                ("listener", doors.notify.as_fd()),
            ],
        ),
        (
            "drv-cast",
            &set.cast,
            vec![
                ("compositor", l.compositor_cast.1.as_fd()),
                ("shell", l.cast_shell.0.as_fd()),
                ("listener", doors.cast.as_fd()),
            ],
        ),
        // Their doors' uid checks are their own; the wires are for the person's PIN and
        // touch, asked at the shell.
        (
            "drv-agent",
            &set.agent,
            vec![
                ("shell", l.agent_shell.0.as_fd()),
                ("listener", doors.agent.as_fd()),
            ],
        ),
        (
            "drv-fido",
            &set.fido,
            vec![
                ("shell", l.fido_shell.0.as_fd()),
                ("listener", doors.fido.as_fd()),
            ],
        ),
        (
            "drv-keys",
            &set.keys,
            vec![("compositor", l.compositor_keys.1.as_fd())],
        ),
        // Last: everything that talks to PipeWire waits in its sockets' backlogs until then.
        (
            "pipewire",
            &set.pipewire,
            doors
                .pipewire
                .iter()
                .map(|(name, l)| (name.as_str(), l.as_fd()))
                .collect(),
        ),
        ("wireplumber", &set.wireplumber, vec![]),
    ];
    spawn_members(cgroups, members)
}

/// Starts the pure drv 2.0 set in order (no `drv-appd`, `drv-forker`, FUSE, or Dom0
/// `drv-agent`/`drv-fido`).
fn start_set_drv2(
    set: &SetDrv2,
    cgroups: &Cgroups,
    doors: &DoorsDrv2,
) -> Result<Group, String> {
    let l = LinksDrv2::make()?;
    let mut members: Vec<(&'static str, &Service, Vec<(&str, BorrowedFd<'_>)>)> = vec![
        (
            "drv-seatd",
            &set.seatd,
            vec![("compositor", l.compositor_seat.1.as_fd())],
        ),
        (
            "drv-authd",
            &set.authd,
            vec![
                ("compositor", l.compositor_auth.1.as_fd()),
                ("locker", l.shell_auth.1.as_fd()),
            ],
        ),
        (
            "compositor-gpu",
            &set.gpu,
            vec![("compositor", l.compositor_gpu.1.as_fd())],
        ),
        (
            "compositor",
            &set.compositor,
            vec![
                ("seat", l.compositor_seat.0.as_fd()),
                ("auth", l.compositor_auth.0.as_fd()),
                ("gpu", l.compositor_gpu.0.as_fd()),
                ("menu", l.compositor_menu.0.as_fd()),
                ("keys", l.compositor_keys.0.as_fd()),
                ("shell-client", l.shell_client.0.as_fd()),
                ("files-client", l.files_client.0.as_fd()),
                ("cast", l.compositor_cast.0.as_fd()),
            ],
        ),
        (
            "drv-files",
            &set.files,
            vec![
                ("wayland", l.files_client.1.as_fd()),
                ("listener", doors.files.as_fd()),
            ],
        ),
        (
            "drv-shell",
            &set.shell,
            vec![
                ("wayland", l.shell_client.1.as_fd()),
                ("auth", l.shell_auth.0.as_fd()),
                ("poke", l.compositor_menu.1.as_fd()),
                ("cast", l.cast_shell.1.as_fd()),
                ("agent-ask", doors.agent_ask.as_fd()),
                ("fido-ask", doors.fido_ask.as_fd()),
                ("listener", doors.notify.as_fd()),
            ],
        ),
        (
            "drv-cast",
            &set.cast,
            vec![
                ("compositor", l.compositor_cast.1.as_fd()),
                ("shell", l.cast_shell.0.as_fd()),
                ("listener", doors.cast.as_fd()),
            ],
        ),
        (
            "drv-keys",
            &set.keys,
            vec![("compositor", l.compositor_keys.1.as_fd())],
        ),
        (
            "pipewire",
            &set.pipewire,
            doors
                .pipewire
                .iter()
                .map(|(name, l)| (name.as_str(), l.as_fd()))
                .collect(),
        ),
        ("wireplumber", &set.wireplumber, vec![]),
    ];
    if let Some(net_broker) = &set.net_broker {
        members.push(("drv-net-broker", net_broker, vec![]));
    }
    members.push(("drv-vmd", &set.vmd, vec![]));
    spawn_members(cgroups, members)
}

/// The apps first (one cgroup write), then every member of the set (one more), then the
/// reaping.
fn stop_set(cgroups: &Cgroups, children: Group) {
    if let Err(err) = cgroups.kill_apps() {
        drv_os::say!("drv-supervisor: killing the apps: {err}");
    }
    if let Err(err) = cgroups.kill_set() {
        drv_os::say!("drv-supervisor: killing the set: {err}");
    }
    for (_, mut child) in children {
        let _ = child.wait();
    }
}

/// Waits for the first of the group to exit, then names every member already gone, with
/// how ("compositor-gpu (signal 9), compositor (exit status 1)"): a member's death takes
/// its peers down within the same instant, and which exited first says nothing about who
/// died first. The children are not reaped here (waiting on a `&Child` is not possible);
/// `stop_set` reaps them all.
fn wait_first(children: &Group) -> String {
    use rustix::process::{waitid, WaitId, WaitIdOptions};
    loop {
        match waitid(WaitId::All, WaitIdOptions::EXITED | WaitIdOptions::NOWAIT) {
            Ok(_) => break,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return format!("? (waitid: {e})"),
        }
    }
    // A moment for the cascade, so the report has the cause and not only its first victim.
    thread::sleep(Duration::from_millis(200));
    let gone: Vec<String> = children
        .iter()
        .filter_map(|(name, child)| {
            exited(child.id() as i32, libc::WNOHANG).map(|how| format!("{name} ({how})"))
        })
        .collect();
    if gone.is_empty() {
        "? (lost)".to_owned()
    } else {
        gone.join(", ")
    }
}

/// Whether `pid` has exited, and how, without reaping it. `flags` adds `WNOHANG` to poll.
fn exited(pid: i32, flags: libc::c_int) -> Option<String> {
    // SAFETY: waitid with WNOWAIT leaves the child for `Child::wait` to reap.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | flags,
        )
    };
    // SAFETY: a successful waitid filled the child fields.
    if rc != 0 || unsafe { info.si_pid() } == 0 {
        return None;
    }
    let status = unsafe { info.si_status() };
    Some(match info.si_code {
        libc::CLD_EXITED => format!("exit status {status}"),
        libc::CLD_DUMPED => format!("signal {status}, core dumped"),
        _ => format!("signal {status}"),
    })
}

/// A service from the command line: its user must exist and must not be root.
fn service(
    name: &str,
    user: &str,
    exec: &str,
    env: &[String],
    dirs: &[String],
    caps: &[String],
    expose: &[PathBuf],
) -> Result<Service, String> {
    let (uid, gid) = user_ids(user)?;
    if uid == 0 {
        return Err(format!("{name} must not be root"));
    }
    let mut env = env
        .iter()
        .map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .ok_or_else(|| format!("{name}: env {kv:?} is not NAME=VALUE"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if matches!(name, "drv-appd" | "drv-forker" | "drv-vmd" | "drv-net-broker") {
        for (k, v) in base_env() {
            ensure_env(&mut env, &k, &v);
        }
    }
    let dirs = dirs
        .iter()
        .map(|d| {
            let (path, mode) = d
                .split_once(':')
                .ok_or_else(|| format!("{name}: dir {d:?} is not PATH:MODE"))?;
            let mode =
                u32::from_str_radix(mode, 8).map_err(|e| format!("{name}: mode {mode:?}: {e}"))?;
            Ok((PathBuf::from(path), mode))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut capset = CapabilitySet::empty();
    for cap in caps {
        capset |= capability(cap).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(Service {
        name: name.to_owned(),
        uid,
        gid,
        groups: user_groups(user, gid)?,
        argv: exec.split_whitespace().map(String::from).collect(),
        env,
        dirs,
        binds: Vec::new(),
        caps: capset,
        expose: expose.to_vec(),
        // Only the forker (drv 1.0), drv-vmd and drv-net-broker (drv 2.0) keep the host's
        // network namespace. Nobody else in the set talks to anything but its fds and sockets.
        network: matches!(name, "drv-forker" | "drv-vmd" | "drv-net-broker"),
        cgroups: matches!(name, "drv-forker" | "drv-vmd"),
        // The media keys write the backlight; nobody else touches sysfs.
        writable_sys: name == "drv-keys",
        nix_daemon: name == "drv-forker",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drv2_cli_does_not_require_drv1_services() {
        let args = Args::try_parse_from([
            "drv-supervisor",
            "--drv2",
            "--seatd-user",
            "drv-seatd",
            "--seatd-exec",
            "drv-seatd",
            "--authd-user",
            "drv-authd",
            "--authd-exec",
            "drv-authd",
            "--compositor-user",
            "drv-compositor",
            "--compositor-exec",
            "niri",
            "--gpu-user",
            "drv-gpu",
            "--gpu-exec",
            "niri gpu-process --mode drm",
            "--shell-user",
            "drv-shell",
            "--shell-exec",
            "drv-shell",
            "--files-user",
            "drv-files",
            "--files-exec",
            "drv-files --files /var/lib/drv/files",
            "--cast-user",
            "drv-cast",
            "--cast-exec",
            "drv-cast",
            "--keys-user",
            "drv-keys",
            "--keys-exec",
            "drv-keys",
            "--pipewire-user",
            "drv-pw",
            "--pipewire-exec",
            "pipewire",
            "--wireplumber-user",
            "drv-wp",
            "--wireplumber-exec",
            "wireplumber",
            "--vmd-user",
            "drv-vmd",
            "--vmd-exec",
            "drv-vmd",
            "--vmd-cap",
            "net_admin",
            "--vmd-dir",
            "/var/lib/drv2:750",
            "--vmd-expose",
            "/run/drv2",
            "--vmd-env",
            "RUST_LOG=info",
            "--net-broker-user",
            "drv-net",
            "--net-broker-exec",
            "drv-net-broker",
            "--niri-admin-sock",
            "/run/drv2/niri-admin.sock",
            "--vmd-sock",
            "/run/drv2/vmd.sock",
            "--agent-ask-socket",
            "/run/drv/agent-ask.sock",
            "--fido-ask-socket",
            "/run/drv/fido-ask.sock",
        ])
        .unwrap();
        assert!(args.drv2);
        assert!(args.appd_exec.is_none());
        assert!(args.forker_user.is_none());
        assert!(args.agent_user.is_none());
        assert!(args.fido_user.is_none());
        assert_eq!(args.vmd_user.as_deref(), Some("drv-vmd"));
        assert_eq!(args.net_broker_user.as_deref(), Some("drv-net"));
        assert_eq!(args.agent_ask_socket, PathBuf::from("/run/drv/agent-ask.sock"));
        assert_eq!(args.fido_ask_socket, PathBuf::from("/run/drv/fido-ask.sock"));
    }

    #[test]
    fn apply_drv2_wiring_injects_flags_and_env_without_duplicating() {
        let dummy = |name: &str, argv: &[&str]| Service {
            name: name.to_owned(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            env: Vec::new(),
            dirs: Vec::new(),
            binds: Vec::new(),
            caps: CapabilitySet::empty(),
            expose: Vec::new(),
            network: false,
            cgroups: false,
            writable_sys: false,
            nix_daemon: false,
        };
        let mut compositor = dummy("compositor", &["niri"]);
        let mut shell = dummy("drv-shell", &["drv-shell"]);
        let mut files = dummy("drv-files", &["drv-files", "--files", "/data"]);
        let mut cast = dummy("drv-cast", &["drv-cast"]);
        let mut vmd = dummy("drv-vmd", &["drv-vmd"]);

        apply_drv2_wiring(
            &mut compositor,
            &mut shell,
            &mut files,
            &mut cast,
            &mut vmd,
            Path::new("/run/drv2/niri-admin.sock"),
            Path::new("/run/drv2/vmd.sock"),
        );

        assert_eq!(
            compositor.argv,
            vec!["niri", "--drv2-admin-sock", "/run/drv2/niri-admin.sock"]
        );
        assert!(compositor
            .env
            .contains(&("DRV2_VMD_SOCK".to_owned(), "/run/drv2/vmd.sock".to_owned())));
        assert_eq!(shell.argv, vec!["drv-shell", "--vmd-sock", "/run/drv2/vmd.sock"]);
        assert_eq!(
            files.argv,
            vec![
                "drv-files",
                "--files",
                "/data",
                "--mode",
                "reflink",
                "--vmd-sock",
                "/run/drv2/vmd.sock"
            ]
        );
        assert!(cast
            .env
            .contains(&("DRV2_VMD_SOCK".to_owned(), "/run/drv2/vmd.sock".to_owned())));
        assert!(vmd.env.contains(&(
            "DRV2_NIRI_ADMIN_SOCK".to_owned(),
            "/run/drv2/niri-admin.sock".to_owned()
        )));
    }
}
