//! The FIDO door, a supervisor service of its own uid (or a `sys-vault` VM service in
//! drv 2.0). It parses what apps send (WebAuthn JSON) and what the USB bus answers (CTAP2
//! CBOR, through hidapi's C), so it lives apart from the ssh agent, which holds keys: a bug
//! here costs a restart, nothing else. The authenticators' hidraw nodes are our group's by
//! udev rule; the ssh agent is in it too.
//!
//! In supervisor mode, the door (`/run/drv/fido`, fd `listener`) is bound by the supervisor;
//! every connection is checked on `SO_PEERCRED` plus `drv-appd`/`drv-vmd`'s record for the
//! uid (`ceremony`). In `sys-vault` VM mode (`--vsock-listen` or `--unix-listen`), Dom0
//! `drv-vmd` writes a newline-terminated JSON peer header before forwarding the `drv-fido`
//! wire message, and prompts go to Dom0 `drv-shell` via `--shell-sock`.
//!
//! Web origins need the public suffix list (`DRV_FIDO_PSL`, a `public_suffix_list.dat`) to
//! check their relying party; without one they are refused.

mod ceremony;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Duration;

use drv_os::fds::Kind;
use drv_policy::door::Door as Appd;
use drv_shell::ask::Client as Shell;
use libwebauthn::ops::webauthn::psl::{DatFilePublicSuffixList, PublicSuffixList};

#[derive(Debug, Default, PartialEq, Eq)]
struct FidoArgs {
    vsock_listen: Option<u32>,
    unix_listen: Option<PathBuf>,
    shell_sock: Option<PathBuf>,
}

fn parse_args<I>(args: I) -> Result<FidoArgs, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut parsed = FidoArgs::default();
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--vsock-listen" {
            let val = iter
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| "--vsock-listen requires a port number".to_owned())?;
            parsed.vsock_listen = Some(
                val.parse::<u32>()
                    .map_err(|e| format!("invalid --vsock-listen port {val:?}: {e}"))?,
            );
        } else if arg == "--unix-listen" {
            let val = iter
                .next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "--unix-listen requires a socket path".to_owned())?;
            parsed.unix_listen = Some(PathBuf::from(val));
        } else if arg == "--shell-sock" {
            let val = iter
                .next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "--shell-sock requires a socket path".to_owned())?;
            parsed.shell_sock = Some(PathBuf::from(val));
        } else if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix("--vsock-listen=")
        {
            parsed.vsock_listen = Some(
                val.parse::<u32>()
                    .map_err(|e| format!("invalid --vsock-listen port {val:?}: {e}"))?,
            );
        } else if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix("--unix-listen=")
        {
            if val.is_empty() {
                return Err("--unix-listen requires a socket path".to_owned());
            }
            parsed.unix_listen = Some(PathBuf::from(val));
        } else if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix("--shell-sock=")
        {
            if val.is_empty() {
                return Err("--shell-sock requires a socket path".to_owned());
            }
            parsed.shell_sock = Some(PathBuf::from(val));
        } else {
            return Err(format!("unknown argument {arg:?}"));
        }
    }
    if parsed.vsock_listen.is_some() && parsed.unix_listen.is_some() {
        return Err("--vsock-listen and --unix-listen are mutually exclusive".to_owned());
    }
    Ok(parsed)
}

fn connect_shell_sock(path: &Path) -> Result<OwnedFd, String> {
    let mut tries = 0;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(OwnedFd::from(stream)),
            Err(err)
                if tries < 60
                    && matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
            {
                tries += 1;
                drv_os::say!(
                    "drv-fido: shell socket {} not ready yet ({err}); retrying",
                    path.display()
                );
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(err) => return Err(format!("{}: {err}", path.display())),
        }
    }
}

fn bind_unix_listener(path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let _ = fs::remove_file(path);
    UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_psl() -> Result<Option<Arc<dyn PublicSuffixList>>, String> {
    match std::env::var_os("DRV_FIDO_PSL") {
        Some(path) => Ok(Some(Arc::new(
            DatFilePublicSuffixList::from_path(&path)
                .map_err(|e| format!("the public suffix list {}: {e}", path.to_string_lossy()))?,
        ))),
        None => {
            drv_os::say!("drv-fido: no public suffix list (DRV_FIDO_PSL): web origins are refused");
            Ok(None)
        }
    }
}

fn main() {
    if let Err(err) = serve() {
        drv_os::say!("drv-fido: {err}");
        process::exit(1);
    }
}

fn serve() -> Result<(), String> {
    let args = parse_args(std::env::args_os())?;
    let vault_mode = args.vsock_listen.is_some() || args.unix_listen.is_some();

    if vault_mode {
        let shell_fd = match &args.shell_sock {
            Some(path) => connect_shell_sock(path)?,
            None => {
                let mut fds =
                    drv_os::fds::take().map_err(|e| format!("fds from the supervisor: {e}"))?;
                fds.socket("shell", Kind::Stream)
                    .or_else(|_| fds.socket("shell", Kind::SeqPacket))
                    .map_err(|e| e.to_string())?
            }
        };
        let shell = Shell::start(shell_fd, "drv-fido")?;
        let psl = load_psl()?;
        if let Some(port) = args.vsock_listen {
            let listener =
                drv_os::vsock::listen(port).map_err(|e| format!("vsock port {port}: {e}"))?;
            drv_os::say!("drv-fido: serving the vault door on vsock port {port}");
            return ceremony::serve_vault(move || drv_os::vsock::accept(&listener), shell, psl)
                .map_err(|e| e.to_string());
        }
        let path = args.unix_listen.expect("unix_listen set in vault mode");
        let listener = bind_unix_listener(&path)?;
        drv_os::say!("drv-fido: serving the vault door on {}", path.display());
        return ceremony::serve_vault(
            move || listener.accept().map(|(s, _)| OwnedFd::from(s)),
            shell,
            psl,
        )
        .map_err(|e| e.to_string());
    }

    let mut fds = drv_os::fds::take().map_err(|e| format!("fds from the supervisor: {e}"))?;
    let shell_fd = match &args.shell_sock {
        Some(path) => connect_shell_sock(path)?,
        None => fds
            .socket("shell", Kind::SeqPacket)
            .or_else(|_| fds.socket("shell", Kind::Stream))
            .map_err(|e| e.to_string())?,
    };
    let listener = fds
        .listener_any("listener")
        .map_err(|e| e.to_string())?;
    let appd = Arc::new(Appd::open().map_err(|e| format!("door: {e}"))?);
    let shell = Shell::start(shell_fd, "drv-fido")?;
    let psl = load_psl()?;
    drv_os::say!("drv-fido: serving the door");
    ceremony::serve(listener, appd, shell, psl).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_vsock_unix_and_shell_sock() {
        let mk = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(parse_args(mk(&["drv-fido"])).unwrap(), FidoArgs::default());
        assert_eq!(
            parse_args(mk(&[
                "drv-fido",
                "--vsock-listen",
                "6002",
                "--shell-sock",
                "/run/drv/fido-ask.sock",
            ]))
            .unwrap(),
            FidoArgs {
                vsock_listen: Some(6002),
                unix_listen: None,
                shell_sock: Some(PathBuf::from("/run/drv/fido-ask.sock")),
            }
        );
        assert_eq!(
            parse_args(mk(&[
                "drv-fido",
                "--unix-listen=/tmp/fido.sock",
                "--shell-sock=/tmp/ask.sock",
            ]))
            .unwrap(),
            FidoArgs {
                vsock_listen: None,
                unix_listen: Some(PathBuf::from("/tmp/fido.sock")),
                shell_sock: Some(PathBuf::from("/tmp/ask.sock")),
            }
        );
        assert!(parse_args(mk(&[
            "drv-fido",
            "--vsock-listen",
            "6002",
            "--unix-listen",
            "/tmp/fido.sock",
        ]))
        .is_err());
        assert!(parse_args(mk(&["drv-fido", "--vsock-listen", "nope"])).is_err());
        assert!(parse_args(mk(&["drv-fido", "--unknown"])).is_err());
    }
}
