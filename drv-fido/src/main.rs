//! The FIDO door, a pure capability-FD (`drv-cap`) service that works identically on Host
//! (`AF_UNIX`) and inside a KVM `vault` VM (`AF_VSOCK`). It parses what apps send (WebAuthn
//! JSON) and what the USB bus answers (CTAP2 CBOR, through hidapi's C), so it lives apart
//! from the ssh agent, which holds keys: a bug here costs a restart, nothing else. The
//! authenticators' hidraw nodes are our group's by udev rule; the ssh agent is in it too.
//!
//! Ring 0 `drv` (or `drv-guestd` inside `vault`) passes two inherited FDs:
//! - `DRV_CTL_FD`: `SOCK_SEQPACKET` control link receiving `ControlMsg::Attach { peer, app,
//!   role: "fido", caps }` + 1 `SCM_RIGHTS` `server_cap_fd` (and `ControlMsg::Detach`).
//!   Each accepted connection speaks `drv_fido::wire` directly — zero JSON peer headers,
//!   zero port numbers, zero filesystem door sockets.
//! - `DRV_CAP_ASK_FD`: capability FD to Dom0 `drv-shell`, connected via 0-RTT
//!   `connect_cap(..., SockKind::Seqpacket)` for PIN, touch, and account-picker prompts.
//!
//! Web origins need the public suffix list (`DRV_FIDO_PSL`, a `public_suffix_list.dat`) to
//! check their relying party; without one they are refused.

mod ceremony;

use std::ffi::OsString;
use std::os::fd::AsRawFd;
use std::process;
use std::sync::Arc;

use drv_policy::cap::{self, SockKind};
use drv_shell::ask::Client as Shell;
use libwebauthn::ops::webauthn::psl::{DatFilePublicSuffixList, PublicSuffixList};

fn check_no_args<I>(args: I) -> Result<(), String>
where
    I: IntoIterator<Item = OsString>,
{
    if let Some(arg) = args.into_iter().nth(1) {
        return Err(format!("unknown argument {arg:?}"));
    }
    Ok(())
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
    check_no_args(std::env::args_os())?;
    let ctl_fd = cap::inherited_fd("DRV_CTL_FD")
        .map_err(|e| format!("DRV_CTL_FD: {e}"))?
        .ok_or_else(|| "DRV_CTL_FD is required".to_owned())?;
    let ask_cap_fd = cap::inherited_fd("DRV_CAP_ASK_FD")
        .map_err(|e| format!("DRV_CAP_ASK_FD: {e}"))?
        .ok_or_else(|| "DRV_CAP_ASK_FD is required".to_owned())?;

    let shell_fd = cap::connect_cap(ask_cap_fd.as_raw_fd(), SockKind::Seqpacket)
        .map_err(|e| format!("DRV_CAP_ASK_FD connect: {e}"))?;
    drop(ask_cap_fd);

    let shell = Shell::start(shell_fd, "drv-fido")?;
    let psl = load_psl()?;
    drv_os::say!("drv-fido: serving via DRV_CTL_FD");
    ceremony::serve_cap(ctl_fd, shell, psl).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_takes_no_legacy_listener_or_shell_sock_flags() {
        let mk = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(check_no_args(mk(&["drv-fido"])).is_ok());
        assert!(check_no_args(mk(&["drv-fido", "--vsock-listen", "6002"])).is_err());
        assert!(check_no_args(mk(&["drv-fido", "--unix-listen", "/tmp/fido.sock"])).is_err());
        assert!(check_no_args(mk(&["drv-fido", "--shell-sock", "/run/drv/fido-ask.sock"])).is_err());
        assert!(check_no_args(mk(&["drv-fido", "--unknown"])).is_err());
    }
}
