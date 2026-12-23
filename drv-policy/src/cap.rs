//! Pure capability-FD IPC (`SCM_RIGHTS`) shared across Host (`AF_UNIX`) and Guest (`AF_VSOCK`).
//!
//! One single pattern everywhere in `drv`:
//! - **Control link (`drv` -> server):** `drv` sends `ControlMsg::Attach { peer, app, role, caps }`
//!   with 1 `SCM_RIGHTS` `SOCK_SEQPACKET` `server_cap_fd` (and passes the paired `client_cap_fd`
//!   to the client process or VM).
//! - **0-RTT Connect (client -> server):** client calls [`connect_cap`], which allocates a
//!   `socketpair(AF_UNIX | AF_VSOCK, SOCK_STREAM | SOCK_SEQPACKET)`, sends the peer end via
//!   `SCM_RIGHTS` over `client_cap_fd`, and immediately returns the local end.
//! - **Accept (server):** server calls [`accept_cap`] on `server_cap_fd`, receiving the new
//!   connected stream FD already authenticated by which `server_cap_fd` it arrived on.

use serde::{Deserialize, Serialize};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

/// Maximum FDs per `SCM_RIGHTS` message (matches kernel `VIRTIO_VSOCK_OP_PASS_FD` limit).
pub const MAX_FDS: usize = 8;

/// Maximum serialized control message size on a `SOCK_SEQPACKET` capability channel.
pub const MAX_MSG_BYTES: usize = 64 * 1024;

/// Bootstrap `AF_VSOCK` port where `drv-guestd` connects to receive its VM control channel
/// (`--vsock cid=<C>,ctl_fd=<N>`). The ONLY well-known port in the entire system.
pub const VSOCK_BOOTSTRAP_PORT: u32 = 1;

/// Host vsock CID (`VMADDR_CID_HOST`).
pub const VMADDR_CID_HOST: u32 = 2;

/// Control message sent ONLY by Ring 0 `drv` to servers over their control `SOCK_SEQPACKET` FD.
/// Detach happens automatically on kernel FD EOF (`POLLHUP` / `recv == 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlMsg {
    /// Introduce a peer with 1 accompanying `SCM_RIGHTS` `SOCK_SEQPACKET` capability FD,
    /// carrying the peer's unforgeable identity (`peer`, `app`, `role`) and privileges (`caps`).
    Attach {
        /// Unique peer/VM identifier (e.g. `"browser"`, `"disp-browser-1"`, `"host"`).
        peer: String,
        /// Configured app/unit name (e.g. `"browser"`, `"host"`, `"radio"`).
        app: String,
        /// Role of the attached capability (`"wayland"`, `"files"`, `"cast"`, `"notify"`,
        /// `"agent"`, `"fido"`, `"ask"`, `"agent-ask"`, `"fido-ask"`, `"open_uri"`, `"launcher"`,
        /// `"admin"`, `"guest"`, `"audio"`, `"usb"`, `"hci"`, `"nar"`).
        role: String,
        /// Optional fine-grained capability attributes (e.g. Wayland globals, FIDO origins,
        /// disposable flag).
        #[serde(default)]
        caps: PeerCaps,
    },
    /// Sent to `compositor_ctl` on manifest reload so `niri` reloads its config file
    /// without dropping Wayland clients or restarting.
    ReloadConfig,
    /// Sent to `compositor_ctl` with 1 `SCM_RIGHTS` connected stream FD so `niri` writes one
    /// newline-terminated JSON object of strictly numeric frame-timing and GPU telemetry
    /// (zero window titles, app IDs, screenshots, or input) and closes the stream.
    DiagMetrics,
}

/// Event sent asynchronously by the compositor (`niri`) back to Ring 0 `drv` over `DRV_CTL_FD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CompositorEvent {
    /// Sorted, deduplicated list of VM peer IDs currently visible on an active workspace
    /// (empty while the session is locked or monitors are powered off).
    VisiblePeers {
        #[serde(default)]
        peers: Vec<String>,
    },
}

/// Fine-grained capability metadata attached to a peer FD by Ring 0 `drv`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCaps {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fido_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disposable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// Socket type for capability pairs and connected streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockKind {
    Stream,
    Seqpacket,
}

impl SockKind {
    fn libc_type(self) -> libc::c_int {
        match self {
            SockKind::Stream => libc::SOCK_STREAM,
            SockKind::Seqpacket => libc::SOCK_SEQPACKET,
        }
    }
}

/// Creates a connected `AF_UNIX` `socketpair` with `SOCK_CLOEXEC`.
pub fn unix_pair(kind: SockKind) -> io::Result<(OwnedFd, OwnedFd)> {
    socketpair_domain(libc::AF_UNIX, kind)
}

/// Creates a connected `AF_VSOCK` `socketpair` with `SOCK_CLOEXEC` (guest kernel extension).
pub fn vsock_pair(kind: SockKind) -> io::Result<(OwnedFd, OwnedFd)> {
    socketpair_domain(libc::AF_VSOCK, kind)
}

/// Creates a `socketpair` in the given address family (`AF_UNIX` or `AF_VSOCK`).
pub fn socketpair_domain(domain: libc::c_int, kind: SockKind) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1 as libc::c_int; 2];
    let rc = unsafe {
        libc::socketpair(
            domain,
            kind.libc_type() | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
}

/// Queries the socket address family (`AF_UNIX` or `AF_VSOCK`) via `SO_DOMAIN`.
pub fn socket_domain(fd: RawFd) -> io::Result<libc::c_int> {
    let mut domain: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            &mut domain as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(domain)
}

/// Connects a guest `AF_VSOCK` socket to `(VMADDR_CID_HOST, port)`.
pub fn connect_vsock_host(port: u32, kind: SockKind) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_VSOCK, kind.libc_type() | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_vm = unsafe { mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = port;
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Sends a message payload along with `0..=MAX_FDS` `SCM_RIGHTS` FDs over an `AF_UNIX` or
/// `AF_VSOCK` socket.
pub fn send_msg_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    if fds.len() > MAX_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("too many FDs: {} > {MAX_FDS}", fds.len()),
        ));
    }
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS message requires at least 1 payload byte",
        ));
    }

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };

    // Align control buffer for cmsghdr.
    const CMSG_BUF_LEN: usize = 128;
    #[repr(C, align(8))]
    struct CmsgBuf([u8; CMSG_BUF_LEN]);
    let mut cmsg_buf = CmsgBuf([0u8; CMSG_BUF_LEN]);

    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let fds_bytes = mem::size_of_val(fds);
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) as usize };
        if space > CMSG_BUF_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control buffer overflow",
            ));
        }
        msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
            ptr::copy_nonoverlapping(
                fds.as_ptr() as *const u8,
                libc::CMSG_DATA(cmsg),
                fds_bytes,
            );
        }
    }

    loop {
        let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Receives a message payload and any attached `SCM_RIGHTS` FDs from an `AF_UNIX` or
/// `AF_VSOCK` socket. Returns `(0, vec![])` on clean EOF.
pub fn recv_msg_fds(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };

    const CMSG_BUF_LEN: usize = 256;
    #[repr(C, align(8))]
    struct CmsgBuf([u8; CMSG_BUF_LEN]);
    let mut cmsg_buf = CmsgBuf([0u8; CMSG_BUF_LEN]);

    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = CMSG_BUF_LEN as _;

    let n = loop {
        let rc = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break rc as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };

    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len > hdr_len {
                    let data_len = total_len - hdr_len;
                    let count = data_len / mem::size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    for i in 0..count {
                        let mut raw_fd: RawFd = -1;
                        ptr::copy_nonoverlapping(
                            data_ptr.add(i * mem::size_of::<RawFd>()),
                            &mut raw_fd as *mut RawFd as *mut u8,
                            mem::size_of::<RawFd>(),
                        );
                        if raw_fd >= 0 {
                            fds.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS control message truncated",
        ));
    }

    Ok((n, fds))
}

/// 0-RTT capability connect: opens a fresh stream/seqpacket connection over `cap_fd`
/// (works identically on Host `AF_UNIX` and Guest `AF_VSOCK`!).
pub fn connect_cap(cap_fd: RawFd, kind: SockKind) -> io::Result<OwnedFd> {
    let domain = socket_domain(cap_fd)?;
    let (local, remote) = socketpair_domain(domain, kind)?;
    send_msg_fds(cap_fd, &[1u8], &[remote.as_raw_fd()])?;
    drop(remote);
    Ok(local)
}

/// Server-side capability accept: receives the next connected stream/seqpacket FD from `cap_fd`.
/// Returns `Ok(None)` on clean EOF (client closed/exited).
pub fn accept_cap(cap_fd: RawFd) -> io::Result<Option<OwnedFd>> {
    let mut marker = [0u8; 64];
    let (n, mut fds) = recv_msg_fds(cap_fd, &mut marker)?;
    if n == 0 && fds.is_empty() {
        return Ok(None);
    }
    if fds.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 1 FD on capability accept, got {}", fds.len()),
        ));
    }
    Ok(Some(fds.remove(0)))
}

/// Sends a JSON [`ControlMsg`] with optional `SCM_RIGHTS` FDs over a `SOCK_SEQPACKET` control FD.
pub fn send_control(ctl_fd: RawFd, msg: &ControlMsg, fds: &[RawFd]) -> io::Result<()> {
    let bytes = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if bytes.len() > MAX_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control message exceeds MAX_MSG_BYTES",
        ));
    }
    send_msg_fds(ctl_fd, &bytes, fds)?;
    Ok(())
}

/// Receives a JSON [`ControlMsg`] and its accompanying `SCM_RIGHTS` FDs from a `SOCK_SEQPACKET`
/// control FD. Returns `Ok(None)` on clean EOF.
pub fn recv_control(ctl_fd: RawFd) -> io::Result<Option<(ControlMsg, Vec<OwnedFd>)>> {
    let mut buf = vec![0u8; MAX_MSG_BYTES];
    let (n, fds) = recv_msg_fds(ctl_fd, &mut buf)?;
    if n == 0 && fds.is_empty() {
        return Ok(None);
    }
    let msg: ControlMsg = serde_json::from_slice(&buf[..n])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(Some((msg, fds)))
}

/// Sends a JSON [`CompositorEvent`] non-blockingly (`MSG_NOSIGNAL | MSG_DONTWAIT`) over a
/// `SOCK_SEQPACKET` control FD from the compositor to Ring 0 `drv`.
pub fn send_compositor_event(fd: RawFd, ev: &CompositorEvent) -> io::Result<()> {
    let bytes = serde_json::to_vec(ev)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if bytes.len() > MAX_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "compositor event exceeds MAX_MSG_BYTES",
        ));
    }
    loop {
        let n = unsafe {
            libc::send(
                fd,
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            if (n as usize) != bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short send on compositor event",
                ));
            }
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Receives a JSON [`CompositorEvent`] from a `SOCK_SEQPACKET` control FD.
/// Returns `Ok(None)` on clean EOF.
pub fn recv_compositor_event(fd: RawFd) -> io::Result<Option<CompositorEvent>> {
    let mut buf = vec![0u8; MAX_MSG_BYTES];
    let (n, _fds) = recv_msg_fds(fd, &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    let ev: CompositorEvent = serde_json::from_slice(&buf[..n])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(Some(ev))
}

/// Reads an inherited capability FD number from an environment variable (e.g. `DRV_CTL_FD`).
pub fn inherited_fd(env_var: &str) -> io::Result<Option<OwnedFd>> {
    let Some(val) = std::env::var_os(env_var) else {
        return Ok(None);
    };
    let s = val.to_string_lossy();
    let raw: RawFd = s.trim().parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid FD in {env_var}={s:?}: {e}"),
        )
    })?;
    if raw < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("negative FD in {env_var}"),
        ));
    }
    // Ensure FD_CLOEXEC so children don't accidentally inherit it unless explicitly cleared.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    if flags >= 0 {
        unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(raw) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn control_attach_and_zero_rtt_stream_roundtrip() {
        let (drv_end, srv_end) = unix_pair(SockKind::Seqpacket).unwrap();
        let (srv_cap, cli_cap) = unix_pair(SockKind::Seqpacket).unwrap();

        let attach = ControlMsg::Attach {
            peer: "browser".into(),
            app: "browser".into(),
            role: "files".into(),
            caps: PeerCaps {
                fido_origins: vec!["github.com".into()],
                ..Default::default()
            },
        };
        send_control(drv_end.as_raw_fd(), &attach, &[srv_cap.as_raw_fd()]).unwrap();
        drop(srv_cap);

        let (got_msg, mut got_fds) = recv_control(srv_end.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got_msg, attach);
        assert_eq!(got_fds.len(), 1);
        let attached_cap = got_fds.remove(0);

        // Client connects 0-RTT and writes immediately before server accepts!
        let mut client_stream =
            UnixStream::from(connect_cap(cli_cap.as_raw_fd(), SockKind::Stream).unwrap());
        client_stream.write_all(b"hello-cap").unwrap();

        let mut server_stream =
            UnixStream::from(accept_cap(attached_cap.as_raw_fd()).unwrap().unwrap());
        let mut buf = [0u8; 9];
        server_stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello-cap");

        server_stream.write_all(b"ack!").unwrap();
        let mut ack = [0u8; 4];
        client_stream.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"ack!");

        // Closing client cap produces clean EOF on server accept.
        drop(cli_cap);
        assert!(accept_cap(attached_cap.as_raw_fd()).unwrap().is_none());
    }

    #[test]
    fn recursive_nested_capability_fd_passing() {
        let (drv_to_vault, vault_ctl) = unix_pair(SockKind::Seqpacket).unwrap();
        let (vault_cap, browser_cap) = unix_pair(SockKind::Seqpacket).unwrap();

        // 1. drv attaches browser's cap FD to vault.
        send_control(
            drv_to_vault.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "browser".into(),
                app: "browser".into(),
                role: "fido".into(),
                caps: PeerCaps {
                    fido_origins: vec!["github.com".into()],
                    ..Default::default()
                },
            },
            &[vault_cap.as_raw_fd()],
        )
        .unwrap();
        drop(vault_cap);

        let (_, mut fds) = recv_control(vault_ctl.as_raw_fd()).unwrap().unwrap();
        let vault_browser_cap = fds.remove(0);

        // 2. browser opens a SEQPACKET door stream to vault and passes a nested sub-FD!
        let browser_stream = connect_cap(browser_cap.as_raw_fd(), SockKind::Seqpacket).unwrap();
        let vault_stream = accept_cap(vault_browser_cap.as_raw_fd()).unwrap().unwrap();

        let (sub_a, sub_b) = unix_pair(SockKind::Stream).unwrap();
        send_msg_fds(browser_stream.as_raw_fd(), b"subcap", &[sub_b.as_raw_fd()]).unwrap();
        drop(sub_b);

        let mut hdr = [0u8; 16];
        let (n, mut sub_fds) = recv_msg_fds(vault_stream.as_raw_fd(), &mut hdr).unwrap();
        assert_eq!(&hdr[..n], b"subcap");
        assert_eq!(sub_fds.len(), 1);

        let mut sub_a_stream = UnixStream::from(sub_a);
        let mut sub_b_stream = UnixStream::from(sub_fds.remove(0));
        sub_a_stream.write_all(b"nested-ok").unwrap();
        let mut out = [0u8; 9];
        sub_b_stream.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"nested-ok");
    }

    #[test]
    fn control_eof_terminates_recv_control() {
        let (drv_end, srv_end) = unix_pair(SockKind::Seqpacket).unwrap();
        drop(drv_end);
        assert!(recv_control(srv_end.as_raw_fd()).unwrap().is_none());
    }

    #[test]
    fn control_reload_config_serde_and_roundtrip() {
        let json = serde_json::to_string(&ControlMsg::ReloadConfig).unwrap();
        assert_eq!(json, r#"{"op":"reload_config"}"#);
        let parsed: ControlMsg = serde_json::from_str(r#"{"op":"reload_config"}"#).unwrap();
        assert_eq!(parsed, ControlMsg::ReloadConfig);

        let (drv_end, srv_end) = unix_pair(SockKind::Seqpacket).unwrap();
        send_control(drv_end.as_raw_fd(), &ControlMsg::ReloadConfig, &[]).unwrap();
        let (got_msg, got_fds) = recv_control(srv_end.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got_msg, ControlMsg::ReloadConfig);
        assert!(got_fds.is_empty());
    }

    #[test]
    fn control_diag_metrics_serde_and_roundtrip() {
        let json = serde_json::to_string(&ControlMsg::DiagMetrics).unwrap();
        assert_eq!(json, r#"{"op":"diag_metrics"}"#);
        let parsed: ControlMsg = serde_json::from_str(r#"{"op":"diag_metrics"}"#).unwrap();
        assert_eq!(parsed, ControlMsg::DiagMetrics);

        let (drv_end, srv_end) = unix_pair(SockKind::Seqpacket).unwrap();
        let (diag_cli, diag_srv) = unix_pair(SockKind::Stream).unwrap();
        send_control(
            drv_end.as_raw_fd(),
            &ControlMsg::DiagMetrics,
            &[diag_srv.as_raw_fd()],
        )
        .unwrap();
        drop(diag_srv);
        let (got_msg, mut got_fds) = recv_control(srv_end.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got_msg, ControlMsg::DiagMetrics);
        assert_eq!(got_fds.len(), 1);
        let mut srv_stream = UnixStream::from(got_fds.remove(0));
        srv_stream.write_all(b"{\"ok\":true}\n").unwrap();
        drop(srv_stream);

        let mut cli_stream = UnixStream::from(diag_cli);
        let mut out = String::new();
        cli_stream.read_to_string(&mut out).unwrap();
        assert_eq!(out, "{\"ok\":true}\n");
    }

    #[test]
    fn compositor_event_visible_peers_serde_and_roundtrip() {
        let ev = CompositorEvent::VisiblePeers {
            peers: vec!["browser".into(), "work".into()],
        };
        let json = serde_json::to_string(&ev).unwrap();
        assert_eq!(json, r#"{"event":"visible_peers","peers":["browser","work"]}"#);
        let parsed: CompositorEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, ev);

        // Missing `peers` field defaults to empty Vec.
        let defaulted: CompositorEvent =
            serde_json::from_str(r#"{"event":"visible_peers"}"#).unwrap();
        assert_eq!(defaulted, CompositorEvent::VisiblePeers { peers: vec![] });

        let (drv_end, comp_end) = unix_pair(SockKind::Seqpacket).unwrap();
        send_compositor_event(comp_end.as_raw_fd(), &ev).unwrap();
        let got = recv_compositor_event(drv_end.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got, ev);

        let empty = CompositorEvent::VisiblePeers { peers: vec![] };
        send_compositor_event(comp_end.as_raw_fd(), &empty).unwrap();
        let got_empty = recv_compositor_event(drv_end.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got_empty, empty);

        // Clean EOF returns Ok(None).
        drop(comp_end);
        assert!(recv_compositor_event(drv_end.as_raw_fd()).unwrap().is_none());
    }
}
