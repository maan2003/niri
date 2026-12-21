//! An app-facing service's door: a world-connectable `SOCK_SEQPACKET` or `SOCK_STREAM`
//! socket (the supervisor made and bound it) where every connection is keyed on the peer
//! UID (`SO_PEERCRED`) and on what `drv-appd` (drv 1.0) or `drv-vmd` (drv 2.0) says that
//! UID is. The app never names itself, and an unknown UID is refused at accept.
//!
//! In `sys-vault` VM mode (`drv-agent`, `drv-fido`), Dom0 `drv-vmd` authenticates the
//! originating app VM and writes a single newline-terminated [`VaultPeer`] JSON header on
//! the accepted `AF_VSOCK` / `AF_UNIX` `SOCK_STREAM` connection before forwarding the app
//! protocol bytes.

use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::{AppPolicy, PolicyClient};

const VMD_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_VAULT_HEADER_BYTES: usize = 16 * 1024;

/// The uid on the other end of a connected Unix socket.
pub fn peer_uid(sock: impl AsFd) -> io::Result<u32> {
    Ok(rustix::net::sockopt::socket_peercred(sock)?.uid.as_raw())
}

enum Backend {
    Appd(Mutex<PolicyClient>),
    Vmd(PathBuf),
}

pub struct Door {
    backend: Backend,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum VmdRequest<'a> {
    List,
    OpenUri { uri: &'a str },
}

#[derive(Debug, Clone, Deserialize)]
struct VmdApp {
    name: String,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gpu: bool,
    #[serde(default)]
    agent: bool,
    #[serde(default)]
    fido: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    opens: Vec<String>,
}

#[derive(Deserialize)]
struct VmdListResponse {
    ok: bool,
    #[serde(default)]
    apps: Vec<VmdApp>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct VmdStatusResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

fn vmd_roundtrip<R: for<'de> Deserialize<'de>>(
    sock_path: &Path,
    req: &VmdRequest<'_>,
) -> io::Result<R> {
    let mut stream = UnixStream::connect(sock_path)?;
    let _ = stream.set_read_timeout(Some(VMD_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(VMD_IO_TIMEOUT));

    let mut payload =
        serde_json::to_vec(req).map_err(|e| io::Error::other(e.to_string()))?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "drv-vmd closed connection before replying",
        ));
    }
    serde_json::from_str(&line)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

fn vmd_list(sock_path: &Path) -> io::Result<Vec<VmdApp>> {
    let resp: VmdListResponse = vmd_roundtrip(sock_path, &VmdRequest::List)?;
    if !resp.ok {
        return Err(io::Error::other(
            resp.error
                .unwrap_or_else(|| "drv-vmd list failed".to_owned()),
        ));
    }
    Ok(resp.apps)
}

/// Requests `drv-vmd` to open `uri` via `{"op":"open_uri","uri":"..."}\n`.
pub fn vmd_open_uri(sock_path: &Path, uri: &str) -> io::Result<()> {
    let resp: VmdStatusResponse = vmd_roundtrip(sock_path, &VmdRequest::OpenUri { uri })?;
    if !resp.ok {
        return Err(io::Error::other(
            resp.error
                .unwrap_or_else(|| "drv-vmd open_uri failed".to_owned()),
        ));
    }
    Ok(())
}

/// Authenticated peer header sent by Dom0 `drv-vmd` to `sys-vault` services (`drv-agent`,
/// `drv-fido`) as the first newline-terminated JSON line on each accepted connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPeer {
    pub uid: u32,
    pub app: String,
    #[serde(default)]
    pub agent: bool,
    #[serde(default)]
    pub fido: Vec<String>,
}

impl VaultPeer {
    pub fn into_policy(self) -> (u32, AppPolicy) {
        let policy = AppPolicy {
            name: self.app,
            gpu: false,
            globals: Vec::new(),
            grants: Vec::new(),
            icon: None,
            agent: self.agent,
            fido: self.fido,
        };
        (self.uid, policy)
    }
}

/// Reads a single newline-terminated [`VaultPeer`] JSON line from `sock` byte-by-byte so
/// no subsequent protocol bytes are buffered or lost.
pub fn read_vault_peer(sock: impl AsFd) -> io::Result<(u32, AppPolicy)> {
    let sock = sock.as_fd();
    let mut line = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        match rustix::io::read(sock, &mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed before vault header",
                ));
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    line.push(byte[0]);
                }
                if line.len() > MAX_VAULT_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vault peer header exceeds maximum length",
                    ));
                }
            }
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    let peer: VaultPeer = serde_json::from_slice(&line)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vault header: {e}")))?;
    if peer.app.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vault header has empty app name",
        ));
    }
    Ok(peer.into_policy())
}

impl Door {
    /// Connects to `drv-vmd` when `DRV2_VMD_SOCK` is set (or `DRV_APPD_SOCKET` is unset
    /// and `/run/drv2/vmd.sock` exists); otherwise connects to `drv-appd`'s public socket
    /// (`DRV_APPD_SOCKET`, else `/run/drv/appd.sock`). Retries briefly on startup while
    /// the daemon is coming up.
    pub fn open() -> io::Result<Self> {
        let vmd_path = std::env::var_os(crate::env::VMD_SOCK)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                if std::env::var_os(crate::env::APPD_SOCKET).is_none()
                    && Path::new(crate::env::DEFAULT_VMD_SOCK).exists()
                {
                    Some(PathBuf::from(crate::env::DEFAULT_VMD_SOCK))
                } else {
                    None
                }
            });
        if let Some(path) = vmd_path {
            return Self::open_vmd(path);
        }

        let path = std::env::var_os(crate::env::APPD_SOCKET)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/drv/appd.sock"));
        let mut tries = 0;
        let appd = loop {
            match PolicyClient::connect(path.clone()) {
                Ok(appd) => break appd,
                Err(err) if tries < 60 => {
                    tries += 1;
                    eprintln!("drv-appd not answering yet ({err}); retrying");
                    thread::sleep(Duration::from_millis(500));
                }
                Err(err) => return Err(err),
            }
        };
        Ok(Self {
            backend: Backend::Appd(Mutex::new(appd)),
        })
    }

    /// Opens a `Door` backed directly by `drv-vmd` at `path`, retrying briefly on startup
    /// until `drv-vmd` answers `{"op":"list"}`.
    pub fn open_vmd(path: PathBuf) -> io::Result<Self> {
        let mut tries = 0;
        loop {
            match vmd_list(&path) {
                Ok(_) => {
                    return Ok(Self {
                        backend: Backend::Vmd(path),
                    });
                }
                Err(err) if tries < 60 => {
                    tries += 1;
                    eprintln!("drv-vmd not answering yet ({err}); retrying");
                    thread::sleep(Duration::from_millis(500));
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Who `uid` is, by `drv-appd` or `drv-vmd`. An unknown UID is an error: not an app.
    pub fn who(&self, uid: u32) -> io::Result<Arc<AppPolicy>> {
        match &self.backend {
            Backend::Appd(appd) => {
                let policy = appd.lock().unwrap().lookup(uid)?;
                if *policy == AppPolicy::unknown() {
                    return Err(io::Error::other(format!("uid {uid} is not an app")));
                }
                Ok(policy)
            }
            Backend::Vmd(path) => {
                if uid == 0 {
                    return Err(io::Error::other("uid 0 is not an app"));
                }
                let apps = vmd_list(path)?;
                let app = apps
                    .into_iter()
                    .find(|a| a.uid == uid)
                    .ok_or_else(|| io::Error::other(format!("uid {uid} is not an app")))?;
                Ok(Arc::new(AppPolicy {
                    name: app.name,
                    gpu: app.gpu,
                    globals: Vec::new(),
                    grants: Vec::new(),
                    icon: None,
                    agent: app.agent,
                    fido: app.fido,
                }))
            }
        }
    }

    /// Accepts forever: `on` runs on its own thread for each connection that is an app,
    /// with the socket, the uid and the record. `tag` prefixes the log.
    pub fn serve(
        self: Arc<Self>,
        listener: UnixListener,
        tag: &'static str,
        on: impl Fn(OwnedFd, u32, Arc<AppPolicy>) + Send + Sync + 'static,
    ) -> io::Result<()> {
        let on = Arc::new(on);
        loop {
            let (stream, _) = listener.accept()?;
            let uid = match peer_uid(&stream) {
                Ok(uid) => uid,
                Err(err) => {
                    eprintln!("{tag}: no peer credentials: {err}");
                    continue;
                }
            };
            let policy = match self.who(uid) {
                Ok(policy) => policy,
                Err(err) => {
                    eprintln!("{tag}: refused uid {uid}: {err}");
                    continue;
                }
            };
            let on = on.clone();
            thread::spawn(move || on(OwnedFd::from(stream), uid, policy));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_sock(tag: &str) -> (PathBuf, PathBuf) {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "drv-policy-door-{tag}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("vmd.sock");
        (dir, sock)
    }

    #[test]
    fn door_vmd_uid_lookup_builds_app_policy() {
        let (dir, sock) = temp_sock("vmd-lookup");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            // open_vmd probe + 3 who() queries (uid 0 doesn't hit the socket)
            let mut reqs = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                reqs.push(line);
                let reply = concat!(
                    r#"{"ok":true,"apps":["#,
                    r#"{"name":"terminal","uid":100103,"gui":true,"gpu":true,"network":true,"disposable":false,"autostart":false,"agent":true,"fido":["https://*"],"opens":["http"]},"#,
                    r#"{"name":"notes","uid":100104,"gui":true}"#,
                    r#"],"vms":[]}"#,
                    "\n"
                );
                stream.write_all(reply.as_bytes()).unwrap();
            }
            reqs
        });

        let door = Door::open_vmd(sock.clone()).unwrap();

        let term = door.who(100103).unwrap();
        assert_eq!(term.name, "terminal");
        assert!(term.gpu);
        assert!(term.agent);
        assert_eq!(term.fido, vec!["https://*".to_owned()]);
        assert!(term.globals.is_empty());
        assert!(term.grants.is_empty());
        assert_eq!(term.icon, None);

        let notes = door.who(100104).unwrap();
        assert_eq!(notes.name, "notes");
        assert!(!notes.gpu);
        assert!(!notes.agent);
        assert!(notes.fido.is_empty());

        assert!(door.who(999999).is_err());
        assert!(door.who(0).is_err());

        let reqs = server.join().unwrap();
        assert_eq!(reqs, vec!["{\"op\":\"list\"}\n"; 4]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vmd_open_uri_roundtrip_ok_and_error() {
        let (dir, sock) = temp_sock("vmd-open-uri");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            let mut reqs = Vec::new();
            for reply in [
                "{\"ok\":true,\"vm_id\":\"browser-1\",\"pid\":123}\n",
                "{\"ok\":false,\"error\":\"no handler for scheme\"}\n",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                reqs.push(line);
                stream.write_all(reply.as_bytes()).unwrap();
            }
            reqs
        });

        vmd_open_uri(&sock, "https://example.com").unwrap();
        let err = vmd_open_uri(&sock, "foo://bar").unwrap_err();
        assert!(err.to_string().contains("no handler for scheme"));

        let reqs = server.join().unwrap();
        assert_eq!(
            reqs,
            vec![
                "{\"op\":\"open_uri\",\"uri\":\"https://example.com\"}\n".to_owned(),
                "{\"op\":\"open_uri\",\"uri\":\"foo://bar\"}\n".to_owned(),
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_vault_peer_preserves_trailing_stream_payload() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let header =
            b"{\"uid\":100103,\"app\":\"terminal\",\"agent\":true,\"fido\":[\"https://*\"]}\n";
        tx.write_all(header).unwrap();
        // Immediately follow with a length-prefixed postcard message on the same stream.
        crate::seq::send(&tx, &("payload", 7u32), &[]).unwrap();

        let (uid, policy) = read_vault_peer(&rx).unwrap();
        assert_eq!(uid, 100103);
        assert_eq!(policy.name, "terminal");
        assert!(policy.agent);
        assert_eq!(policy.fido, vec!["https://*".to_owned()]);

        let (msg, fds): ((String, u32), _) = crate::seq::recv(&rx).unwrap();
        assert_eq!(msg, ("payload".to_owned(), 7));
        assert!(fds.is_empty());
    }
}
