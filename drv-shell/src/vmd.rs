//! Launcher client for Ring 0 `drv` (`DRV_CAP_LAUNCHER_FD` via 0-RTT `connect_cap`, with
//! optional `--vmd-sock` / `DRV2_VMD_SOCK` Unix-path fallback when unset).

use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use drv_policy::cap::{self, SockKind};
use serde::{Deserialize, Serialize};

/// Environment variable naming the capability FD for the launcher (`list` / `spawn`).
pub const ENV_CAP_LAUNCHER_FD: &str = "DRV_CAP_LAUNCHER_FD";

/// Optional fallback environment variable naming `drv-vmd`'s Unix socket path.
pub const ENV_VMD_SOCK: &str = "DRV2_VMD_SOCK";

/// Default fallback `drv-vmd` socket path when neither `DRV_CAP_LAUNCHER_FD` nor
/// `--vmd-sock` / `DRV2_VMD_SOCK` is set.
pub const DEFAULT_VMD_SOCK: &str = "/run/drv2/vmd.sock";

const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request<'a> {
    List,
    Spawn {
        app: &'a str,
        #[serde(skip_serializing_if = "slice_is_empty")]
        args: &'a [String],
    },
}

fn slice_is_empty(s: &[String]) -> bool {
    s.is_empty()
}

fn default_true() -> bool {
    true
}

/// One configured app reported by the launcher's `list` op.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VmdApp {
    pub name: String,
    /// App UID in drv 2.0 (defaults to 0 if omitted).
    #[serde(default)]
    pub uid: u32,
    /// Whether this app should appear in the launcher menu (defaults to true).
    #[serde(default = "default_true")]
    pub menu: bool,
    /// URI schemes this app is authorized to open (e.g. `["http", "https"]`).
    #[serde(default)]
    pub opens: Vec<String>,
}

#[derive(Deserialize)]
struct ListResponse {
    ok: bool,
    #[serde(default)]
    apps: Vec<VmdApp>,
    #[serde(default)]
    error: Option<String>,
}

/// Successful reply from the launcher's `spawn` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnReply {
    pub vm_id: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Deserialize)]
struct SpawnResponse {
    ok: bool,
    #[serde(default)]
    vm_id: Option<String>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone)]
enum Transport {
    Cap(Arc<OwnedFd>),
    UnixPath(PathBuf),
}

/// Thin launcher client speaking single-line JSON over `DRV_CAP_LAUNCHER_FD` (or optional
/// `AF_UNIX` path fallback).
#[derive(Debug, Clone)]
pub struct VmdClient {
    transport: Transport,
}

impl VmdClient {
    pub fn from_cap(cap_fd: OwnedFd) -> Self {
        Self {
            transport: Transport::Cap(Arc::new(cap_fd)),
        }
    }

    pub fn new(sock_path: impl Into<PathBuf>) -> Self {
        Self {
            transport: Transport::UnixPath(sock_path.into()),
        }
    }

    pub fn uses_unix_path(&self) -> bool {
        matches!(self.transport, Transport::UnixPath(_))
    }

    fn connect(&self) -> io::Result<UnixStream> {
        match &self.transport {
            Transport::Cap(cap_fd) => {
                let fd = cap::connect_cap(cap_fd.as_raw_fd(), SockKind::Stream)?;
                Ok(UnixStream::from(fd))
            }
            Transport::UnixPath(path) => UnixStream::connect(path),
        }
    }

    fn roundtrip<R: for<'de> Deserialize<'de>>(&self, req: &Request<'_>) -> io::Result<R> {
        let mut stream = self.connect()?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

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
                "launcher closed connection before replying",
            ));
        }
        serde_json::from_str(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    /// Queries the launcher for all configured apps, sorted by name.
    pub fn list_apps(&self) -> io::Result<Vec<VmdApp>> {
        let resp: ListResponse = self.roundtrip(&Request::List)?;
        if !resp.ok {
            return Err(io::Error::other(
                resp.error
                    .unwrap_or_else(|| "launcher list failed".to_owned()),
            ));
        }
        let mut apps = resp.apps;
        apps.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(apps)
    }

    /// Requests the launcher to boot or spawn inside `app`'s VM.
    pub fn spawn(&self, app: &str) -> io::Result<SpawnReply> {
        self.spawn_with_args(app, &[])
    }

    /// Requests the launcher to boot or spawn inside `app`'s VM with extra arguments (e.g. a URI).
    pub fn spawn_with_args(&self, app: &str, args: &[String]) -> io::Result<SpawnReply> {
        let resp: SpawnResponse = self.roundtrip(&Request::Spawn { app, args })?;
        if !resp.ok {
            return Err(io::Error::other(
                resp.error
                    .unwrap_or_else(|| "launcher spawn failed".to_owned()),
            ));
        }
        Ok(SpawnReply {
            vm_id: resp.vm_id,
            pid: resp.pid,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_sock_path(tag: &str) -> (PathBuf, PathBuf) {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "drv-shell-vmd-{tag}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("vmd.sock");
        (dir, sock)
    }

    #[test]
    fn cap_launcher_list_and_spawn_roundtrip() {
        let (srv_cap, cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();

        let server = thread::spawn(move || {
            let mut received = Vec::new();
            // 1. list
            {
                let fd = cap::accept_cap(srv_cap.as_raw_fd()).unwrap().unwrap();
                let mut stream = UnixStream::from(fd);
                let mut req = String::new();
                BufReader::new(&stream).read_line(&mut req).unwrap();
                received.push(req);
                let reply = concat!(
                    r#"{"ok":true,"apps":["#,
                    r#"{"name":"terminal","uid":100102,"menu":true},"#,
                    r#"{"name":"browser","uid":100101,"menu":true},"#,
                    r#"{"name":"vault","uid":100103,"menu":false}"#,
                    r#"]}"#,
                    "\n"
                );
                stream.write_all(reply.as_bytes()).unwrap();
            }
            // 2. spawn
            {
                let fd = cap::accept_cap(srv_cap.as_raw_fd()).unwrap().unwrap();
                let mut stream = UnixStream::from(fd);
                let mut req = String::new();
                BufReader::new(&stream).read_line(&mut req).unwrap();
                received.push(req);
                stream
                    .write_all(b"{\"ok\":true,\"vm_id\":\"browser-1\",\"pid\":4242}\n")
                    .unwrap();
            }
            received
        });

        let client = VmdClient::from_cap(cli_cap);
        assert!(!client.uses_unix_path());

        let apps = client.list_apps().unwrap();
        assert_eq!(
            apps,
            vec![
                VmdApp {
                    name: "browser".to_owned(),
                    uid: 100101,
                    menu: true,
                    opens: vec![],
                },
                VmdApp {
                    name: "terminal".to_owned(),
                    uid: 100102,
                    menu: true,
                    opens: vec![],
                },
                VmdApp {
                    name: "vault".to_owned(),
                    uid: 100103,
                    menu: false,
                    opens: vec![],
                },
            ]
        );

        let reply = client.spawn("browser").unwrap();
        assert_eq!(
            reply,
            SpawnReply {
                vm_id: Some("browser-1".to_owned()),
                pid: Some(4242),
            }
        );

        let received = server.join().unwrap();
        assert_eq!(
            received,
            vec![
                "{\"op\":\"list\"}\n".to_owned(),
                "{\"op\":\"spawn\",\"app\":\"browser\"}\n".to_owned(),
            ]
        );
    }

    #[test]
    fn list_apps_parses_response_and_sorts_by_name() {
        let (dir, sock) = temp_sock_path("list");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = String::new();
            BufReader::new(&stream).read_line(&mut req).unwrap();
            let reply = concat!(
                r#"{"ok":true,"apps":["#,
                r#"{"name":"terminal","uid":100102,"gui":true,"gpu":false,"network":false,"disposable":false,"autostart":false,"opens":[]},"#,
                r#"{"name":"browser","uid":100101,"gui":true,"gpu":true,"network":true,"disposable":false,"autostart":false,"opens":["http","https"]},"#,
                r#"{"name":"legacy","gui":true}"#,
                r#"],"vms":[]}"#,
                "\n"
            );
            stream.write_all(reply.as_bytes()).unwrap();
            req
        });

        let client = VmdClient::new(&sock);
        assert!(client.uses_unix_path());
        let apps = client.list_apps().unwrap();
        let received = server.join().unwrap();

        assert_eq!(received, "{\"op\":\"list\"}\n");
        assert_eq!(
            apps,
            vec![
                VmdApp {
                    name: "browser".to_owned(),
                    uid: 100101,
                    menu: true,
                    opens: vec!["http".to_owned(), "https".to_owned()],
                },
                VmdApp {
                    name: "legacy".to_owned(),
                    uid: 0,
                    menu: true,
                    opens: vec![],
                },
                VmdApp {
                    name: "terminal".to_owned(),
                    uid: 100102,
                    menu: true,
                    opens: vec![],
                },
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_sends_exact_json_and_handles_ok_and_error() {
        let (dir, sock) = temp_sock_path("spawn");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            let mut received = Vec::new();
            // First request: ok: true
            {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = String::new();
                BufReader::new(&stream).read_line(&mut req).unwrap();
                received.push(req);
                stream
                    .write_all(b"{\"ok\":true,\"vm_id\":\"browser-1\",\"pid\":4242}\n")
                    .unwrap();
            }
            // Second request: ok: false
            {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = String::new();
                BufReader::new(&stream).read_line(&mut req).unwrap();
                received.push(req);
                stream
                    .write_all(b"{\"ok\":false,\"error\":\"unknown app 'ghost'\"}\n")
                    .unwrap();
            }
            received
        });

        let client = VmdClient::new(&sock);
        let ok_reply = client.spawn("browser").unwrap();
        assert_eq!(
            ok_reply,
            SpawnReply {
                vm_id: Some("browser-1".to_owned()),
                pid: Some(4242),
            }
        );

        let err = client.spawn("ghost").unwrap_err();
        assert!(err.to_string().contains("unknown app 'ghost'"));

        let received = server.join().unwrap();
        assert_eq!(
            received,
            vec![
                "{\"op\":\"spawn\",\"app\":\"browser\"}\n".to_owned(),
                "{\"op\":\"spawn\",\"app\":\"ghost\"}\n".to_owned(),
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
