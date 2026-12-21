//! Client for `drv-vmd`'s `AF_UNIX` `SOCK_STREAM` JSON-line protocol (drv 2.0).

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Environment variable naming `drv-vmd`'s Unix socket path.
pub const ENV_VMD_SOCK: &str = "DRV2_VMD_SOCK";

/// Default `drv-vmd` socket path in drv 2.0.
#[allow(dead_code)]
pub const DEFAULT_VMD_SOCK: &str = "/run/drv2/vmd.sock";

const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request<'a> {
    List,
    Spawn { app: &'a str },
}

fn default_true() -> bool {
    true
}

/// One configured app reported by `drv-vmd`'s `list` op.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VmdApp {
    pub name: String,
    /// App UID in drv 2.0 (defaults to 0 if omitted by older daemons).
    #[serde(default)]
    pub uid: u32,
    /// Whether this app should appear in the launcher menu (defaults to true).
    #[serde(default = "default_true")]
    pub menu: bool,
}

#[derive(Deserialize)]
struct ListResponse {
    ok: bool,
    #[serde(default)]
    apps: Vec<VmdApp>,
    #[serde(default)]
    error: Option<String>,
}

/// Successful reply from `drv-vmd`'s `spawn` op.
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

/// Thin client speaking single-line JSON over `AF_UNIX` `SOCK_STREAM` to `drv-vmd`.
#[derive(Debug, Clone)]
pub struct VmdClient {
    sock_path: PathBuf,
}

impl VmdClient {
    pub fn new(sock_path: impl Into<PathBuf>) -> Self {
        Self {
            sock_path: sock_path.into(),
        }
    }

    #[allow(dead_code)]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    fn roundtrip<R: for<'de> Deserialize<'de>>(&self, req: &Request<'_>) -> io::Result<R> {
        let mut stream = UnixStream::connect(&self.sock_path)?;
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
                "drv-vmd closed connection before replying",
            ));
        }
        serde_json::from_str(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    /// Queries `drv-vmd` for all configured apps, sorted by name.
    pub fn list_apps(&self) -> io::Result<Vec<VmdApp>> {
        let resp: ListResponse = self.roundtrip(&Request::List)?;
        if !resp.ok {
            return Err(io::Error::other(
                resp.error
                    .unwrap_or_else(|| "drv-vmd list failed".to_owned()),
            ));
        }
        let mut apps = resp.apps;
        apps.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(apps)
    }

    /// Requests `drv-vmd` to boot or spawn inside `app`'s VM.
    pub fn spawn(&self, app: &str) -> io::Result<SpawnReply> {
        let resp: SpawnResponse = self.roundtrip(&Request::Spawn { app })?;
        if !resp.ok {
            return Err(io::Error::other(
                resp.error
                    .unwrap_or_else(|| "drv-vmd spawn failed".to_owned()),
            ));
        }
        Ok(SpawnReply {
            vm_id: resp.vm_id,
            pid: resp.pid,
        })
    }

    /// Resolves a peer UID to its configured app name via `drv-vmd` `list`.
    /// Returns `Ok(None)` if no app with that UID is registered (or if `uid == 0`).
    pub fn resolve_uid(&self, uid: u32) -> io::Result<Option<String>> {
        if uid == 0 {
            return Ok(None);
        }
        let apps = self.list_apps()?;
        Ok(apps.into_iter().find(|a| a.uid == uid).map(|a| a.name))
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
                },
                VmdApp {
                    name: "legacy".to_owned(),
                    uid: 0,
                    menu: true,
                },
                VmdApp {
                    name: "terminal".to_owned(),
                    uid: 100102,
                    menu: true,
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

    #[test]
    fn resolve_uid_maps_peer_uid_to_app_name() {
        let (dir, sock) = temp_sock_path("resolve");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = String::new();
                BufReader::new(&stream).read_line(&mut req).unwrap();
                let reply = concat!(
                    r#"{"ok":true,"apps":["#,
                    r#"{"name":"browser","uid":100101},"#,
                    r#"{"name":"mail","uid":100105},"#,
                    r#"{"name":"legacy"}"#,
                    r#"],"vms":[]}"#,
                    "\n"
                );
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });

        let client = VmdClient::new(&sock);
        assert_eq!(client.resolve_uid(100105).unwrap().as_deref(), Some("mail"));
        assert_eq!(client.resolve_uid(999999).unwrap(), None);
        // UID 0 never falsely matches entries whose uid defaulted to 0.
        assert_eq!(client.resolve_uid(0).unwrap(), None);

        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
