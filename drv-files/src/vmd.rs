//! Minimal `drv-vmd` UID lookup client for `drv-files` in drv 2.0 mode.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Environment variable naming `drv-vmd`'s Unix socket path.
pub const ENV_VMD_SOCK: &str = "DRV2_VMD_SOCK";

const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    List,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct VmdApp {
    name: String,
    #[serde(default)]
    uid: u32,
}

#[derive(Deserialize)]
struct ListResponse {
    ok: bool,
    #[serde(default)]
    apps: Vec<VmdApp>,
    #[serde(default)]
    error: Option<String>,
}

/// Client for resolving peer UIDs to configured app names via `drv-vmd`.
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

    /// Queries `drv-vmd` `{"op":"list"}` and returns the app name matching `uid`, or `None`.
    pub fn resolve_uid(&self, uid: u32) -> io::Result<Option<String>> {
        if uid == 0 {
            return Ok(None);
        }
        let mut stream = UnixStream::connect(&self.sock_path)?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

        let mut payload =
            serde_json::to_vec(&Request::List).map_err(|e| io::Error::other(e.to_string()))?;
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
        let resp: ListResponse = serde_json::from_str(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !resp.ok {
            return Err(io::Error::other(
                resp.error
                    .unwrap_or_else(|| "drv-vmd list failed".to_owned()),
            ));
        }
        Ok(resp.apps.into_iter().find(|a| a.uid == uid).map(|a| a.name))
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

    #[test]
    fn resolve_uid_against_mock_vmd_server() {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "drv-files-vmd-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("vmd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for i in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = String::new();
                BufReader::new(&stream).read_line(&mut req).unwrap();
                requests.push(req);
                let reply = if i < 2 {
                    concat!(
                        r#"{"ok":true,"apps":["#,
                        r#"{"name":"browser","uid":100101,"gui":true},"#,
                        r#"{"name":"editor","uid":100102,"gui":true},"#,
                        r#"{"name":"legacy"}"#,
                        r#"],"vms":[]}"#,
                        "\n"
                    )
                } else {
                    "{\"ok\":false,\"error\":\"daemon busy\"}\n"
                };
                stream.write_all(reply.as_bytes()).unwrap();
            }
            requests
        });

        let client = VmdClient::new(&sock);
        assert_eq!(
            client.resolve_uid(100101).unwrap().as_deref(),
            Some("browser")
        );
        assert_eq!(client.resolve_uid(999999).unwrap(), None);
        assert_eq!(client.resolve_uid(0).unwrap(), None);
        let err = client.resolve_uid(100101).unwrap_err();
        assert!(err.to_string().contains("daemon busy"));

        let requests = server.join().unwrap();
        assert_eq!(requests, vec!["{\"op\":\"list\"}\n"; 3]);

        let _ = fs::remove_dir_all(&dir);
    }
}
