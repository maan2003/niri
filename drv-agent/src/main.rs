//! The ssh agent, a supervisor service (or a `sys-vault` VM service in drv 2.0). OpenSSH's
//! ssh-agent runs here, as this uid, with the authenticators' hidraw nodes (a udev rule makes
//! them ours) and its socket in our private `/tmp`. This process fronts it on the public
//! socket (`/run/drv/agent`, in every app's root) or on `AF_VSOCK` (`--vsock-listen`) /
//! `AF_UNIX` (`--unix-listen`) in vault mode.
//!
//! In supervisor mode, every connection is checked on `SO_PEERCRED` against `drv-appd` /
//! `drv-vmd`. In vault mode, Dom0 `drv-vmd` writes a newline-terminated JSON header
//! (`{"uid":...,"app":...,"agent":...,"fido":[...]}\n`) before forwarding the SSH agent
//! stream, and connections without `agent == true` are refused.
//!
//! The authenticator's PIN never passes through an app. When a granted app lists or signs
//! while the agent holds no keys and an authenticator is plugged in, the door asks the
//! person at the shell (fd `shell` or `--shell-sock`) and loads the resident keys with
//! `ssh-add -K` itself. ssh-agent's own prompts while signing (the PIN of a verify-required
//! key, a touch) come the same way: we are its askpass, reaching the door over a socket in
//! our `/tmp`. WebAuthn on the same authenticators is drv-fido's door, a process of its own.

use std::fs::{self, File};
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use drv_os::fds::Kind;
use drv_policy::door::{self, Door as Appd};
use drv_shell::ask::Client as Shell;

const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// Longer than any agent message has a right to be.
const MAX_MESSAGE: usize = 256 * 1024;
/// Where ssh-agent's askpass (us again) finds the door; our /tmp is private.
const ASKPASS: &str = "/tmp/askpass";

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// The service: ssh-agent behind the door.
    Serve {
        /// ssh-agent's own socket, in our private /tmp.
        #[arg(long, default_value = "/tmp/ssh-agent")]
        private: PathBuf,
        #[arg(long)]
        ssh_agent: PathBuf,
        #[arg(long)]
        ssh_add: PathBuf,
        /// `sys-vault` VM mode: listen on `AF_VSOCK` (`VMADDR_CID_ANY`) on this port.
        #[arg(long, conflicts_with = "unix_listen")]
        vsock_listen: Option<u32>,
        /// `sys-vault` / test mode: listen on an `AF_UNIX` `SOCK_STREAM` socket at this path.
        #[arg(long, conflicts_with = "vsock_listen")]
        unix_listen: Option<PathBuf>,
        /// Connect to `drv-shell`'s ask socket at this `AF_UNIX` `SOCK_STREAM` path instead of
        /// taking the supervisor `shell` FD.
        #[arg(long)]
        shell_sock: Option<PathBuf>,
    },
}

fn main() {
    // ssh-add's askpass while loading: it runs us with the prompt as the one argument, and
    // the PIN the door already has is in the environment.
    if let Some(pin) = std::env::var_os("DRV_PIN") {
        println!("{}", pin.to_string_lossy());
        return;
    }
    // ssh-agent's askpass while signing: the prompt as the one argument, the door's socket
    // in the environment (ours to it).
    if let Some(sock) = std::env::var_os("DRV_ASKPASS") {
        let prompt = std::env::args().nth(1).unwrap_or_default();
        let kind = std::env::var("SSH_ASKPASS_PROMPT").unwrap_or_default();
        if let Err(err) = askpass(Path::new(&sock), &kind, &prompt) {
            drv_os::say!("drv-agent: askpass: {err}");
            process::exit(1);
        }
        return;
    }
    let result = match Args::parse().command {
        Cmd::Serve {
            private,
            ssh_agent,
            ssh_add,
            vsock_listen,
            unix_listen,
            shell_sock,
        } => serve(
            &private,
            &ssh_agent,
            &ssh_add,
            vsock_listen,
            unix_listen.as_deref(),
            shell_sock.as_deref(),
        ),
    };
    if let Err(err) = result {
        drv_os::say!("drv-agent: {err}");
        process::exit(1);
    }
}

enum VaultListener {
    Vsock(OwnedFd),
    Unix(UnixListener),
}

impl VaultListener {
    fn accept(&self) -> io::Result<OwnedFd> {
        match self {
            VaultListener::Vsock(fd) => drv_os::vsock::accept(fd),
            VaultListener::Unix(l) => l.accept().map(|(s, _)| OwnedFd::from(s)),
        }
    }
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
                    "drv-agent: shell socket {} not ready yet ({err}); retrying",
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

fn serve(
    private: &Path,
    ssh_agent: &Path,
    ssh_add: &Path,
    vsock_listen: Option<u32>,
    unix_listen: Option<&Path>,
    shell_sock: Option<&Path>,
) -> Result<(), String> {
    let vault_listener = if let Some(port) = vsock_listen {
        Some(VaultListener::Vsock(
            drv_os::vsock::listen(port).map_err(|e| format!("vsock port {port}: {e}"))?,
        ))
    } else if let Some(path) = unix_listen {
        Some(VaultListener::Unix(bind_unix_listener(path)?))
    } else {
        None
    };

    let (shell_fd, supervisor_listener, appd) = if vault_listener.is_some() {
        let shell_fd = match shell_sock {
            Some(path) => connect_shell_sock(path)?,
            None => {
                let mut fds =
                    drv_os::fds::take().map_err(|e| format!("fds from the supervisor: {e}"))?;
                fds.socket("shell", Kind::Stream)
                    .or_else(|_| fds.socket("shell", Kind::SeqPacket))
                    .map_err(|e| e.to_string())?
            }
        };
        (shell_fd, None, None)
    } else {
        let mut fds = drv_os::fds::take().map_err(|e| format!("fds from the supervisor: {e}"))?;
        let shell_fd = match shell_sock {
            Some(path) => connect_shell_sock(path)?,
            None => fds
                .socket("shell", Kind::SeqPacket)
                .or_else(|_| fds.socket("shell", Kind::Stream))
                .map_err(|e| e.to_string())?,
        };
        // The door (`/run/drv/agent`, in every app's root), bound by the supervisor before the
        // set started: an app started meanwhile waits in the backlog instead of finding no
        // socket. The door is the uid check below, not a mode: apps of any uid may connect.
        let listener = fds.listener("listener").map_err(|e| e.to_string())?;
        let appd = Arc::new(Appd::open().map_err(|e| format!("drv-appd: {e}"))?);
        (shell_fd, Some(listener), Some(appd))
    };

    let _ = fs::remove_file(ASKPASS);
    let askpass = UnixListener::bind(ASKPASS).map_err(|e| format!("{ASKPASS}: {e}"))?;
    let me = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut agent = Command::new(ssh_agent)
        .arg("-D")
        .arg("-a")
        .arg(private)
        // Its prompts (a PIN, a touch) run us; `force`: it has no display and no terminal.
        .env("SSH_ASKPASS", &me)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DRV_ASKPASS", ASKPASS)
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("{}: {e}", ssh_agent.display()))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !private.exists() {
        if let Ok(Some(status)) = agent.try_wait() {
            return Err(format!("ssh-agent: {status}"));
        }
        if Instant::now() > deadline {
            return Err("ssh-agent: no socket after 5 s".to_owned());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let shell = Shell::start(shell_fd, "drv-agent")?;
    drv_os::say!("drv-agent: serving the doors");
    let door = Arc::new(Door {
        private: private.to_owned(),
        ssh_add: ssh_add.to_owned(),
        shell,
        loading: Mutex::new(()),
        signing: Mutex::new(Vec::new()),
    });
    let asked = door.clone();
    std::thread::spawn(move || asked.serve_askpass(askpass));

    if let Some(listener) = vault_listener {
        loop {
            let stream = match listener.accept() {
                Ok(stream) => stream,
                Err(err) => {
                    drv_os::say!("drv-agent: accept: {err}");
                    continue;
                }
            };
            let door = door.clone();
            std::thread::spawn(move || door.vault_client(stream));
        }
    }

    let listener = supervisor_listener.expect("supervisor listener present in non-vault mode");
    let appd = appd.expect("appd present in non-vault mode");
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(err) => {
                drv_os::say!("drv-agent: accept: {err}");
                continue;
            }
        };
        let uid = match door::peer_uid(&stream) {
            Ok(uid) => uid,
            Err(err) => {
                drv_os::say!("drv-agent: peer credentials: {err}");
                continue;
            }
        };
        // drv-appd's record for the uid says whether it may knock, and names it for the
        // person's prompts.
        let app = match appd.who(uid) {
            Ok(policy) if policy.agent => policy.name.clone(),
            Ok(_) => {
                drv_os::say!("drv-agent: refused uid {uid}");
                continue;
            }
            Err(err) => {
                drv_os::say!("drv-agent: refused uid {uid}: {err}");
                continue;
            }
        };
        let door = door.clone();
        std::thread::spawn(move || {
            if let Err(err) = door.client(&app, uid, stream) {
                drv_os::say!("drv-agent: {app} (uid {uid}): {err}");
            }
        });
    }
    Ok(())
}

struct Door {
    private: PathBuf,
    ssh_add: PathBuf,
    shell: Arc<Shell>,
    /// One load at a time: a second client waits, then finds the keys there.
    loading: Mutex<()>,
    /// The apps in a sign request right now: whom ssh-agent's prompts are for.
    signing: Mutex<Vec<(String, u32)>>,
}

impl Door {
    /// One `sys-vault` client: reads the Dom0 `drv-vmd` JSON header, enforces `agent == true`,
    /// and forwards SSH agent messages.
    fn vault_client(&self, stream: OwnedFd) {
        let (uid, policy) = match door::read_vault_peer(&stream) {
            Ok(peer) => peer,
            Err(err) => {
                drv_os::say!("drv-agent: invalid vault peer header: {err}");
                return;
            }
        };
        if !policy.agent {
            drv_os::say!(
                "drv-agent: refused {} (uid {uid}): agent not granted",
                policy.name
            );
            return;
        }
        if let Err(err) = self.client(&policy.name, uid, File::from(stream)) {
            drv_os::say!("drv-agent: {} (uid {uid}): {err}", policy.name);
        }
    }

    /// One client: each of its messages to ssh-agent and the reply back. A list or a sign
    /// with nothing loaded loads first.
    fn client(&self, app: &str, uid: u32, mut client: impl io::Read + io::Write) -> io::Result<()> {
        let mut agent = UnixStream::connect(&self.private)?;
        loop {
            let Some(msg) = read_message(&mut client)? else {
                return Ok(());
            };
            let kind = msg[0];
            if matches!(
                kind,
                SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST
            ) {
                self.load_if_empty(app, uid);
            }
            let _signing =
                (kind == SSH_AGENTC_SIGN_REQUEST).then(|| Signing::start(self, app, uid));
            write_message(&mut agent, &msg)?;
            let Some(reply) = read_message(&mut agent)? else {
                return Err(io::Error::other("ssh-agent hung up"));
            };
            write_message(&mut client, &reply)?;
        }
    }

    /// The first list or sign with nothing loaded, while an authenticator is plugged in:
    /// the person's PIN from the shell, the resident keys from the authenticator.
    fn load_if_empty(&self, app: &str, uid: u32) {
        let _one = self.loading.lock().unwrap();
        match self.count_keys() {
            Ok(0) => {}
            Ok(_) => return,
            Err(err) => {
                drv_os::say!("drv-agent: listing: {err}");
                return;
            }
        }
        if !authenticator_present() {
            return;
        }
        let prompt = "Enter its PIN to load its ssh keys";
        match self.shell.pin(app, uid, "use your security key", prompt) {
            Ok(Some(pin)) => {
                if let Err(err) = self.load_resident(&pin) {
                    drv_os::say!("drv-agent: {app} (uid {uid}): {err}");
                }
            }
            Ok(None) => drv_os::say!("drv-agent: {app} (uid {uid}): the PIN was refused"),
            Err(err) => drv_os::say!("drv-agent: {err}"),
        }
    }

    /// How many keys ssh-agent holds.
    fn count_keys(&self) -> io::Result<u32> {
        let mut agent = UnixStream::connect(&self.private)?;
        write_message(&mut agent, &[SSH_AGENTC_REQUEST_IDENTITIES])?;
        let reply =
            read_message(&mut agent)?.ok_or_else(|| io::Error::other("ssh-agent hung up"))?;
        match reply.split_first() {
            Some((&SSH_AGENT_IDENTITIES_ANSWER, rest)) if rest.len() >= 4 => {
                Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
            }
            _ => Err(io::Error::other("no identities answer")),
        }
    }

    /// `ssh-add -K` against ssh-agent, the PIN through our own askpass.
    fn load_resident(&self, pin: &str) -> Result<(), String> {
        let me = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let out = Command::new(&self.ssh_add)
            .arg("-K")
            .env("SSH_AUTH_SOCK", &self.private)
            .env("SSH_ASKPASS", me)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DRV_PIN", pin)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{}: {e}", self.ssh_add.display()))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = text.trim();
        if out.status.success() {
            drv_os::say!("drv-agent: loaded resident keys: {text}");
            Ok(())
        } else {
            Err(if text.is_empty() {
                format!("ssh-add -K: {}", out.status)
            } else {
                text.to_owned()
            })
        }
    }

    /// ssh-agent's askpass calls, one connection each: `kind\tprompt` on a line. A PIN
    /// (any kind but `none`) goes to the shell and the answer back as a line; a touch
    /// (`none`) is shown until ssh-agent ends the caller and the connection closes.
    fn serve_askpass(self: Arc<Self>, listener: UnixListener) {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            let door = self.clone();
            std::thread::spawn(move || door.askpass(conn));
        }
    }

    fn askpass(&self, conn: UnixStream) {
        let mut conn = io::BufReader::new(conn);
        let mut line = String::new();
        if conn.read_line(&mut line).is_err() {
            return;
        }
        let line = line.trim_end();
        let (kind, prompt) = line.split_once('\t').unwrap_or(("", line));
        let (app, uid) = self
            .signing
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_else(|| ("an app".to_owned(), 0));
        if kind == "none" {
            match self.shell.touch(&app, uid, "use your security key", prompt) {
                Ok(_up) => {
                    let _ = conn.get_mut().read(&mut [0u8; 1]);
                }
                Err(err) => drv_os::say!("drv-agent: {err}"),
            }
            return;
        }
        match self.shell.pin(&app, uid, "use your security key", prompt) {
            Ok(Some(pin)) => {
                let _ = writeln!(conn.get_mut(), "{pin}");
            }
            Ok(None) => drv_os::say!("drv-agent: {app} (uid {uid}): the PIN was refused"),
            Err(err) => drv_os::say!("drv-agent: {err}"),
        }
    }
}

/// An app's sign request, in flight: ssh-agent's prompts meanwhile are for it.
struct Signing<'a> {
    door: &'a Door,
    app: String,
    uid: u32,
}

impl<'a> Signing<'a> {
    fn start(door: &'a Door, app: &str, uid: u32) -> Self {
        door.signing.lock().unwrap().push((app.to_owned(), uid));
        Self {
            door,
            app: app.to_owned(),
            uid,
        }
    }
}

impl Drop for Signing<'_> {
    fn drop(&mut self) {
        let mut signing = self.door.signing.lock().unwrap();
        if let Some(i) = signing
            .iter()
            .rposition(|(a, u)| *a == self.app && *u == self.uid)
        {
            signing.remove(i);
        }
    }
}

/// An authenticator we may open: a hidraw node udev gave our group.
fn authenticator_present() -> bool {
    let Ok(dev) = fs::read_dir("/dev") else {
        return false;
    };
    dev.flatten().any(|e| {
        e.file_name().to_string_lossy().starts_with("hidraw")
            && rustix::fs::access(
                e.path(),
                rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK,
            )
            .is_ok()
    })
}

/// The askpass end: ssh-agent's prompt to the door, its answer to stdout. A touch (`none`)
/// has no answer: we stay until ssh-agent ends us, and the door sees the socket close.
fn askpass(sock: &Path, kind: &str, prompt: &str) -> Result<(), String> {
    let door = UnixStream::connect(sock).map_err(|e| format!("{}: {e}", sock.display()))?;
    let mut door = io::BufReader::new(door);
    let prompt = prompt.replace(['\t', '\n', '\r'], " ");
    writeln!(door.get_mut(), "{kind}\t{prompt}").map_err(|e| format!("door: {e}"))?;
    let mut line = String::new();
    door.read_line(&mut line)
        .map_err(|e| format!("door: {e}"))?;
    if kind == "none" {
        return Ok(());
    }
    if line.is_empty() {
        return Err("refused".to_owned());
    }
    print!("{line}");
    Ok(())
}

fn read_message(from: &mut impl io::Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match from.read_exact(&mut len) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(io::Error::other(format!("message of {len} bytes")));
    }
    let mut body = vec![0u8; len];
    from.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write_message(to: &mut impl io::Write, body: &[u8]) -> io::Result<()> {
    to.write_all(&(body.len() as u32).to_be_bytes())?;
    to.write_all(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use drv_policy::seq;
    use drv_shell::ask;

    #[test]
    fn cli_parses_vault_flags_and_rejects_conflict() {
        let parsed = Args::try_parse_from([
            "drv-agent",
            "serve",
            "--ssh-agent",
            "/bin/ssh-agent",
            "--ssh-add",
            "/bin/ssh-add",
            "--vsock-listen",
            "6001",
            "--shell-sock",
            "/run/drv/agent-ask.sock",
        ])
        .unwrap();
        match parsed.command {
            Cmd::Serve {
                vsock_listen,
                unix_listen,
                shell_sock,
                ..
            } => {
                assert_eq!(vsock_listen, Some(6001));
                assert_eq!(unix_listen, None);
                assert_eq!(shell_sock, Some(PathBuf::from("/run/drv/agent-ask.sock")));
            }
        }

        assert!(Args::try_parse_from([
            "drv-agent",
            "serve",
            "--ssh-agent",
            "/bin/ssh-agent",
            "--ssh-add",
            "/bin/ssh-add",
            "--vsock-listen",
            "6001",
            "--unix-listen",
            "/tmp/agent.sock",
        ])
        .is_err());
    }

    #[test]
    fn vault_client_enforces_agent_grant_and_forwards_messages() {
        let dir = std::env::temp_dir().join(format!("drv-agent-vault-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let private_sock = dir.join("ssh-agent.sock");
        let _ = fs::remove_file(&private_sock);
        let mock_agent = UnixListener::bind(&private_sock).unwrap();

        // Mock ssh-agent: handles 2 concurrent connections (client's persistent connection
        // plus count_keys()'s probe connection).
        let agent_thread = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..2 {
                let (mut s, _) = mock_agent.accept().unwrap();
                handlers.push(std::thread::spawn(move || {
                    while let Some(req) = read_message(&mut s).unwrap() {
                        assert_eq!(req, vec![SSH_AGENTC_REQUEST_IDENTITIES]);
                        // Reply with 1 key so load_if_empty doesn't touch /dev or shell.
                        let reply = [SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 1];
                        write_message(&mut s, &reply).unwrap();
                    }
                }));
            }
            for h in handlers {
                h.join().unwrap();
            }
        });

        let (shell_client_fd, shell_server_fd) = seq::stream_pair().unwrap();
        let shell_server = std::thread::spawn(move || {
            let (hello, _) = seq::recv::<ask::Request>(&shell_server_fd).unwrap();
            assert!(matches!(hello, ask::Request::Hello { .. }));
            seq::send(
                &shell_server_fd,
                &ask::Response::Hello {
                    version: ask::VERSION,
                },
                &[],
            )
            .unwrap();
            shell_server_fd
        });
        let shell = Shell::start(shell_client_fd, "drv-agent-test").unwrap();
        std::mem::forget(shell_server.join().unwrap());

        let door = Arc::new(Door {
            private: private_sock.clone(),
            ssh_add: PathBuf::from("/bin/false"),
            shell,
            loading: Mutex::new(()),
            signing: Mutex::new(Vec::new()),
        });

        // 1) Refused when agent == false.
        let (mut c_denied, s_denied) = UnixStream::pair().unwrap();
        c_denied
            .write_all(b"{\"uid\":100105,\"app\":\"browser\",\"agent\":false,\"fido\":[]}\n")
            .unwrap();
        door.vault_client(OwnedFd::from(s_denied));
        assert!(read_message(&mut c_denied).unwrap().is_none());

        // 2) Allowed when agent == true; trailing SSH agent frame is preserved and forwarded.
        let (mut c_ok, s_ok) = UnixStream::pair().unwrap();
        c_ok.write_all(b"{\"uid\":100103,\"app\":\"terminal\",\"agent\":true,\"fido\":[]}\n")
            .unwrap();
        write_message(&mut c_ok, &[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
        c_ok.shutdown(std::net::Shutdown::Write).unwrap();

        let d2 = door.clone();
        let worker = std::thread::spawn(move || d2.vault_client(OwnedFd::from(s_ok)));
        let resp = read_message(&mut c_ok).unwrap().unwrap();
        assert_eq!(resp, vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 1]);
        worker.join().unwrap();
        agent_thread.join().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}
