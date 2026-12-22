//! The ssh agent, a pure capability-FD (`drv-cap`) service that works identically on Host
//! (`AF_UNIX`) and inside a KVM `vault` VM (`AF_VSOCK`). OpenSSH's ssh-agent runs here, as
//! this uid, with the authenticators' hidraw nodes (a udev rule makes them ours) and its
//! socket in our private `/tmp`.
//!
//! Ring 0 `drv` (or `drv-guestd` inside `vault`) passes two inherited FDs:
//! - `DRV_CTL_FD`: `SOCK_SEQPACKET` control link receiving `ControlMsg::Attach { peer, app,
//!   role: "agent", caps }` + 1 `SCM_RIGHTS` `server_cap_fd` (and `ControlMsg::Detach`).
//!   Each accepted stream FD is already authenticated as `app` (with `caps.agent == true`
//!   verified for defense in depth) and speaks raw SSH agent protocol directly — zero JSON
//!   headers, zero port numbers, zero filesystem door sockets.
//! - `DRV_CAP_ASK_FD`: capability FD to Dom0 `drv-shell`, connected via 0-RTT
//!   `connect_cap(..., SockKind::Seqpacket)` for PIN and touch prompts.
//!
//! The authenticator's PIN never passes through an app. When a granted app lists or signs
//! while the agent holds no keys and an authenticator is plugged in, the door asks the
//! person at Dom0 `drv-shell` and loads the resident keys with `ssh-add -K` itself.
//! ssh-agent's own prompts while signing (the PIN of a verify-required key, a touch) come the
//! same way: we are its askpass, reaching the door over a socket in our `/tmp`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use drv_policy::cap::{self, ControlMsg, SockKind};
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
    /// The service: ssh-agent behind `DRV_CTL_FD` + `DRV_CAP_ASK_FD`.
    Serve {
        /// ssh-agent's own socket, in our private /tmp.
        #[arg(long, default_value = "/tmp/ssh-agent")]
        private: PathBuf,
        #[arg(long)]
        ssh_agent: PathBuf,
        #[arg(long)]
        ssh_add: PathBuf,
    },
}

/// Maximum PIN prompts per `load_if_empty` call (keeps well below YubiKey's 8-try lockout).
const MAX_PIN_ATTEMPTS: u32 = 3;
/// Pause before retrying a transient USB/FIDO transport error with the same PIN.
const TRANSIENT_RETRY_DELAY: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, PartialEq, Eq)]
enum LoadOutcome {
    Loaded,
    NoKeys,
    WrongPin(String),
    PinAuthBlocked,
    PinBlocked,
    TransientUsb(String),
}

fn classify_load_error(text: &str) -> LoadOutcome {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();

    // Check temporary PIN auth block (3 wrong tries -> reinsert required) before permanent block.
    if lower.contains("pin_auth_blocked")
        || lower.contains("pin auth blocked")
        || lower.contains("temporarily blocked")
        || lower.contains("reinsert")
    {
        return LoadOutcome::PinAuthBlocked;
    }

    if lower.contains("pin_blocked")
        || lower.contains("pin blocked")
        || lower.contains("locked")
    {
        return LoadOutcome::PinBlocked;
    }

    if lower.contains("no resident keys")
        || lower.contains("no_credentials")
        || lower.contains("no credentials")
    {
        return LoadOutcome::NoKeys;
    }

    // Explicit PIN rejection takes precedence over transport keywords (e.g. `sk-usbhid: FIDO_ERR_PIN_INVALID`).
    if lower.contains("fido_err_pin_invalid")
        || lower.contains("pin_invalid")
        || lower.contains("pin_auth_invalid")
        || lower.contains("invalid pin")
        || lower.contains("incorrect pin")
        || lower.contains("wrong pin")
        || lower.contains("bad pin")
        || lower.contains("pin invalid")
    {
        return LoadOutcome::WrongPin(trimmed.to_owned());
    }

    if lower.contains("fido_err_tx")
        || lower.contains("fido_err_rx")
        || lower.contains("fido_err_timeout")
        || lower.contains("failed to open")
        || lower.contains("no such device")
        || lower.contains("device not found")
        || lower.contains("communication")
        || lower.contains("hid")
        || lower.contains("busy")
        || lower.contains("i/o error")
        || lower.contains("io error")
        || lower.contains("transport")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("libfido2")
    {
        return LoadOutcome::TransientUsb(trimmed.to_owned());
    }

    LoadOutcome::WrongPin(trimmed.to_owned())
}

fn main() {
    let askpass_kind = std::env::var("SSH_ASKPASS_PROMPT").unwrap_or_default();
    // ssh-add's askpass while loading: it runs us with the prompt as the one argument, and
    // the PIN the door already has is in the environment. Touch prompts (`SSH_ASKPASS_PROMPT=none`)
    // must route through `DRV_ASKPASS` instead so `drv-shell` shows the touch overlay.
    if askpass_kind != "none" {
        if let Some(pin) = std::env::var_os("DRV_PIN") {
            println!("{}", pin.to_string_lossy());
            return;
        }
    }
    // ssh-agent's (and ssh-add's touch) askpass: the prompt as the one argument, the door's
    // socket in the environment (ours to it).
    if let Some(sock) = std::env::var_os("DRV_ASKPASS") {
        let prompt = std::env::args().nth(1).unwrap_or_default();
        if let Err(err) = askpass(Path::new(&sock), &askpass_kind, &prompt) {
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
        } => serve(&private, &ssh_agent, &ssh_add),
    };
    if let Err(err) = result {
        drv_os::say!("drv-agent: {err}");
        process::exit(1);
    }
}

fn serve(private: &Path, ssh_agent: &Path, ssh_add: &Path) -> Result<(), String> {
    let ctl_fd = cap::inherited_fd("DRV_CTL_FD")
        .map_err(|e| format!("DRV_CTL_FD: {e}"))?
        .ok_or_else(|| "DRV_CTL_FD is required".to_owned())?;
    let ask_cap_fd = cap::inherited_fd("DRV_CAP_ASK_FD")
        .map_err(|e| format!("DRV_CAP_ASK_FD: {e}"))?
        .ok_or_else(|| "DRV_CAP_ASK_FD is required".to_owned())?;

    let shell_fd = cap::connect_cap(ask_cap_fd.as_raw_fd(), SockKind::Seqpacket)
        .map_err(|e| format!("DRV_CAP_ASK_FD connect: {e}"))?;
    drop(ask_cap_fd);

    let _ = fs::remove_file(ASKPASS);
    let askpass = UnixListener::bind(ASKPASS).map_err(|e| format!("{ASKPASS}: {e}"))?;
    let me = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut agent_cmd = Command::new(ssh_agent);
    agent_cmd
        .arg("-D")
        .arg("-a")
        .arg(private)
        // Its prompts (a PIN, a touch) run us; `force`: it has no display and no terminal.
        // Pipe stderr (not a TTY) and detach any controlling terminal via `setsid()` so
        // OpenSSH `notify_start(0, ...)` invokes `SSH_ASKPASS` for YubiKey touch prompts
        // instead of printing `\rConfirm user presence...` directly to stderr/hvc0.
        .env("SSH_ASKPASS", &me)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DRV_ASKPASS", ASKPASS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            agent_cmd.pre_exec(|| {
                let _ = rustix::process::setsid();
                Ok(())
            });
        }
    }
    let mut agent = agent_cmd
        .spawn()
        .map_err(|e| format!("{}: {e}", ssh_agent.display()))?;
    if let Some(mut stderr) = agent.stderr.take() {
        std::thread::spawn(move || {
            let mut out = io::stderr();
            let _ = io::copy(&mut stderr, &mut out);
        });
    }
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
    drv_os::say!("drv-agent: serving via DRV_CTL_FD");
    let door = Arc::new(Door {
        private: private.to_owned(),
        ssh_add: ssh_add.to_owned(),
        shell,
        loading: Mutex::new(()),
        signing: Mutex::new(Vec::new()),
    });
    let asked = door.clone();
    std::thread::spawn(move || asked.serve_askpass(askpass));

    door.serve_ctl(ctl_fd);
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
    /// Control loop on `DRV_CTL_FD`: accepts `ControlMsg::Attach` (role `"agent"`, verifying
    /// `caps.agent == true` for defense in depth) and `ControlMsg::Detach`.
    fn serve_ctl(self: Arc<Self>, ctl_fd: OwnedFd) {
        let mut peers: HashMap<String, OwnedFd> = HashMap::new();
        loop {
            match cap::recv_control(ctl_fd.as_raw_fd()) {
                Ok(Some((ControlMsg::ReloadConfig | ControlMsg::DiagMetrics, _))) => {}
                Ok(Some((
                    ControlMsg::Attach {
                        peer,
                        app,
                        role,
                        caps,
                    },
                    mut fds,
                ))) => {
                    if role != "agent" {
                        drv_os::say!(
                            "drv-agent: ignoring attach for peer={peer:?} role={role:?}"
                        );
                        continue;
                    }
                    if peer.is_empty() || app.is_empty() {
                        drv_os::say!("drv-agent: ignoring attach with empty peer or app");
                        continue;
                    }
                    if !caps.agent {
                        drv_os::say!(
                            "drv-agent: refused {peer} ({app}): caps.agent is false"
                        );
                        continue;
                    }
                    if fds.len() != 1 {
                        drv_os::say!(
                            "drv-agent: attach for peer={peer:?} expected 1 fd, got {}",
                            fds.len()
                        );
                        continue;
                    }
                    let server_cap_fd = fds.remove(0);
                    let uid = caps.uid.unwrap_or(0);
                    if let Some(old) = peers.remove(&peer) {
                        let _ = rustix::net::shutdown(&old, rustix::net::Shutdown::Both);
                    }
                    if let Ok(dup) = server_cap_fd.try_clone() {
                        peers.insert(peer.clone(), dup);
                    }
                    let door = self.clone();
                    std::thread::spawn(move || {
                        loop {
                            match cap::accept_cap(server_cap_fd.as_raw_fd()) {
                                Ok(Some(stream)) => {
                                    let door = door.clone();
                                    let app = app.clone();
                                    std::thread::spawn(move || {
                                        if let Err(err) =
                                            door.client(&app, uid, File::from(stream))
                                        {
                                            drv_os::say!("drv-agent: {app} (uid {uid}): {err}");
                                        }
                                    });
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    drv_os::say!(
                                        "drv-agent: accept_cap for {peer} ({app}): {err}"
                                    );
                                    break;
                                }
                            }
                        }
                    });
                }
                Ok(None) => break,
                Err(err) => {
                    drv_os::say!("drv-agent: DRV_CTL_FD: {err}");
                    break;
                }
            }
        }
        for (_, fd) in peers {
            let _ = rustix::net::shutdown(&fd, rustix::net::Shutdown::Both);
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
        let mut prompt = "Enter its PIN to load its ssh keys".to_owned();
        for attempt in 1..=MAX_PIN_ATTEMPTS {
            if attempt > 1 && !authenticator_present() {
                return;
            }
            let pin = match self.shell.pin(app, uid, "use your security key", &prompt) {
                Ok(Some(pin)) => pin,
                Ok(None) => {
                    drv_os::say!("drv-agent: {app} (uid {uid}): the PIN was refused");
                    return;
                }
                Err(err) => {
                    drv_os::say!("drv-agent: {err}");
                    return;
                }
            };

            let _active = Signing::start(self, app, uid);
            let mut outcome = self.load_resident(&pin);
            if let LoadOutcome::TransientUsb(err) = outcome {
                drv_os::say!(
                    "drv-agent: {app} (uid {uid}): transient USB error ({err}); retrying once"
                );
                std::thread::sleep(TRANSIENT_RETRY_DELAY);
                outcome = self.load_resident(&pin);
            }
            drop(_active);

            match outcome {
                LoadOutcome::Loaded | LoadOutcome::NoKeys => return,
                LoadOutcome::PinAuthBlocked => {
                    drv_os::say!(
                        "drv-agent: {app} (uid {uid}): security key PIN temporarily blocked — reinsert your security key to unblock"
                    );
                    return;
                }
                LoadOutcome::PinBlocked => {
                    drv_os::say!(
                        "drv-agent: {app} (uid {uid}): security key PIN is blocked/locked"
                    );
                    return;
                }
                LoadOutcome::TransientUsb(err) => {
                    drv_os::say!("drv-agent: {app} (uid {uid}): {err}");
                    if attempt >= MAX_PIN_ATTEMPTS {
                        return;
                    }
                    prompt = "Security key didn't respond — try PIN again".to_owned();
                }
                LoadOutcome::WrongPin(err) => {
                    drv_os::say!("drv-agent: {app} (uid {uid}): {err}");
                    let next = attempt + 1;
                    if next > MAX_PIN_ATTEMPTS {
                        drv_os::say!(
                            "drv-agent: {app} (uid {uid}): stopping after {MAX_PIN_ATTEMPTS} PIN attempts"
                        );
                        return;
                    }
                    prompt = if next == MAX_PIN_ATTEMPTS {
                        format!(
                            "Wrong PIN — last try before key pause ({next} of {MAX_PIN_ATTEMPTS})"
                        )
                    } else {
                        format!("Wrong PIN — try again ({next} of {MAX_PIN_ATTEMPTS})")
                    };
                }
            }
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

    /// `ssh-add -K` against ssh-agent, with the PIN via `DRV_PIN` and touch prompts routed
    /// through `DRV_ASKPASS` (detached from any TTY via `setsid()`).
    fn load_resident(&self, pin: &str) -> LoadOutcome {
        let me = match std::env::current_exe() {
            Ok(me) => me,
            Err(e) => return LoadOutcome::TransientUsb(format!("current_exe: {e}")),
        };
        let mut cmd = Command::new(&self.ssh_add);
        cmd.arg("-K")
            .env("SSH_AUTH_SOCK", &self.private)
            .env("SSH_ASKPASS", me)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DRV_PIN", pin)
            .env("DRV_ASKPASS", ASKPASS)
            .stdin(Stdio::null());
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    let _ = rustix::process::setsid();
                    Ok(())
                });
            }
        }
        let out = match cmd.output() {
            Ok(out) => out,
            Err(e) => {
                return LoadOutcome::TransientUsb(format!("{}: {e}", self.ssh_add.display()));
            }
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = text.trim();
        if out.status.success() {
            match self.count_keys() {
                Ok(n) if n > 0 => {
                    drv_os::say!("drv-agent: loaded {n} resident key(s): {text}");
                    LoadOutcome::Loaded
                }
                Ok(_) => {
                    drv_os::say!("drv-agent: no resident keys loaded: {text}");
                    LoadOutcome::NoKeys
                }
                Err(err) => {
                    drv_os::say!("drv-agent: loaded resident keys (count failed: {err}): {text}");
                    LoadOutcome::Loaded
                }
            }
        } else {
            let msg = if text.is_empty() {
                format!("ssh-add -K: {}", out.status)
            } else {
                text.to_owned()
            };
            classify_load_error(&msg)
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
    use drv_policy::cap::PeerCaps;
    use drv_policy::seq;
    use drv_shell::ask;

    #[test]
    fn cli_parses_cap_serve_flags_and_rejects_legacy_flags() {
        let parsed = Args::try_parse_from([
            "drv-agent",
            "serve",
            "--ssh-agent",
            "/bin/ssh-agent",
            "--ssh-add",
            "/bin/ssh-add",
        ])
        .unwrap();
        match parsed.command {
            Cmd::Serve {
                private,
                ssh_agent,
                ssh_add,
            } => {
                assert_eq!(private, PathBuf::from("/tmp/ssh-agent"));
                assert_eq!(ssh_agent, PathBuf::from("/bin/ssh-agent"));
                assert_eq!(ssh_add, PathBuf::from("/bin/ssh-add"));
            }
        }

        // Legacy flags are rejected.
        for legacy in [
            &["--vsock-listen", "6001"][..],
            &["--unix-listen", "/tmp/agent.sock"][..],
            &["--shell-sock", "/run/drv/agent-ask.sock"][..],
        ] {
            let mut argv = vec![
                "drv-agent",
                "serve",
                "--ssh-agent",
                "/bin/ssh-agent",
                "--ssh-add",
                "/bin/ssh-add",
            ];
            argv.extend_from_slice(legacy);
            assert!(Args::try_parse_from(argv).is_err());
        }
    }

    #[test]
    fn ctl_attach_enforces_agent_cap_and_forwards_raw_ssh_agent_messages() {
        let dir = std::env::temp_dir().join(format!("drv-agent-cap-{}", std::process::id()));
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

        // Connect shell ask client via capability FD!
        let (ask_srv_cap, ask_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let shell_server = std::thread::spawn(move || {
            let shell_server_fd = cap::accept_cap(ask_srv_cap.as_raw_fd()).unwrap().unwrap();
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
        let shell_client_fd =
            cap::connect_cap(ask_cli_cap.as_raw_fd(), SockKind::Seqpacket).unwrap();
        let shell = Shell::start(shell_client_fd, "drv-agent-test").unwrap();
        std::mem::forget(shell_server.join().unwrap());

        let door = Arc::new(Door {
            private: private_sock.clone(),
            ssh_add: PathBuf::from("/bin/false"),
            shell,
            loading: Mutex::new(()),
            signing: Mutex::new(Vec::new()),
        });

        let (drv_ctl, agent_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let ctl_thread = {
            let door = door.clone();
            std::thread::spawn(move || door.serve_ctl(agent_ctl))
        };

        // 1) Refused when caps.agent == false (server drops server_cap_fd immediately).
        let (denied_srv_cap, denied_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "browser-1".to_owned(),
                app: "browser".to_owned(),
                role: "agent".to_owned(),
                caps: PeerCaps {
                    agent: false,
                    uid: Some(100105),
                    ..Default::default()
                },
            },
            &[denied_srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(denied_srv_cap);

        // 2) Allowed when caps.agent == true; client speaks raw SSH agent protocol directly
        //    with ZERO JSON header!
        let (ok_srv_cap, ok_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "terminal-1".to_owned(),
                app: "terminal".to_owned(),
                role: "agent".to_owned(),
                caps: PeerCaps {
                    agent: true,
                    uid: Some(100103),
                    ..Default::default()
                },
            },
            &[ok_srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(ok_srv_cap);

        let mut c_ok =
            UnixStream::from(cap::connect_cap(ok_cli_cap.as_raw_fd(), SockKind::Stream).unwrap());
        write_message(&mut c_ok, &[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
        c_ok.shutdown(std::net::Shutdown::Write).unwrap();

        let resp = read_message(&mut c_ok).unwrap().unwrap();
        assert_eq!(resp, vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 1]);

        // Denied peer's server_cap_fd was dropped when refused, so connect_cap fails with EPIPE/ECONNRESET.
        assert!(cap::connect_cap(denied_cli_cap.as_raw_fd(), SockKind::Stream).is_err());

        drop(ok_cli_cap);
        drop(drv_ctl);
        ctl_thread.join().unwrap();
        agent_thread.join().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_load_error_covers_pin_block_usb_and_nokeys() {
        assert!(matches!(
            classify_load_error("Unable to load resident keys: FIDO_ERR_PIN_INVALID"),
            LoadOutcome::WrongPin(_)
        ));
        assert!(matches!(
            classify_load_error("sk-usbhid: FIDO_ERR_PIN_INVALID"),
            LoadOutcome::WrongPin(_)
        ));
        assert!(matches!(
            classify_load_error("Couldn't load resident keys: incorrect PIN"),
            LoadOutcome::WrongPin(_)
        ));
        assert!(matches!(
            classify_load_error("ssh-add -K: exit status: 1"),
            LoadOutcome::WrongPin(_)
        ));

        assert_eq!(
            classify_load_error("fido_dev_get_assert failed: FIDO_ERR_PIN_AUTH_BLOCKED"),
            LoadOutcome::PinAuthBlocked
        );
        assert_eq!(
            classify_load_error("PIN temporarily blocked; please reinsert security key"),
            LoadOutcome::PinAuthBlocked
        );

        assert_eq!(
            classify_load_error("Unable to load resident keys: FIDO_ERR_PIN_BLOCKED"),
            LoadOutcome::PinBlocked
        );
        assert_eq!(
            classify_load_error("Authenticator PIN is locked"),
            LoadOutcome::PinBlocked
        );

        assert!(matches!(
            classify_load_error("fido_dev_info_manifest: FIDO_ERR_TX"),
            LoadOutcome::TransientUsb(_)
        ));
        assert!(matches!(
            classify_load_error("FIDO_ERR_RX while reading reply"),
            LoadOutcome::TransientUsb(_)
        ));
        assert!(matches!(
            classify_load_error("FIDO_ERR_TIMEOUT"),
            LoadOutcome::TransientUsb(_)
        ));
        assert!(matches!(
            classify_load_error("failed to open /dev/hidraw0: No such device"),
            LoadOutcome::TransientUsb(_)
        ));
        assert!(matches!(
            classify_load_error("hidraw communication I/O error"),
            LoadOutcome::TransientUsb(_)
        ));
        assert!(matches!(
            classify_load_error("libfido2 transport error: device busy"),
            LoadOutcome::TransientUsb(_)
        ));

        assert_eq!(
            classify_load_error("No resident keys found"),
            LoadOutcome::NoKeys
        );
        assert_eq!(
            classify_load_error("FIDO_ERR_NO_CREDENTIALS"),
            LoadOutcome::NoKeys
        );
    }
}
