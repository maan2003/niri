//! The D-Bus shim, run as the app on its private session bus (`dbus-run-session`). It owns
//! the desktop names apps expect (`org.freedesktop.portal.Desktop`,
//! `org.freedesktop.Notifications`), answers what it can itself (settings, versions) and
//! turns the rest into the set's own wires: files to drv-files, screens and cameras to
//! drv-cast, notifications to drv-shell, URIs to drv-vmd, WebAuthn (linux-credentials'
//! portal API, `xyz.iinuwa.credentialsd.Credentials`) to drv-fido's door. Each of those keys the
//! connection on this VM's identity; the shim is compatibility, never a boundary. Whatever an app
//! does to this process, it gains only the ability to speak those wires directly, which it
//! could anyway. D-Bus ends here.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use anyhow::{Context as _, bail};
use clap::Parser;
use drv_cast::wire::{Cursor, FromCast, Source, ToCast};
use drv_dbus_shim::{sender_component, NOTIFICATIONS_NAME, NOTIFICATIONS_PATH, PORTAL_NAME, PORTAL_PATH};
use drv_fido::wire::{Reply as FidoReply, Request as FidoRequest};
use drv_files::wire::{FromFiles, Kind as Chooser, ToFiles};
use drv_policy::cap::{self, SockKind};
use drv_policy::seq;
use drv_shell::notify::{FromShell, ToShell};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use zbus::blocking::Connection;
use zbus::message::{Header, Message, Type as MessageType};
use zbus::zvariant::{Array, ObjectPath, OwnedObjectPath, OwnedValue, Signature, Structure, Value};

const FILE_CHOOSER: &str = "org.freedesktop.portal.FileChooser";
const FILE_CHOOSER_VERSION: u32 = 4;
const SCREEN_CAST: &str = "org.freedesktop.portal.ScreenCast";
const SCREEN_CAST_VERSION: u32 = 4;
const REQUEST_IFACE: &str = "org.freedesktop.portal.Request";
const SESSION_IFACE: &str = "org.freedesktop.portal.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const SETTINGS: &str = "org.freedesktop.portal.Settings";
const SETTINGS_VERSION: u32 = 2;
const CAMERA: &str = "org.freedesktop.portal.Camera";
const CAMERA_VERSION: u32 = 1;
/// `OpenURI` only: version 1 has neither `OpenFile` nor `OpenDirectory`.
const OPEN_URI: &str = "org.freedesktop.portal.OpenURI";
const OPEN_URI_VERSION: u32 = 1;
/// `AvailableSourceTypes`: monitors and windows.
const SOURCE_TYPES: u32 = 1 | 2;
/// `AvailableCursorModes`: hidden, embedded, metadata.
const CURSOR_MODES: u32 = 1 | 2 | 4;

/// linux-credentials' gateway: its name, and its interface on the portal path. The answer
/// is the portal shape, `(response u, results a{sv})`: 0 and the credential, 2 and `error`.
const CREDENTIALS_NAME: &str = "xyz.iinuwa.credentialsd.Credentials";
const CREDENTIALS: &str = "org.freedesktop.handler.portal.experimental.Credential";

const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const FAILED: &str = "org.freedesktop.DBus.Error.Failed";

static TRACE: LazyLock<bool> = LazyLock::new(|| std::env::var_os("DRV_SHIM_TRACE").is_some());

#[derive(Parser)]
#[command(name = "drv-dbus-shim", about = "The desktop's D-Bus names on an app's private bus")]
struct Args {
    /// drv-files' socket.
    #[arg(long, default_value = drv_files::wire::SOCKET)]
    files: PathBuf,
    /// drv-cast's socket.
    #[arg(long, default_value = drv_cast::wire::SOCKET)]
    cast: PathBuf,
    /// drv-shell's notification socket.
    #[arg(long, default_value = drv_shell::notify::SOCKET)]
    notify: PathBuf,
    /// drv-vmd's control socket, for OpenURI.
    #[arg(long, env = "DRV2_VMD_SOCK", default_value = "/run/drv/vmd.sock")]
    vmd_sock: PathBuf,
    /// drv-fido's door.
    #[arg(long, default_value = drv_fido::wire::SOCKET)]
    fido: PathBuf,
    /// The app changes the files it opens in place (an office suite): `OpenFile` asks
    /// drv-files for a file to edit, which the chooser says and which comes writable.
    #[arg(long)]
    edits: bool,
    /// The app, run once the names are owned.
    #[arg(trailing_var_arg = true, required = true)]
    command: Vec<String>,
}

fn main() {
    let args = Args::parse();
    if let Err(err) = run(args) {
        drv_os::say!("drv-dbus-shim: {err:#}");
        std::process::exit(1);
    }
}

const ENV_CAP_FILES_FD: &str = "DRV_CAP_FILES_FD";
const ENV_CAP_CAST_FD: &str = "DRV_CAP_CAST_FD";
const ENV_CAP_NOTIFY_FD: &str = "DRV_CAP_NOTIFY_FD";
const ENV_CAP_FIDO_FD: &str = "DRV_CAP_FIDO_FD";
const ENV_CAP_OPEN_URI_FD: &str = "DRV_CAP_OPEN_URI_FD";

fn run(args: Args) -> anyhow::Result<()> {
    let endpoints = Endpoints {
        files: Endpoint::from_env_or_path(ENV_CAP_FILES_FD, "drv-files", SockKind::Seqpacket, args.files)?,
        cast: Endpoint::from_env_or_path(ENV_CAP_CAST_FD, "drv-cast", SockKind::Seqpacket, args.cast)?,
        notify: Endpoint::from_env_or_path(ENV_CAP_NOTIFY_FD, "drv-shell", SockKind::Seqpacket, args.notify)?,
        fido: Endpoint::from_env_or_path(ENV_CAP_FIDO_FD, "drv-fido", SockKind::Seqpacket, args.fido)?,
        open_uri: Endpoint::from_env_or_path(ENV_CAP_OPEN_URI_FD, "open_uri", SockKind::Stream, args.vmd_sock)?,
    };

    let bus_iter = zbus::blocking::connection::Builder::session()?
        .build_message_iterator()
        .context("the app's private bus")?;
    let bus = Connection::from(zbus::Connection::from(bus_iter.inner()));
    bus.request_name(NOTIFICATIONS_NAME)?;
    bus.request_name(PORTAL_NAME)?;
    bus.request_name(CREDENTIALS_NAME)?;

    let shim = Arc::new(Shim {
        bus,
        endpoints,
        edits: args.edits,
        files: OnceLock::new(),
        cast: OnceLock::new(),
        notify: OnceLock::new(),
        next: AtomicU64::new(1),
        state: Mutex::new(State::default()),
    });
    {
        let shim = shim.clone();
        std::thread::spawn(move || {
            for msg in bus_iter {
                let Ok(msg) = msg else { break };
                if let Err(err) = shim.on_app_message(&msg) {
                    drv_os::say!("drv-dbus-shim: from app: {err:#}");
                }
            }
        });
    }

    let status = Command::new(&args.command[0])
        .args(&args.command[1..])
        .status()
        .with_context(|| args.command[0].clone())?;
    std::process::exit(status.code().unwrap_or(1));
}

/// Service endpoint: prefers an inherited capability FD (`DRV_CAP_*_FD` via 0-RTT `connect_cap`),
/// falling back to a CLI Unix socket path only when the corresponding env var is unset.
enum Endpoint {
    Cap {
        label: &'static str,
        fd: OwnedFd,
        kind: SockKind,
    },
    Path(PathBuf),
}

impl Endpoint {
    fn from_env_or_path(
        env_var: &'static str,
        label: &'static str,
        kind: SockKind,
        fallback: PathBuf,
    ) -> anyhow::Result<Self> {
        let cap = cap::inherited_fd(env_var).with_context(|| env_var.to_owned())?;
        if let Some(fd) = cap {
            // FD_CLOEXEC is set by inherited_fd; also clear the env var so the child app doesn't
            // see stale FD numbers.
            std::env::remove_var(env_var);
            return Ok(Self::Cap { label, fd, kind });
        }
        Ok(Self::Path(fallback))
    }

    fn connect(&self) -> anyhow::Result<OwnedFd> {
        match self {
            Self::Cap { label, fd, kind } => {
                cap::connect_cap(fd.as_raw_fd(), *kind).with_context(|| format!("connect_cap({label})"))
            }
            Self::Path(path) => connect_path(path),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Cap { label, .. } => (*label).to_owned(),
            Self::Path(path) => path.display().to_string(),
        }
    }
}

fn connect_path(path: &Path) -> anyhow::Result<OwnedFd> {
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let addr = SocketAddrUnix::new(path)?;
    let stream = rustix::net::socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    match rustix::net::connect(&stream, &addr) {
        Ok(()) => return Ok(stream),
        Err(Errno::PROTOTYPE | Errno::CONNREFUSED) => {}
        Err(err) => return Err(anyhow::Error::from(err)).with_context(|| path.display().to_string()),
    }
    let sock = rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
    rustix::net::connect(&sock, &addr).with_context(|| path.display().to_string())?;
    Ok(sock)
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum OpenUriRequest<'a> {
    OpenUri { uri: &'a str },
}

#[derive(Deserialize)]
struct OpenUriResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

/// Sends `{"op":"open_uri","uri":"..."}\n` over `endpoint` (`DRV_CAP_OPEN_URI_FD` via 0-RTT
/// `connect_cap(Stream)` or `--vmd-sock` fallback) and reads the 1-line JSON reply.
fn open_uri_via_endpoint(endpoint: &Endpoint, uri: &str) -> anyhow::Result<()> {
    let fd = endpoint.connect()?;
    let mut writer = File::from(fd.try_clone().context("dup open_uri stream")?);
    let mut payload = serde_json::to_vec(&OpenUriRequest::OpenUri { uri })?;
    payload.push(b'\n');
    writer.write_all(&payload)?;
    writer.flush()?;

    let mut reader = BufReader::new(File::from(fd));
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        bail!("open_uri peer closed connection before replying");
    }
    let resp: OpenUriResponse = serde_json::from_str(&line).context("invalid open_uri reply")?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "open_uri failed".to_owned()));
    }
    Ok(())
}

// ---------------------------------------------------------------- a service's line

/// An answer from a service names the request it answers, or nothing (an event).
trait Answer: DeserializeOwned + std::fmt::Debug + Send + 'static {
    fn req(&self) -> Option<u64>;
    const VERSION: u32;
    fn is_hello(&self, version: u32) -> bool;
}

impl Answer for FromFiles {
    fn req(&self) -> Option<u64> {
        match self {
            FromFiles::Chosen { req, .. } | FromFiles::Cancelled { req } | FromFiles::Failed { req, .. } => Some(*req),
            FromFiles::Hello { .. } => None,
        }
    }
    const VERSION: u32 = drv_files::wire::VERSION;
    fn is_hello(&self, version: u32) -> bool {
        matches!(self, FromFiles::Hello { version: v } if *v == version)
    }
}

impl Answer for FromCast {
    fn req(&self) -> Option<u64> {
        FromCast::req(self)
    }
    const VERSION: u32 = drv_cast::wire::VERSION;
    fn is_hello(&self, version: u32) -> bool {
        matches!(self, FromCast::Hello { version: v } if *v == version)
    }
}

impl Answer for FromShell {
    fn req(&self) -> Option<u64> {
        match self {
            FromShell::Notified { req, .. } | FromShell::Failed { req, .. } => Some(*req),
            FromShell::Hello { .. } => None,
        }
    }
    const VERSION: u32 = drv_shell::notify::VERSION;
    fn is_hello(&self, version: u32) -> bool {
        matches!(self, FromShell::Hello { version: v } if *v == version)
    }
}

type On<From> = Box<dyn FnOnce(From, Vec<OwnedFd>) + Send>;

/// One connection to one service, made on first use. Requests go out under our numbers;
/// answers come back on a reader thread and find their asker here. Events go to `on_event`.
struct Link<From: Answer> {
    sock: OwnedFd,
    sending: Mutex<()>,
    waiting: Mutex<HashMap<u64, On<From>>>,
}

impl<From: Answer> Link<From> {
    fn open<To: Serialize>(
        endpoint: &Endpoint,
        hello: To,
        on_event: impl Fn(From) + Send + 'static,
    ) -> anyhow::Result<Arc<Self>> {
        let sock = endpoint.connect()?;
        let who = endpoint.label();
        seq::send(&sock, &hello, &[]).context("hello")?;
        let (answer, _) = seq::recv::<From>(&sock).context("hello back")?;
        if !answer.is_hello(From::VERSION) {
            bail!("{who} answered {answer:?}, not version {}", From::VERSION);
        }
        let link = Arc::new(Self { sock, sending: Mutex::new(()), waiting: Mutex::new(HashMap::new()) });
        let reader = link.clone();
        std::thread::spawn(move || {
            loop {
                match seq::recv::<From>(&reader.sock) {
                    Ok((msg, fds)) => match msg.req() {
                        Some(req) => {
                            let waiter = reader.waiting.lock().unwrap().remove(&req);
                            match waiter {
                                Some(on) => on(msg, fds),
                                None => drv_os::say!("drv-dbus-shim: {who} answered {req}, which nobody asked"),
                            }
                        }
                        None => on_event(msg),
                    },
                    Err(err) => {
                        drv_os::say!("drv-dbus-shim: lost {who}: {err}");
                        break;
                    }
                }
            }
        });
        Ok(link)
    }

    fn tell<To: Serialize>(&self, msg: &To) -> anyhow::Result<()> {
        let _one = self.sending.lock().unwrap();
        seq::send(&self.sock, msg, &[]).context("to the service")
    }

    /// Sends `msg`; `on` gets the answer, on the reader thread.
    fn ask<To: Serialize>(&self, req: u64, msg: &To, on: impl FnOnce(From, Vec<OwnedFd>) + Send + 'static) -> anyhow::Result<()> {
        self.waiting.lock().unwrap().insert(req, Box::new(on));
        if let Err(err) = self.tell(msg) {
            self.waiting.lock().unwrap().remove(&req);
            return Err(err);
        }
        Ok(())
    }

    fn forget(&self, req: u64) {
        self.waiting.lock().unwrap().remove(&req);
    }
}

// ---------------------------------------------------------------- state

/// Which service a request handle went to.
enum Where {
    Files,
    Cast,
    /// A FIDO ceremony: the door's connection, to shut down so the door sees the app hang up.
    Fido(OwnedFd),
}

/// A screencast session, from `CreateSession` to `Close` or the cast's end.
struct Session {
    /// Our number for it at drv-cast.
    id: u64,
    /// The unique name of the app-side connection that made it: `Closed` goes there.
    caller: String,
    cursor: Cursor,
    /// `SelectSources.types`: whole screens (bit 1), windows (bit 2).
    screens: bool,
    windows: bool,
    /// The app asked for a restore token (any `persist_mode`); it gets one that lasts while
    /// it runs.
    persist: bool,
    /// The token the app gave back, for the same source with no dialog.
    again: Option<String>,
    started: bool,
}

#[derive(Default)]
struct State {
    /// Request handles still waiting on the person, by path, with the request at the
    /// service: `Request.Close` withdraws it there.
    handles: HashMap<String, (Where, u64)>,
    /// Sessions by their path.
    sessions: HashMap<String, Session>,
}

struct Endpoints {
    files: Endpoint,
    cast: Endpoint,
    notify: Endpoint,
    fido: Endpoint,
    open_uri: Endpoint,
}

struct Shim {
    bus: Connection,
    endpoints: Endpoints,
    edits: bool,
    files: OnceLock<Arc<Link<FromFiles>>>,
    cast: OnceLock<Arc<Link<FromCast>>>,
    notify: OnceLock<Arc<Link<FromShell>>>,
    next: AtomicU64,
    state: Mutex<State>,
}

/// What a call got.
enum Ours {
    Reply(Message),
    /// Answered already, or will be when the service answers.
    Done,
}

fn error(hdr: &Header<'_>, name: &str, text: String) -> anyhow::Result<Message> {
    Ok(Message::error(hdr, name)?.build(&text)?)
}

fn failed(hdr: &Header<'_>, text: String) -> anyhow::Result<Message> {
    error(hdr, FAILED, text)
}

/// The unique name of the app-side connection calling.
fn caller_of(hdr: &Header<'_>) -> anyhow::Result<String> {
    Ok(hdr.sender().context("no sender")?.as_str().to_owned())
}

/// `file://` with everything outside the unreserved set escaped.
fn file_uri(path: &str) -> String {
    let mut out = String::from("file://");
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The app's request handle for a call: its token (one path element) under its own caller
/// component, as the portal spec has it.
fn handle_for(msg: &Message, caller: &str, options: &HashMap<String, OwnedValue>, key: &str) -> String {
    let token: String = options
        .get(key)
        .cloned()
        .and_then(|v| String::try_from(v).ok())
        .unwrap_or_else(|| format!("drv{}", msg.primary_header().serial_num()))
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    let kind = if key == "session_handle_token" { "session" } else { "request" };
    format!("{PORTAL_PATH}/{kind}/{}/{token}", sender_component(caller))
}

impl Shim {
    fn next(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    /// drv-files' line, opened on the first file request.
    fn files(&self) -> anyhow::Result<Arc<Link<FromFiles>>> {
        if let Some(l) = self.files.get() {
            return Ok(l.clone());
        }
        let hello = ToFiles::Hello { version: drv_files::wire::VERSION };
        let link = Link::open(&self.endpoints.files, hello, |_| {}).context("drv-files")?;
        Ok(self.files.get_or_init(|| link).clone())
    }

    /// drv-cast's line, opened on the first cast or camera request. `CastClosed` events
    /// end sessions.
    fn cast(self: &Arc<Self>) -> anyhow::Result<Arc<Link<FromCast>>> {
        if let Some(l) = self.cast.get() {
            return Ok(l.clone());
        }
        let hello = ToCast::Hello { version: drv_cast::wire::VERSION };
        let shim = self.clone();
        let link = Link::open(&self.endpoints.cast, hello, move |ev| {
            if let FromCast::CastClosed { session } = ev {
                shim.session_closed(session);
            }
        })
        .context("drv-cast")?;
        Ok(self.cast.get_or_init(|| link).clone())
    }

    /// drv-shell's notification line, opened on the first notification.
    fn notify(&self) -> anyhow::Result<Arc<Link<FromShell>>> {
        if let Some(l) = self.notify.get() {
            return Ok(l.clone());
        }
        let hello = ToShell::Hello { version: drv_shell::notify::VERSION };
        let link = Link::open(&self.endpoints.notify, hello, |_| {}).context("drv-shell")?;
        Ok(self.notify.get_or_init(|| link).clone())
    }

    /// drv-cast ended a session (the person, or the compositor): the app hears `Closed`.
    fn session_closed(&self, session: u64) {
        let closed = {
            let mut state = self.state.lock().unwrap();
            let path = state.sessions.iter().find(|(_, s)| s.id == session).map(|(p, _)| p.clone());
            path.and_then(|p| state.sessions.remove(&p).map(|s| (p, s)))
        };
        if let Some((path, s)) = closed {
            let sent = Message::signal(path.as_str(), SESSION_IFACE, "Closed")
                .and_then(|b| b.destination(s.caller.as_str()))
                .and_then(|b| b.build(&HashMap::<&str, Value<'_>>::new()))
                .and_then(|signal| self.bus.send(&signal));
            if let Err(err) = sent {
                drv_os::say!("drv-dbus-shim: session closed signal: {err}");
            }
        }
    }

    /// The portal `Response` signal on a request handle, to the app-side caller.
    fn respond(&self, handle: &str, caller: &str, code: u32, results: HashMap<&str, Value<'_>>) -> anyhow::Result<()> {
        let signal = Message::signal(handle, REQUEST_IFACE, "Response")?
            .destination(caller)?
            .build(&(code, results))?;
        self.bus.send(&signal).context("response signal")
    }

    fn on_app_message(self: &Arc<Self>, msg: &Message) -> anyhow::Result<()> {
        let hdr = msg.header();
        if hdr.message_type() != MessageType::MethodCall {
            return Ok(());
        }
        let what = || {
            format!(
                "{}.{}",
                hdr.interface().map(|i| i.as_str()).unwrap_or("?"),
                hdr.member().map(|m| m.as_str()).unwrap_or("?")
            )
        };
        if *TRACE {
            drv_os::say!("drv-dbus-shim: {}", what());
        }
        let reply = match self.call(msg, &hdr) {
            Ok(Ours::Reply(reply)) => reply,
            Ok(Ours::Done) => return Ok(()),
            Err(err) => {
                drv_os::say!("drv-dbus-shim: {}: {err:#}", what());
                failed(&hdr, format!("{err:#}"))?
            }
        };
        self.bus.send(&reply)?;
        Ok(())
    }

    fn call(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>) -> anyhow::Result<Ours> {
        let path = hdr.path().context("no path")?.as_str().to_owned();
        let interface = hdr.interface().map(|i| i.as_str().to_owned()).unwrap_or_default();
        let member = hdr.member().map(|m| m.as_str().to_owned()).unwrap_or_default();
        if path == NOTIFICATIONS_PATH && interface == NOTIFICATIONS_NAME {
            return self.notification(msg, hdr, &member);
        }
        if path == PORTAL_PATH {
            return match interface.as_str() {
                FILE_CHOOSER => self.file_chooser(msg, hdr, &member),
                SCREEN_CAST => self.screen_cast(msg, hdr, &member),
                CAMERA => self.camera(msg, hdr, &member),
                OPEN_URI => self.open_uri(msg, hdr, &member),
                SETTINGS => self.settings(msg, hdr, &member).map(Ours::Reply),
                PROPERTIES => self.properties(msg, hdr, &member),
                CREDENTIALS => self.credentials(msg, hdr, &member),
                _ => unknown(hdr, &interface, &member),
            };
        }
        if interface == SESSION_IFACE && path.starts_with(PORTAL_PATH) {
            let session = {
                let mut state = self.state.lock().unwrap();
                if !state.sessions.contains_key(&path) {
                    return error(hdr, "org.freedesktop.DBus.Error.UnknownObject", "no such session".to_owned())
                        .map(Ours::Reply);
                }
                match member.as_str() {
                    "Close" => state.sessions.remove(&path),
                    other => bail!("no {other} on {SESSION_IFACE}"),
                }
            };
            if let Some(s) = session {
                self.cast()?.tell(&ToCast::CastClose { session: s.id })?;
            }
            return Ok(Ours::Reply(Message::method_return(hdr)?.build(&())?));
        }
        if interface == REQUEST_IFACE && member == "Close" && path.starts_with(PORTAL_PATH) {
            let handle = self.state.lock().unwrap().handles.remove(&path);
            if let Some((at, req)) = handle {
                match at {
                    Where::Files => {
                        let files = self.files()?;
                        files.forget(req);
                        files.tell(&ToFiles::Cancel { req })?;
                    }
                    Where::Cast => {
                        let cast = self.cast()?;
                        cast.forget(req);
                        cast.tell(&ToCast::Cancel { req })?;
                    }
                    Where::Fido(door) => {
                        let _ = rustix::net::shutdown(&door, rustix::net::Shutdown::Both);
                    }
                }
            }
            return Ok(Ours::Reply(Message::method_return(hdr)?.build(&())?));
        }
        if !path.starts_with(PORTAL_PATH) {
            return error(hdr, "org.freedesktop.DBus.Error.UnknownObject", "not here".to_owned()).map(Ours::Reply);
        }
        unknown(hdr, &interface, &member)
    }

    /// `org.freedesktop.DBus.Properties` on the portal object: versions, and what we offer.
    fn properties(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        let (iface, prop): (String, Option<String>) = match member {
            "Get" => {
                let (iface, prop): (String, String) = msg.body().deserialize()?;
                (iface, Some(prop))
            }
            "GetAll" => {
                let (iface,): (String,) = msg.body().deserialize()?;
                (iface, None)
            }
            other => return unknown(hdr, PROPERTIES, other),
        };
        let fixed: Option<Vec<(&str, Value<'static>)>> = match iface.as_str() {
            FILE_CHOOSER => Some(vec![("version", Value::U32(FILE_CHOOSER_VERSION))]),
            SETTINGS => Some(vec![("version", Value::U32(SETTINGS_VERSION))]),
            OPEN_URI => Some(vec![("version", Value::U32(OPEN_URI_VERSION))]),
            SCREEN_CAST => Some(vec![
                ("version", Value::U32(SCREEN_CAST_VERSION)),
                ("AvailableSourceTypes", Value::U32(SOURCE_TYPES)),
                ("AvailableCursorModes", Value::U32(CURSOR_MODES)),
            ]),
            CAMERA => None,
            _ => return unknown(hdr, PROPERTIES, member),
        };
        let reply = move |props: Vec<(&str, Value<'static>)>, hdr: &Header<'_>| -> anyhow::Result<Message> {
            Ok(match &prop {
                Some(prop) => match props.into_iter().find(|(name, _)| name == prop) {
                    Some((_, value)) => Message::method_return(hdr)?.build(&value)?,
                    None => error(hdr, "org.freedesktop.DBus.Error.InvalidArgs", format!("no property {prop} on {iface}"))?,
                },
                None => {
                    let all: HashMap<&str, Value<'_>> = props.into_iter().collect();
                    Message::method_return(hdr)?.build(&all)?
                }
            })
        };
        if let Some(props) = fixed {
            return reply(props, hdr).map(Ours::Reply);
        }
        // The camera's `IsCameraPresent` is drv-cast's to say.
        let shim = self.clone();
        let msg = msg.clone();
        let req = self.next();
        self.cast()?.ask(req, &ToCast::CameraPresent { req }, move |answer, _| {
            let hdr = msg.header();
            let present = matches!(answer, FromCast::Present { present: true, .. });
            let props = vec![("version", Value::U32(CAMERA_VERSION)), ("IsCameraPresent", Value::Bool(present))];
            if let Err(err) = reply(props, &hdr).and_then(|r| shim.bus.send(&r).map_err(Into::into)) {
                drv_os::say!("drv-dbus-shim: camera properties: {err:#}");
            }
        })?;
        Ok(Ours::Done)
    }

    /// `org.freedesktop.portal.Settings`: how the desktop looks, the same for every app.
    fn settings(&self, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Message> {
        // 1 is "prefer dark", which the desktop is.
        let all: [(&str, &str, Value<'static>); 2] = [
            ("org.freedesktop.appearance", "color-scheme", Value::U32(1)),
            ("org.freedesktop.appearance", "contrast", Value::U32(0)),
        ];
        Ok(match member {
            // `Read` wraps the value in a second variant, a mistake `ReadOne` corrected.
            "Read" | "ReadOne" => {
                let (namespace, key): (String, String) = msg.body().deserialize()?;
                match all.into_iter().find(|(ns, k, _)| *ns == namespace && *k == key) {
                    Some((_, _, value)) if member == "Read" => {
                        Message::method_return(hdr)?.build(&Value::Value(Box::new(value)))?
                    }
                    Some((_, _, value)) => Message::method_return(hdr)?.build(&value)?,
                    None => error(hdr, "org.freedesktop.portal.Error.NotFound", format!("no setting {namespace} {key}"))?,
                }
            }
            "ReadAll" => {
                let (patterns,): (Vec<String>,) = msg.body().deserialize()?;
                let wanted = |ns: &str| {
                    patterns.iter().any(|p| {
                        p.is_empty() || p == ns || p.strip_suffix('*').is_some_and(|prefix| ns.starts_with(prefix))
                    })
                };
                let mut out: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();
                for (ns, key, value) in all {
                    if wanted(ns) {
                        out.entry(ns).or_default().insert(key, value);
                    }
                }
                Message::method_return(hdr)?.build(&out)?
            }
            other => error(hdr, UNKNOWN_METHOD, format!("no {other} on {SETTINGS}"))?,
        })
    }

    /// `OpenFile`/`SaveFile`: the handle goes back now, the `Response` signal when the
    /// person has picked at drv-files.
    fn file_chooser(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        let caller = caller_of(hdr)?;
        let (_parent, _title, options): (String, String, HashMap<String, OwnedValue>) =
            msg.body().deserialize().context("FileChooser arguments")?;
        let string = |key: &str| options.get(key).cloned().and_then(|v| String::try_from(v).ok());
        let flag = |key: &str| options.get(key).cloned().and_then(|v| bool::try_from(v).ok()).unwrap_or(false);
        let kind = match member {
            "OpenFile" if flag("directory") => bail!("directories are not handed out yet"),
            "OpenFile" if self.edits => Chooser::Edit,
            "OpenFile" => Chooser::Open,
            "SaveFile" => Chooser::Save {
                name: string("current_name").unwrap_or_default(),
            },
            other => bail!("no {other} on {FILE_CHOOSER}"),
        };
        let files = self.files()?;
        let handle = handle_for(msg, &caller, &options, "handle_token");
        // The reply first, then the signal: the spec's order.
        self.bus.send(&Message::method_return(hdr)?.build(&ObjectPath::try_from(handle.as_str())?)?)?;
        let req = self.next();
        self.state.lock().unwrap().handles.insert(handle.clone(), (Where::Files, req));
        let shim = self.clone();
        files.ask(req, &ToFiles::Choose { req, kind }, move |answer, _| {
            shim.state.lock().unwrap().handles.remove(&handle);
            let (code, uris): (u32, Vec<String>) = match answer {
                FromFiles::Chosen { paths, .. } => (0, paths.iter().map(|p| file_uri(p)).collect()),
                FromFiles::Cancelled { .. } => (1, Vec::new()),
                other => {
                    drv_os::say!("drv-dbus-shim: file chooser: {other:?}");
                    (2, Vec::new())
                }
            };
            let mut results: HashMap<&str, Value<'_>> = HashMap::new();
            if code == 0 {
                results.insert("uris", Value::from(uris));
            }
            if let Err(err) = shim.respond(&handle, &caller, code, results) {
                drv_os::say!("drv-dbus-shim: file chooser response: {err}");
            }
        })?;
        Ok(Ours::Done)
    }

    /// `org.freedesktop.portal.ScreenCast`: the session is ours, the person consents at the
    /// shell on `Start`, and `OpenPipeWireRemote` hands out a connection that sees the one
    /// node.
    fn screen_cast(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        let caller = caller_of(hdr)?;
        let reply_handle = |handle: &str| -> anyhow::Result<Message> {
            Ok(Message::method_return(hdr)?.build(&ObjectPath::try_from(handle)?)?)
        };
        match member {
            "CreateSession" => {
                let (options,): (HashMap<String, OwnedValue>,) = msg.body().deserialize()?;
                let handle = handle_for(msg, &caller, &options, "handle_token");
                let session = handle_for(msg, &caller, &options, "session_handle_token");
                self.state.lock().unwrap().sessions.insert(
                    session.clone(),
                    Session {
                        id: self.next(),
                        caller: caller.clone(),
                        cursor: Cursor::Embedded,
                        screens: true,
                        windows: false,
                        persist: false,
                        again: None,
                        started: false,
                    },
                );
                // The reply first, then the signal: the spec's order.
                self.bus.send(&reply_handle(&handle)?)?;
                let mut results: HashMap<&str, Value<'_>> = HashMap::new();
                results.insert("session_handle", Value::from(session.as_str()));
                self.respond(&handle, &caller, 0, results)?;
                Ok(Ours::Done)
            }
            "SelectSources" => {
                let (session, options): (OwnedObjectPath, HashMap<String, OwnedValue>) =
                    msg.body().deserialize()?;
                let cursor = match options.get("cursor_mode").cloned().and_then(|v| u32::try_from(v).ok()) {
                    Some(1) => Cursor::Hidden,
                    Some(4) => Cursor::Metadata,
                    _ => Cursor::Embedded,
                };
                let persist = options.get("persist_mode").cloned().and_then(|v| u32::try_from(v).ok()).unwrap_or(0) != 0;
                let again = options.get("restore_token").cloned().and_then(|v| String::try_from(v).ok());
                // Bit 1 monitors, bit 2 windows (4, virtual, we do not have); nothing asked
                // means monitors.
                let types = options.get("types").cloned().and_then(|v| u32::try_from(v).ok()).unwrap_or(1);
                let windows = types & 2 != 0;
                let screens = types & 1 != 0 || !windows;
                {
                    let mut state = self.state.lock().unwrap();
                    let s = state.sessions.get_mut(session.as_str()).context("no such session")?;
                    s.cursor = cursor;
                    s.screens = screens;
                    s.windows = windows;
                    s.persist = persist;
                    s.again = again;
                }
                let handle = handle_for(msg, &caller, &options, "handle_token");
                self.bus.send(&reply_handle(&handle)?)?;
                self.respond(&handle, &caller, 0, HashMap::new())?;
                Ok(Ours::Done)
            }
            "Start" => {
                let (session, _parent, options): (OwnedObjectPath, String, HashMap<String, OwnedValue>) =
                    msg.body().deserialize()?;
                let req = self.next();
                let (ask, persist) = {
                    let mut state = self.state.lock().unwrap();
                    let s = state.sessions.get_mut(session.as_str()).context("no such session")?;
                    anyhow::ensure!(!s.started, "the session was started already");
                    s.started = true;
                    (
                        ToCast::Cast {
                            req,
                            session: s.id,
                            cursor: s.cursor,
                            screens: s.screens,
                            windows: s.windows,
                            again: s.again.clone(),
                        },
                        s.persist,
                    )
                };
                let cast = self.cast()?;
                let handle = handle_for(msg, &caller, &options, "handle_token");
                self.bus.send(&reply_handle(&handle)?)?;
                self.state.lock().unwrap().handles.insert(handle.clone(), (Where::Cast, req));
                let shim = self.clone();
                cast.ask(req, &ask, move |answer, _| {
                    shim.state.lock().unwrap().handles.remove(&handle);
                    let res = match answer {
                        FromCast::Cast { node_id, source, width, height, token, .. } => {
                            let mut stream: HashMap<&str, Value<'_>> = HashMap::new();
                            let (source_type, source_id) = match source {
                                Source::Screen(name) => (1, name),
                                Source::Window(id) => (2, id.to_string()),
                            };
                            stream.insert("source_type", Value::U32(source_type));
                            stream.insert("id", Value::from(source_id));
                            stream.insert("position", Value::from((0i32, 0i32)));
                            stream.insert("size", Value::from((width, height)));
                            // `a(ua{sv})` as the spec has it; a Vec of Values would go
                            // out as `av`, which apps' parsers read as node 0.
                            let streams = Signature::try_from("(ua{sv})").map_err(|e| anyhow::anyhow!("{e:?}")).and_then(|sig| {
                                let mut streams = Array::new(&sig);
                                streams.append(Value::from(Structure::from((node_id, stream))))?;
                                Ok(streams)
                            });
                            let mut results: HashMap<&str, Value<'_>> = HashMap::new();
                            match streams {
                                Ok(streams) => results.insert("streams", Value::from(streams)),
                                Err(err) => {
                                    drv_os::say!("drv-dbus-shim: screencast streams: {err:#}");
                                    return;
                                }
                            };
                            if persist {
                                // 1: for as long as the app runs, whatever it asked for.
                                results.insert("persist_mode", Value::U32(1));
                                results.insert("restore_token", Value::from(token));
                            }
                            shim.respond(&handle, &caller, 0, results)
                        }
                        FromCast::Cancelled { .. } => shim.respond(&handle, &caller, 1, HashMap::new()),
                        other => {
                            drv_os::say!("drv-dbus-shim: screencast: {other:?}");
                            shim.respond(&handle, &caller, 2, HashMap::new())
                        }
                    };
                    if let Err(err) = res {
                        drv_os::say!("drv-dbus-shim: screencast: {err:#}");
                    }
                })?;
                Ok(Ours::Done)
            }
            "OpenPipeWireRemote" => {
                let (session, _options): (OwnedObjectPath, HashMap<String, OwnedValue>) =
                    msg.body().deserialize()?;
                let id = self
                    .state
                    .lock()
                    .unwrap()
                    .sessions
                    .get(session.as_str())
                    .context("no such session")?
                    .id;
                let req = self.next();
                self.remote(msg, req, ToCast::CastRemote { req, session: id })
            }
            other => bail!("no {other} on {SCREEN_CAST}"),
        }
    }

    /// Asks drv-cast for a PipeWire connection and answers `msg` with the fd it sends.
    fn remote(self: &Arc<Self>, msg: &Message, req: u64, ask: ToCast) -> anyhow::Result<Ours> {
        let shim = self.clone();
        let msg = msg.clone();
        self.cast()?.ask(req, &ask, move |answer, mut fds| {
            let hdr = msg.header();
            let reply = match (answer, fds.pop()) {
                (FromCast::Remote { .. }, Some(fd)) => Message::method_return(&hdr).and_then(|b| b.build(&zbus::zvariant::Fd::from(fd))).map_err(Into::into),
                (FromCast::Failed { reason, .. }, _) => failed(&hdr, reason),
                (other, _) => failed(&hdr, format!("no remote: {other:?}")),
            };
            if let Err(err) = reply.and_then(|r| shim.bus.send(&r).map_err(Into::into)) {
                drv_os::say!("drv-dbus-shim: remote: {err:#}");
            }
        })?;
        Ok(Ours::Done)
    }

    /// `org.freedesktop.portal.Camera`: no question here. Chromium asks for access to list
    /// the cameras at the first page that enumerates devices, so access is granted, and the
    /// remote is a connection of the app's own to the apps' PipeWire socket (one that lists
    /// the cameras like any source); the person is asked when a stream is to be linked to
    /// one (WirePlumber's gate, as for the microphone), which is when a page captures.
    fn camera(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        match member {
            "AccessCamera" => {
                let caller = caller_of(hdr)?;
                let (options,): (HashMap<String, OwnedValue>,) = msg.body().deserialize()?;
                let handle = handle_for(msg, &caller, &options, "handle_token");
                // The reply first, then the signal: the spec's order.
                self.bus.send(&Message::method_return(hdr)?.build(&ObjectPath::try_from(handle.as_str())?)?)?;
                self.respond(&handle, &caller, 0, HashMap::new())?;
                Ok(Ours::Done)
            }
            "OpenPipeWireRemote" => {
                // The apps' socket, as the app itself would connect: the daemon tags the
                // connection with this uid. Without `audio` there is none.
                let path = std::env::var_os("PIPEWIRE_REMOTE").context("no PipeWire here: the app has no audio")?;
                let sock = std::os::unix::net::UnixStream::connect(&path).with_context(|| format!("connecting to {}", Path::new(&path).display()))?;
                Ok(Ours::Reply(Message::method_return(hdr)?.build(&zbus::zvariant::Fd::from(OwnedFd::from(sock)))?))
            }
            other => bail!("no {other} on {CAMERA}"),
        }
    }

    /// linux-credentials' `CreateCredential` and `GetCredential`: the origin and the WebAuthn
    /// JSON go to drv-fido's door as they are, one connection per ceremony, on a
    /// thread: the answer waits on the person and the key. The door decides (the manifest's
    /// origins, the relying party); `claimed_app_id`, the parent window and the activation
    /// token mean nothing here, the door knows the uid. A `handle_token` in the options
    /// names a portal request handle: `Request.Close` on it shuts the connection, which the
    /// door takes as the app hanging up (the ceremony ends, the key is cancelled).
    fn credentials(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        let caller = caller_of(hdr)?;
        let (request, options) = match member {
            "CreateCredential" => {
                let (_parent, origin, kind, options, _app_id): (String, String, String, HashMap<String, OwnedValue>, String) =
                    msg.body().deserialize().context("CreateCredential arguments")?;
                if kind != "publicKey" {
                    bail!("no credentials of type {kind}");
                }
                (FidoRequest::Create { origin, public_key: public_key_of(&options)? }, options)
            }
            "GetCredential" => {
                let (_parent, origin, options, _app_id): (String, String, HashMap<String, OwnedValue>, String) =
                    msg.body().deserialize().context("GetCredential arguments")?;
                (FidoRequest::Get { origin, public_key: public_key_of(&options)? }, options)
            }
            other => bail!("no {other} on {CREDENTIALS}"),
        };
        let door = self.endpoints.fido.connect()?;
        let handle = handle_for(msg, &caller, &options, "handle_token");
        self.state.lock().unwrap().handles.insert(handle.clone(), (Where::Fido(door.try_clone()?), 0));
        let json_key = match member {
            "CreateCredential" => "registration_response_json",
            _ => "authentication_response_json",
        };
        let shim = self.clone();
        let msg = msg.clone();
        let member = member.to_owned();
        std::thread::spawn(move || {
            let hdr = msg.header();
            let answer = shim.fido(door, &request);
            shim.state.lock().unwrap().handles.remove(&handle);
            let reply = match answer {
                Ok(FidoReply::Credential { json }) => {
                    let credential: HashMap<&str, Value<'_>> = HashMap::from([(json_key, Value::from(json))]);
                    let results: HashMap<&str, Value<'_>> =
                        HashMap::from([("type", Value::from("public-key")), ("public_key", Value::from(credential))]);
                    Message::method_return(&hdr).and_then(|b| b.build(&(0u32, results))).map_err(Into::into)
                }
                Ok(FidoReply::Failed { reason }) => {
                    drv_os::say!("drv-dbus-shim: {member}: {reason}");
                    let results: HashMap<&str, Value<'_>> = HashMap::from([("error", Value::from(reason))]);
                    Message::method_return(&hdr).and_then(|b| b.build(&(2u32, results))).map_err(Into::into)
                }
                Err(err) => failed(&hdr, format!("{err:#}")),
            };
            if let Err(err) = reply.and_then(|r| shim.bus.send(&r).map_err(Into::into)) {
                drv_os::say!("drv-dbus-shim: {member} reply: {err}");
            }
        });
        Ok(Ours::Done)
    }

    /// One ceremony at the FIDO door: on its own connection, the request, its answer.
    fn fido(&self, door: OwnedFd, request: &FidoRequest) -> anyhow::Result<FidoReply> {
        seq::send(&door, request, &[]).context("the FIDO door")?;
        let (reply, _) = seq::recv::<FidoReply>(&door).context("the FIDO door's answer")?;
        Ok(reply)
    }

    /// `OpenURI`: `drv-vmd` starts the configured handler; no prompt. `writable`, `ask` and
    /// the parent window are ignored. Its own connection, on its own thread: the answer
    /// waits on a launch.
    fn open_uri(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        if member != "OpenURI" {
            bail!("no {member} on {OPEN_URI}");
        }
        let caller = caller_of(hdr)?;
        let (_parent, uri, options): (String, String, HashMap<String, OwnedValue>) =
            msg.body().deserialize().context("OpenURI arguments")?;
        let handle = handle_for(msg, &caller, &options, "handle_token");
        self.bus.send(&Message::method_return(hdr)?.build(&ObjectPath::try_from(handle.as_str())?)?)?;
        let shim = self.clone();
        std::thread::spawn(move || {
            let code = match open_uri_via_endpoint(&shim.endpoints.open_uri, &uri) {
                Ok(()) => {
                    drv_os::say!("drv-dbus-shim: {uri:?} opened via {}", shim.endpoints.open_uri.label());
                    0
                }
                Err(err) => {
                    drv_os::say!("drv-dbus-shim: OpenURI via {}: {err:#}", shim.endpoints.open_uri.label());
                    2
                }
            };
            if let Err(err) = shim.respond(&handle, &caller, code, HashMap::new()) {
                drv_os::say!("drv-dbus-shim: OpenURI response: {err}");
            }
        });
        Ok(Ours::Done)
    }

    fn notification(self: &Arc<Self>, msg: &Message, hdr: &Header<'_>, member: &str) -> anyhow::Result<Ours> {
        Ok(Ours::Reply(match member {
            // "actions" is advertised though the shell shows none: Chromium will not use a
            // server without it and draws its own notifications instead.
            "GetCapabilities" => Message::method_return(hdr)?.build(&vec!["body", "actions"])?,
            "GetServerInformation" => Message::method_return(hdr)?.build(&(
                "drv-dbus-shim",
                "drv",
                env!("CARGO_PKG_VERSION"),
                "1.2",
            ))?,
            "CloseNotification" => {
                let (id,): (u32,) = msg.body().deserialize()?;
                self.notify()?.tell(&ToShell::Close { id })?;
                Message::method_return(hdr)?.build(&())?
            }
            "Notify" => {
                #[allow(clippy::type_complexity)]
                let (_app_name, replaces, _icon, summary, body, _actions, _hints, _timeout): (
                    String,
                    u32,
                    String,
                    String,
                    String,
                    Vec<String>,
                    HashMap<String, OwnedValue>,
                    i32,
                ) = msg.body().deserialize()?;
                let notify = self.notify()?;
                let req = self.next();
                let shim = self.clone();
                let msg = msg.clone();
                notify.ask(req, &ToShell::Notify { req, replaces, summary, body }, move |answer, _| {
                    let hdr = msg.header();
                    let reply = match answer {
                        FromShell::Notified { id, .. } => Message::method_return(&hdr).and_then(|b| b.build(&id)).map_err(Into::into),
                        FromShell::Failed { reason, .. } => failed(&hdr, reason),
                        other => failed(&hdr, format!("{other:?}")),
                    };
                    if let Err(err) = reply.and_then(|r| shim.bus.send(&r).map_err(Into::into)) {
                        drv_os::say!("drv-dbus-shim: notification reply: {err:#}");
                    }
                })?;
                return Ok(Ours::Done);
            }
            other => error(hdr, UNKNOWN_METHOD, format!("no {other} on {NOTIFICATIONS_NAME}"))?,
        }))
    }
}

/// The WebAuthn JSON of a credentials request: `options["public_key"]`, a string.
fn public_key_of(options: &HashMap<String, OwnedValue>) -> anyhow::Result<String> {
    let value = options.get("public_key").context("no public_key in the options")?;
    let json: &str = value.downcast_ref().context("public_key is not a string")?;
    Ok(json.to_owned())
}

/// There is no other portal behind the shim.
fn unknown(hdr: &Header<'_>, interface: &str, member: &str) -> anyhow::Result<Ours> {
    error(hdr, UNKNOWN_METHOD, format!("the shim does not carry {interface}.{member}")).map(Ours::Reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_endpoint_seqpacket_link_and_open_uri_stream_roundtrip() {
        // 1. Seqpacket capability endpoint (e.g. DRV_CAP_FILES_FD).
        let (srv_cap, cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let server = std::thread::spawn(move || {
            let sock = cap::accept_cap(srv_cap.as_raw_fd()).unwrap().unwrap();
            let (hello, _) = seq::recv::<ToFiles>(&sock).unwrap();
            assert!(matches!(hello, ToFiles::Hello { version } if version == drv_files::wire::VERSION));
            seq::send(&sock, &FromFiles::Hello { version: drv_files::wire::VERSION }, &[]).unwrap();
            let (choose, _) = seq::recv::<ToFiles>(&sock).unwrap();
            match choose {
                ToFiles::Choose { req, .. } => {
                    seq::send(
                        &sock,
                        &FromFiles::Chosen {
                            req,
                            paths: vec!["/run/drv/doc/1/a.txt".to_owned()],
                        },
                        &[],
                    )
                    .unwrap();
                }
                other => panic!("unexpected files request: {other:?}"),
            }
            sock
        });

        let endpoint = Endpoint::Cap {
            label: "drv-files",
            fd: cli_cap,
            kind: SockKind::Seqpacket,
        };
        let link = Link::<FromFiles>::open(
            &endpoint,
            ToFiles::Hello {
                version: drv_files::wire::VERSION,
            },
            |_| {},
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        link.ask(
            42,
            &ToFiles::Choose {
                req: 42,
                kind: Chooser::Open,
            },
            move |resp, _| {
                let _ = tx.send(resp);
            },
        )
        .unwrap();
        match rx.recv().unwrap() {
            FromFiles::Chosen { req, paths } => {
                assert_eq!(req, 42);
                assert_eq!(paths, vec!["/run/drv/doc/1/a.txt".to_owned()]);
            }
            other => panic!("unexpected files reply: {other:?}"),
        }
        drop(server.join().unwrap());

        // 2. Stream capability endpoint (DRV_CAP_OPEN_URI_FD).
        let (uri_srv_cap, uri_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let uri_server = std::thread::spawn(move || {
            let mut reqs = Vec::new();
            for reply in [
                "{\"ok\":true,\"vm_id\":\"browser-1\",\"pid\":7}\n",
                "{\"ok\":false,\"error\":\"no handler\"}\n",
            ] {
                let fd = cap::accept_cap(uri_srv_cap.as_raw_fd()).unwrap().unwrap();
                let mut reader = BufReader::new(File::from(fd.try_clone().unwrap()));
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                reqs.push(line);
                let mut writer = File::from(fd);
                writer.write_all(reply.as_bytes()).unwrap();
            }
            reqs
        });
        let uri_ep = Endpoint::Cap {
            label: "open_uri",
            fd: uri_cli_cap,
            kind: SockKind::Stream,
        };
        open_uri_via_endpoint(&uri_ep, "https://example.com").unwrap();
        let err = open_uri_via_endpoint(&uri_ep, "bad://uri").unwrap_err();
        assert!(err.to_string().contains("no handler"));
        assert_eq!(
            uri_server.join().unwrap(),
            vec![
                "{\"op\":\"open_uri\",\"uri\":\"https://example.com\"}\n".to_owned(),
                "{\"op\":\"open_uri\",\"uri\":\"bad://uri\"}\n".to_owned(),
            ]
        );
    }
}
