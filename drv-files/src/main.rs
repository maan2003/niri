//! The person's files, a Ring 0 `drv` capability service. Ring 0 `drv` attaches each app peer
//! over `DRV_CTL_FD` (`ControlMsg::Attach { peer, app, role: "files", caps }` + 1 `SCM_RIGHTS`
//! `server_cap_fd`); each stream accepted via `drv_policy::cap::accept_cap` is already
//! authenticated as `(app, peer, uid)` with zero filesystem sockets and zero `SO_PEERCRED`.
//! We ask the person on a layer-shell surface, one dialog at a time, showing the tree we own
//! (`--files`). The pick is staged via zero-FUSE reflink / hardlink grants under
//! `<files>/.docs/<app>/<id>/<name>` (mounted into the app's VM as `--docs` via `virtiofsd`)
//! and answered as `<docs>/<id>/<name>`. Sealed with seccomp once the fonts are warm.

mod reflink;

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use clap::Parser;
use drv_files::wire::{self, FromFiles, Kind as Ask, ToFiles};
use drv_os::fds::Kind;
use drv_policy::cap::{self, ControlMsg, SockKind};
use drv_policy::seq;
use drv_ui::sctk::reexports::calloop::channel::{self, Sender};
use drv_ui::sctk::seat::keyboard::{KeyEvent, Keysym};
use drv_ui::sctk::shell::WaylandSurface;
use drv_ui::sctk::shell::wlr_layer::{
    Anchor, KeyboardInteractivity, Layer, LayerShell, LayerShellHandler, LayerSurface,
    LayerSurfaceConfigure,
};
use drv_ui::wayland_client::protocol::wl_surface;
use drv_ui::wayland_client::{Connection, QueueHandle};
use drv_ui::{Align, Client, Painter, Ui};

use reflink::ReflinkGrants;

#[derive(Parser)]
#[command(name = "drv-files", about = "The file chooser and reflink document grants")]
struct Args {
    /// The person's files: the tree the chooser shows. Ours alone.
    #[arg(long)]
    files: PathBuf,
    /// Where apps see the documents mount (`drv` mounts `<files>/.docs/<app>` there).
    #[arg(long, default_value = "/run/drv/doc")]
    docs: PathBuf,
}

const WIDTH: u32 = 640;
const HEIGHT: u32 = 480;
const ROW: f64 = 28.;
const PAD: f64 = 16.;
const MAX_TYPED: usize = 200;

/// From the control and per-connection threads.
enum Event {
    PeerAttached { peer: String, app: String },
    PeerDetached { peer: String, app: String },
    New { conn: u64, out: OwnedFd, app: String, uid: u32 },
    Choose { conn: u64, req: u64, kind: Ask },
    Cancel { conn: u64, req: u64 },
    Gone { conn: u64 },
}

struct Conn {
    out: OwnedFd,
    app: String,
    uid: u32,
}

struct Pending {
    conn: u64,
    req: u64,
    app: String,
    uid: u32,
    kind: Ask,
}

struct Entry {
    name: String,
    dir: bool,
}

/// The dialog that is up.
struct Dialog {
    req: Pending,
    layer: LayerSurface,
    size: (u32, u32),
    /// Below `--files`; empty at the top.
    dir: PathBuf,
    entries: Vec<Entry>,
    /// Index into the shown entries; `None` while saving means the name line has the cursor.
    selected: Option<usize>,
    /// What the person typed: the name to save as, or the filter while opening.
    typed: String,
    note: Option<String>,
}

impl Dialog {
    fn saving(&self) -> bool {
        matches!(self.req.kind, Ask::Save { .. })
    }

    /// The app asked for a file to change in place: the grant is writable, like a save's.
    fn editing(&self) -> bool {
        matches!(self.req.kind, Ask::Edit)
    }

    /// Entries that pass the filter, as indices into `entries`.
    fn shown(&self) -> Vec<usize> {
        if self.saving() || self.typed.is_empty() {
            return (0..self.entries.len()).collect();
        }
        let filter = self.typed.to_lowercase();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.name.to_lowercase().contains(&filter))
            .map(|(i, _)| i)
            .collect()
    }

    fn reset_selection(&mut self) {
        self.selected = if self.saving() || self.shown().is_empty() { None } else { Some(0) };
    }
}

struct App {
    ui: Ui,
    layer_shell: LayerShell,
    files: PathBuf,
    grants: ReflinkGrants,
    /// Active attached peers (`peer -> app`) so staged grants are revoked when an app's last
    /// peer detaches or hits EOF.
    peers: HashMap<String, String>,
    conns: HashMap<u64, Conn>,
    queue: VecDeque<Pending>,
    dialog: Option<Dialog>,
}

impl App {
    fn on_event(&mut self, qh: &QueueHandle<Self>, ev: Event) {
        match ev {
            Event::PeerAttached { peer, app } => {
                self.peers.insert(peer, app);
            }
            Event::PeerDetached { peer, app } => {
                self.peers.remove(&peer);
                if !self.peers.values().any(|a| a == &app) {
                    if let Err(err) = self.grants.revoke_app(&app) {
                        drv_os::say!("drv-files: revoke grants for {app}: {err}");
                    }
                }
            }
            Event::New { conn, out, app, uid } => {
                self.conns.insert(conn, Conn { out, app, uid });
            }
            Event::Gone { conn } => {
                // Its questions go with it; a dialog up for it comes down.
                self.conns.remove(&conn);
                self.queue.retain(|p| p.conn != conn);
                if self.dialog.as_ref().is_some_and(|d| d.req.conn == conn) {
                    self.dialog = None;
                    self.next(qh);
                }
            }
            Event::Choose { conn, req, kind } => {
                let Some(c) = self.conns.get(&conn) else { return };
                let pending = Pending { conn, req, app: c.app.clone(), uid: c.uid, kind };
                self.queue.push_back(pending);
                self.next(qh);
            }
            Event::Cancel { conn, req } => {
                self.queue.retain(|p| !(p.conn == conn && p.req == req));
                if self.dialog.as_ref().is_some_and(|d| d.req.conn == conn && d.req.req == req) {
                    self.dialog = None;
                    self.next(qh);
                }
            }
        }
    }

    fn reply(&self, conn: u64, resp: FromFiles) {
        let Some(c) = self.conns.get(&conn) else { return };
        if let Err(err) = seq::send(&c.out, &resp, &[]) {
            drv_os::say!("drv-files: to {}: {err}", c.app);
        }
    }

    /// Puts up the next request, if none is up.
    fn next(&mut self, qh: &QueueHandle<Self>) {
        if self.dialog.is_some() {
            return;
        }
        let Some(req) = self.queue.pop_front() else {
            return;
        };
        let typed = match &req.kind {
            Ask::Save { name } => {
                name.chars().filter(|c| !c.is_control() && *c != '/').take(MAX_TYPED).collect()
            }
            Ask::Open | Ask::Edit => String::new(),
        };
        let surface = self.ui.compositor_state.create_surface(qh);
        let layer = self.layer_shell.create_layer_surface(
            qh,
            surface,
            Layer::Overlay,
            Some("drv-files"),
            None,
        );
        layer.set_size(WIDTH, HEIGHT);
        layer.set_anchor(Anchor::empty());
        layer.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
        layer.commit();
        let mut dialog = Dialog {
            req,
            layer,
            size: (0, 0),
            dir: PathBuf::new(),
            entries: Vec::new(),
            selected: None,
            typed,
            note: None,
        };
        self.list(&mut dialog);
        self.dialog = Some(dialog);
    }

    /// Fills `d.entries` with its directory: files and directories, no dotfiles, and no
    /// symlinks, which could lead out of the tree.
    fn list(&self, d: &mut Dialog) {
        d.entries.clear();
        d.note = None;
        match fs::read_dir(self.files.join(&d.dir)) {
            Ok(rd) => {
                for e in rd.flatten() {
                    let Ok(ft) = e.file_type() else { continue };
                    let Ok(name) = e.file_name().into_string() else { continue };
                    if name.starts_with('.') || !(ft.is_dir() || ft.is_file()) {
                        continue;
                    }
                    d.entries.push(Entry { name, dir: ft.is_dir() });
                }
                d.entries.sort_by(|a, b| {
                    b.dir.cmp(&a.dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });
            }
            Err(err) => d.note = Some(format!("cannot list /{}: {err}", d.dir.display())),
        }
        d.reset_selection();
    }

    fn relist(&mut self) {
        if let Some(mut d) = self.dialog.take() {
            self.list(&mut d);
            self.dialog = Some(d);
            self.draw();
        }
    }

    fn finish(&mut self, qh: &QueueHandle<Self>, resp: FromFiles) {
        if let Some(d) = self.dialog.take() {
            self.reply(d.req.conn, resp);
        }
        self.next(qh);
    }

    fn enter(&mut self, qh: &QueueHandle<Self>) {
        let Some(d) = self.dialog.as_mut() else { return };
        let shown = d.shown();
        let picked = d.selected.and_then(|i| shown.get(i)).map(|&i| (d.entries[i].name.clone(), d.entries[i].dir));
        match picked {
            Some((name, true)) => {
                d.dir.push(name);
                if !d.saving() {
                    d.typed.clear();
                }
                self.relist();
            }
            Some((name, false)) if d.saving() => {
                // Picked an existing file to overwrite: its name goes on the line, Enter again
                // saves there.
                d.typed = name;
                d.selected = None;
                self.draw();
            }
            Some((name, false)) => self.grant(qh, name),
            None if d.saving() => {
                let name = d.typed.clone();
                self.grant(qh, name)
            }
            None => {}
        }
    }

    /// Stages the file for the app and answers with where the app finds it.
    fn grant(&mut self, qh: &QueueHandle<Self>, name: String) {
        let Some(d) = self.dialog.as_mut() else { return };
        if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
            d.note = Some("that is not a file name".to_owned());
            self.draw();
            return;
        }
        // Saving makes the file; editing gets the existing one writable.
        let write = d.saving() || d.editing();
        let path = self.files.join(&d.dir).join(&name);
        let (req, uid, app) = (d.req.req, d.req.uid, d.req.app.clone());
        let doc = match self.grants.grant(&app, &d.dir, &name, &d.req.kind) {
            Ok(doc) => doc,
            Err(err) => {
                d.note = Some(format!("{name}: {err}"));
                self.draw();
                return;
            }
        };
        drv_os::say!(
            "drv-files: {app} (uid {uid}) gets {} as {}{}",
            path.display(),
            doc.display(),
            if write { ", writable" } else { "" }
        );
        self.finish(qh, FromFiles::Chosen { req, paths: vec![doc.to_string_lossy().into_owned()] });
    }

    fn up(&mut self) {
        let Some(d) = self.dialog.as_mut() else { return };
        if d.dir.pop() {
            self.relist();
        }
    }

    fn draw(&mut self) {
        let Some(d) = &self.dialog else { return };
        let (width, height) = d.size;
        if width == 0 || height == 0 {
            return;
        }
        let shown = d.shown();
        let surface = d.layer.wl_surface().clone();
        if let Err(err) = self.ui.draw(&surface, width, height, |p| paint(p, d, &shown)) {
            drv_os::say!("drv-files: {err}");
        }
    }
}

fn paint(p: &Painter, d: &Dialog, shown: &[usize]) {
    let fg = (0.93, 0.93, 0.95, 1.);
    let dim = (0.6, 0.6, 0.65, 1.);
    let blue = (0.55, 0.75, 1., 1.);
    p.fill(0.08, 0.09, 0.12);
    // An ask to change a file in place is told apart from a look at one by more than a word:
    // an amber stripe, a pen, the title in amber.
    let amber = (1., 0.75, 0.3, 1.);
    let (verb, title) = if d.saving() {
        ("save", fg)
    } else if d.editing() {
        p.rect(0., 0., p.width, 5., amber);
        ("edit", amber)
    } else {
        ("open", fg)
    };
    let pen = if d.editing() { "\u{270E} " } else { "" };
    p.text(PAD, PAD, 20., &format!("{pen}{} wants to {verb} a file", d.req.app), Align::Left, title);
    p.text(PAD, PAD + 40., 15., &format!("/{}", d.dir.display()), Align::Left, blue);

    let top = PAD + 72.;
    let bottom = p.height - PAD - 2. * ROW;
    let rows = ((bottom - top) / ROW).max(0.) as usize;
    if shown.is_empty() {
        p.text(PAD, top, 16., "nothing here", Align::Left, dim);
    }
    // Scroll so the selection stays on screen.
    let first = d.selected.map_or(0, |s| s.saturating_sub(rows.saturating_sub(1)));
    for (row, &i) in shown.iter().enumerate().skip(first).take(rows) {
        let e = &d.entries[i];
        let y = top + (row - first) as f64 * ROW;
        if d.selected == Some(row) {
            p.rect(PAD / 2., y - 4., p.width - PAD, ROW, (0.25, 0.35, 0.55, 1.));
        }
        let label = if e.dir { format!("{}/", e.name) } else { e.name.clone() };
        p.text(PAD, y, 16., &label, Align::Left, if e.dir { blue } else { fg });
    }

    let (label, cursor) = if d.saving() {
        ("name", if d.selected.is_none() { "_" } else { "" })
    } else {
        ("filter", "")
    };
    p.text(PAD, bottom + 6., 16., &format!("{label}: {}{cursor}", d.typed), Align::Left, fg);
    let (hint, color) = match &d.note {
        Some(note) => (note.as_str(), (1., 0.6, 0.5, 1.)),
        None if d.editing() => ("Enter let it edit   Backspace up   Esc cancel", dim),
        None => ("Enter choose   Backspace up   Esc cancel", dim),
    };
    p.text(PAD, p.height - PAD - ROW + 8., 13., hint, Align::Left, color);
}

impl Client for App {
    fn ui(&mut self) -> &mut Ui {
        &mut self.ui
    }

    fn scale_changed(&mut self, _qh: &QueueHandle<Self>, _surface: &wl_surface::WlSurface) {
        self.draw();
    }

    fn key(&mut self, qh: &QueueHandle<Self>, event: KeyEvent) {
        let Some(d) = self.dialog.as_mut() else { return };
        match event.keysym {
            Keysym::Escape => {
                let req = d.req.req;
                drv_os::say!("drv-files: {} (uid {}): cancelled", d.req.app, d.req.uid);
                self.finish(qh, FromFiles::Cancelled { req });
            }
            Keysym::Return | Keysym::KP_Enter => self.enter(qh),
            Keysym::Up => {
                let n = d.shown().len();
                d.selected = match d.selected {
                    Some(i) => Some(i.saturating_sub(1)),
                    None => n.checked_sub(1),
                };
                self.draw();
            }
            Keysym::Down => {
                let n = d.shown().len();
                d.selected = match d.selected {
                    Some(i) if i + 1 < n => Some(i + 1),
                    Some(i) => Some(i),
                    None if n > 0 => Some(0),
                    None => None,
                };
                self.draw();
            }
            Keysym::BackSpace => {
                if d.typed.pop().is_some() {
                    d.reset_selection();
                    self.draw();
                } else {
                    self.up();
                }
            }
            Keysym::Left => self.up(),
            _ => {
                if let Some(s) = event.utf8 {
                    let printable = s.chars().all(|c| !c.is_control() && c != '/');
                    if printable && d.typed.len() + s.len() <= MAX_TYPED {
                        d.typed.push_str(&s);
                        d.reset_selection();
                        self.draw();
                    }
                }
            }
        }
    }
}

impl LayerShellHandler for App {
    fn closed(&mut self, _: &Connection, qh: &QueueHandle<Self>, _: &LayerSurface) {
        // The compositor took it down: the app hears a cancel.
        if let Some(d) = self.dialog.take() {
            self.reply(d.req.conn, FromFiles::Cancelled { req: d.req.req });
        }
        self.next(qh);
    }

    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &LayerSurface,
        configure: LayerSurfaceConfigure,
        _: u32,
    ) {
        let (w, h) = configure.new_size;
        if let Some(d) = self.dialog.as_mut() {
            d.size = (if w == 0 { WIDTH } else { w }, if h == 0 { HEIGHT } else { h });
        }
        self.draw();
    }
}

drv_ui::client!(App);

static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

/// One app's connection, on its own thread: the hello, then its requests to the event loop,
/// which answers on a dup.
fn conn(tx: Sender<Event>, sock: OwnedFd, uid: u32, app: String) {
    match seq::recv::<ToFiles>(&sock) {
        Ok((ToFiles::Hello { version }, _)) if version == wire::VERSION => {}
        Ok((other, _)) => {
            drv_os::say!("drv-files: {app} opened with {other:?}, not version {}", wire::VERSION);
            return;
        }
        Err(err) => {
            drv_os::say!("drv-files: {app}: {err}");
            return;
        }
    }
    if let Err(err) = seq::send(&sock, &FromFiles::Hello { version: wire::VERSION }, &[]) {
        drv_os::say!("drv-files: to {app}: {err}");
        return;
    }
    let out = match sock.try_clone() {
        Ok(out) => out,
        Err(err) => {
            drv_os::say!("drv-files: dup: {err}");
            return;
        }
    };
    let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    if tx.send(Event::New { conn, out, app: app.clone(), uid }).is_err() {
        return;
    }
    loop {
        let ev = match seq::recv::<ToFiles>(&sock) {
            Ok((ToFiles::Choose { req, kind }, _)) => Event::Choose { conn, req, kind },
            Ok((ToFiles::Cancel { req }, _)) => Event::Cancel { conn, req },
            Ok((ToFiles::Hello { .. }, _)) => continue,
            Err(err) => {
                if err.kind() != io::ErrorKind::UnexpectedEof {
                    drv_os::say!("drv-files: {app}: {err}");
                }
                break;
            }
        };
        if tx.send(ev).is_err() {
            break;
        }
    }
    let _ = tx.send(Event::Gone { conn });
}

/// Control loop on `DRV_CTL_FD`: handles `ControlMsg::Attach` (role `"files"`) and
/// `ControlMsg::Detach`, spawning one capability acceptor thread per attached peer.
fn serve_ctl(ctl_fd: OwnedFd, tx: Sender<Event>) {
    let mut peers: HashMap<String, OwnedFd> = HashMap::new();
    loop {
        match cap::recv_control(ctl_fd.as_raw_fd()) {
            Ok(Some((ControlMsg::Attach { peer, app, role, caps }, mut fds))) => {
                if role != "files" {
                    drv_os::say!("drv-files: ignoring attach for peer={peer:?} role={role:?}");
                    continue;
                }
                if peer.is_empty() || app.is_empty() {
                    drv_os::say!("drv-files: ignoring attach with empty peer or app");
                    continue;
                }
                if fds.len() != 1 {
                    drv_os::say!(
                        "drv-files: attach for peer={peer:?} expected 1 fd, got {}",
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
                let _ = tx.send(Event::PeerAttached {
                    peer: peer.clone(),
                    app: app.clone(),
                });
                let tx_accept = tx.clone();
                thread::spawn(move || {
                    loop {
                        match cap::accept_cap(server_cap_fd.as_raw_fd()) {
                            Ok(Some(sock)) => {
                                let tx = tx_accept.clone();
                                let app = app.clone();
                                thread::spawn(move || conn(tx, sock, uid, app));
                            }
                            Ok(None) => break,
                            Err(err) => {
                                drv_os::say!("drv-files: accept_cap for {peer} ({app}): {err}");
                                break;
                            }
                        }
                    }
                    let _ = tx_accept.send(Event::PeerDetached { peer, app });
                });
            }
            Ok(Some((ControlMsg::Detach { peer, role }, _))) => {
                if role.as_deref().is_none_or(|r| r == "files") {
                    if let Some(fd) = peers.remove(&peer) {
                        let _ = rustix::net::shutdown(&fd, rustix::net::Shutdown::Both);
                    }
                }
            }
            Ok(None) => break,
            Err(err) => {
                drv_os::say!("drv-files: DRV_CTL_FD: {err}");
                break;
            }
        }
    }
    for (_, fd) in peers {
        let _ = rustix::net::shutdown(&fd, rustix::net::Shutdown::Both);
    }
}

fn take_wayland_fd(fds: &mut drv_os::fds::Fds) -> Result<OwnedFd, String> {
    if fds.has("wayland") {
        return fds.socket("wayland", Kind::Stream).map_err(|e| e.to_string());
    }
    if let Some(wl_cap) = cap::inherited_fd("DRV_CAP_WAYLAND_FD").map_err(|e| e.to_string())? {
        return cap::connect_cap(wl_cap.as_raw_fd(), SockKind::Stream)
            .map_err(|e| format!("DRV_CAP_WAYLAND_FD: {e}"));
    }
    if let Some(wl) = cap::inherited_fd("WAYLAND_SOCKET").map_err(|e| e.to_string())? {
        return Ok(wl);
    }
    Err("no Wayland socket (expected LISTEN_FDS 'wayland', DRV_CAP_WAYLAND_FD, or WAYLAND_SOCKET)".to_owned())
}

fn take_ctl_fd(fds: &mut drv_os::fds::Fds) -> Result<OwnedFd, String> {
    if let Some(ctl) = cap::inherited_fd("DRV_CTL_FD").map_err(|e| e.to_string())? {
        return Ok(ctl);
    }
    if fds.has("ctl") {
        return fds.socket("ctl", Kind::SeqPacket).map_err(|e| e.to_string());
    }
    Err("no control FD (expected DRV_CTL_FD or LISTEN_FDS 'ctl')".to_owned())
}

fn run() -> Result<(), String> {
    let args = Args::parse();

    let mut fds = drv_os::fds::take().map_err(|e| format!("fds from the supervisor: {e}"))?;
    let wayland = take_wayland_fd(&mut fds)?;
    let ctl_fd = take_ctl_fd(&mut fds)?;

    let grants = ReflinkGrants::new(args.files.clone(), args.docs);

    let drv_ui::Session {
        globals,
        qh,
        mut event_loop,
        ..
    } = drv_ui::session::<App>(wayland)?;
    let ui = drv_ui::ui!(&globals, &qh)?;
    let layer_shell = LayerShell::bind(&globals, &qh).map_err(|e| format!("layer shell: {e}"))?;
    let mut app = App {
        ui,
        layer_shell,
        files: args.files,
        grants,
        peers: HashMap::new(),
        conns: HashMap::new(),
        queue: VecDeque::new(),
        dialog: None,
    };

    let (tx, rx) = channel::channel::<Event>();
    let ev_qh = qh.clone();
    event_loop
        .handle()
        .insert_source(rx, move |ev, _, app: &mut App| {
            if let channel::Event::Msg(ev) = ev {
                app.on_event(&ev_qh, ev);
            }
        })
        .map_err(|e| format!("event loop: {e}"))?;
    thread::spawn(move || {
        serve_ctl(ctl_fd, tx);
        drv_os::say!("drv-files: DRV_CTL_FD closed; exiting");
        process::exit(1);
    });

    drv_ui::warm_fonts();
    drv_ui::seal_with("drv-files", |allow| {
        allow.write_files()?;
        allow.ioctl(reflink::FICLONE)?;
        allow.allow(&[
            libc::SYS_linkat,
            libc::SYS_copy_file_range,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_link,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_rmdir,
        ]);
        Ok(())
    })?;

    loop {
        if let Err(err) = event_loop.dispatch(None, &mut app) {
            return Err(format!("event loop: {err}"));
        }
    }
}

fn main() {
    if let Err(err) = run() {
        drv_os::say!("drv-files: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drv_policy::cap::PeerCaps;

    #[test]
    fn cli_parses_reflink_only_flags_and_rejects_legacy_flags() {
        let args = Args::try_parse_from([
            "drv-files",
            "--files",
            "/var/lib/drv/files",
            "--docs",
            "/run/drv/doc",
        ])
        .unwrap();
        assert_eq!(args.files, PathBuf::from("/var/lib/drv/files"));
        assert_eq!(args.docs, PathBuf::from("/run/drv/doc"));

        assert!(Args::try_parse_from([
            "drv-files",
            "--files",
            "/var/lib/drv/files",
            "--vmd-sock",
            "/run/drv2/vmd.sock",
        ])
        .is_err());

        assert!(Args::try_parse_from([
            "drv-files",
            "--files",
            "/var/lib/drv/files",
            "--mode",
            "fuse",
        ])
        .is_err());
    }

    #[test]
    fn ctl_attach_connect_cap_authenticates_peer_and_detach_cleans_up() {
        let (drv_ctl, srv_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let (srv_cap, cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let (tx, rx) = channel::channel::<Event>();

        let ctl_thread = thread::spawn(move || serve_ctl(srv_ctl, tx));

        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "browser-1".to_owned(),
                app: "browser".to_owned(),
                role: "files".to_owned(),
                caps: PeerCaps {
                    uid: Some(100101),
                    ..Default::default()
                },
            },
            &[srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(srv_cap);

        // 0-RTT connect via capability FD and speak drv_files::wire directly.
        let sock = cap::connect_cap(cli_cap.as_raw_fd(), SockKind::Seqpacket).unwrap();
        seq::send(&sock, &ToFiles::Hello { version: wire::VERSION }, &[]).unwrap();
        let (hello, _) = seq::recv::<FromFiles>(&sock).unwrap();
        assert!(matches!(hello, FromFiles::Hello { version } if version == wire::VERSION));

        seq::send(
            &sock,
            &ToFiles::Choose {
                req: 7,
                kind: Ask::Open,
            },
            &[],
        )
        .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut saw_attached = false;
        let mut saw_new = false;
        let mut saw_choose = false;
        while !(saw_attached && saw_new && saw_choose) {
            assert!(std::time::Instant::now() < deadline, "timed out waiting for drv-files events");
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    Event::PeerAttached { peer, app } => {
                        assert_eq!(peer, "browser-1");
                        assert_eq!(app, "browser");
                        saw_attached = true;
                    }
                    Event::New { app, uid, .. } => {
                        assert_eq!(app, "browser");
                        assert_eq!(uid, 100101);
                        saw_new = true;
                    }
                    Event::Choose { req, kind, .. } => {
                        assert_eq!(req, 7);
                        assert!(matches!(kind, Ask::Open));
                        saw_choose = true;
                    }
                    _ => {}
                }
            }
            thread::sleep(std::time::Duration::from_millis(2));
        }

        drop(sock);
        drop(cli_cap);

        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Detach {
                peer: "browser-1".to_owned(),
                role: Some("files".to_owned()),
            },
            &[],
        )
        .unwrap();
        drop(drv_ctl);
        ctl_thread.join().unwrap();

        let mut saw_detached = false;
        while !saw_detached {
            assert!(std::time::Instant::now() < deadline, "timed out waiting for PeerDetached");
            while let Ok(ev) = rx.try_recv() {
                if let Event::PeerDetached { peer, app } = ev {
                    assert_eq!(peer, "browser-1");
                    assert_eq!(app, "browser");
                    saw_detached = true;
                }
            }
            thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}
