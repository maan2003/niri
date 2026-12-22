//! The shell, a Ring 0 `drv` capability service: everything the desktop draws that is not an
//! app's window, on one Wayland connection (a layer-shell and session-lock client).
//!
//! The lock screen: draws and takes the PIN, drv-authd verifies it and tells the compositor;
//! the compositor alone decides when the session is locked, and a dead shell leaves it locked
//! and black. The app menu: the compositor pokes fd `poke` on `show-launcher`, and the pick is
//! launched via `DRV_CAP_LAUNCHER_FD` (or optional `--vmd-sock` / `DRV2_VMD_SOCK` fallback).
//! Prompts (`agent-ask`, `fido-ask`, `cast-ask`) and app notifications (`notify`) arrive via
//! `DRV_CTL_FD` (`ControlMsg::Attach` + `SCM_RIGHTS` capability FDs) with zero filesystem door
//! sockets and zero `SO_PEERCRED` checks.

mod vmd;

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use drv_os::fds::Kind;
use drv_policy::cap::{self, ControlMsg, SockKind};
use drv_policy::clip;
use drv_policy::seq;
use drv_shell::ask::{self, Choice, Request, Response};
use drv_shell::notify::{self, FromShell, ToShell};
use vmd::VmdClient;
use drv_ui::sctk::reexports::calloop::channel::{self, Sender};
use drv_ui::sctk::reexports::calloop::generic::Generic;
use drv_ui::sctk::reexports::calloop::timer::{TimeoutAction, Timer};
use drv_ui::sctk::reexports::calloop::{Interest, LoopHandle, Mode, PostAction, RegistrationToken};
use drv_ui::sctk::seat::keyboard::{KeyEvent, Keysym};
use drv_ui::sctk::session_lock::{
    SessionLock, SessionLockHandler, SessionLockState, SessionLockSurface,
    SessionLockSurfaceConfigure,
};
use drv_ui::sctk::shell::WaylandSurface;
use drv_ui::sctk::shell::wlr_layer::{
    Anchor, KeyboardInteractivity, Layer, LayerShell, LayerShellHandler, LayerSurface,
    LayerSurfaceConfigure,
};
use drv_ui::wayland_client::protocol::{wl_output, wl_surface};
use drv_ui::wayland_client::{Connection, QueueHandle};
use drv_ui::{Align, Client, Painter, Ui};
use zeroize::Zeroize;

const MAX_PIN: usize = 32;
const MAX_TYPED: usize = 200;
const MENU_WIDTH: u32 = 520;
const MENU_HEIGHT: u32 = 420;
const DIALOG_WIDTH: u32 = 640;
const DIALOG_HEIGHT: u32 = 480;
/// A yes or no, a secret, a touch: a line or two, no list.
const DIALOG_SMALL: u32 = 180;
const NOTE_WIDTH: u32 = 400;
const NOTE_HEIGHT: u32 = 84;
const NOTE_MARGIN: i32 = 12;
const NOTES_SHOWN: usize = 5;
const NOTE_TTL: Duration = Duration::from_secs(8);
const GRANT_TIMEOUT: Duration = Duration::from_secs(10);
const ROW: f64 = 28.;
const PAD: f64 = 16.;

const FG: (f64, f64, f64, f64) = (0.93, 0.93, 0.95, 1.);
const DIM: (f64, f64, f64, f64) = (0.6, 0.6, 0.65, 1.);
const BLUE: (f64, f64, f64, f64) = (0.55, 0.75, 1., 1.);
const RED: (f64, f64, f64, f64) = (1., 0.6, 0.5, 1.);
const SELECTED: (f64, f64, f64, f64) = (0.25, 0.35, 0.55, 1.);

// ---------------------------------------------------------------- the lock screen

struct Lock {
    state: SessionLockState,
    lock: Option<SessionLock>,
    surfaces: HashMap<wl_output::WlOutput, LockSurface>,
    pin: Vec<u8>,
    message: String,
    /// Waiting for the compositor to finish us after a correct PIN.
    granted: bool,
    granted_until: Option<Instant>,
    /// Our connection to drv-authd.
    auth: OwnedFd,
}

struct LockSurface {
    surface: SessionLockSurface,
    size: (u32, u32),
}

// ---------------------------------------------------------------- the menu

struct Menu {
    /// Up while this is; dropping it takes the surface down.
    layer: Option<LayerSurface>,
    size: (u32, u32),
    vmd: VmdClient,
    apps: Vec<String>,
    filter: String,
    selected: usize,
}

impl Menu {
    fn matches(&self) -> Vec<String> {
        let filter = self.filter.to_lowercase();
        self.apps
            .iter()
            .filter(|a| a.to_lowercase().contains(&filter))
            .cloned()
            .collect()
    }
}

// ---------------------------------------------------------------- the prompts

/// Who asked, and gets the answer: ids are theirs, so they only mean something per peer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Wire {
    Cast,
    Agent,
    Fido,
}

impl Wire {
    fn name(self) -> &'static str {
        match self {
            Wire::Cast => "drv-cast",
            Wire::Agent => "drv-agent",
            Wire::Fido => "drv-fido",
        }
    }
}

/// Either the fixed Dom0 `cast` socketpair or an accepted `SOCK_STREAM` ask connection
/// from `sys-vault` (`agent-ask` / `fido-ask`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AskPeer {
    Cast,
    Conn { wire: Wire, conn: u64 },
}

impl AskPeer {
    fn wire(self) -> Wire {
        match self {
            AskPeer::Cast => Wire::Cast,
            AskPeer::Conn { wire, .. } => wire,
        }
    }
}

/// Messages from accepted `agent-ask` / `fido-ask` listener connections (drv 2.0).
enum AskEvent {
    New { conn: u64, out: OwnedFd },
    Request { peer: AskPeer, req: Request },
    Gone { peer: AskPeer, conn: u64 },
}

struct Pending {
    peer: AskPeer,
    id: u64,
    app: String,
    uid: u32,
    what: String,
    kind: What,
}

enum What {
    Confirm { note: String },
    Secret { prompt: String },
    Touch { prompt: String },
    Pick { note: String, choices: Vec<Choice> },
}

struct Dialog {
    req: Pending,
    layer: LayerSurface,
    size: (u32, u32),
    /// Into the shown choices.
    selected: Option<usize>,
    /// The secret, or the filter over the choices.
    typed: String,
}

impl Dialog {
    fn small(&self) -> bool {
        !matches!(self.req.kind, What::Pick { .. })
    }

    /// Choices that pass the filter, as indices into the list.
    fn shown(&self) -> Vec<usize> {
        let What::Pick { choices, .. } = &self.req.kind else {
            return Vec::new();
        };
        let filter = self.typed.to_lowercase();
        choices
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                filter.is_empty()
                    || c.name.to_lowercase().contains(&filter)
                    || c.detail.to_lowercase().contains(&filter)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn reset_selection(&mut self) {
        self.selected = (!self.shown().is_empty()).then_some(0);
    }
}

// ---------------------------------------------------------------- notifications

/// From the threads that read the apps' connections.
enum Event {
    New { conn: u64, out: OwnedFd, app: String, uid: u32 },
    Notify { conn: u64, req: u64, replaces: u32, summary: String, body: String },
    Close { conn: u64, id: u32 },
    Gone { conn: u64 },
}

struct Conn {
    out: OwnedFd,
    app: String,
    uid: u32,
}

struct Note {
    id: u32,
    app: String,
    summary: String,
    body: String,
    until: Instant,
}

struct Notes {
    conns: HashMap<u64, Conn>,
    list: Vec<Note>,
    next_id: u32,
    layer: Option<LayerSurface>,
    size: (u32, u32),
}

// ---------------------------------------------------------------- the shell

struct App {
    ui: Ui,
    layer_shell: LayerShell,
    lock: Lock,
    menu: Menu,
    cast: Option<OwnedFd>,
    ask_conns: HashMap<u64, OwnedFd>,
    queue: VecDeque<Pending>,
    dialog: Option<Dialog>,
    notes: Notes,
    loop_handle: LoopHandle<'static, App>,
    qh: QueueHandle<App>,
    timer_token: Option<RegistrationToken>,
}

impl App {
    /// Locked as far as we know: our lock surfaces are up. The compositor knows better, and
    /// shows nothing else while it is locked anyway.
    fn is_locked(&self) -> bool {
        !self.lock.surfaces.is_empty()
    }

    fn peer_fd(&self, peer: AskPeer) -> Option<&OwnedFd> {
        match peer {
            AskPeer::Cast => self.cast.as_ref(),
            AskPeer::Conn { conn, .. } => self.ask_conns.get(&conn),
        }
    }

    fn reply(&self, peer: AskPeer, resp: Response) {
        let Some(sock) = self.peer_fd(peer) else {
            return;
        };
        if let Err(err) = seq::send(sock, &resp, &[]) {
            drv_os::say!("drv-shell: to {}: {err}", peer.wire().name());
        }
    }

    // ------------------------------------------------------------ lock

    fn lock_surface(&mut self, qh: &QueueHandle<Self>, output: wl_output::WlOutput) {
        let Some(lock) = &self.lock.lock else {
            return;
        };
        if self.lock.surfaces.contains_key(&output) {
            return;
        }
        let surface = self.ui.compositor_state.create_surface(qh);
        let lock_surface = lock.create_lock_surface(surface, &output, qh);
        self.lock.surfaces.insert(
            output,
            LockSurface {
                surface: lock_surface,
                size: (0, 0),
            },
        );
    }

    fn draw_lock_all(&mut self) {
        let outputs: Vec<_> = self.lock.surfaces.keys().cloned().collect();
        for output in outputs {
            self.draw_lock(&output);
        }
    }

    fn draw_lock(&mut self, output: &wl_output::WlOutput) {
        let Some(surface) = self.lock.surfaces.get(output) else {
            return;
        };
        let (width, height) = surface.size;
        if width == 0 || height == 0 {
            return;
        }
        let prompt = if self.lock.granted {
            "Unlocking…".to_owned()
        } else if self.lock.pin.is_empty() {
            "Enter PIN".to_owned()
        } else {
            "●".repeat(self.lock.pin.len())
        };
        let message = self.lock.message.clone();
        let wl_surface = surface.surface.wl_surface().clone();
        if let Err(err) = self.ui.draw(&wl_surface, width, height, |p| {
            p.fill(0.08, 0.09, 0.12);
            let mid = p.height / 2.;
            p.text(0., mid - 120., 36., "Locked", Align::Center, (0.93, 0.93, 0.95, 0.7));
            p.text(0., mid - 30., 44., &prompt, Align::Center, FG);
            p.text(0., mid + 50., 22., &message, Align::Center, RED);
        }) {
            drv_os::say!("drv-shell: lock: {err}");
        }
    }

    /// Asks to lock; the compositor answers `locked` when the session is (or gets) locked.
    fn relock(&mut self, qh: &QueueHandle<Self>) {
        match self.lock.state.lock(qh) {
            Ok(lock) => self.lock.lock = Some(lock),
            Err(err) => {
                drv_os::say!("drv-shell: no session-lock global: {err}");
                process::exit(1);
            }
        }
    }

    fn forget_pin(&mut self) {
        self.lock.pin.zeroize();
        self.lock.pin.clear();
    }

    fn submit_pin(&mut self) {
        if self.lock.pin.is_empty() || self.lock.granted {
            return;
        }
        let reply = drv_auth::verify(&self.lock.auth, &self.lock.pin);
        self.forget_pin();
        match reply {
            Ok(drv_auth::Response::Granted) => {
                self.lock.granted = true;
                self.lock.granted_until = Some(Instant::now() + GRANT_TIMEOUT);
                self.lock.message.clear();
                self.reschedule_timer();
            }
            Ok(drv_auth::Response::Denied { retry_after_ms }) => {
                self.lock.message = if retry_after_ms == 0 {
                    "Wrong PIN".to_owned()
                } else {
                    format!("Wrong PIN, try again in {} s", retry_after_ms.div_ceil(1000))
                };
            }
            Ok(other) => self.lock.message = format!("Auth failed: {other:?}"),
            Err(err) => {
                // drv-authd is gone; so is the set, us included, in a moment.
                drv_os::say!("drv-shell: auth daemon unreachable: {err}; exiting");
                process::exit(1);
            }
        }
        self.draw_lock_all();
    }

    fn lock_key(&mut self, event: KeyEvent) {
        if self.lock.granted {
            return;
        }
        match event.keysym {
            Keysym::Return | Keysym::KP_Enter => self.submit_pin(),
            Keysym::BackSpace => {
                self.lock.pin.pop();
                self.draw_lock_all();
            }
            Keysym::Escape => {
                self.forget_pin();
                self.lock.message.clear();
                self.draw_lock_all();
            }
            _ => {
                if let Some(s) = event.utf8 {
                    let printable = s.chars().all(|c| !c.is_control());
                    if printable && self.lock.pin.len() + s.len() <= MAX_PIN {
                        self.lock.pin.extend_from_slice(s.as_bytes());
                        self.lock.message.clear();
                        self.draw_lock_all();
                    }
                }
            }
        }
    }

    /// Locked: nothing else of ours stays up. The dialog goes back to the front of the
    /// queue; the notes stay listed and come back with the unlock.
    fn hide_all(&mut self) {
        if let Some(d) = self.dialog.take() {
            self.queue.push_front(d.req);
        }
        self.menu.layer = None;
        self.notes.layer = None;
    }

    // ------------------------------------------------------------ menu

    /// The compositor poked us: fresh names, fresh surface.
    fn show_menu(&mut self, qh: &QueueHandle<Self>) {
        if self.menu.layer.is_some() || self.is_locked() {
            return;
        }
        self.menu.apps = match self
            .menu
            .vmd
            .list_apps()
            .map(|apps| apps.into_iter().filter(|a| a.menu).map(|a| a.name).collect())
        {
            Ok(apps) => apps,
            Err(err) => {
                drv_os::say!("drv-shell: asking for the apps: {err}");
                return;
            }
        };
        self.menu.filter.clear();
        self.menu.selected = 0;
        self.menu.size = (0, 0);
        let surface = self.ui.compositor_state.create_surface(qh);
        let layer = self.layer_shell.create_layer_surface(
            qh,
            surface,
            Layer::Overlay,
            Some("drv-shell-menu"),
            None,
        );
        layer.set_size(MENU_WIDTH, MENU_HEIGHT);
        layer.set_anchor(Anchor::empty());
        layer.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
        layer.commit();
        self.menu.layer = Some(layer);
    }

    fn choose_app(&mut self) {
        let name = self.menu.matches().get(self.menu.selected).cloned();
        self.menu.layer = None;
        let Some(name) = name else {
            return;
        };
        match self.menu.vmd.spawn(&name) {
            Ok(reply) => drv_os::say!(
                "drv-shell: spawned {name:?} via drv-vmd (vm_id={:?}, pid={:?})",
                reply.vm_id,
                reply.pid
            ),
            Err(err) => drv_os::say!("drv-shell: spawning {name:?} via drv-vmd: {err}"),
        }
    }

    fn draw_menu(&mut self) {
        let Some(layer) = &self.menu.layer else {
            return;
        };
        let (width, height) = self.menu.size;
        if width == 0 || height == 0 {
            return;
        }
        let matches = self.menu.matches();
        let filter = self.menu.filter.clone();
        let selected = self.menu.selected;
        let surface = layer.wl_surface().clone();
        if let Err(err) = self.ui.draw(&surface, width, height, |p| {
            p.fill(0.08, 0.09, 0.12);
            p.text(PAD, PAD, 20., &format!("> {filter}"), Align::Left, FG);
            let top = PAD + 44.;
            let rows = ((p.height - top - PAD) / 30.).max(0.) as usize;
            if matches.is_empty() {
                p.text(PAD, top, 18., "nothing matches", Align::Left, DIM);
                return;
            }
            // Scroll so the selection stays on screen.
            let first = selected.saturating_sub(rows.saturating_sub(1));
            for (i, name) in matches.iter().enumerate().skip(first).take(rows) {
                let y = top + (i - first) as f64 * 30.;
                if i == selected {
                    p.rect(PAD / 2., y - 4., p.width - PAD, 30., SELECTED);
                }
                p.text(PAD, y, 18., name, Align::Left, FG);
            }
        }) {
            drv_os::say!("drv-shell: menu: {err}");
        }
    }

    fn menu_key(&mut self, event: KeyEvent) {
        match event.keysym {
            Keysym::Escape => self.menu.layer = None,
            Keysym::Return | Keysym::KP_Enter => self.choose_app(),
            Keysym::Up => {
                self.menu.selected = self.menu.selected.saturating_sub(1);
                self.draw_menu();
            }
            Keysym::Down => {
                if self.menu.selected + 1 < self.menu.matches().len() {
                    self.menu.selected += 1;
                }
                self.draw_menu();
            }
            Keysym::BackSpace => {
                self.menu.filter.pop();
                self.menu.selected = 0;
                self.draw_menu();
            }
            _ => {
                if let Some(s) = event.utf8 {
                    let printable = s.chars().all(|c| !c.is_control());
                    if printable && self.menu.filter.len() + s.len() <= 64 {
                        self.menu.filter.push_str(&s);
                        self.menu.selected = 0;
                        self.draw_menu();
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------ prompts

    fn on_ask_event(&mut self, qh: &QueueHandle<Self>, ev: AskEvent) {
        match ev {
            AskEvent::New { conn, out } => {
                self.ask_conns.insert(conn, out);
            }
            AskEvent::Request { peer, req } => self.on_ask(qh, peer, req),
            AskEvent::Gone { peer, conn } => {
                self.ask_conns.remove(&conn);
                self.queue.retain(|p| p.peer != peer);
                if self.dialog.as_ref().is_some_and(|d| d.req.peer == peer) {
                    self.dialog = None;
                    self.next(qh);
                }
            }
        }
    }

    fn on_ask(&mut self, qh: &QueueHandle<Self>, peer: AskPeer, req: Request) {
        match req {
            Request::Hello { version } => {
                if version != ask::VERSION {
                    drv_os::say!(
                        "drv-shell: {} speaks version {version}, we speak {}",
                        peer.wire().name(),
                        ask::VERSION
                    );
                }
                self.reply(peer, Response::Hello { version: ask::VERSION });
            }
            Request::Confirm { id, app, uid, what, note } => {
                let kind = What::Confirm { note };
                self.enqueue(qh, Pending { peer, id, app, uid, what, kind });
            }
            Request::Secret { id, app, uid, what, prompt } => {
                let kind = What::Secret { prompt };
                self.enqueue(qh, Pending { peer, id, app, uid, what, kind });
            }
            Request::Touch { id, app, uid, what, prompt } => {
                let kind = What::Touch { prompt };
                self.enqueue(qh, Pending { peer, id, app, uid, what, kind });
            }
            Request::Pick { id, app, uid, what, note, choices } => {
                // The same id again: the list changed.
                if let Some(d) = self.dialog.as_mut().filter(|d| d.req.id == id && d.req.peer == peer) {
                    d.req.kind = What::Pick { note, choices };
                    d.reset_selection();
                    self.draw_dialog();
                    return;
                }
                if let Some(p) = self.queue.iter_mut().find(|p| p.id == id && p.peer == peer) {
                    p.kind = What::Pick { note, choices };
                    return;
                }
                let kind = What::Pick { note, choices };
                self.enqueue(qh, Pending { peer, id, app, uid, what, kind });
            }
            Request::Cancel { id } => {
                self.queue.retain(|p| !(p.id == id && p.peer == peer));
                if self.dialog.as_ref().is_some_and(|d| d.req.id == id && d.req.peer == peer) {
                    self.dialog = None;
                    self.next(qh);
                }
            }
        }
    }

    fn enqueue(&mut self, qh: &QueueHandle<Self>, req: Pending) {
        self.queue.push_back(req);
        self.next(qh);
    }

    /// Puts up the next request, if none is up and the session is not locked.
    fn next(&mut self, qh: &QueueHandle<Self>) {
        if self.dialog.is_some() || self.is_locked() {
            return;
        }
        let Some(req) = self.queue.pop_front() else {
            return;
        };
        let surface = self.ui.compositor_state.create_surface(qh);
        let layer = self.layer_shell.create_layer_surface(
            qh,
            surface,
            Layer::Overlay,
            Some("drv-shell-ask"),
            None,
        );
        let small = !matches!(req.kind, What::Pick { .. });
        layer.set_size(DIALOG_WIDTH, if small { DIALOG_SMALL } else { DIALOG_HEIGHT });
        layer.set_anchor(Anchor::empty());
        layer.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
        layer.commit();
        let mut dialog = Dialog {
            req,
            layer,
            size: (0, 0),
            selected: None,
            typed: String::new(),
        };
        dialog.reset_selection();
        self.dialog = Some(dialog);
    }

    fn finish(&mut self, qh: &QueueHandle<Self>, resp: Response) {
        if let Some(d) = self.dialog.take() {
            self.reply(d.req.peer, resp);
        }
        self.next(qh);
    }

    fn dialog_enter(&mut self, qh: &QueueHandle<Self>) {
        let Some(d) = self.dialog.as_mut() else { return };
        let id = d.req.id;
        match &d.req.kind {
            What::Confirm { .. } => {
                drv_os::say!("drv-shell: {} (uid {}) may {}", d.req.app, d.req.uid, d.req.what);
                self.finish(qh, Response::Yes { id });
            }
            What::Secret { .. } => {
                if d.typed.is_empty() {
                    return;
                }
                let secret = std::mem::take(&mut d.typed);
                drv_os::say!("drv-shell: {} (uid {}): the secret goes to {}", d.req.app, d.req.uid, d.req.peer.wire().name());
                self.finish(qh, Response::Secret { id, secret });
            }
            What::Touch { .. } => {}
            What::Pick { choices, .. } => {
                let shown = d.shown();
                let key = d.selected.and_then(|i| shown.get(i)).map(|&i| choices[i].key.clone());
                if let Some(key) = key {
                    drv_os::say!("drv-shell: {} (uid {}) may {}: {key}", d.req.app, d.req.uid, d.req.what);
                    self.finish(qh, Response::Picked { id, key });
                }
            }
        }
    }

    fn dialog_key(&mut self, qh: &QueueHandle<Self>, event: KeyEvent) {
        let Some(d) = self.dialog.as_mut() else { return };
        let yes_or_no = matches!(event.keysym, Keysym::Escape | Keysym::Return | Keysym::KP_Enter);
        let typing = matches!(event.keysym, Keysym::BackSpace) || event.utf8.is_some();
        match &d.req.kind {
            // A yes or no: nothing to type, nothing to pick. A touch: only a refusal.
            What::Confirm { .. } if !yes_or_no => return,
            What::Touch { .. } if event.keysym != Keysym::Escape => return,
            // A secret: typed, erased, sent or refused; nothing to pick.
            What::Secret { .. } if !yes_or_no && !typing => return,
            _ => {}
        }
        let secret = matches!(d.req.kind, What::Secret { .. });
        match event.keysym {
            Keysym::Escape => {
                let id = d.req.id;
                drv_os::say!("drv-shell: {} (uid {}): refused to {}", d.req.app, d.req.uid, d.req.what);
                self.finish(qh, Response::Cancelled { id });
            }
            Keysym::Return | Keysym::KP_Enter => self.dialog_enter(qh),
            Keysym::Up => {
                let n = d.shown().len();
                d.selected = match d.selected {
                    Some(i) => Some(i.saturating_sub(1)),
                    None => n.checked_sub(1),
                };
                self.draw_dialog();
            }
            Keysym::Down => {
                let n = d.shown().len();
                d.selected = match d.selected {
                    Some(i) if i + 1 < n => Some(i + 1),
                    Some(i) => Some(i),
                    None if n > 0 => Some(0),
                    None => None,
                };
                self.draw_dialog();
            }
            Keysym::BackSpace => {
                if d.typed.pop().is_some() {
                    if !secret {
                        d.reset_selection();
                    }
                    self.draw_dialog();
                }
            }
            _ => {
                if let Some(s) = event.utf8 {
                    let printable = s.chars().all(|c| !c.is_control());
                    if printable && d.typed.len() + s.len() <= MAX_TYPED {
                        d.typed.push_str(&s);
                        if !secret {
                            d.reset_selection();
                        }
                        self.draw_dialog();
                    }
                }
            }
        }
    }

    fn draw_dialog(&mut self) {
        let Some(d) = &self.dialog else { return };
        let (width, height) = d.size;
        if width == 0 || height == 0 {
            return;
        }
        let surface = d.layer.wl_surface().clone();
        if let Err(err) = self.ui.draw(&surface, width, height, |p| paint_dialog(p, d)) {
            drv_os::say!("drv-shell: dialog: {err}");
        }
    }

    // ------------------------------------------------------------ notifications

    fn on_notify(&mut self, qh: &QueueHandle<Self>, ev: Event) {
        match ev {
            Event::New { conn, out, app, uid } => {
                self.notes.conns.insert(conn, Conn { out, app, uid });
            }
            Event::Gone { conn } => {
                self.notes.conns.remove(&conn);
            }
            Event::Notify { conn, req, replaces, summary, body } => {
                let Some(c) = self.notes.conns.get(&conn) else { return };
                let (app, uid) = (c.app.clone(), c.uid);
                let summary = clip(&summary, notify::MAX_TEXT).to_owned();
                let body = clip(&body, notify::MAX_TEXT).to_owned();
                drv_os::say!("drv-shell: {app} (uid {uid}) notifies: {summary:?}");
                let until = Instant::now() + NOTE_TTL;
                let existing = (replaces != 0)
                    .then(|| {
                        self.notes
                            .list
                            .iter_mut()
                            .find(|n| n.id == replaces && n.app == app)
                    })
                    .flatten();
                let id = match existing {
                    Some(n) => {
                        n.summary = summary;
                        n.body = body;
                        n.until = until;
                        n.id
                    }
                    None => {
                        let id = self.notes.next_id;
                        self.notes.next_id = self.notes.next_id.wrapping_add(1).max(1);
                        self.notes.list.push(Note { id, app, summary, body, until });
                        id
                    }
                };
                if let Err(err) = seq::send(&c.out, &FromShell::Notified { req, id }, &[]) {
                    drv_os::say!("drv-shell: to {}: {err}", c.app);
                }
                self.show_notes(qh);
                self.reschedule_timer();
            }
            Event::Close { conn, id } => {
                let Some(c) = self.notes.conns.get(&conn) else { return };
                let app = c.app.clone();
                self.notes.list.retain(|n| !(n.id == id && n.app == app));
                self.show_notes(qh);
                self.reschedule_timer();
            }
        }
    }

    /// The notes' surface follows the list: sized to it, gone when it is empty, hidden while
    /// locked.
    fn show_notes(&mut self, qh: &QueueHandle<Self>) {
        let shown = self.notes.list.len().min(NOTES_SHOWN) as u32;
        if shown == 0 || self.is_locked() {
            self.notes.layer = None;
            return;
        }
        let height = shown * NOTE_HEIGHT + (shown - 1) * 6;
        match &self.notes.layer {
            Some(layer) => {
                if self.notes.size.1 == height {
                    self.draw_notes();
                } else {
                    layer.set_size(NOTE_WIDTH, height);
                    layer.commit();
                }
            }
            None => {
                self.notes.size = (0, 0);
                let surface = self.ui.compositor_state.create_surface(qh);
                let layer = self.layer_shell.create_layer_surface(
                    qh,
                    surface,
                    Layer::Overlay,
                    Some("drv-shell-notes"),
                    None,
                );
                layer.set_size(NOTE_WIDTH, height);
                layer.set_anchor(Anchor::TOP | Anchor::RIGHT);
                layer.set_margin(NOTE_MARGIN, NOTE_MARGIN, 0, 0);
                layer.set_keyboard_interactivity(KeyboardInteractivity::None);
                layer.commit();
                self.notes.layer = Some(layer);
            }
        }
    }

    fn draw_notes(&mut self) {
        let Some(layer) = &self.notes.layer else { return };
        let (width, height) = self.notes.size;
        if width == 0 || height == 0 {
            return;
        }
        let surface = layer.wl_surface().clone();
        let notes = &self.notes.list;
        if let Err(err) = self.ui.draw(&surface, width, height, |p| {
            // Transparent between the cards.
            p.rect(0., 0., p.width, p.height, (0., 0., 0., 0.));
            for (i, n) in notes.iter().rev().take(NOTES_SHOWN).enumerate() {
                let y = i as f64 * (NOTE_HEIGHT as f64 + 6.);
                p.rect(0., y, p.width, NOTE_HEIGHT as f64, (0.08, 0.09, 0.12, 0.96));
                p.text(PAD, y + 10., 13., &n.app, Align::Left, BLUE);
                p.text(PAD, y + 30., 16., one_line(&n.summary), Align::Left, FG);
                p.text(PAD, y + 54., 13., one_line(&n.body), Align::Left, DIM);
            }
        }) {
            drv_os::say!("drv-shell: notes: {err}");
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut next = self.lock.granted_until;
        for note in &self.notes.list {
            next = Some(match next {
                Some(cur) => cur.min(note.until),
                None => note.until,
            });
        }
        next
    }

    /// Arms a single one-shot timer for the earliest notification expiry or unlock-grant timeout,
    /// or disarms completely when neither is active (0 Hz idle wakeups).
    fn reschedule_timer(&mut self) {
        if let Some(token) = self.timer_token.take() {
            self.loop_handle.remove(token);
        }
        let Some(deadline) = self.next_deadline() else {
            return;
        };
        let delay = deadline.saturating_duration_since(Instant::now());
        match self.loop_handle.insert_source(
            Timer::from_duration(delay),
            |_, _, app: &mut App| {
                app.timer_token = None;
                let qh = app.qh.clone();
                app.tick(&qh);
                TimeoutAction::Drop
            },
        ) {
            Ok(token) => self.timer_token = Some(token),
            Err(err) => drv_os::say!("drv-shell: timer: {err}"),
        }
    }

    /// Fires at the exact deadline of an expiring notification or pending unlock grant.
    fn tick(&mut self, qh: &QueueHandle<Self>) {
        let now = Instant::now();
        let before = self.notes.list.len();
        self.notes.list.retain(|n| n.until > now);
        if self.notes.list.len() != before {
            self.show_notes(qh);
        }
        if self.lock.granted && self.lock.granted_until.is_some_and(|until| now >= until) {
            drv_os::say!("drv-shell: no finish after grant");
            self.lock.granted = false;
            self.lock.granted_until = None;
            self.lock.message = "Unlock did not go through, try again".to_owned();
            self.draw_lock_all();
        }
        self.reschedule_timer();
    }
}

/// The first line of `s`: a card has one line for it.
fn one_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

fn secret_prompt_is_error(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    lower.contains("wrong")
        || lower.contains("blocked")
        || lower.contains("didn't respond")
        || lower.contains("tries left")
        || lower.contains("last try")
}

fn paint_dialog(p: &Painter, d: &Dialog) {
    p.fill(0.08, 0.09, 0.12);
    p.text(PAD, PAD, 20., &format!("{} wants to {}", d.req.app, d.req.what), Align::Left, FG);
    let hint = |text: &str| p.text(PAD, p.height - PAD - ROW + 8., 13., text, Align::Left, DIM);
    match &d.req.kind {
        What::Confirm { note } => {
            p.text(PAD, PAD + 40., 15., note, Align::Left, BLUE);
            hint("Enter allow   Esc refuse");
        }
        What::Secret { prompt } => {
            let prompt_color = if secret_prompt_is_error(prompt) { RED } else { DIM };
            p.text(PAD, PAD + 30., 14., prompt, Align::Left, prompt_color);
            let line = format!("PIN: {}_", "\u{25cf}".repeat(d.typed.chars().count()));
            p.text(PAD, PAD + 54., 18., &line, Align::Left, BLUE);
            hint("Enter send   Esc refuse");
        }
        What::Touch { prompt } => {
            p.text(PAD, PAD + 30., 14., prompt, Align::Left, DIM);
            p.text(PAD, PAD + 54., 18., "touch it now", Align::Left, BLUE);
            hint("Esc refuse");
        }
        What::Pick { note, choices } => {
            p.text(PAD, PAD + 54., 15., note, Align::Left, BLUE);
            let shown = d.shown();
            let top = PAD + 86.;
            let bottom = p.height - PAD - 2. * ROW;
            let rows = ((bottom - top) / ROW).max(0.) as usize;
            if shown.is_empty() {
                p.text(PAD, top, 16., "nothing to pick", Align::Left, DIM);
            }
            // Scroll so the selection stays on screen.
            let first = d.selected.map_or(0, |s| s.saturating_sub(rows.saturating_sub(1)));
            for (row, &i) in shown.iter().enumerate().skip(first).take(rows) {
                let c = &choices[i];
                let y = top + (row - first) as f64 * ROW;
                if d.selected == Some(row) {
                    p.rect(PAD / 2., y - 4., p.width - PAD, ROW, SELECTED);
                }
                p.text(PAD, y, 16., &c.name, Align::Left, FG);
                if !c.detail.is_empty() {
                    p.text(PAD + 120., y, 16., &c.detail, Align::Left, DIM);
                }
            }
            p.text(PAD, bottom + 6., 16., &format!("filter: {}", d.typed), Align::Left, FG);
            hint("Enter share   Esc refuse");
        }
    }
}

// ---------------------------------------------------------------- toolkit handlers

impl Client for App {
    fn ui(&mut self) -> &mut Ui {
        &mut self.ui
    }

    /// Keys go to the surface the keyboard is on: a lock surface, the dialog, the menu.
    fn key(&mut self, qh: &QueueHandle<Self>, event: KeyEvent) {
        let Some(focus) = self.ui.focus.clone() else { return };
        let is = |s: &wl_surface::WlSurface| *s == focus;
        if self.lock.surfaces.values().any(|s| is(s.surface.wl_surface())) {
            self.lock_key(event);
        } else if self.dialog.as_ref().is_some_and(|d| is(d.layer.wl_surface())) {
            self.dialog_key(qh, event);
        } else if self.menu.layer.as_ref().is_some_and(|l| is(l.wl_surface())) {
            self.menu_key(event);
        }
    }

    fn new_output(&mut self, qh: &QueueHandle<Self>, output: wl_output::WlOutput) {
        if self.is_locked() {
            self.lock_surface(qh, output);
        }
    }

    fn output_gone(&mut self, output: wl_output::WlOutput) {
        self.lock.surfaces.remove(&output);
    }

    fn scale_changed(&mut self, _qh: &QueueHandle<Self>, surface: &wl_surface::WlSurface) {
        let is = |s: &wl_surface::WlSurface| s == surface;
        let lock_output = self
            .lock
            .surfaces
            .iter()
            .find(|(_, s)| is(s.surface.wl_surface()))
            .map(|(o, _)| o.clone());
        if let Some(output) = lock_output {
            self.draw_lock(&output);
        } else if self.dialog.as_ref().is_some_and(|d| is(d.layer.wl_surface())) {
            self.draw_dialog();
        } else if self.menu.layer.as_ref().is_some_and(|l| is(l.wl_surface())) {
            self.draw_menu();
        } else if self.notes.layer.as_ref().is_some_and(|l| is(l.wl_surface())) {
            self.draw_notes();
        }
    }
}

impl SessionLockHandler for App {
    fn locked(&mut self, _conn: &Connection, qh: &QueueHandle<Self>, _lock: SessionLock) {
        let outputs: Vec<_> = self.ui.output_state.outputs().collect();
        for output in outputs {
            self.lock_surface(qh, output);
        }
        self.hide_all();
    }

    fn finished(&mut self, _conn: &Connection, qh: &QueueHandle<Self>, lock: SessionLock) {
        // The compositor unlocked (or refused): let this lock go, forget the PIN, and ask
        // again so the next locking finds our request waiting. Then what waited comes up.
        self.lock.surfaces.clear();
        if lock.is_locked() {
            lock.unlock();
        }
        self.lock.lock = None;
        self.forget_pin();
        self.lock.message.clear();
        self.lock.granted = false;
        self.lock.granted_until = None;
        self.reschedule_timer();
        self.relock(qh);
        self.next(qh);
        self.show_notes(qh);
    }

    fn configure(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        lock_surface: SessionLockSurface,
        configure: SessionLockSurfaceConfigure,
        _serial: u32,
    ) {
        let output = self
            .lock
            .surfaces
            .iter()
            .find(|(_, s)| s.surface.wl_surface() == lock_surface.wl_surface())
            .map(|(o, _)| o.clone());
        if let Some(output) = output {
            self.lock.surfaces.get_mut(&output).unwrap().size = configure.new_size;
            self.draw_lock(&output);
        }
    }
}

impl LayerShellHandler for App {
    fn closed(&mut self, _: &Connection, qh: &QueueHandle<Self>, layer: &LayerSurface) {
        let surface = layer.wl_surface();
        if self.menu.layer.as_ref().is_some_and(|l| l.wl_surface() == surface) {
            self.menu.layer = None;
        } else if self.notes.layer.as_ref().is_some_and(|l| l.wl_surface() == surface) {
            self.notes.layer = None;
        } else if self.dialog.as_ref().is_some_and(|d| d.layer.wl_surface() == surface) {
            // The compositor took it down: the asker hears a refusal.
            let d = self.dialog.take().unwrap();
            self.reply(d.req.peer, Response::Cancelled { id: d.req.id });
            self.next(qh);
        }
    }

    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        layer: &LayerSurface,
        configure: LayerSurfaceConfigure,
        _: u32,
    ) {
        let surface = layer.wl_surface();
        let (w, h) = configure.new_size;
        let size = |dw: u32, dh: u32| (if w == 0 { dw } else { w }, if h == 0 { dh } else { h });
        if self.menu.layer.as_ref().is_some_and(|l| l.wl_surface() == surface) {
            self.menu.size = size(MENU_WIDTH, MENU_HEIGHT);
            self.draw_menu();
        } else if self.notes.layer.as_ref().is_some_and(|l| l.wl_surface() == surface) {
            self.notes.size = size(NOTE_WIDTH, NOTE_HEIGHT);
            self.draw_notes();
        } else if let Some(d) = self.dialog.as_mut().filter(|d| d.layer.wl_surface() == surface) {
            let small = d.small();
            d.size = size(DIALOG_WIDTH, if small { DIALOG_SMALL } else { DIALOG_HEIGHT });
            self.draw_dialog();
        }
    }
}

drv_ui::client!(App);

// ---------------------------------------------------------------- the apps' connections

static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

/// One app's notification connection, on its own thread: the hello, then its messages to
/// the event loop, which answers on a dup.
fn notify_conn(tx: Sender<Event>, sock: OwnedFd, uid: u32, app: String) {
    match seq::recv::<ToShell>(&sock) {
        Ok((ToShell::Hello { version }, _)) if version == notify::VERSION => {}
        Ok((other, _)) => {
            drv_os::say!("drv-shell: {app} opened with {other:?}, not version {}", notify::VERSION);
            return;
        }
        Err(err) => {
            drv_os::say!("drv-shell: {app}: {err}");
            return;
        }
    }
    if let Err(err) = seq::send(&sock, &FromShell::Hello { version: notify::VERSION }, &[]) {
        drv_os::say!("drv-shell: to {app}: {err}");
        return;
    }
    let out = match sock.try_clone() {
        Ok(out) => out,
        Err(err) => {
            drv_os::say!("drv-shell: dup: {err}");
            return;
        }
    };
    let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    if tx.send(Event::New { conn, out, app: app.clone(), uid }).is_err() {
        return;
    }
    loop {
        let ev = match seq::recv::<ToShell>(&sock) {
            Ok((ToShell::Notify { req, replaces, summary, body }, _)) => {
                Event::Notify { conn, req, replaces, summary, body }
            }
            Ok((ToShell::Close { id }, _)) => Event::Close { conn, id },
            Ok((ToShell::Hello { .. }, _)) => continue,
            Err(err) => {
                if err.kind() != io::ErrorKind::UnexpectedEof {
                    drv_os::say!("drv-shell: {app}: {err}");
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

#[derive(Debug, PartialEq, Eq)]
struct ShellArgs {
    vmd_sock: PathBuf,
}

fn parse_shell_args<I>(args: I, env_vmd: Option<OsString>) -> Result<ShellArgs, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut cli_vmd: Option<PathBuf> = None;
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--vmd-sock" {
            let val = iter
                .next()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| "--vmd-sock requires a socket path".to_owned())?;
            cli_vmd = Some(val);
        } else if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix("--vmd-sock=")
        {
            if val.is_empty() {
                return Err("--vmd-sock requires a socket path".to_owned());
            }
            cli_vmd = Some(PathBuf::from(val));
        } else {
            return Err(format!("unknown argument {arg:?}"));
        }
    }
    let non_empty = |v: Option<OsString>| v.filter(|x| !x.is_empty()).map(PathBuf::from);
    Ok(ShellArgs {
        vmd_sock: cli_vmd
            .or_else(|| non_empty(env_vmd))
            .unwrap_or_else(|| PathBuf::from(vmd::DEFAULT_VMD_SOCK)),
    })
}

static NEXT_ASK_CONN: AtomicU64 = AtomicU64::new(1);

fn attach_ask_conn(wire: Wire, sock: OwnedFd, tx: &Sender<AskEvent>) {
    let out = match sock.try_clone() {
        Ok(out) => out,
        Err(err) => {
            drv_os::say!("drv-shell: {} ask dup: {err}", wire.name());
            return;
        }
    };
    let conn = NEXT_ASK_CONN.fetch_add(1, Ordering::Relaxed);
    let peer = AskPeer::Conn { wire, conn };
    if tx.send(AskEvent::New { conn, out }).is_err() {
        return;
    }
    let tx = tx.clone();
    std::thread::spawn(move || {
        loop {
            match seq::recv::<Request>(&sock) {
                Ok((req, _)) => {
                    if tx.send(AskEvent::Request { peer, req }).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::UnexpectedEof {
                        drv_os::say!("drv-shell: {} ask: {err}", wire.name());
                    }
                    break;
                }
            }
        }
        let _ = tx.send(AskEvent::Gone { peer, conn });
    });
}

fn ask_wire_for_role(role: &str, app: &str) -> Option<Wire> {
    match role {
        "agent-ask" => Some(Wire::Agent),
        "fido-ask" => Some(Wire::Fido),
        "cast-ask" => Some(Wire::Cast),
        "ask" => match app {
            "agent" | "drv-agent" => Some(Wire::Agent),
            "fido" | "drv-fido" => Some(Wire::Fido),
            _ => Some(Wire::Cast),
        },
        _ => None,
    }
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum OpenUriReq {
    OpenUri { uri: String },
}

#[derive(serde::Serialize)]
struct OpenUriReply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vm_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn app_handles_scheme(opens: &[String], scheme: &str) -> bool {
    let needle = scheme.trim().to_ascii_lowercase();
    opens.iter().any(|entry| {
        let norm = entry
            .trim()
            .trim_end_matches("://")
            .trim_end_matches(':')
            .to_ascii_lowercase();
        norm == needle
    })
}

fn open_uri_conn(vmd: &VmdClient, sock: OwnedFd) {
    let mut stream = UnixStream::from(sock);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut line = String::new();
    let reply = match BufReader::new(&stream).read_line(&mut line) {
        Ok(0) => return,
        Ok(_) => match serde_json::from_str::<OpenUriReq>(&line) {
            Ok(OpenUriReq::OpenUri { uri }) => route_open_uri(vmd, &uri),
            Err(err) => OpenUriReply {
                ok: false,
                vm_id: None,
                pid: None,
                error: Some(format!("invalid open_uri request: {err}")),
            },
        },
        Err(err) => OpenUriReply {
            ok: false,
            vm_id: None,
            pid: None,
            error: Some(format!("read error: {err}")),
        },
    };
    if let Ok(mut out) = serde_json::to_vec(&reply) {
        out.push(b'\n');
        let _ = stream.write_all(&out);
    }
}

fn route_open_uri(vmd: &VmdClient, uri: &str) -> OpenUriReply {
    let Some((scheme, _)) = uri.split_once(':') else {
        return OpenUriReply {
            ok: false,
            vm_id: None,
            pid: None,
            error: Some(format!("invalid URI (missing scheme): {uri}")),
        };
    };
    let apps = match vmd.list_apps() {
        Ok(a) => a,
        Err(err) => {
            return OpenUriReply {
                ok: false,
                vm_id: None,
                pid: None,
                error: Some(format!("launcher list error: {err}")),
            };
        }
    };
    let Some(app) = apps.into_iter().find(|a| app_handles_scheme(&a.opens, scheme)) else {
        return OpenUriReply {
            ok: false,
            vm_id: None,
            pid: None,
            error: Some(format!("no app configured to open URI scheme '{scheme}'")),
        };
    };
    match vmd.spawn_with_args(&app.name, &[uri.to_owned()]) {
        Ok(r) => OpenUriReply {
            ok: true,
            vm_id: r.vm_id,
            pid: r.pid,
            error: None,
        },
        Err(err) => OpenUriReply {
            ok: false,
            vm_id: None,
            pid: None,
            error: Some(format!("launcher spawn error: {err}")),
        },
    }
}

/// Control loop on `DRV_CTL_FD`: accepts `ControlMsg::Attach` for `"notify"`, `"open_uri"`,
/// `"agent-ask"`, `"fido-ask"`, `"cast-ask"`, and `"ask"` capability FDs. Peers detach
/// automatically on kernel FD EOF.
fn serve_ctl(
    ctl_fd: OwnedFd,
    notify_tx: Sender<Event>,
    ask_tx: Sender<AskEvent>,
    vmd: VmdClient,
) {
    let mut peers: HashMap<(String, String), OwnedFd> = HashMap::new();
    loop {
        match cap::recv_control(ctl_fd.as_raw_fd()) {
            Ok(Some((ControlMsg::ReloadConfig | ControlMsg::DiagMetrics, _))) => {}
            Ok(Some((ControlMsg::Attach { peer, app, role, caps }, mut fds))) => {
                if peer.is_empty() || app.is_empty() {
                    drv_os::say!("drv-shell: ignoring attach with empty peer or app");
                    continue;
                }
                if fds.len() != 1 {
                    drv_os::say!(
                        "drv-shell: attach for peer={peer:?} role={role:?} expected 1 fd, got {}",
                        fds.len()
                    );
                    continue;
                }
                if role == "notify" {
                    let server_cap_fd = fds.remove(0);
                    let uid = caps.uid.unwrap_or(0);
                    let key = (peer.clone(), role.clone());
                    if let Some(old) = peers.remove(&key) {
                        let _ = rustix::net::shutdown(&old, rustix::net::Shutdown::Both);
                    }
                    if let Ok(dup) = server_cap_fd.try_clone() {
                        peers.insert(key, dup);
                    }
                    let tx = notify_tx.clone();
                    std::thread::spawn(move || {
                        loop {
                            match cap::accept_cap(server_cap_fd.as_raw_fd()) {
                                Ok(Some(sock)) => {
                                    let tx = tx.clone();
                                    let app = app.clone();
                                    std::thread::spawn(move || notify_conn(tx, sock, uid, app));
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    drv_os::say!(
                                        "drv-shell: notify accept_cap for {peer} ({app}): {err}"
                                    );
                                    break;
                                }
                            }
                        }
                    });
                } else if role == "open_uri" {
                    let server_cap_fd = fds.remove(0);
                    let key = (peer.clone(), role.clone());
                    if let Some(old) = peers.remove(&key) {
                        let _ = rustix::net::shutdown(&old, rustix::net::Shutdown::Both);
                    }
                    if let Ok(dup) = server_cap_fd.try_clone() {
                        peers.insert(key, dup);
                    }
                    let vmd_cli = vmd.clone();
                    std::thread::spawn(move || {
                        loop {
                            match cap::accept_cap(server_cap_fd.as_raw_fd()) {
                                Ok(Some(sock)) => {
                                    let vmd_cli = vmd_cli.clone();
                                    std::thread::spawn(move || open_uri_conn(&vmd_cli, sock));
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    drv_os::say!(
                                        "drv-shell: open_uri accept_cap for {peer} ({app}): {err}"
                                    );
                                    break;
                                }
                            }
                        }
                    });
                } else if let Some(wire) = ask_wire_for_role(&role, &app) {
                    let server_cap_fd = fds.remove(0);
                    let key = (peer.clone(), role.clone());
                    if let Some(old) = peers.remove(&key) {
                        let _ = rustix::net::shutdown(&old, rustix::net::Shutdown::Both);
                    }
                    if let Ok(dup) = server_cap_fd.try_clone() {
                        peers.insert(key, dup);
                    }
                    let tx = ask_tx.clone();
                    std::thread::spawn(move || {
                        loop {
                            match cap::accept_cap(server_cap_fd.as_raw_fd()) {
                                Ok(Some(sock)) => attach_ask_conn(wire, sock, &tx),
                                Ok(None) => break,
                                Err(err) => {
                                    drv_os::say!(
                                        "drv-shell: {} ask accept_cap for {peer}: {err}",
                                        wire.name()
                                    );
                                    break;
                                }
                            }
                        }
                    });
                } else {
                    drv_os::say!(
                        "drv-shell: ignoring attach for peer={peer:?} app={app:?} role={role:?}"
                    );
                }
            }
            Ok(None) => break,
            Err(err) => {
                drv_os::say!("drv-shell: DRV_CTL_FD: {err}");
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

fn take_auth_fd(fds: &mut drv_os::fds::Fds) -> Result<OwnedFd, String> {
    if fds.has("auth") {
        return fds.socket("auth", Kind::SeqPacket).map_err(|e| e.to_string());
    }
    if let Some(auth_cap) = cap::inherited_fd("DRV_CAP_AUTH_FD").map_err(|e| e.to_string())? {
        return cap::connect_cap(auth_cap.as_raw_fd(), SockKind::Seqpacket)
            .map_err(|e| format!("DRV_CAP_AUTH_FD: {e}"));
    }
    Err("no auth socket (expected LISTEN_FDS 'auth' or DRV_CAP_AUTH_FD)".to_owned())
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
    let cli = parse_shell_args(std::env::args_os(), std::env::var_os(vmd::ENV_VMD_SOCK))?;
    let mut fds = drv_os::fds::take().map_err(|e| format!("fds from the supervisor: {e}"))?;
    let wayland = take_wayland_fd(&mut fds)?;
    let auth = take_auth_fd(&mut fds)?;
    let poke = if fds.has("poke") {
        Some(fds.socket("poke", Kind::Stream).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let cast = if fds.has("cast") {
        Some(fds.socket("cast", Kind::SeqPacket).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let ctl_fd = take_ctl_fd(&mut fds)?;

    let vmd = match cap::inherited_fd(vmd::ENV_CAP_LAUNCHER_FD).map_err(|e| e.to_string())? {
        Some(launcher_cap) => VmdClient::from_cap(launcher_cap),
        None => VmdClient::new(cli.vmd_sock),
    };
    let launcher_uses_unix_path = vmd.uses_unix_path();

    let drv_ui::Session {
        globals,
        qh,
        mut event_loop,
        ..
    } = drv_ui::session::<App>(wayland)?;
    let ui = drv_ui::ui!(&globals, &qh)?;
    let layer_shell = LayerShell::bind(&globals, &qh).map_err(|e| format!("layer shell: {e}"))?;
    let cast_out = cast
        .as_ref()
        .map(|fd| fd.try_clone().map_err(|e| format!("dup: {e}")))
        .transpose()?;
    let mut app = App {
        lock: Lock {
            state: SessionLockState::new(&globals, &qh),
            lock: None,
            surfaces: HashMap::new(),
            pin: Vec::new(),
            message: String::new(),
            granted: false,
            granted_until: None,
            auth,
        },
        ui,
        layer_shell,
        menu: Menu {
            layer: None,
            size: (0, 0),
            vmd,
            apps: Vec::new(),
            filter: String::new(),
            selected: 0,
        },
        cast: cast_out,
        ask_conns: HashMap::new(),
        queue: VecDeque::new(),
        dialog: None,
        notes: Notes {
            conns: HashMap::new(),
            list: Vec::new(),
            next_id: 1,
            layer: None,
            size: (0, 0),
        },
        loop_handle: event_loop.handle(),
        qh: qh.clone(),
        timer_token: None,
    };
    app.relock(&qh);

    // Each byte from the compositor is one `show-launcher`; a hangup is the compositor gone.
    if let Some(poke) = poke {
        let poke_qh = qh.clone();
        event_loop
            .handle()
            .insert_source(
                Generic::new(UnixStream::from(poke), Interest::READ, Mode::Level),
                move |_, sock, app: &mut App| {
                    let mut buf = [0u8; 64];
                    let mut sock: &UnixStream = sock;
                    match sock.read(&mut buf) {
                        Ok(0) => Err(io::Error::other("the compositor hung up")),
                        Ok(_) => {
                            app.show_menu(&poke_qh);
                            Ok(PostAction::Continue)
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            Ok(PostAction::Continue)
                        }
                        Err(err) => Err(err),
                    }
                },
            )
            .map_err(|e| format!("event loop: {e}"))?;
    }
    if let Some(cast) = cast {
        let cast_qh = qh.clone();
        event_loop
            .handle()
            .insert_source(
                Generic::new(cast, Interest::READ, Mode::Level),
                move |_, sock, app: &mut App| match seq::recv::<Request>(&*sock) {
                    Ok((req, _)) => {
                        app.on_ask(&cast_qh, AskPeer::Cast, req);
                        Ok(PostAction::Continue)
                    }
                    Err(err) => Err(io::Error::other(format!("{}: {err}", Wire::Cast.name()))),
                },
            )
            .map_err(|e| format!("event loop: {e}"))?;
    }
    let (ask_tx, ask_rx) = channel::channel::<AskEvent>();
    let ask_qh = qh.clone();
    event_loop
        .handle()
        .insert_source(ask_rx, move |ev, _, app: &mut App| {
            if let channel::Event::Msg(ev) = ev {
                app.on_ask_event(&ask_qh, ev);
            }
        })
        .map_err(|e| format!("event loop: {e}"))?;

    let (notify_tx, notify_rx) = channel::channel::<Event>();
    let notes_qh = qh.clone();
    event_loop
        .handle()
        .insert_source(notify_rx, move |ev, _, app: &mut App| {
            if let channel::Event::Msg(ev) = ev {
                app.on_notify(&notes_qh, ev);
            }
        })
        .map_err(|e| format!("event loop: {e}"))?;

    let vmd_for_ctl = app.menu.vmd.clone();
    std::thread::spawn(move || {
        serve_ctl(ctl_fd, notify_tx, ask_tx, vmd_for_ctl);
        drv_os::say!("drv-shell: DRV_CTL_FD closed; exiting");
        process::exit(1);
    });

    drv_ui::warm_fonts();
    drv_ui::seal_with("drv-shell", |allow| {
        if launcher_uses_unix_path {
            allow.connect_unix()?;
        }
        Ok(())
    })?;

    loop {
        if let Err(err) = event_loop.dispatch(None, &mut app) {
            // The compositor went away; Ring 0 drv restarts the set.
            return Err(format!("event loop: {err}"));
        }
    }
}

fn main() {
    if let Err(err) = run() {
        drv_os::say!("drv-shell: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drv_policy::cap::PeerCaps;

    fn parse_vmd_sock<I>(args: I, env_val: Option<OsString>) -> Result<PathBuf, String>
    where
        I: IntoIterator<Item = OsString>,
    {
        parse_shell_args(args, env_val).map(|a| a.vmd_sock)
    }

    #[test]
    fn parse_vmd_sock_prefers_cli_over_env_and_defaults() {
        let args = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            parse_vmd_sock(args(&["drv-shell"]), None).unwrap(),
            PathBuf::from(vmd::DEFAULT_VMD_SOCK)
        );
        assert_eq!(
            parse_vmd_sock(args(&["drv-shell"]), Some(OsString::from(""))).unwrap(),
            PathBuf::from(vmd::DEFAULT_VMD_SOCK)
        );
        assert_eq!(
            parse_vmd_sock(
                args(&["drv-shell"]),
                Some(OsString::from("/run/drv2/vmd.sock"))
            )
            .unwrap(),
            PathBuf::from("/run/drv2/vmd.sock")
        );
        assert_eq!(
            parse_vmd_sock(
                args(&["drv-shell", "--vmd-sock", "/tmp/custom.sock"]),
                Some(OsString::from("/run/drv2/vmd.sock"))
            )
            .unwrap(),
            PathBuf::from("/tmp/custom.sock")
        );
        assert_eq!(
            parse_vmd_sock(args(&["drv-shell", "--vmd-sock=/tmp/eq.sock"]), None).unwrap(),
            PathBuf::from("/tmp/eq.sock")
        );
        assert!(parse_vmd_sock(args(&["drv-shell", "--vmd-sock"]), None).is_err());
        assert!(parse_vmd_sock(args(&["drv-shell", "--agent-ask-sock", "/tmp/a"]), None).is_err());
        assert!(parse_vmd_sock(args(&["drv-shell", "--bogus"]), None).is_err());
    }

    #[test]
    fn ctl_attach_handles_notify_agent_ask_and_fido_ask() {
        let (drv_ctl, srv_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let (notify_tx, notify_rx) = channel::channel::<Event>();
        let (ask_tx, ask_rx) = channel::channel::<AskEvent>();

        let (launcher_srv, launcher_cli) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        let vmd_cli = VmdClient::from_cap(launcher_cli);

        let ctl_thread = std::thread::spawn(move || serve_ctl(srv_ctl, notify_tx, ask_tx, vmd_cli));

        // 0. Verify open_uri routing over DRV_CTL_FD -> DRV_CAP_LAUNCHER_FD.
        let (u_srv_cap, u_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "mail-1".to_owned(),
                app: "mail".to_owned(),
                role: "open_uri".to_owned(),
                caps: PeerCaps::default(),
            },
            &[u_srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(u_srv_cap);

        let mock_drv = std::thread::spawn(move || {
            let s1 = cap::accept_cap(launcher_srv.as_raw_fd()).unwrap().unwrap();
            let mut st1 = UnixStream::from(s1);
            let mut l1 = String::new();
            BufReader::new(&st1).read_line(&mut l1).unwrap();
            assert!(l1.contains("\"list\""));
            st1.write_all(
                b"{\"ok\":true,\"apps\":[{\"name\":\"browser\",\"uid\":100101,\"menu\":true,\"opens\":[\"https\"]}]}\n",
            )
            .unwrap();

            let s2 = cap::accept_cap(launcher_srv.as_raw_fd()).unwrap().unwrap();
            let mut st2 = UnixStream::from(s2);
            let mut l2 = String::new();
            BufReader::new(&st2).read_line(&mut l2).unwrap();
            assert!(l2.contains("\"browser\"") && l2.contains("https://nixos.org"));
            st2.write_all(b"{\"ok\":true,\"vm_id\":\"browser\",\"pid\":77}\n")
                .unwrap();
        });

        let u_stream = cap::connect_cap(u_cli_cap.as_raw_fd(), SockKind::Stream).unwrap();
        let mut u_sock = UnixStream::from(u_stream);
        u_sock
            .write_all(b"{\"op\":\"open_uri\",\"uri\":\"https://nixos.org\"}\n")
            .unwrap();
        let mut u_reply = String::new();
        BufReader::new(&u_sock).read_line(&mut u_reply).unwrap();
        assert!(u_reply.contains("\"ok\":true") && u_reply.contains("\"browser\""), "got {u_reply}");
        mock_drv.join().unwrap();
        drop(u_sock);
        drop(u_cli_cap);

        // 1. Attach notify peer.
        let (n_srv_cap, n_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "mail-1".to_owned(),
                app: "mail".to_owned(),
                role: "notify".to_owned(),
                caps: PeerCaps {
                    uid: Some(100105),
                    ..Default::default()
                },
            },
            &[n_srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(n_srv_cap);

        let n_sock = cap::connect_cap(n_cli_cap.as_raw_fd(), SockKind::Seqpacket).unwrap();
        seq::send(&n_sock, &ToShell::Hello { version: notify::VERSION }, &[]).unwrap();
        let (n_hello, _) = seq::recv::<FromShell>(&n_sock).unwrap();
        assert!(matches!(n_hello, FromShell::Hello { version } if version == notify::VERSION));
        seq::send(
            &n_sock,
            &ToShell::Notify {
                req: 1,
                replaces: 0,
                summary: "hi".to_owned(),
                body: "world".to_owned(),
            },
            &[],
        )
        .unwrap();
        drop(n_sock);
        drop(n_cli_cap);

        // 2. Attach agent-ask and fido-ask peers.
        let (a_srv_cap, a_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "vault-agent".to_owned(),
                app: "drv-agent".to_owned(),
                role: "agent-ask".to_owned(),
                caps: PeerCaps::default(),
            },
            &[a_srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(a_srv_cap);

        let (f_srv_cap, f_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
        cap::send_control(
            drv_ctl.as_raw_fd(),
            &ControlMsg::Attach {
                peer: "vault-fido".to_owned(),
                app: "drv-fido".to_owned(),
                role: "fido-ask".to_owned(),
                caps: PeerCaps::default(),
            },
            &[f_srv_cap.as_raw_fd()],
        )
        .unwrap();
        drop(f_srv_cap);

        let a_sock = cap::connect_cap(a_cli_cap.as_raw_fd(), SockKind::Seqpacket).unwrap();
        seq::send(&a_sock, &Request::Hello { version: ask::VERSION }, &[]).unwrap();

        let f_sock = cap::connect_cap(f_cli_cap.as_raw_fd(), SockKind::Seqpacket).unwrap();
        seq::send(&f_sock, &Request::Hello { version: ask::VERSION }, &[]).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_notify_new = false;
        let mut saw_notify_msg = false;
        let mut saw_agent_hello = false;
        let mut saw_fido_hello = false;
        while !(saw_notify_new && saw_notify_msg && saw_agent_hello && saw_fido_hello) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for ctl events: notify=({saw_notify_new},{saw_notify_msg}) ask=({saw_agent_hello},{saw_fido_hello})"
            );
            while let Ok(ev) = notify_rx.try_recv() {
                match ev {
                    Event::New { app, uid, .. } => {
                        assert_eq!(app, "mail");
                        assert_eq!(uid, 100105);
                        saw_notify_new = true;
                    }
                    Event::Notify { summary, body, .. } => {
                        assert_eq!(summary, "hi");
                        assert_eq!(body, "world");
                        saw_notify_msg = true;
                    }
                    _ => {}
                }
            }
            while let Ok(ev) = ask_rx.try_recv() {
                if let AskEvent::Request {
                    peer: AskPeer::Conn { wire, .. },
                    req: Request::Hello { .. },
                } = ev
                {
                    match wire {
                        Wire::Agent => saw_agent_hello = true,
                        Wire::Fido => saw_fido_hello = true,
                        Wire::Cast => {}
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        drop(a_sock);
        drop(a_cli_cap);
        drop(f_sock);
        drop(f_cli_cap);
        drop(drv_ctl);
        ctl_thread.join().unwrap();
    }

    #[test]
    fn secret_prompt_highlights_errors_and_warnings() {
        assert!(!secret_prompt_is_error("Enter its PIN to load its ssh keys"));
        assert!(secret_prompt_is_error("Wrong PIN — try again (2 of 3)"));
        assert!(secret_prompt_is_error("wrong pin"));
        assert!(secret_prompt_is_error("Wrong PIN — last try before key pause (3 of 3)"));
        assert!(secret_prompt_is_error("Security key didn't respond — try PIN again"));
        assert!(secret_prompt_is_error("PIN is blocked"));
        assert!(secret_prompt_is_error("2 tries left"));
    }
}
