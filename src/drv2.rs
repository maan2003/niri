//! `drv 2.0` capability-FD (`DRV_CTL_FD`) Wayland peer registration and optional headless admin
//! socket support.
//!
//! Under Ring 0 `drv`, `niri` inherits a `SOCK_SEQPACKET` control FD (`DRV_CTL_FD`). Ring 0 `drv`
//! sends `ControlMsg::Attach { peer, app, role: "wayland", caps }` accompanied by one `SCM_RIGHTS`
//! `server_cap_fd`. Whenever a client connects via `drv_policy::cap::connect_cap`, `niri` accepts
//! the connected stream via `drv_policy::cap::accept_cap` and inserts it directly into Smithay's
//! `DisplayHandle` tagged with the unforgeable VM identity (`vm_id`, `app`, `globals`,
//! `disposable`) — with zero filesystem sockets and zero `SO_PEERCRED` lookups.
//!
//! `--drv2-admin-sock` (`DRV2_NIRI_ADMIN_SOCK`) remains available as an optional flag for headless
//! test harnesses (`--headless`, `list_windows`, `screenshot`).

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::{env, fs};

use calloop::generic::Generic;
use calloop::{Interest, LoopHandle, Mode, PostAction, RegistrationToken};
use drv_policy::cap::{self, ControlMsg, SockKind};
use drv_policy::{AppPolicy, Global as PolicyGlobal};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketType,
};
use serde::{Deserialize, Serialize};

use crate::gpu::protocol::{GpuTelemetry, OutputRef, VelloTelemetry};
use crate::niri::{OutputCoreTelemetry, State};

/// Environment variable naming `niri`'s `SOCK_SEQPACKET` control FD from Ring 0 `drv`.
pub const ENV_CTL_FD: &str = "DRV_CTL_FD";

/// Environment variable naming `niri`'s capability FD for launcher `spawn` requests.
pub const ENV_CAP_LAUNCHER_FD: &str = "DRV_CAP_LAUNCHER_FD";

/// Environment variable naming `niri`'s optional `drv 2.0` admin Unix socket path (headless tests).
pub const ENV_ADMIN_SOCK: &str = "DRV2_NIRI_ADMIN_SOCK";

/// Environment variable naming `drv-vmd`'s Unix socket path for `spawn "<app>"` fallback requests.
pub const ENV_VMD_SOCK: &str = "DRV2_VMD_SOCK";

/// Set `O_NONBLOCK` on a file descriptor for non-blocking Calloop polling.
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Register Ring 0 `drv`'s `DRV_CTL_FD` (`SOCK_SEQPACKET`) on `niri`'s Calloop event loop.
///
/// Receives `ControlMsg::Attach` (with 1 `SCM_RIGHTS` `server_cap_fd` when `role == "wayland"`)
/// and `ControlMsg::ReloadConfig` (reloading the active config file without dropping clients).
/// Peers detach automatically on kernel FD EOF (`POLLHUP` / `recv == 0`).
pub fn serve_drv_ctl(
    event_loop: &LoopHandle<'static, State>,
    ctl_fd: OwnedFd,
) -> anyhow::Result<RegistrationToken> {
    set_nonblocking(ctl_fd.as_raw_fd())?;
    let source = Generic::new(ctl_fd, Interest::READ, Mode::Level);
    let token = event_loop.insert_source(source, |_, ctl_fd, state| {
        loop {
            match cap::recv_control(ctl_fd.as_raw_fd()) {
                Ok(Some((ControlMsg::ReloadConfig, _fds))) => {
                    if let Some(watcher) = &state.niri.config_file_watcher {
                        info!("drv2 ctl: reloading config");
                        watcher.load_config(None);
                    } else {
                        warn!(
                            "drv2 ctl: reload_config requested but config watcher is not running"
                        );
                    }
                }
                Ok(Some((ControlMsg::DiagMetrics, mut fds))) => {
                    if fds.len() != 1 {
                        warn!(
                            "drv2 ctl: diag_metrics expected 1 SCM_RIGHTS stream fd, got {}",
                            fds.len()
                        );
                        continue;
                    }
                    let stream_fd = fds.remove(0);
                    handle_diag_metrics(state, stream_fd);
                }
                Ok(Some((
                    ControlMsg::Attach {
                        peer,
                        app,
                        role,
                        caps,
                    },
                    mut fds,
                ))) => {
                    if role != "wayland" {
                        debug!(
                            "drv2 ctl: ignoring attach for peer={peer:?} app={app:?} role={role:?}"
                        );
                        continue;
                    }
                    if peer.is_empty() || app.is_empty() {
                        warn!("drv2 ctl: ignoring attach with empty peer or app");
                        continue;
                    }
                    if fds.len() != 1 {
                        warn!(
                            "drv2 ctl: attach for peer={peer:?} expected 1 SCM_RIGHTS fd, got {}",
                            fds.len()
                        );
                        continue;
                    }
                    let server_cap_fd = fds.remove(0);
                    let identity = VmIdentity {
                        vm_id: peer,
                        app,
                        globals: caps.globals,
                        disposable: caps.disposable,
                    };
                    if let Err(err) = state.niri.register_vm_cap(identity, server_cap_fd) {
                        warn!("drv2 ctl: failed to register capability peer: {err}");
                    }
                }
                Ok(None) => {
                    info!("drv2 ctl: DRV_CTL_FD closed (EOF)");
                    state.niri.drv_ctl_token = None;
                    state.niri.drv_ctl_tx = None;
                    return Ok(PostAction::Remove);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    warn!("drv2 ctl: ignoring unrecognized control message: {err}");
                    continue;
                }
                Err(err) => {
                    warn!("drv2 ctl: recv_control error: {err}");
                    state.niri.drv_ctl_token = None;
                    state.niri.drv_ctl_tx = None;
                    return Ok(PostAction::Remove);
                }
            }
        }
        Ok(PostAction::Continue)
    })?;
    Ok(token)
}

/// Strictly numeric live frame-timing & GPU telemetry snapshot returned for
/// `ControlMsg::DiagMetrics` (`drv-diag compositor`). Contains zero window titles,
/// app IDs, VM names, screenshots, or input data.
pub const DIAG_METRICS_SCHEMA_VERSION: u32 = 1;

const DIAG_GPU_TIMEOUT: Duration = Duration::from_millis(250);
const DIAG_WRITE_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagMetricsSnapshot {
    pub schema_version: u32,
    pub backend: String,
    pub uptime_ms: u64,
    pub monitors_active: bool,
    pub explicit_sync_enabled: bool,
    pub gpu_telemetry_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_telemetry_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vello: Option<VelloTelemetry>,
    pub outputs: Vec<DiagOutputMetrics>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagOutputMetrics {
    #[serde(flatten)]
    pub core: OutputCoreTelemetry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<DiagOutputGpuMetrics>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagOutputGpuMetrics {
    pub direct_scanout_frames: u64,
    pub composited_frames: u64,
    pub empty_frames: u64,
    pub cpu_sync_waits: u64,
    pub cpu_sync_wait_ns: u64,
    pub queue_busy_errors: u64,
    pub queue_other_errors: u64,
}

fn build_diag_metrics(
    backend: &str,
    uptime_ms: u64,
    monitors_active: bool,
    explicit_sync_enabled: bool,
    core_outputs: Vec<OutputCoreTelemetry>,
    gpu_result: Option<Result<GpuTelemetry, String>>,
) -> DiagMetricsSnapshot {
    let (gpu_telemetry_ok, gpu_telemetry_error, vello, gpu_by_output) = match gpu_result {
        Some(Ok(gpu)) => {
            let map: HashMap<OutputRef, DiagOutputGpuMetrics> = gpu
                .outputs
                .into_iter()
                .map(|o| {
                    (
                        o.output,
                        DiagOutputGpuMetrics {
                            direct_scanout_frames: o.direct_scanout_frames,
                            composited_frames: o.composited_frames,
                            empty_frames: o.empty_frames,
                            cpu_sync_waits: o.cpu_sync_waits,
                            cpu_sync_wait_ns: o.cpu_sync_wait_ns,
                            queue_busy_errors: o.queue_busy_errors,
                            queue_other_errors: o.queue_other_errors,
                        },
                    )
                })
                .collect();
            (true, None, gpu.vello, map)
        }
        Some(Err(err)) => (false, Some(err), None, HashMap::new()),
        None => (false, None, None, HashMap::new()),
    };

    let outputs = core_outputs
        .into_iter()
        .map(|core| {
            let gpu = core
                .output_ref
                .and_then(|oref| gpu_by_output.get(&oref).copied());
            DiagOutputMetrics { core, gpu }
        })
        .collect();

    DiagMetricsSnapshot {
        schema_version: DIAG_METRICS_SCHEMA_VERSION,
        backend: backend.to_owned(),
        uptime_ms,
        monitors_active,
        explicit_sync_enabled,
        gpu_telemetry_ok,
        gpu_telemetry_error,
        vello,
        outputs,
    }
}

fn handle_diag_metrics(state: &State, stream_fd: OwnedFd) {
    let core_outputs = state.backend.core_telemetry(&state.niri);
    let gpu_result = state.backend.gpu_telemetry(DIAG_GPU_TIMEOUT);
    let snapshot = build_diag_metrics(
        state.backend.backend_name(),
        state.niri.start_time.elapsed().as_millis() as u64,
        state.niri.monitors_active,
        state.niri.drm_syncobj_state.is_some(),
        core_outputs,
        gpu_result,
    );

    let mut payload = match serde_json::to_vec(&snapshot) {
        Ok(bytes) => bytes,
        Err(err) => {
            warn!("drv2 ctl: failed to serialize diag_metrics snapshot: {err}");
            return;
        }
    };
    payload.push(b'\n');

    let mut stream = UnixStream::from(stream_fd);
    let _ = stream.set_write_timeout(Some(DIAG_WRITE_TIMEOUT));
    if let Err(err) = stream.write_all(&payload) {
        warn!("drv2 ctl: failed to write diag_metrics snapshot: {err}");
    }
    let _ = stream.flush();
}

/// Maximum length of a single newline-terminated admin request line.
const MAX_ADMIN_LINE_BYTES: usize = 64 * 1024;

/// Maximum number of `SCM_RIGHTS` FDs read in a single `recvmsg` call on the admin socket.
const MAX_ADMIN_FDS: usize = 8;

/// Resolve the `drv 2.0` admin socket path from CLI flag (takes precedence) or
/// `DRV2_NIRI_ADMIN_SOCK`.
pub fn admin_sock_path(cli_path: Option<PathBuf>) -> Option<PathBuf> {
    cli_path.or_else(|| {
        env::var_os(ENV_ADMIN_SOCK)
            .filter(|x| !x.is_empty())
            .map(PathBuf::from)
    })
}

/// Resolve `drv-vmd`'s socket path from `DRV2_VMD_SOCK`.
pub fn vmd_sock_path() -> Option<PathBuf> {
    env::var_os(ENV_VMD_SOCK)
        .filter(|x| !x.is_empty())
        .map(PathBuf::from)
}

/// Unforgeable VM identity attached to every Wayland client accepted from a VM's listener FD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmIdentity {
    pub vm_id: String,
    pub app: String,
    pub globals: Vec<String>,
    pub disposable: bool,
}

impl VmIdentity {
    /// Convert the VM's declared global allowlist into an [`AppPolicy`] enforced by niri's
    /// Wayland global filters and window rules.
    ///
    /// Unknown or non-optional global names fail closed (grant no additional optional globals).
    pub fn to_app_policy(&self) -> AppPolicy {
        let mut parsed = Vec::new();
        for name in &self.globals {
            match parse_policy_global(name) {
                Some(global) => {
                    if !parsed.contains(&global) {
                        parsed.push(global);
                    }
                }
                None => {
                    debug!(
                        "drv2 vm_id={:?}: ignoring unknown or baseline global {:?}",
                        self.vm_id, name
                    );
                }
            }
        }
        let gpu = parsed.contains(&PolicyGlobal::Dmabuf);
        AppPolicy {
            name: self.app.clone(),
            gpu,
            globals: parsed,
            icon: None,
            agent: false,
            fido: Vec::new(),
        }
    }
}

/// Map a `drv 2.0` global name (either `drv-policy` kebab-case/snake_case or Wayland protocol
/// interface name) to its [`PolicyGlobal`].
pub fn parse_policy_global(name: &str) -> Option<PolicyGlobal> {
    match name {
        "dmabuf" | "zwp_linux_dmabuf_v1" => Some(PolicyGlobal::Dmabuf),
        "layer-shell" | "layer_shell" | "zwlr_layer_shell_v1" => Some(PolicyGlobal::LayerShell),
        "session-lock" | "session_lock" | "ext_session_lock_manager_v1" => {
            Some(PolicyGlobal::SessionLock)
        }
        "data-control"
        | "data_control"
        | "zwlr_data_control_manager_v1"
        | "ext_data_control_manager_v1" => Some(PolicyGlobal::DataControl),
        "foreign-toplevel" | "foreign_toplevel" | "ext_foreign_toplevel_list_v1" => {
            Some(PolicyGlobal::ForeignToplevel)
        }
        "workspaces" | "ext_workspace_manager_v1" => Some(PolicyGlobal::Workspaces),
        "output-management"
        | "output_management"
        | "zwlr_output_manager_v1"
        | "zwlr_output_power_manager_v1" => Some(PolicyGlobal::OutputManagement),
        "gamma-control" | "gamma_control" | "zwlr_gamma_control_manager_v1" => {
            Some(PolicyGlobal::GammaControl)
        }
        "screencopy" | "zwlr_screencopy_manager_v1" => Some(PolicyGlobal::Screencopy),
        "image-copy-capture"
        | "image_copy_capture"
        | "ext_image_copy_capture_manager_v1"
        | "ext_output_image_capture_source_manager_v1" => Some(PolicyGlobal::ImageCopyCapture),
        "virtual-keyboard" | "virtual_keyboard" | "zwp_virtual_keyboard_manager_v1" => {
            Some(PolicyGlobal::VirtualKeyboard)
        }
        "virtual-pointer" | "virtual_pointer" | "zwlr_virtual_pointer_manager_v1" => {
            Some(PolicyGlobal::VirtualPointer)
        }
        "input-method" | "input_method" | "zwp_input_method_manager_v2" => {
            Some(PolicyGlobal::InputMethod)
        }
        "security-context" | "security_context" | "wp_security_context_manager_v1" => {
            Some(PolicyGlobal::SecurityContext)
        }
        _ => None,
    }
}

/// Requests accepted on `niri`'s `drv 2.0` admin socket (newline-terminated JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminRequest {
    RegisterVm {
        vm_id: String,
        app: String,
        #[serde(default)]
        globals: Vec<String>,
        #[serde(default)]
        disposable: bool,
    },
    UnregisterVm {
        vm_id: String,
    },
    /// List mapped windows together with their unforgeable `VmIdentity` (admin/verification).
    ListWindows,
    /// Render the active output to a PNG at `path` (admin/headless verification).
    Screenshot {
        path: String,
    },
}

/// Window summary returned by `AdminRequest::ListWindows`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminWindowInfo {
    pub app: Option<String>,
    pub vm_id: Option<String>,
    pub app_id: Option<String>,
    pub title: Option<String>,
}

/// Reply sent for each admin request (newline-terminated JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<Vec<AdminWindowInfo>>,
}

impl AdminResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            windows: None,
        }
    }

    pub fn ok_windows(windows: Vec<AdminWindowInfo>) -> Self {
        Self {
            ok: true,
            error: None,
            windows: Some(windows),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            windows: None,
        }
    }
}

/// Request sent by `niri` to `drv-vmd` over `DRV2_VMD_SOCK`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VmdRequest {
    Spawn { app: String },
}

/// Unlinks the admin socket path when dropped.
pub struct AdminSocketGuard {
    path: PathBuf,
}

impl AdminSocketGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AdminSocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Bind `niri`'s `drv 2.0` admin `AF_UNIX` `SOCK_STREAM` socket (unlinking any stale socket,
/// setting mode `0600` and non-blocking).
pub fn bind_admin_socket(path: &Path) -> io::Result<(UnixListener, AdminSocketGuard)> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    Ok((
        listener,
        AdminSocketGuard {
            path: path.to_path_buf(),
        },
    ))
}

/// Register the `drv 2.0` admin socket listener on `niri`'s Calloop event loop.
pub fn serve_admin_listener(
    event_loop: &LoopHandle<'static, State>,
    listener: UnixListener,
) -> anyhow::Result<RegistrationToken> {
    listener.set_nonblocking(true)?;
    let source = Generic::new(listener, Interest::READ, Mode::Level);
    let token = event_loop.insert_source(source, |_, listener, state| {
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Err(err) = attach_admin_client(&state.niri.event_loop, stream) {
                        warn!("drv2 admin: failed to attach client connection: {err}");
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    warn!("drv2 admin: accept error: {err}");
                    break;
                }
            }
        }
        Ok(PostAction::Continue)
    })?;
    Ok(token)
}

fn attach_admin_client(
    event_loop: &LoopHandle<'static, State>,
    stream: UnixStream,
) -> anyhow::Result<()> {
    stream.set_nonblocking(true)?;
    let source = Generic::new(stream, Interest::READ, Mode::Level);

    let mut buf: Vec<u8> = Vec::new();
    let mut fds: VecDeque<OwnedFd> = VecDeque::new();

    event_loop.insert_source(source, move |_, stream, state| {
        let mut tmp = [0u8; 4096];
        loop {
            let mut cmsg_space =
                [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_ADMIN_FDS))];
            let mut control = RecvAncillaryBuffer::new(&mut cmsg_space);

            match rustix::net::recvmsg(
                &**stream,
                &mut [IoSliceMut::new(&mut tmp)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(msg) => {
                    for cmsg in control.drain() {
                        if let RecvAncillaryMessage::ScmRights(received) = cmsg {
                            fds.extend(received);
                        }
                    }

                    if msg.bytes == 0 {
                        if !buf.is_empty() {
                            debug!("drv2 admin: peer closed with trailing unterminated data");
                        }
                        return Ok(PostAction::Remove);
                    }

                    buf.extend_from_slice(&tmp[..msg.bytes]);

                    while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                        let mut line: Vec<u8> = buf.drain(..=nl).collect();
                        while matches!(line.last(), Some(b'\n' | b'\r')) {
                            line.pop();
                        }

                        let response = handle_admin_line(&line, &mut fds, state);
                        if let Err(err) = write_admin_response(&**stream, &response) {
                            warn!("drv2 admin: failed to write response: {err}");
                            return Ok(PostAction::Remove);
                        }
                    }

                    if buf.len() > MAX_ADMIN_LINE_BYTES {
                        let _ = write_admin_response(
                            &**stream,
                            &AdminResponse::err("request line exceeds maximum length"),
                        );
                        return Ok(PostAction::Remove);
                    }
                }
                Err(rustix::io::Errno::AGAIN) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => {
                    warn!("drv2 admin: recvmsg error: {err}");
                    return Ok(PostAction::Remove);
                }
            }
        }
        Ok(PostAction::Continue)
    })?;

    Ok(())
}

fn handle_admin_line(line: &[u8], fds: &mut VecDeque<OwnedFd>, state: &mut State) -> AdminResponse {
    let req: AdminRequest = match serde_json::from_slice(line) {
        Ok(req) => req,
        Err(err) => {
            fds.clear();
            return AdminResponse::err(format!("invalid request: {err}"));
        }
    };

    match req {
        AdminRequest::RegisterVm {
            vm_id,
            app,
            globals,
            disposable,
        } => {
            if vm_id.is_empty() {
                fds.clear();
                return AdminResponse::err("vm_id must not be empty");
            }
            if app.is_empty() {
                fds.clear();
                return AdminResponse::err("app must not be empty");
            }
            if fds.len() != 1 {
                let got = fds.len();
                fds.clear();
                return AdminResponse::err(format!(
                    "register_vm requires exactly 1 SCM_RIGHTS fd, got {got}"
                ));
            }
            let fd = fds.pop_front().unwrap();
            let listener = match validate_listener_fd(fd) {
                Ok(listener) => listener,
                Err(err) => return AdminResponse::err(err),
            };

            let identity = VmIdentity {
                vm_id,
                app,
                globals,
                disposable,
            };
            match state.niri.register_vm(identity, listener) {
                Ok(()) => AdminResponse::ok(),
                Err(err) => AdminResponse::err(err),
            }
        }
        AdminRequest::UnregisterVm { vm_id } => {
            if !fds.is_empty() {
                let got = fds.len();
                fds.clear();
                return AdminResponse::err(format!("unregister_vm expects 0 fds, got {got}"));
            }
            if vm_id.is_empty() {
                return AdminResponse::err("vm_id must not be empty");
            }
            state.niri.unregister_vm(&vm_id);
            AdminResponse::ok()
        }
        AdminRequest::ListWindows => {
            use smithay::reexports::wayland_server::Resource as _;
            use smithay::wayland::compositor::with_states;
            use smithay::wayland::shell::xdg::XdgToplevelSurfaceData;

            fds.clear();
            let mut windows = Vec::new();
            for (_monitor, mapped) in state.niri.layout.windows() {
                let Some(toplevel) = mapped.window.toplevel() else {
                    continue;
                };
                let surface = toplevel.wl_surface();
                let (app, vm_id) = surface
                    .client()
                    .and_then(|c| {
                        c.get_data::<crate::niri::ClientState>().map(|d| {
                            (
                                Some(d.policy.name.clone()),
                                d.vm.as_ref().map(|v| v.vm_id.clone()),
                            )
                        })
                    })
                    .unwrap_or((None, None));
                let (app_id, title) = with_states(surface, |states| {
                    let role = states
                        .data_map
                        .get::<XdgToplevelSurfaceData>()
                        .map(|d| d.lock().unwrap());
                    match role {
                        Some(r) => (r.app_id.clone(), r.title.clone()),
                        None => (None, None),
                    }
                });
                windows.push(AdminWindowInfo {
                    app,
                    vm_id,
                    app_id,
                    title,
                });
            }
            AdminResponse::ok_windows(windows)
        }
        AdminRequest::Screenshot { path } => {
            fds.clear();
            if path.is_empty() {
                return AdminResponse::err("screenshot path must not be empty");
            }
            let Some(output) = state.niri.layout.active_output().cloned() else {
                return AdminResponse::err("no active output");
            };
            let res = state
                .backend
                .with_primary_renderer(|renderer| {
                    state
                        .niri
                        .screenshot(renderer, &output, true, false, Some(path))
                });
            match res {
                Some(Ok(())) => AdminResponse::ok(),
                Some(Err(err)) => AdminResponse::err(format!("screenshot failed: {err:#}")),
                None => AdminResponse::err("no primary renderer available"),
            }
        }
    }
}

fn validate_listener_fd(fd: OwnedFd) -> Result<UnixListener, String> {
    let sock_type = rustix::net::sockopt::socket_type(&fd)
        .map_err(|err| format!("received fd is not a socket: {err}"))?;
    if sock_type != SocketType::STREAM {
        return Err(format!(
            "received fd must be SOCK_STREAM, got {sock_type:?}"
        ));
    }
    let listening = rustix::net::sockopt::socket_acceptconn(&fd)
        .map_err(|err| format!("failed to query SO_ACCEPTCONN on received fd: {err}"))?;
    if !listening {
        return Err("received fd is not a listening socket".to_owned());
    }
    let listener = UnixListener::from(fd);
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("failed to set listener nonblocking: {err}"))?;
    Ok(listener)
}

fn write_admin_response(mut stream: &UnixStream, response: &AdminResponse) -> io::Result<()> {
    let mut bytes =
        serde_json::to_vec(response).map_err(|err| io::Error::other(err.to_string()))?;
    bytes.push(b'\n');
    stream.write_all(&bytes)
}

/// Send one newline-terminated JSON admin request (with optional `SCM_RIGHTS` FD) and read one
/// newline-terminated JSON [`AdminResponse`] back.
pub fn send_admin_request(
    stream: &UnixStream,
    req: &AdminRequest,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<AdminResponse> {
    let mut payload = serde_json::to_vec(req).map_err(|err| io::Error::other(err.to_string()))?;
    payload.push(b'\n');

    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds_slice = fd.as_slice();
    if !fds_slice.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds_slice)) {
        return Err(io::Error::other(
            "failed to encode SCM_RIGHTS control message",
        ));
    }

    let sent = rustix::net::sendmsg(
        stream.as_fd(),
        &[IoSlice::new(&payload)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent != payload.len() {
        return Err(io::Error::other(format!(
            "short sendmsg on drv2 admin socket: sent {sent} of {} bytes",
            payload.len()
        )));
    }

    let mut reader = BufReader::new(stream);
    let mut reply_line = String::new();
    let n = reader.read_line(&mut reply_line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "drv2 admin socket closed before reply",
        ));
    }
    serde_json::from_str(&reply_line)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

fn send_spawn_request_stream(mut stream: UnixStream, app: &str) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(5));
    let _ = stream.set_write_timeout(timeout);
    let _ = stream.set_read_timeout(timeout);

    let req = VmdRequest::Spawn {
        app: app.to_owned(),
    };
    let mut payload = serde_json::to_vec(&req).map_err(|err| io::Error::other(err.to_string()))?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    // Read optional reply line from the launcher so errors are surfaced cleanly in logs.
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    match reader.read_line(&mut reply) {
        Ok(0) => Ok(()),
        Ok(_) => {
            if let Ok(resp) = serde_json::from_str::<AdminResponse>(&reply) {
                if !resp.ok {
                    return Err(io::Error::other(
                        resp.error
                            .unwrap_or_else(|| "drv launcher spawn failed".to_owned()),
                    ));
                }
            }
            Ok(())
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Synchronously send `{"op":"spawn","app":"<app>"}\n` over `DRV_CAP_LAUNCHER_FD` via 0-RTT
/// `connect_cap`.
pub fn send_spawn_request_cap(cap_fd: RawFd, app: &str) -> io::Result<()> {
    let fd = cap::connect_cap(cap_fd, SockKind::Stream)?;
    send_spawn_request_stream(UnixStream::from(fd), app)
}

/// Synchronously send `{"op":"spawn","app":"<app>"}\n` over `AF_UNIX` to `DRV2_VMD_SOCK`.
pub fn send_spawn_request(sock_path: &Path, app: &str) -> io::Result<()> {
    let stream = UnixStream::connect(sock_path)?;
    send_spawn_request_stream(stream, app)
}

/// Dispatch `spawn "<app>"` over `DRV_CAP_LAUNCHER_FD` on a background thread.
pub fn spawn_app_cap(cap_fd: Arc<OwnedFd>, app: String) {
    let builder = std::thread::Builder::new().name("drv2-cap-spawn".to_owned());
    let spawn_res = builder.spawn(move || match send_spawn_request_cap(cap_fd.as_raw_fd(), &app) {
        Ok(()) => info!("drv2: requested spawn of {app:?} via DRV_CAP_LAUNCHER_FD"),
        Err(err) => warn!("drv2: error spawning {app:?} via DRV_CAP_LAUNCHER_FD: {err}"),
    });
    if let Err(err) = spawn_res {
        warn!("drv2: failed to spawn worker thread for capability spawn request: {err}");
    }
}

/// Dispatch `spawn "<app>"` to `drv-vmd` on a background thread so a slow VM launch never stalls
/// the compositor event loop.
pub fn spawn_app(sock_path: PathBuf, app: String) {
    let builder = std::thread::Builder::new().name("drv2-vmd-spawn".to_owned());
    let spawn_res = builder.spawn(move || match send_spawn_request(&sock_path, &app) {
        Ok(()) => info!(
            "drv2: requested spawn of {app:?} via {}",
            sock_path.display()
        ),
        Err(err) => warn!(
            "drv2: error spawning {app:?} via {}: {err}",
            sock_path.display()
        ),
    });
    if let Err(err) = spawn_res {
        warn!("drv2: failed to spawn worker thread for drv-vmd spawn request: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kebab_snake_and_wayland_global_names() {
        assert_eq!(parse_policy_global("dmabuf"), Some(PolicyGlobal::Dmabuf));
        assert_eq!(
            parse_policy_global("zwp_linux_dmabuf_v1"),
            Some(PolicyGlobal::Dmabuf)
        );
        assert_eq!(
            parse_policy_global("layer-shell"),
            Some(PolicyGlobal::LayerShell)
        );
        assert_eq!(
            parse_policy_global("layer_shell"),
            Some(PolicyGlobal::LayerShell)
        );
        assert_eq!(
            parse_policy_global("zwlr_layer_shell_v1"),
            Some(PolicyGlobal::LayerShell)
        );
        assert_eq!(
            parse_policy_global("zwlr_screencopy_manager_v1"),
            Some(PolicyGlobal::Screencopy)
        );
        assert_eq!(
            parse_policy_global("ext_data_control_manager_v1"),
            Some(PolicyGlobal::DataControl)
        );
        assert_eq!(parse_policy_global("wl_compositor"), None);
        assert_eq!(parse_policy_global("nonexistent_global"), None);
    }

    #[test]
    fn vm_identity_to_app_policy_fails_closed_for_unknown_globals() {
        let vm = VmIdentity {
            vm_id: "browser-1".to_owned(),
            app: "browser".to_owned(),
            globals: vec![
                "zwp_linux_dmabuf_v1".to_owned(),
                "dmabuf".to_owned(),
                "wl_compositor".to_owned(),
                "totally_unknown".to_owned(),
            ],
            disposable: false,
        };
        let policy = vm.to_app_policy();
        assert_eq!(policy.name, "browser");
        assert!(policy.gpu);
        assert!(policy.allows(PolicyGlobal::Dmabuf));
        assert!(!policy.allows(PolicyGlobal::LayerShell));
        assert!(!policy.allows(PolicyGlobal::Screencopy));
        assert!(!policy.allows(PolicyGlobal::DataControl));
        assert_eq!(policy.globals, vec![PolicyGlobal::Dmabuf]);
    }

    #[test]
    fn admin_request_wire_format_roundtrip() {
        let raw = r#"{"op":"register_vm","vm_id":"browser","app":"browser","globals":["dmabuf"],"disposable":false}"#;
        let parsed: AdminRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(
            parsed,
            AdminRequest::RegisterVm {
                vm_id: "browser".to_owned(),
                app: "browser".to_owned(),
                globals: vec!["dmabuf".to_owned()],
                disposable: false,
            }
        );

        let raw_unreg = r#"{"op":"unregister_vm","vm_id":"browser"}"#;
        let parsed_unreg: AdminRequest = serde_json::from_str(raw_unreg).unwrap();
        assert_eq!(
            parsed_unreg,
            AdminRequest::UnregisterVm {
                vm_id: "browser".to_owned(),
            }
        );

        assert_eq!(
            serde_json::to_string(&AdminResponse::ok()).unwrap(),
            r#"{"ok":true}"#
        );
        assert_eq!(
            serde_json::to_string(&AdminResponse::err("boom")).unwrap(),
            r#"{"ok":false,"error":"boom"}"#
        );
    }

    #[test]
    fn send_spawn_request_sends_exact_vmd_wire_json() {
        let dir = std::env::temp_dir().join(format!(
            "niri-drv2-vmd-test-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("vmd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream.write_all(b"{\"ok\":true}\n").unwrap();
            line
        });

        send_spawn_request(&sock_path, "browser").unwrap();
        let received = server.join().unwrap();
        assert_eq!(received, "{\"op\":\"spawn\",\"app\":\"browser\"}\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_spawn_request_propagates_vmd_error() {
        let dir = std::env::temp_dir().join(format!(
            "niri-drv2-vmd-err-test-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("vmd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream
                .write_all(b"{\"ok\":false,\"error\":\"unknown app\"}\n")
                .unwrap();
        });

        let err = send_spawn_request(&sock_path, "nope").unwrap_err();
        assert!(err.to_string().contains("unknown app"));
        server.join().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diag_metrics_merges_core_and_gpu_and_omits_output_ref() {
        use crate::gpu::protocol::OutputGpuTelemetry;
        use crate::niri::PresentToVblankStats;

        let oref = OutputRef {
            dev: 57856,
            crtc: 31,
        };
        let core = vec![OutputCoreTelemetry {
            output_ref: Some(oref),
            name: "eDP-1".into(),
            width: 2560,
            height: 1600,
            refresh_mhz: 60_000,
            scale: 2.0,
            vrr_enabled: false,
            vrr_supported: true,
            blend: "display_p3".into(),
            frames_submitted: 100,
            frames_skipped: 3,
            vblanks_total: 100,
            vblanks_throttled: 1,
            estimated_vblanks: 3,
            missed_vblanks: 0,
            max_vblank_overshoot_us: 350,
            drm_seq_gaps: 0,
            present_to_vblank_us: PresentToVblankStats {
                avg: 4100,
                p95: 5900,
                max: 7200,
            },
        }];
        let gpu = GpuTelemetry {
            vello: Some(VelloTelemetry {
                submissions_total: 100,
                ext_sem_fd_enabled: true,
                rasterizers: 4,
                ..Default::default()
            }),
            outputs: vec![OutputGpuTelemetry {
                output: oref,
                direct_scanout_frames: 20,
                composited_frames: 80,
                empty_frames: 3,
                cpu_sync_waits: 0,
                cpu_sync_wait_ns: 0,
                queue_busy_errors: 0,
                queue_other_errors: 0,
            }],
        };

        let snap = build_diag_metrics("tty", 5000, true, true, core, Some(Ok(gpu)));
        let json = serde_json::to_string(&snap).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(val["schema_version"], 1);
        assert_eq!(val["backend"], "tty");
        assert_eq!(val["explicit_sync_enabled"], true);
        assert_eq!(val["gpu_telemetry_ok"], true);
        assert!(val.get("gpu_telemetry_error").is_none());
        assert_eq!(val["vello"]["ext_sem_fd_enabled"], true);
        assert_eq!(val["outputs"][0]["name"], "eDP-1");
        assert!(val["outputs"][0].get("output_ref").is_none());
        assert_eq!(val["outputs"][0]["gpu"]["direct_scanout_frames"], 20);
        assert_eq!(val["outputs"][0]["gpu"]["composited_frames"], 80);
        assert_eq!(val["outputs"][0]["present_to_vblank_us"]["p95"], 5900);

        // Fallback path when GPU telemetry times out/errors must still emit core outputs.
        let fallback = build_diag_metrics(
            "tty",
            5000,
            true,
            false,
            snap.outputs.into_iter().map(|o| o.core).collect(),
            Some(Err("timeout".into())),
        );
        assert!(!fallback.gpu_telemetry_ok);
        assert_eq!(fallback.gpu_telemetry_error.as_deref(), Some("timeout"));
        assert!(fallback.vello.is_none());
        assert_eq!(fallback.outputs.len(), 1);
        assert!(fallback.outputs[0].gpu.is_none());
    }
}
