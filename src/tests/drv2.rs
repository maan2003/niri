//! End-to-end tests for `drv 2.0`: per-VM Wayland listener FDs passed via `SCM_RIGHTS` over the
//! admin socket, unforgeable VM identity & global filtering without `drv-appd`, clean
//! unregistration, and `spawn "<app>"` routing to `DRV2_VMD_SOCK`.

use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;
use std::{fs, thread};

use niri_config::Config;

use super::fixture::Fixture;
use crate::drv2::{send_admin_request, AdminRequest, AdminResponse};
use crate::niri::ClientState;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "niri-drv2-test-{tag}-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Verify that the listening socket at `path` has been closed (new connections are refused).
/// Retries briefly to tolerate sibling tests in the same process that may transiently hold
/// inherited FDs across `fork()` before `exec()`.
fn assert_listener_closed(path: &std::path::Path) {
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    loop {
        if UnixStream::connect(path).is_err() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "listener at {} remained open after unregister_vm",
            path.display()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Drive `fixture` while a background thread sends one admin request and awaits the reply.
fn admin_rpc(
    fixture: &mut Fixture,
    admin_path: PathBuf,
    req: AdminRequest,
    listener: Option<UnixListener>,
) -> AdminResponse {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let stream = UnixStream::connect(&admin_path).unwrap();
        let resp = send_admin_request(&stream, &req, listener.as_ref().map(|l| l.as_fd())).unwrap();
        tx.send(resp).unwrap();
    });

    loop {
        fixture.dispatch();
        if let Ok(resp) = rx.try_recv() {
            handle.join().unwrap();
            return resp;
        }
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn register_and_unregister_vm_listener_tags_clients_without_appd() {
    let tmp = TempDir::new("register");
    let admin_sock = tmp.path.join("niri-admin.sock");

    // Pre-create a stale file at the admin socket path to verify stale unlinking.
    fs::write(&admin_sock, b"stale").unwrap();

    // Pure drv 2.0 mode: NO drv-appd PolicyClient at all!
    let mut f = Fixture::without_policy(Config::default());
    f.niri().start_drv2_admin(admin_sock.clone()).unwrap();

    // Admin socket must have mode 0600.
    let mode = fs::metadata(&admin_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Create two per-VM Wayland listeners.
    let untrusted_sock = tmp.path.join("vm-browser.sock");
    let untrusted_listener = UnixListener::bind(&untrusted_sock).unwrap();

    let shell_sock = tmp.path.join("vm-shell.sock");
    let shell_listener = UnixListener::bind(&shell_sock).unwrap();

    // Register untrusted VM (no optional globals).
    let resp = admin_rpc(
        &mut f,
        admin_sock.clone(),
        AdminRequest::RegisterVm {
            vm_id: "browser-1".to_owned(),
            app: "browser".to_owned(),
            globals: vec![],
            disposable: false,
        },
        Some(untrusted_listener),
    );
    assert_eq!(resp, AdminResponse::ok());

    // Register shell VM with layer-shell only, disposable = true.
    let resp = admin_rpc(
        &mut f,
        admin_sock.clone(),
        AdminRequest::RegisterVm {
            vm_id: "shell-disp".to_owned(),
            app: "shell".to_owned(),
            globals: vec!["layer-shell".to_owned()],
            disposable: true,
        },
        Some(shell_listener),
    );
    assert_eq!(resp, AdminResponse::ok());
    assert_eq!(f.niri().drv2_vm_listeners.len(), 2);

    // Connect Wayland client to the untrusted VM listener.
    let browser_stream = UnixStream::connect(&untrusted_sock).unwrap();
    let browser_id = f.attach_client_stream(browser_stream);
    let browser_globals: Vec<String> = f
        .client(browser_id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect();
    assert!(browser_globals.iter().any(|g| g == "wl_compositor"));
    assert!(browser_globals.iter().any(|g| g == "xdg_wm_base"));
    assert!(browser_globals.iter().any(|g| g == "wl_shm"));
    assert!(!browser_globals.iter().any(|g| g == "zwlr_layer_shell_v1"));
    assert!(!browser_globals
        .iter()
        .any(|g| g == "zwlr_screencopy_manager_v1"));
    assert!(!browser_globals
        .iter()
        .any(|g| g == "zwlr_data_control_manager_v1"));

    // Connect Wayland client to the shell VM listener.
    let shell_stream = UnixStream::connect(&shell_sock).unwrap();
    let shell_id = f.attach_client_stream(shell_stream);
    let shell_globals: Vec<String> = f
        .client(shell_id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect();
    assert!(shell_globals.iter().any(|g| g == "zwlr_layer_shell_v1"));
    assert!(!shell_globals
        .iter()
        .any(|g| g == "ext_session_lock_manager_v1"));
    assert!(!shell_globals
        .iter()
        .any(|g| g == "zwlr_screencopy_manager_v1"));

    // Verify compositor-side ClientState carries the unforgeable VM identity.
    // Creating an xdg toplevel from the VM client registers its server-side WlSurface in
    // `unmapped_windows`, where we can inspect the exact `ClientState` assigned by niri.
    let window = f.client(shell_id).create_window();
    window.commit();
    f.roundtrip(shell_id);
    {
        use smithay::reexports::wayland_server::Resource as _;

        let server_surface = f
            .niri()
            .unmapped_windows
            .keys()
            .next()
            .expect("VM client window should appear in unmapped_windows");
        let client = server_surface
            .client()
            .expect("surface should have a client");
        let cs = client
            .get_data::<ClientState>()
            .expect("client should have ClientState");
        assert_eq!(cs.policy.name, "shell");
        let vm = cs.vm.as_ref().expect("VM client should have VmIdentity");
        assert_eq!(vm.vm_id, "shell-disp");
        assert_eq!(vm.app, "shell");
        assert!(vm.disposable);
        assert_eq!(vm.globals, vec!["layer-shell".to_owned()]);
    }

    // A non-VM client on the default insert_client path must fail closed with policy: None.
    let fallback_id = f.add_client();
    let fallback_globals: Vec<String> = f
        .client(fallback_id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect();
    assert!(fallback_globals.iter().any(|g| g == "wl_compositor"));
    assert!(!fallback_globals.iter().any(|g| g == "zwlr_layer_shell_v1"));

    // Unregister shell-disp VM and verify listener is removed and closed.
    let resp = admin_rpc(
        &mut f,
        admin_sock.clone(),
        AdminRequest::UnregisterVm {
            vm_id: "shell-disp".to_owned(),
        },
        None,
    );
    assert_eq!(resp, AdminResponse::ok());
    assert_eq!(f.niri().drv2_vm_listeners.len(), 1);
    assert!(!f.niri().drv2_vm_listeners.contains_key("shell-disp"));

    // Since niri dropped the only open listener FD for shell_sock, new connections must be refused.
    assert_listener_closed(&shell_sock);
}

#[test]
fn admin_protocol_rejects_invalid_fd_counts_and_non_listeners() {
    let tmp = TempDir::new("errors");
    let admin_sock = tmp.path.join("niri-admin.sock");

    let mut f = Fixture::without_policy(Config::default());
    f.niri().start_drv2_admin(admin_sock.clone()).unwrap();

    // Missing FD for register_vm -> ok: false.
    let resp = admin_rpc(
        &mut f,
        admin_sock.clone(),
        AdminRequest::RegisterVm {
            vm_id: "browser".to_owned(),
            app: "browser".to_owned(),
            globals: vec![],
            disposable: false,
        },
        None,
    );
    assert!(!resp.ok);
    assert!(resp.error.unwrap().contains("SCM_RIGHTS"));

    // Unexpected FD for unregister_vm -> ok: false.
    let dummy_sock = tmp.path.join("dummy.sock");
    let dummy_listener = UnixListener::bind(&dummy_sock).unwrap();
    let resp = admin_rpc(
        &mut f,
        admin_sock.clone(),
        AdminRequest::UnregisterVm {
            vm_id: "browser".to_owned(),
        },
        Some(dummy_listener),
    );
    assert!(!resp.ok);
    assert!(resp.error.unwrap().contains("0 fds"));

    // Non-listening socket FD for register_vm -> ok: false.
    let (s1, _s2) = UnixStream::pair().unwrap();
    let (tx, rx) = mpsc::channel();
    let admin_path = admin_sock.clone();
    let handle = thread::spawn(move || {
        let stream = UnixStream::connect(&admin_path).unwrap();
        let req = AdminRequest::RegisterVm {
            vm_id: "bad-fd".to_owned(),
            app: "browser".to_owned(),
            globals: vec![],
            disposable: false,
        };
        let resp = send_admin_request(&stream, &req, Some(s1.as_fd())).unwrap();
        tx.send(resp).unwrap();
    });
    let resp = loop {
        f.dispatch();
        if let Ok(resp) = rx.try_recv() {
            handle.join().unwrap();
            break resp;
        }
        thread::sleep(Duration::from_millis(2));
    };
    assert!(!resp.ok);
    assert!(resp.error.unwrap().contains("listening"));
    assert!(f.niri().drv2_vm_listeners.is_empty());
}

#[test]
fn spawn_routes_to_drv_vmd_when_vmd_sock_is_set() {
    let tmp = TempDir::new("spawn");
    let vmd_sock = tmp.path.join("vmd.sock");
    let listener = UnixListener::bind(&vmd_sock).unwrap();

    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        stream.write_all(b"{\"ok\":true}\n").unwrap();
        tx.send(line).unwrap();
    });

    let mut f = Fixture::without_policy(Config::default());
    f.niri().drv2_vmd_sock = Some(vmd_sock);
    f.niri().launch(vec!["browser".to_owned()]);

    let received = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    server.join().unwrap();
    assert_eq!(received, "{\"op\":\"spawn\",\"app\":\"browser\"}\n");
}

#[test]
fn persistent_admin_connection_replaces_and_unregisters_vm() {
    let tmp = TempDir::new("persistent");
    let admin_sock = tmp.path.join("niri-admin.sock");

    let mut f = Fixture::without_policy(Config::default());
    f.niri().start_drv2_admin(admin_sock.clone()).unwrap();

    let sock1 = tmp.path.join("vm-1.sock");
    let listener1 = UnixListener::bind(&sock1).unwrap();
    let sock2 = tmp.path.join("vm-2.sock");
    let listener2 = UnixListener::bind(&sock2).unwrap();

    let (tx, rx) = mpsc::channel();
    let admin_path = admin_sock.clone();
    let handle = thread::spawn(move || {
        let stream = UnixStream::connect(&admin_path).unwrap();

        let r1 = send_admin_request(
            &stream,
            &AdminRequest::RegisterVm {
                vm_id: "work".to_owned(),
                app: "editor".to_owned(),
                globals: vec![],
                disposable: false,
            },
            Some(listener1.as_fd()),
        )
        .unwrap();
        let r2 = send_admin_request(
            &stream,
            &AdminRequest::RegisterVm {
                vm_id: "work".to_owned(),
                app: "editor".to_owned(),
                globals: vec!["zwlr_layer_shell_v1".to_owned()],
                disposable: false,
            },
            Some(listener2.as_fd()),
        )
        .unwrap();
        let r3 = send_admin_request(
            &stream,
            &AdminRequest::UnregisterVm {
                vm_id: "work".to_owned(),
            },
            None,
        )
        .unwrap();

        tx.send((r1, r2, r3)).unwrap();
    });

    let (r1, r2, r3) = loop {
        f.dispatch();
        if let Ok(res) = rx.try_recv() {
            handle.join().unwrap();
            break res;
        }
        thread::sleep(Duration::from_millis(2));
    };

    assert_eq!(r1, AdminResponse::ok());
    assert_eq!(r2, AdminResponse::ok());
    assert_eq!(r3, AdminResponse::ok());
    assert!(f.niri().drv2_vm_listeners.is_empty());
    assert_listener_closed(&sock1);
    assert_listener_closed(&sock2);
}

#[test]
fn drv_ctl_attach_connect_cap_and_detach_with_zero_sockets() {
    use std::os::fd::AsRawFd as _;
    use drv_policy::cap::{self, ControlMsg, PeerCaps, SockKind};

    let (drv_ctl, niri_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    let mut f = Fixture::without_policy(Config::default());
    f.niri().start_drv_ctl(niri_ctl).unwrap();

    // Attach two capability peers: "browser-1" (no optional globals) and "shell-disp"
    // (layer-shell + disposable = true). Zero filesystem sockets anywhere!
    let (browser_srv_cap, browser_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::Attach {
            peer: "browser-1".to_owned(),
            app: "browser".to_owned(),
            role: "wayland".to_owned(),
            caps: PeerCaps::default(),
        },
        &[browser_srv_cap.as_raw_fd()],
    )
    .unwrap();
    drop(browser_srv_cap);

    let (shell_srv_cap, shell_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::Attach {
            peer: "shell-disp".to_owned(),
            app: "shell".to_owned(),
            role: "wayland".to_owned(),
            caps: PeerCaps {
                globals: vec!["layer-shell".to_owned()],
                disposable: true,
                ..Default::default()
            },
        },
        &[shell_srv_cap.as_raw_fd()],
    )
    .unwrap();
    drop(shell_srv_cap);

    // Non-wayland roles are cleanly ignored.
    let (other_srv_cap, _other_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::Attach {
            peer: "ignored".to_owned(),
            app: "ignored".to_owned(),
            role: "files".to_owned(),
            caps: PeerCaps::default(),
        },
        &[other_srv_cap.as_raw_fd()],
    )
    .unwrap();
    drop(other_srv_cap);

    f.dispatch();
    assert_eq!(f.niri().drv2_vm_listeners.len(), 2);

    // 0-RTT connect via capability FD!
    let browser_stream = UnixStream::from(
        cap::connect_cap(browser_cli_cap.as_raw_fd(), SockKind::Stream).unwrap(),
    );
    let browser_id = f.attach_client_stream(browser_stream);
    let browser_globals: Vec<String> = f
        .client(browser_id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect();
    assert!(browser_globals.iter().any(|g| g == "wl_compositor"));
    assert!(!browser_globals.iter().any(|g| g == "zwlr_layer_shell_v1"));

    let shell_stream = UnixStream::from(
        cap::connect_cap(shell_cli_cap.as_raw_fd(), SockKind::Stream).unwrap(),
    );
    let shell_id = f.attach_client_stream(shell_stream);
    let shell_globals: Vec<String> = f
        .client(shell_id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect();
    assert!(shell_globals.iter().any(|g| g == "zwlr_layer_shell_v1"));
    assert!(!shell_globals.iter().any(|g| g == "zwlr_screencopy_manager_v1"));

    // Verify ClientState carries unforgeable VM identity from ControlMsg::Attach.
    let window = f.client(shell_id).create_window();
    window.commit();
    f.roundtrip(shell_id);
    {
        use smithay::reexports::wayland_server::Resource as _;

        let server_surface = f
            .niri()
            .unmapped_windows
            .keys()
            .next()
            .expect("capability VM client window should appear in unmapped_windows");
        let client = server_surface.client().unwrap();
        let cs = client.get_data::<ClientState>().unwrap();
        assert_eq!(cs.policy.name, "shell");
        let vm = cs.vm.as_ref().unwrap();
        assert_eq!(vm.vm_id, "shell-disp");
        assert_eq!(vm.app, "shell");
        assert!(vm.disposable);
        assert_eq!(vm.globals, vec!["layer-shell".to_owned()]);
    }

    // Peer client cap EOF removes browser-1 cleanly.
    drop(browser_cli_cap);
    f.dispatch();
    assert!(!f.niri().drv2_vm_listeners.contains_key("browser-1"));
    assert!(f.niri().drv2_vm_listeners.contains_key("shell-disp"));

    // Peer client cap EOF removes shell-disp automatically (no explicit Detach message needed).
    drop(shell_cli_cap);
    f.dispatch();
    assert!(f.niri().drv2_vm_listeners.is_empty());

    // Closing DRV_CTL_FD removes the control source cleanly.
    drop(drv_ctl);
    f.dispatch();
    assert!(f.niri().drv_ctl_token.is_none());
    assert!(f.niri().drv_ctl_tx.is_none());
}

#[test]
fn drv_ctl_reload_config_reloads_without_dropping_clients() {
    use std::os::fd::AsRawFd as _;
    use std::time::Instant;
    use drv_policy::cap::{self, ControlMsg, PeerCaps, SockKind};
    use niri_config::ConfigPath;

    let tmp = std::env::temp_dir().join(format!(
        "niri-drv2-reload-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&tmp, "layout { gaps 4; }\n").unwrap();

    let (drv_ctl, niri_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    let mut f = Fixture::without_policy(Config::default());
    let config_path = ConfigPath::Explicit(tmp.clone());
    crate::utils::watcher::setup(f.niri_state(), &config_path, Vec::new());
    f.niri().start_drv_ctl(niri_ctl).unwrap();

    // Attach a Wayland client via capability FD before reloading.
    let (srv_cap, cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::Attach {
            peer: "app-1".to_owned(),
            app: "app".to_owned(),
            role: "wayland".to_owned(),
            caps: PeerCaps::default(),
        },
        &[srv_cap.as_raw_fd()],
    )
    .unwrap();
    drop(srv_cap);
    f.dispatch();

    let stream = UnixStream::from(cap::connect_cap(cli_cap.as_raw_fd(), SockKind::Stream).unwrap());
    let client_id = f.attach_client_stream(stream);

    // Update the config file and send ControlMsg::ReloadConfig over DRV_CTL_FD.
    std::fs::write(&tmp, "layout { gaps 24; }\n").unwrap();
    cap::send_control(drv_ctl.as_raw_fd(), &ControlMsg::ReloadConfig, &[]).unwrap();

    // Wait briefly for the background watcher thread to parse and send the reloaded config.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        f.dispatch();
        if (f.niri().config.borrow().layout.gaps - 24.0).abs() < 0.01 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        (f.niri().config.borrow().layout.gaps - 24.0).abs() < 0.01,
        "ControlMsg::ReloadConfig must reload config file (got gaps={})",
        f.niri().config.borrow().layout.gaps
    );

    // Existing Wayland client and capability listener remain connected and functional.
    assert!(f.niri().drv2_vm_listeners.contains_key("app-1"));
    f.roundtrip(client_id);

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn spawn_routes_over_drv_cap_launcher_fd_when_set() {
    use std::os::fd::AsRawFd as _;
    use drv_policy::cap::{self, SockKind};

    let (srv_cap, cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let stream_fd = cap::accept_cap(srv_cap.as_raw_fd()).unwrap().unwrap();
        let mut stream = UnixStream::from(stream_fd);
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        stream.write_all(b"{\"ok\":true}\n").unwrap();
        tx.send(line).unwrap();
    });

    let mut f = Fixture::without_policy(Config::default());
    f.niri().drv_launcher_cap = Some(std::sync::Arc::new(cli_cap));
    f.niri().launch(vec!["browser".to_owned()]);

    let received = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    server.join().unwrap();
    assert_eq!(received, "{\"op\":\"spawn\",\"app\":\"browser\"}\n");
}

#[test]
fn drv_ctl_diag_metrics_streams_numeric_json_and_closes() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use drv_policy::cap::{self, ControlMsg, SockKind};

    let (drv_ctl, niri_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    let mut f = Fixture::without_policy(Config::default());
    f.add_output(1, (1920, 1080));
    f.niri().start_drv_ctl(niri_ctl).unwrap();

    let (diag_cli, diag_srv) = cap::unix_pair(SockKind::Stream).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::DiagMetrics,
        &[diag_srv.as_raw_fd()],
    )
    .unwrap();
    drop(diag_srv);
    f.dispatch();

    let mut reader = UnixStream::from(diag_cli);
    reader
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut raw = String::new();
    reader.read_to_string(&mut raw).unwrap();
    assert!(raw.ends_with('\n'), "expected newline-terminated JSON line");
    assert_eq!(raw.lines().count(), 1, "expected single JSON line");

    let snap: crate::drv2::DiagMetricsSnapshot = serde_json::from_str(raw.trim()).unwrap();
    assert_eq!(snap.schema_version, crate::drv2::DIAG_METRICS_SCHEMA_VERSION);
    assert_eq!(snap.backend, "headless");
    assert!(!snap.explicit_sync_enabled);
    assert_eq!(snap.outputs.len(), 1);
    assert_eq!(snap.outputs[0].core.name, "headless-1");
    assert_eq!(snap.outputs[0].core.width, 1920);
    assert_eq!(snap.outputs[0].core.height, 1080);
    assert_eq!(snap.outputs[0].core.refresh_mhz, 60_000);
}

#[test]
fn drv_ctl_emits_visible_peers_on_visibility_transitions_only() {
    use std::io;
    use std::os::fd::AsRawFd as _;
    use drv_policy::cap::{self, CompositorEvent, ControlMsg, PeerCaps, SockKind};

    fn drain_events(fd: std::os::fd::RawFd) -> Vec<CompositorEvent> {
        let mut events = Vec::new();
        loop {
            match cap::recv_compositor_event(fd) {
                Ok(Some(ev)) => events.push(ev),
                Ok(None) => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("unexpected recv_compositor_event error: {err}"),
            }
        }
        events
    }

    let (drv_ctl, niri_ctl) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    crate::drv2::set_nonblocking(drv_ctl.as_raw_fd()).unwrap();

    let mut f = Fixture::without_policy(Config::default());
    f.add_output(1, (1920, 1080));
    f.niri().unlock_with_lease(Duration::from_secs(3600));
    f.niri().start_drv_ctl(niri_ctl).unwrap();

    // Attach two capability VM peers: "browser" and "editor".
    let (browser_srv_cap, browser_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::Attach {
            peer: "browser".to_owned(),
            app: "browser".to_owned(),
            role: "wayland".to_owned(),
            caps: PeerCaps::default(),
        },
        &[browser_srv_cap.as_raw_fd()],
    )
    .unwrap();
    drop(browser_srv_cap);

    let (editor_srv_cap, editor_cli_cap) = cap::unix_pair(SockKind::Seqpacket).unwrap();
    cap::send_control(
        drv_ctl.as_raw_fd(),
        &ControlMsg::Attach {
            peer: "editor".to_owned(),
            app: "editor".to_owned(),
            role: "wayland".to_owned(),
            caps: PeerCaps::default(),
        },
        &[editor_srv_cap.as_raw_fd()],
    )
    .unwrap();
    drop(editor_srv_cap);

    f.dispatch();
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers { peers: vec![] }]
    );

    // Repeating refresh with no visibility change must NOT emit duplicate events.
    f.niri_state().refresh_and_flush_clients();
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Connect Wayland clients via 0-RTT capability FDs.
    let browser_stream = UnixStream::from(
        cap::connect_cap(browser_cli_cap.as_raw_fd(), SockKind::Stream).unwrap(),
    );
    let browser_id = f.attach_client_stream(browser_stream);
    let editor_stream = UnixStream::from(
        cap::connect_cap(editor_cli_cap.as_raw_fd(), SockKind::Stream).unwrap(),
    );
    let editor_id = f.attach_client_stream(editor_stream);
    // Connecting without mapping any windows still emits nothing new.
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Map a window from "browser" -> VisiblePeers(["browser"]).
    let win = f.client(browser_id).create_window();
    let browser_surface_1 = win.surface.clone();
    win.commit();
    f.roundtrip(browser_id);
    // Unmapped window must not be reported yet.
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    let win = f.client(browser_id).window(&browser_surface_1);
    win.attach_new_buffer();
    win.ack_last_and_commit();
    f.double_roundtrip(browser_id);
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers {
            peers: vec!["browser".to_owned()],
        }]
    );

    // No-op roundtrip/refresh does NOT resend VisiblePeers.
    f.roundtrip(browser_id);
    f.niri_state().refresh_and_flush_clients();
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Mapping a second window from the same VM ("browser") is deduplicated -> no event.
    let win2 = f.client(browser_id).create_window();
    let browser_surface_2 = win2.surface.clone();
    win2.commit();
    f.roundtrip(browser_id);
    let win2 = f.client(browser_id).window(&browser_surface_2);
    win2.attach_new_buffer();
    win2.ack_last_and_commit();
    f.double_roundtrip(browser_id);
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Map a window from "editor" and float it -> both tiled & floating windows are included,
    // sorted alphabetically.
    let ewin = f.client(editor_id).create_window();
    let editor_surface = ewin.surface.clone();
    ewin.commit();
    f.roundtrip(editor_id);
    let ewin = f.client(editor_id).window(&editor_surface);
    ewin.attach_new_buffer();
    ewin.ack_last_and_commit();
    f.double_roundtrip(editor_id);
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers {
            peers: vec!["browser".to_owned(), "editor".to_owned()],
        }]
    );

    f.niri().layout.toggle_window_floating(None);
    f.double_roundtrip(editor_id);
    // Floating window stays visible on active workspace -> set unchanged, no event resent.
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Switch to the empty workspace below -> VisiblePeers([]).
    f.niri().layout.switch_workspace_down();
    f.niri_state().refresh_and_flush_clients();
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers { peers: vec![] }]
    );
    f.niri_state().refresh_and_flush_clients();
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Switch back up -> VisiblePeers(["browser", "editor"]).
    f.niri().layout.switch_workspace_up();
    f.niri_state().refresh_and_flush_clients();
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers {
            peers: vec!["browser".to_owned(), "editor".to_owned()],
        }]
    );

    // Lock session -> VisiblePeers([]).
    f.niri().lock_now();
    f.niri_state().refresh_and_flush_clients();
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers { peers: vec![] }]
    );
    f.niri_state().refresh_and_flush_clients();
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Unlock session -> VisiblePeers(["browser", "editor"]).
    f.niri().unlock_with_lease(Duration::from_secs(3600));
    f.niri_state().refresh_and_flush_clients();
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers {
            peers: vec!["browser".to_owned(), "editor".to_owned()],
        }]
    );

    // Deactivate monitors (DPMS off) -> VisiblePeers([]).
    {
        let state = f.niri_state();
        state.niri.deactivate_monitors(&mut state.backend);
        state.refresh_and_flush_clients();
    }
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers { peers: vec![] }]
    );
    f.niri_state().refresh_and_flush_clients();
    assert!(drain_events(drv_ctl.as_raw_fd()).is_empty());

    // Reactivate monitors (DPMS on) -> VisiblePeers(["browser", "editor"]).
    {
        let state = f.niri_state();
        state.niri.activate_monitors(&mut state.backend);
        state.refresh_and_flush_clients();
    }
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers {
            peers: vec!["browser".to_owned(), "editor".to_owned()],
        }]
    );

    // Unmap the floating "editor" window -> VisiblePeers(["browser"]).
    let ewin = f.client(editor_id).window(&editor_surface);
    ewin.attach_null();
    ewin.commit();
    f.double_roundtrip(editor_id);
    assert_eq!(
        drain_events(drv_ctl.as_raw_fd()),
        vec![CompositorEvent::VisiblePeers {
            peers: vec!["browser".to_owned()],
        }]
    );

    // Dropping Ring 0's end causes EPIPE on the next send and clears drv_ctl_tx cleanly.
    drop(drv_ctl);
    f.niri().lock_now();
    f.niri_state().refresh_and_flush_clients();
    assert!(f.niri().drv_ctl_tx.is_none());
}
