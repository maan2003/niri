#[macro_use]
extern crate tracing;

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::{env, mem};

use calloop::EventLoop;
use clap::{CommandFactory, Parser};
use clap_complete::Shell;
use clap_complete_nushell::Nushell;
use directories::ProjectDirs;
use drv_policy::PolicyClient;
use niri::cli::{Cli, CompletionShell, Sub};
#[cfg(feature = "dbus")]
use niri::dbus;
use niri::ipc::client::handle_msg;
use niri::niri::State;
use niri::utils::spawning::{
    spawn_disabled, store_and_increase_nofile_rlimit, CHILD_ENV, REMOVE_ENV_RUST_BACKTRACE,
    REMOVE_ENV_RUST_LIB_BACKTRACE,
};
use niri::utils::{cause_panic, version, watcher, IS_SYSTEMD_SERVICE};
use niri_config::{Config, ConfigPath};
use sd_notify::NotifyState;
use smithay::reexports::wayland_server::Display;
use tracing_subscriber::EnvFilter;

const DEFAULT_LOG_FILTER: &str = "niri=debug,wgpu_core=warn,wgpu_hal=warn";

#[cfg(feature = "profile-with-tracy-allocations")]
#[global_allocator]
static GLOBAL: tracy_client::ProfiledAllocator<std::alloc::System> =
    tracy_client::ProfiledAllocator::new(std::alloc::System, 100);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Set backtrace defaults if not set.
    if env::var_os("RUST_BACKTRACE").is_none() {
        env::set_var("RUST_BACKTRACE", "1");
        REMOVE_ENV_RUST_BACKTRACE.store(true, Ordering::Relaxed);
    }
    if env::var_os("RUST_LIB_BACKTRACE").is_none() {
        env::set_var("RUST_LIB_BACKTRACE", "0");
        REMOVE_ENV_RUST_LIB_BACKTRACE.store(true, Ordering::Relaxed);
    }

    let directives = env::var("RUST_LOG").unwrap_or_else(|_| DEFAULT_LOG_FILTER.to_owned());
    let env_filter = EnvFilter::builder().parse_lossy(directives);
    tracing_subscriber::fmt()
        .compact()
        .with_writer(io::stderr)
        .with_env_filter(env_filter)
        .with_ansi_sanitization(false)
        .init();

    if env::var_os("NOTIFY_SOCKET").is_some() {
        IS_SYSTEMD_SERVICE.store(true, Ordering::Relaxed);

        #[cfg(not(feature = "systemd"))]
        warn!(
            "running as a systemd service, but systemd support is compiled out. \
             Are you sure you did not forget to set `--features systemd`?"
        );
    }

    let cli = Cli::parse();

    if cli.session {
        // If we're starting as a session, assume that the intention is to start on a TTY unless
        // this is a WSL environment. Remove DISPLAY, WAYLAND_DISPLAY or WAYLAND_SOCKET from our
        // environment if they are set, since they will cause the winit backend to be selected
        // instead.
        if env::var_os("WSL_DISTRO_NAME").is_none() {
            if env::var_os("DISPLAY").is_some() {
                warn!("running as a session but DISPLAY is set, removing it");
                env::remove_var("DISPLAY");
            }
            if env::var_os("WAYLAND_DISPLAY").is_some() {
                warn!("running as a session but WAYLAND_DISPLAY is set, removing it");
                env::remove_var("WAYLAND_DISPLAY");
            }
            if env::var_os("WAYLAND_SOCKET").is_some() {
                warn!("running as a session but WAYLAND_SOCKET is set, removing it");
                env::remove_var("WAYLAND_SOCKET");
            }
        }

        // Set the current desktop for xdg-desktop-portal.
        env::set_var("XDG_CURRENT_DESKTOP", "niri");
        // Ensure the session type is set to Wayland for xdg-autostart and Qt apps.
        env::set_var("XDG_SESSION_TYPE", "wayland");
    }

    // Handle subcommands.
    if let Some(subcommand) = cli.subcommand {
        match subcommand {
            Sub::GpuProcess {
                socket_fd,
                mode,
                devices,
                render_node_hint,
            } => {
                let (fd, await_start) = match socket_fd {
                    Some(fd) => (niri::gpu::client::inherited_socket(fd), false),
                    None => (core_from_wire(), true),
                };
                if await_start && !devices.is_empty() {
                    error!("gpu process: --device needs --socket-fd; under the supervisor the devices come from the core");
                    std::process::exit(1);
                }
                let Some(mode) = niri::gpu::client::Mode::parse(&mode) else {
                    error!("unknown gpu process mode {mode:?}");
                    std::process::exit(1);
                };
                let mut startup = Vec::with_capacity(devices.len());
                for arg in &devices {
                    let parsed = arg.split_once(':').and_then(|(dev, fd)| {
                        Some((dev.parse::<u64>().ok()?, fd.parse::<i32>().ok()?))
                    });
                    let Some((dev, fd)) = parsed else {
                        error!("bad --device {arg:?}, expected dev_t:fd");
                        std::process::exit(1);
                    };
                    startup.push(niri::gpu::server::StartupDevice {
                        dev,
                        fd: niri::gpu::client::inherited_socket(fd),
                    });
                }
                let sandbox = niri::gpu::sandbox::enabled();
                if !sandbox {
                    warn!(
                        "gpu process: sandbox disabled ({}=0)",
                        niri::gpu::sandbox::DISABLE_ENV
                    );
                }
                if let Err(err) =
                    niri::gpu::server::run(fd, mode, sandbox, startup, render_node_hint, await_start)
                {
                    error!("gpu process failed: {err:?}");
                    std::process::exit(1);
                }
                return Ok(());
            }
            Sub::Validate { config } => {
                tracy_client::Client::start();

                config_path(config).load().config?;
                info!("config is valid");
                return Ok(());
            }
            Sub::Msg {
                msg,
                json,
                print_request,
            } => {
                handle_msg(msg, json, print_request)?;
                return Ok(());
            }
            Sub::Panic => cause_panic(),
            Sub::Completions { shell } => {
                match shell {
                    CompletionShell::Nushell => {
                        clap_complete::generate(
                            Nushell,
                            &mut Cli::command(),
                            "niri",
                            &mut io::stdout(),
                        );
                    }
                    other => {
                        let generator = Shell::try_from(other).unwrap();
                        clap_complete::generate(
                            generator,
                            &mut Cli::command(),
                            "niri",
                            &mut io::stdout(),
                        );
                    }
                }
                return Ok(());
            }
        }
    }

    // Needs to be done before starting Tracy, so that it applies to Tracy's threads.
    niri::utils::signals::block_early().unwrap();

    // Avoid starting Tracy for the `niri msg` code path since starting/stopping Tracy is a bit
    // slow.
    tracy_client::Client::start();

    // In on-demand mode, we must shut down Tracy manually to terminate the connection cleanly.
    // Do it from a Drop impl here, so that it runs after the Drop code for all of the state created
    // below, because some of those Drop impls themselves create Tracy spans.
    let _shutdown_tracy = ShutdownTracy;

    info!("starting version {}", &version());

    // Load the config.
    let config_path = config_path(cli.config);
    env::remove_var("NIRI_CONFIG");
    let (config_created_at, config_load_result) = config_path.load_or_create();
    let config_errored = config_load_result.config.is_err();
    let mut config = config_load_result.config.unwrap_or_else(|err| {
        warn!("{err:?}");
        Config::load_default()
    });
    let config_includes = config_load_result.includes;

    let spawn_at_startup = mem::take(&mut config.spawn_at_startup);
    let spawn_sh_at_startup = mem::take(&mut config.spawn_sh_at_startup);
    *CHILD_ENV.write().unwrap() = mem::take(&mut config.environment);

    let drv2_admin_sock = niri::drv2::admin_sock_path(cli.drv2_admin_sock);
    let policy = if drv2_admin_sock.is_some() {
        try_connect_policy_once()
    } else {
        Some(connect_policy())
    };
    if !niri::wire::init() {
        if drv2_admin_sock.is_some() {
            info!("drv2: running without drv-supervisor LISTEN_FDS");
        } else {
            error!(
                "no fds from the supervisor (LISTEN_FDS): the compositor runs under drv-supervisor"
            );
            std::process::exit(1);
        }
    }

    store_and_increase_nofile_rlimit();

    // Create the main event loop.
    let mut event_loop = EventLoop::<State>::try_new().unwrap();

    // Handle Ctrl+C and other signals.
    niri::utils::signals::listen(&event_loop.handle());

    // Create the compositor.
    let display = Display::new().unwrap();

    // Increase the buffer size so that it's harder to crash a frozen client with a 1000 Hz mouse.
    set_default_max_buffer_size(&display, 1024 * 1024);

    let headless = cli.headless
        || env::var_os("NIRI_HEADLESS")
            .is_some_and(|v| matches!(v.to_str(), Some("1" | "true" | "yes")));

    let mut state = State::new(
        config,
        policy,
        event_loop.handle(),
        event_loop.get_signal(),
        display,
        headless,
        true,
        cli.session,
    )
    .unwrap();

    if headless {
        let render_node_path =
            env::var("NIRI_HEADLESS_RENDER_NODE").unwrap_or_else(|_| "/dev/dri/renderD128".into());
        let headless_backend = state.backend.headless();
        let renderer_res = smithay::backend::drm::DrmNode::from_path(&render_node_path)
            .map_err(anyhow::Error::from)
            .and_then(|node| headless_backend.add_dmabuf_renderer(&mut state.niri, node));
        if let Err(err) = renderer_res {
            warn!(
                "headless: could not initialize DMA-buf renderer on {render_node_path} ({err:#}); \
                 falling back to generic headless Vulkan renderer"
            );
            if let Err(err2) = headless_backend.add_renderer() {
                warn!("headless: could not initialize generic Vulkan renderer: {err2:#}");
            }
        }
        headless_backend.add_output(&mut state.niri, 1, (1024, 640));
        // Headless test mode has no drv-authd peer to unlock the session lease.
        state.niri.lease_until = Some(std::time::Duration::MAX);
    }

    if let Some(path) = drv2_admin_sock {
        state.niri.start_drv2_admin(path)?;
    }

    // Set WAYLAND_DISPLAY for children.
    let socket_name = state.niri.socket_name.as_deref().unwrap();
    env::set_var("WAYLAND_DISPLAY", socket_name);
    info!(
        "listening on Wayland socket: {}",
        socket_name.to_string_lossy()
    );

    // X11 is not supported; keep the host DISPLAY out of the session environment.
    env::remove_var("DISPLAY");

    if cli.session {
        // We're starting as a session. Import our variables.
        import_environment();

        // Inhibit power key handling so we can suspend on it.
        #[cfg(feature = "dbus")]
        if !state.niri.config.borrow().input.disable_power_key_handling {
            if let Err(err) = state.niri.inhibit_power_key() {
                warn!("error inhibiting power key: {err:?}");
            }
        }
    }

    #[cfg(feature = "dbus")]
    dbus::DBusServers::start(&mut state, cli.session);

    #[cfg(feature = "dbus")]
    if cli.session {
        state.niri.a11y.start();
    }

    if env::var_os("NIRI_DISABLE_SYSTEM_MANAGER_NOTIFY").is_none_or(|x| x != "1") {
        // Notify systemd we're ready.
        if let Err(err) = sd_notify::notify(&[NotifyState::Ready]) {
            warn!("error notifying systemd: {err:?}");
        };

        // Send ready notification to the NOTIFY_FD file descriptor.
        if let Err(err) = notify_fd() {
            warn!("error notifying fd: {err:?}");
        }
    }

    watcher::setup(&mut state, &config_path, config_includes);

    // The compositor does not spawn processes; drv-appd launches apps for it.
    if !cli.command.is_empty() {
        state.niri.launch(
            cli.command
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect(),
        );
    }
    // Autostart is drv-appd's job (`autostart` in the manifest): the compositor
    // does not decide what runs.
    for elem in spawn_at_startup {
        spawn_disabled(&format!("spawn-at-startup {:?}", elem.command));
    }
    for elem in spawn_sh_at_startup {
        spawn_disabled(&format!("spawn-sh-at-startup {:?}", elem.command));
    }

    // Show the config error notification right away if needed.
    if config_errored {
        state.niri.config_error_notification.show();
        state.ipc_config_loaded(true);
    } else if let Some(path) = config_created_at {
        state.niri.config_error_notification.show_created(path);
    }

    // Everything the core will ever open is open; seal it.
    niri::sandbox::lockdown()?;

    // Run the compositor.
    event_loop
        .run(None, &mut state, |state| state.refresh_and_flush_clients())
        .unwrap();

    Ok(())
}

fn import_environment() {
    let variables = [
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
    ]
    .join(" ");

    let mut init_system_import = String::new();
    if cfg!(feature = "systemd") {
        write!(
            init_system_import,
            "systemctl --user import-environment {variables};"
        )
        .unwrap();
    }
    if cfg!(feature = "dinit") {
        write!(init_system_import, "dinitctl setenv {variables};").unwrap();
    }

    let rv = Command::new("/bin/sh")
        .args([
            "-c",
            &format!(
                "{init_system_import}\
                 hash dbus-update-activation-environment 2>/dev/null && \
                 dbus-update-activation-environment {variables}"
            ),
        ])
        .spawn();
    // Wait for the import process to complete, otherwise services will start too fast without
    // environment variables available.
    match rv {
        Ok(mut child) => match child.wait() {
            Ok(status) => {
                if !status.success() {
                    warn!("import environment shell exited with {status}");
                }
            }
            Err(err) => {
                warn!("error waiting for import environment shell: {err:?}");
            }
        },
        Err(err) => {
            warn!("error spawning shell to import environment: {err:?}");
        }
    }
}

fn env_config_path() -> Option<PathBuf> {
    env::var_os("NIRI_CONFIG")
        .filter(|x| !x.is_empty())
        .map(PathBuf::from)
}

fn default_config_path() -> Option<PathBuf> {
    let Some(dirs) = ProjectDirs::from("", "", "niri") else {
        warn!("error retrieving home directory");
        return None;
    };

    let mut path = dirs.config_dir().to_owned();
    path.push("config.kdl");
    Some(path)
}

fn system_config_path() -> PathBuf {
    PathBuf::from("/etc/niri/config.kdl")
}

fn config_path(cli_path: Option<PathBuf>) -> ConfigPath {
    if let Some(explicit) = cli_path.or_else(env_config_path) {
        return ConfigPath::Explicit(explicit);
    }

    let system_path = system_config_path();

    if let Some(user_path) = default_config_path() {
        ConfigPath::Regular {
            user_path,
            system_path,
        }
    } else {
        // Couldn't find the home directory, or whatever.
        ConfigPath::Explicit(system_path)
    }
}

/// In `drv 2.0` mode (`--drv2-admin-sock` / `DRV2_NIRI_ADMIN_SOCK`), `drv-appd` is optional:
/// VM clients carry unforgeable identity from their per-VM listener FD, while any non-VM client
/// fails closed to `AppPolicy::unknown()` if `drv-appd` is absent.
fn try_connect_policy_once() -> Option<PolicyClient> {
    let path = env::var_os(drv_policy::env::APPD_SOCKET)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/drv/appd.sock"));
    match PolicyClient::connect(path.clone()) {
        Ok(policy) => {
            info!("connected to drv-appd at {}", path.display());
            Some(policy)
        }
        Err(err) => {
            info!(
                "drv2 mode: drv-appd not available at {} ({err}); non-VM clients fail closed",
                path.display()
            );
            None
        }
    }
}

/// Socket from `DRV_APPD_SOCKET`, else `/run/drv/appd.sock`. Nobody may do anything
/// unless the daemon says so, so no daemon means no compositor.
fn connect_policy() -> PolicyClient {
    let path = env::var_os(drv_policy::env::APPD_SOCKET)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/drv/appd.sock"));
    // At boot the daemon may still be coming up; give it a moment before failing.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut result = PolicyClient::connect(path.clone());
    while result.is_err() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
        result = PolicyClient::connect(path.clone());
    }
    match result {
        Ok(policy) => {
            info!("connected to drv-appd at {}", path.display());
            policy
        }
        Err(err) => {
            error!(
                "error connecting to drv-appd at {}: {err}; \
                 run drv-supervisor or set DRV_APPD_SOCKET",
                path.display()
            );
            std::process::exit(1);
        }
    }
}

fn notify_fd() -> anyhow::Result<()> {
    let fd = match env::var("NOTIFY_FD") {
        Ok(notify_fd) => notify_fd.parse()?,
        Err(env::VarError::NotPresent) => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    env::remove_var("NOTIFY_FD");
    let mut notif = unsafe { File::from_raw_fd(fd) };
    notif.write_all(b"READY=1\n")?;
    Ok(())
}

// The wayland-server crate has set_default_max_buffer_size() under a libwayland_1_23 feature, but
// this hard-requires libwayland-server >= 1.23 which is not present on e.g. Ubuntu 24.04. Since
// calling this is an optional enhancement, do it optionally at runtime.
fn set_default_max_buffer_size(display: &Display<State>, size: usize) {
    use std::ffi::c_void;

    unsafe {
        // RTLD_NOLOAD ensures we only get a handle to the libwayland-server that wayland-rs has
        // already loaded into this process, rather than potentially pulling in a different copy.
        let lib = libc::dlopen(
            c"libwayland-server.so.0".as_ptr(),
            libc::RTLD_LAZY | libc::RTLD_NOLOAD,
        );
        if lib.is_null() {
            // It's not really expected that this can happen, maybe if some distro changes the
            // library name?
            warn!("cannot set default max buffer size: libwayland-server.so.0 is not loaded");
            return;
        }

        let sym = libc::dlsym(lib, c"wl_display_set_default_max_buffer_size".as_ptr());
        if sym.is_null() {
            // Expected on libwayland-server < 1.23.
            trace!("wl_display_set_default_max_buffer_size is missing; skipping");
        } else {
            let func: unsafe extern "C" fn(*mut c_void, libc::size_t) = std::mem::transmute(sym);
            let display_ptr = display.handle().backend_handle().display_ptr();
            func(display_ptr.cast(), size);
        }

        libc::dlclose(lib);
    }
}

struct ShutdownTracy;
impl Drop for ShutdownTracy {
    fn drop(&mut self) {
        #[cfg(feature = "profile-with-tracy-ondemand")]
        unsafe {
            tracy_client::sys::___tracy_shutdown_profiler();
        }
    }
}

/// The GPU process under drv-supervisor: the core's connection is the fd named `compositor`.
/// Anything else is a misconfiguration, and there is nothing to do without a core.
fn core_from_wire() -> std::os::fd::OwnedFd {
    let sock = drv_os::fds::take().and_then(|mut fds| fds.socket("compositor", drv_os::fds::Kind::Stream));
    match sock {
        Ok(sock) => sock,
        Err(err) => {
            error!("gpu process: no --socket-fd and no `compositor` fd from the supervisor: {err}");
            std::process::exit(1);
        }
    }
}
