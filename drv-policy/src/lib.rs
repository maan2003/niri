//! Per-app policy and shared wire helpers for drv 2.0.
//!
//! Each app VM carries an unforgeable [`AppPolicy`] (name, optional Wayland globals,
//! GPU access, SSH agent grant, and allowed FIDO origins). Services resolve app peer
//! UIDs via `drv-vmd` ([`door::Door`]) or via the `drv-vmd` vault peer header
//! ([`door::read_vault_peer`]), and exchange typed messages over `SOCK_STREAM` or
//! `SOCK_SEQPACKET` using [`seq`].

use serde::{Deserialize, Serialize};

pub mod door;
pub mod seq;

/// `s` cut to `max` bytes on a character boundary: text from an app, before anyone shows it.
pub fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Optional globals the compositor may hide from a client. Anything not listed here is always
/// advertised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Global {
    /// `zwp_linux_dmabuf_v1`: GPU buffer sharing. Also granted by [`AppPolicy::gpu`].
    Dmabuf,
    /// `zwlr_layer_shell_v1`: bars, overlays, anything outside a window.
    LayerShell,
    /// `ext_session_lock_v1`.
    SessionLock,
    /// `zwlr_data_control_manager_v1` and `ext_data_control_manager_v1`: clipboard access
    /// without focus.
    DataControl,
    /// `ext_foreign_toplevel_list_v1` and friends: the list of other apps' windows.
    ForeignToplevel,
    /// `ext_workspace_manager_v1`.
    Workspaces,
    /// `zwlr_output_manager_v1` and `zwlr_output_power_manager_v1`.
    OutputManagement,
    /// `zwlr_gamma_control_manager_v1`.
    GammaControl,
    /// `zwlr_screencopy_manager_v1`.
    Screencopy,
    /// `ext_image_copy_capture_manager_v1` and `ext_output_image_capture_source_manager_v1`.
    ImageCopyCapture,
    /// `zwp_virtual_keyboard_manager_v1`.
    VirtualKeyboard,
    /// `zwlr_virtual_pointer_manager_v1`.
    VirtualPointer,
    /// `zwp_input_method_manager_v2`.
    InputMethod,
    /// `wp_security_context_manager_v1`.
    SecurityContext,
}

impl Global {
    pub const ALL: &'static [Global] = &[
        Global::Dmabuf,
        Global::LayerShell,
        Global::SessionLock,
        Global::DataControl,
        Global::ForeignToplevel,
        Global::Workspaces,
        Global::OutputManagement,
        Global::GammaControl,
        Global::Screencopy,
        Global::ImageCopyCapture,
        Global::VirtualKeyboard,
        Global::VirtualPointer,
        Global::InputMethod,
        Global::SecurityContext,
    ];
}

/// What one app is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AppPolicy {
    /// Shown to the user by the compositor (decorations, notifications). Never app-supplied.
    pub name: String,
    /// May use the GPU (`linux-dmabuf`). Software-rendered clients need only `wl_shm`.
    #[serde(default)]
    pub gpu: bool,
    /// Globals granted on top of the untrusted baseline.
    #[serde(default)]
    pub globals: Vec<Global>,
    /// Icon name, for the same places as `name`.
    #[serde(default)]
    pub icon: Option<String>,
    /// May use the ssh agent (drv-agent checks it on every connection).
    #[serde(default)]
    pub agent: bool,
    /// The origins it may claim at the FIDO door (`app:dev.rho.Gui`), exactly as claimed.
    #[serde(default)]
    pub fido: Vec<String>,
}

impl AppPolicy {
    /// The fail-closed policy for an unknown client: nothing optional, no GPU.
    pub fn unknown() -> Self {
        Self {
            name: "unknown".to_owned(),
            gpu: false,
            globals: Vec::new(),
            icon: None,
            agent: false,
            fido: Vec::new(),
        }
    }

    /// Every global granted, for tests that want an unrestricted compositor client.
    pub fn everything(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            gpu: true,
            globals: Global::ALL.to_vec(),
            icon: None,
            agent: true,
            fido: Vec::new(),
        }
    }

    pub fn allows(&self, global: Global) -> bool {
        if global == Global::Dmabuf && self.gpu {
            return true;
        }
        self.globals.contains(&global)
    }
}

/// Environment names the pieces agree on.
pub mod env {
    /// Path of `drv-vmd`'s control socket.
    pub const VMD_SOCK: &str = "DRV2_VMD_SOCK";
    /// Default path of `drv-vmd`'s control socket.
    pub const DEFAULT_VMD_SOCK: &str = "/run/drv2/vmd.sock";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_allows_dmabuf_when_gpu_is_true() {
        let unknown = AppPolicy::unknown();
        assert!(!unknown.allows(Global::Dmabuf));
        assert!(!unknown.allows(Global::LayerShell));

        let gpu_app = AppPolicy {
            name: "browser".to_owned(),
            gpu: true,
            ..AppPolicy::unknown()
        };
        assert!(gpu_app.allows(Global::Dmabuf));
        assert!(!gpu_app.allows(Global::Screencopy));

        let all = AppPolicy::everything("test");
        for &g in Global::ALL {
            assert!(all.allows(g));
        }
    }

    #[test]
    fn clip_respects_utf8_boundaries() {
        assert_eq!(clip("hello", 10), "hello");
        assert_eq!(clip("héllo", 2), "h");
        assert_eq!(clip("héllo", 3), "hé");
    }
}
