//! A client is shown only the globals its `AppPolicy` grants.

use drv_policy::{AppPolicy, Global};
use niri_config::Config;

use super::fixture::Fixture;

const PRIVILEGED: &[&str] = &[
    "zwlr_layer_shell_v1",
    "ext_session_lock_manager_v1",
    "zwlr_data_control_manager_v1",
    "ext_data_control_manager_v1",
    "zwlr_screencopy_manager_v1",
    "ext_image_copy_capture_manager_v1",
    "ext_output_image_capture_source_manager_v1",
    "zwlr_virtual_pointer_manager_v1",
    "zwp_virtual_keyboard_manager_v1",
    "zwp_input_method_manager_v2",
    "ext_foreign_toplevel_list_v1",
    "ext_workspace_manager_v1",
    "zwlr_output_manager_v1",
    "wp_security_context_manager_v1",
];

fn advertised(policy: AppPolicy) -> Vec<String> {
    let mut f = Fixture::with_policy(Config::default(), policy);
    let id = f.add_client();
    f.roundtrip(id);
    f.client(id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect()
}

#[test]
fn untrusted_client_sees_only_the_baseline() {
    let names = advertised(AppPolicy::unknown());
    assert!(names.iter().any(|n| n == "wl_compositor"));
    assert!(names.iter().any(|n| n == "xdg_wm_base"));
    assert!(names.iter().any(|n| n == "wl_shm"));
    for name in PRIVILEGED {
        assert!(!names.iter().any(|n| n == name), "{name} leaked");
    }
}

#[test]
fn fully_granted_client_sees_everything() {
    let names = advertised(AppPolicy::everything("me"));
    for name in PRIVILEGED {
        assert!(names.iter().any(|n| n == name), "{name} missing");
    }
}

#[test]
fn granted_global_is_advertised() {
    let names = advertised(AppPolicy {
        globals: vec![Global::LayerShell],
        ..AppPolicy::unknown()
    });
    assert!(names.iter().any(|n| n == "zwlr_layer_shell_v1"));
    assert!(!names.iter().any(|n| n == "zwlr_screencopy_manager_v1"));
}

#[test]
fn default_client_without_policy_fails_closed() {
    let mut f = Fixture::without_policy(Config::default());
    let id = f.add_client();
    f.roundtrip(id);
    let names: Vec<String> = f
        .client(id)
        .state
        .globals
        .iter()
        .map(|g| g.interface.clone())
        .collect();
    assert!(names.iter().any(|n| n == "wl_compositor"));
    for name in PRIVILEGED {
        assert!(!names.iter().any(|n| n == name), "{name} leaked");
    }
}
