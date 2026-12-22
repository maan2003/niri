//! Headless backend for tests.
//!
//! This can eventually grow into a more complete backend if needed, but for now it's missing some
//! crucial parts like dmabufs.

use std::mem;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use calloop::generic::Generic;
use calloop::ping::make_ping;
use calloop::{Interest, LoopHandle, Mode as CalloopMode, PostAction};
use drv_policy::Global as PolicyGlobal;
use niri_config::OutputName;
use smithay::backend::allocator::dmabuf::Dmabuf;
use smithay::backend::drm::DrmNode;
use smithay::backend::renderer::element::RenderElementStates;
use smithay::backend::renderer::ImportDma;
use smithay::output::{Mode, Output, PhysicalProperties, Subpixel};
use smithay::reexports::wayland_protocols::wp::presentation_time::server::wp_presentation_feedback;
use smithay::utils::Size;
use smithay::wayland::dmabuf::{DmabufFeedbackBuilder, DmabufGlobal};
use smithay::wayland::presentation::Refresh;

use super::{IpcOutputMap, OutputId, RenderResult};
use crate::gpu::client::{GpuClient, Mode as GpuMode};
use crate::gpu::protocol::{GpuEvent, GpuTelemetry};
use crate::gpu::remote::RemoteRenderer;
use crate::niri::{client_allows, Niri, OutputCoreTelemetry, RedrawState, State};
use crate::utils::{get_monotonic_time, logical_output};

pub struct Headless {
    renderer: Option<RemoteRenderer>,
    render_node: Option<DrmNode>,
    dmabuf_global: Option<DmabufGlobal>,
    ipc_outputs: Arc<Mutex<IpcOutputMap>>,
}

impl Headless {
    pub fn new() -> Self {
        Self {
            renderer: None,
            render_node: None,
            dmabuf_global: None,
            ipc_outputs: Default::default(),
        }
    }

    pub fn init(&mut self, _niri: &mut Niri) {}

    pub fn add_renderer(&mut self) -> anyhow::Result<()> {
        if self.renderer.is_some() {
            error!("add_renderer: renderer must not already exist");
            return Ok(());
        }

        // In-process GPU server thread: tests don't need the sandbox boundary.
        let client = GpuClient::spawn_thread(GpuMode::Headless)?;
        self.renderer = Some(RemoteRenderer::new(client));
        Ok(())
    }

    /// Initialize an in-process Vulkan renderer bound to `render_node`, advertise
    /// `zwp_linux_dmabuf_v1` (respecting per-client `PolicyGlobal::Dmabuf`), and register the
    /// GPU event channel so async screenshots complete on the event loop.
    pub fn add_dmabuf_renderer(
        &mut self,
        niri: &mut Niri,
        render_node: DrmNode,
    ) -> anyhow::Result<()> {
        if self.renderer.is_some() {
            error!("add_dmabuf_renderer: renderer must not already exist");
            return Ok(());
        }

        let mut client =
            GpuClient::spawn_thread_with_render_node(GpuMode::Headless, Some(render_node.dev_id()))?;
        let poll_fd = client.as_fd().try_clone_to_owned()?;
        let (ping, ping_source) = make_ping().context("error creating headless GPU ping")?;
        client.set_waker(move || ping.ping());

        let renderer = RemoteRenderer::new(client);
        let formats = renderer.dmabuf_formats();
        let default_feedback = DmabufFeedbackBuilder::new(render_node.dev_id(), formats)
            .build()
            .context("error building headless default dmabuf feedback")?;
        let dmabuf_global = niri
            .dmabuf_state
            .create_global_with_filter_and_default_feedback::<State, _>(
                &niri.display_handle,
                &default_feedback,
                client_allows(PolicyGlobal::Dmabuf),
            );

        register_headless_gpu_source(&niri.event_loop, poll_fd);
        niri.event_loop
            .insert_source(ping_source, |_, _, state| {
                state.backend.headless().dispatch_gpu_events(&mut state.niri);
            })
            .map_err(|err| anyhow::anyhow!("error registering headless GPU ping: {err}"))?;

        self.renderer = Some(renderer);
        self.render_node = Some(render_node);
        self.dmabuf_global = Some(dmabuf_global);
        niri.update_paints();
        Ok(())
    }

    pub fn dispatch_gpu_events(&mut self, niri: &mut Niri) {
        let Some(renderer) = self.renderer.as_mut() else {
            return;
        };
        let events = renderer.client().take_events();
        for event in events {
            match event {
                GpuEvent::Png { token, data } => niri.on_screenshot_encoded(token, data),
                GpuEvent::Error { message } => {
                    warn!("headless GPU request failed: {message}");
                }
                _ => {}
            }
        }
    }

    pub fn add_output(&mut self, niri: &mut Niri, n: u8, size: (u16, u16)) {
        let connector = format!("headless-{n}");
        let make = "niri".to_string();
        let model = "headless".to_string();
        let serial = n.to_string();

        let output = Output::new(
            connector.clone(),
            PhysicalProperties {
                size: (0, 0).into(),
                subpixel: Subpixel::Unknown,
                make: make.clone(),
                model: model.clone(),
                serial_number: serial.clone(),
            },
        );

        let mode = Mode {
            size: Size::from((i32::from(size.0), i32::from(size.1))),
            refresh: 60_000,
        };
        output.change_current_state(Some(mode), None, None, None);
        output.set_preferred(mode);

        output.user_data().insert_if_missing(|| OutputName {
            connector,
            make: Some(make),
            model: Some(model),
            serial: Some(serial),
        });

        let physical_properties = output.physical_properties();
        self.ipc_outputs.lock().unwrap().insert(
            OutputId::next(),
            niri_ipc::Output {
                name: output.name(),
                make: physical_properties.make,
                model: physical_properties.model,
                serial: None,
                physical_size: None,
                modes: vec![niri_ipc::Mode {
                    width: size.0,
                    height: size.1,
                    refresh_rate: 60_000,
                    is_preferred: true,
                }],
                current_mode: Some(0),
                is_custom_mode: true,
                vrr_supported: false,
                vrr_enabled: false,
                logical: Some(logical_output(&output)),
                max_bpc: None,
            },
        );

        niri.add_output(output, None, false);
    }

    pub fn seat_name(&self) -> String {
        "headless".to_owned()
    }

    pub fn with_primary_renderer<T>(
        &mut self,
        f: impl FnOnce(&mut RemoteRenderer) -> T,
    ) -> Option<T> {
        self.renderer.as_mut().map(f)
    }

    pub fn gpu_handle(&self) -> Option<crate::gpu::remote::GpuHandle> {
        self.renderer.as_ref().map(|r| r.gpu_handle())
    }

    pub fn gpu_telemetry(
        &self,
        timeout: std::time::Duration,
    ) -> Option<Result<GpuTelemetry, String>> {
        self.renderer.as_ref().map(|r| {
            r.gpu_telemetry(timeout)
                .map_err(|err| format!("{err:#}"))
        })
    }

    pub fn core_telemetry(&self, niri: &Niri) -> Vec<OutputCoreTelemetry> {
        let mut out: Vec<OutputCoreTelemetry> = niri
            .output_state
            .iter()
            .map(|(output, state)| {
                let mode = output.current_mode();
                let t = &state.telemetry;
                OutputCoreTelemetry {
                    output_ref: None,
                    name: output.name(),
                    width: mode.map(|m| m.size.w.max(0) as u32).unwrap_or(0),
                    height: mode.map(|m| m.size.h.max(0) as u32).unwrap_or(0),
                    refresh_mhz: mode.map(|m| m.refresh.max(0) as u32).unwrap_or(0),
                    scale: output.current_scale().fractional_scale(),
                    vrr_enabled: false,
                    vrr_supported: false,
                    blend: "sdr".to_owned(),
                    frames_submitted: t.frames_submitted,
                    frames_skipped: t.frames_skipped,
                    vblanks_total: t.vblanks_total,
                    vblanks_throttled: t.vblanks_throttled,
                    estimated_vblanks: t.estimated_vblanks,
                    missed_vblanks: t.missed_vblanks,
                    max_vblank_overshoot_us: t.max_vblank_overshoot_us,
                    drm_seq_gaps: t.drm_seq_gaps,
                    present_to_vblank_us: t.present_to_vblank_stats(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn primary_render_node(&mut self) -> Option<DrmNode> {
        self.render_node
    }

    pub fn render(&mut self, niri: &mut Niri, output: &Output) -> RenderResult {
        let states = RenderElementStates::default();
        let mut presentation_feedbacks = niri.take_presentation_feedbacks(output, &states);
        presentation_feedbacks.presented::<_, smithay::utils::Monotonic>(
            get_monotonic_time(),
            Refresh::Unknown,
            0,
            wp_presentation_feedback::Kind::empty(),
        );

        let output_state = niri.output_state.get_mut(output).unwrap();
        match mem::replace(&mut output_state.redraw_state, RedrawState::Idle) {
            RedrawState::Idle => unreachable!(),
            RedrawState::Queued => (),
            RedrawState::WaitingForVBlank { .. } => unreachable!(),
            RedrawState::WaitingForEstimatedVBlank(_) => unreachable!(),
            RedrawState::WaitingForEstimatedVBlankAndQueued(_) => unreachable!(),
        }

        output_state.frame_callback_sequence = output_state.frame_callback_sequence.wrapping_add(1);

        // FIXME: request redraw on unfinished animations remain

        RenderResult::Submitted
    }

    pub fn import_dmabuf(&mut self, dmabuf: &Dmabuf) -> bool {
        let Some(renderer) = self.renderer.as_mut() else {
            return false;
        };
        match renderer.import_dmabuf(dmabuf, None) {
            Ok(_texture) => {
                if dmabuf.node().is_none() {
                    dmabuf.set_node(self.render_node);
                }
                true
            }
            Err(err) => {
                debug!("headless: error importing dmabuf: {err:?}");
                false
            }
        }
    }

    pub fn ipc_outputs(&self) -> Arc<Mutex<IpcOutputMap>> {
        self.ipc_outputs.clone()
    }
}

fn register_headless_gpu_source(event_loop: &LoopHandle<'static, State>, poll_fd: OwnedFd) {
    event_loop
        .insert_source(
            Generic::new(poll_fd, Interest::READ, CalloopMode::Level),
            |_, _, state| {
                let headless = state.backend.headless();
                let Some(renderer) = headless.renderer.as_mut() else {
                    return Ok(PostAction::Remove);
                };
                if !renderer.client().is_readable() {
                    headless.dispatch_gpu_events(&mut state.niri);
                    return Ok(PostAction::Continue);
                }
                if let Err(err) = renderer.client().recv_event() {
                    error!("headless: lost GPU thread: {err:#}");
                    state.niri.stop_signal.stop();
                    return Ok(PostAction::Remove);
                }
                headless.dispatch_gpu_events(&mut state.niri);
                Ok(PostAction::Continue)
            },
        )
        .unwrap();
}

impl Default for Headless {
    fn default() -> Self {
        Self::new()
    }
}
