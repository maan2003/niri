//! GPU-process side of the TTY backend: DRM/KMS devices, scanout and vblanks.
//!
//! The core opens the device nodes through libseat and hands the fds over; policy (which
//! connector is on, which mode, VRR) stays in the core. This module just does what it is told
//! and reports connectors and vblanks back.

use std::collections::{HashMap, HashSet};
use std::iter::zip;
use std::mem;
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Instant;

use anyhow::{anyhow, bail, ensure, Context as _};
use bytemuck::cast_slice_mut;
use smithay::backend::allocator::dmabuf::{AsDmabuf as _, Dmabuf};
use smithay::backend::allocator::format::FormatSet;
use smithay::backend::allocator::gbm::{GbmAllocator, GbmBuffer, GbmBufferFlags, GbmDevice};
use smithay::backend::allocator::{Allocator, Buffer as _, Fourcc};
use smithay::backend::drm::compositor::{
    DrmCompositor, FrameError, FrameFlags, PrimaryPlaneElement,
};
use smithay::backend::drm::exporter::gbm::GbmFramebufferExporter;
use smithay::backend::drm::{
    Colorspace, ConnectorColorState, DrmDevice, DrmDeviceFd, DrmDeviceNotifier, DrmError,
    DrmEventMetadata, DrmEventTime, DrmNode, DrmSurface, HdrOutputMetadata, VrrSupport,
};
use smithay::backend::renderer::element::RenderElementPresentationState;
use smithay::backend::renderer::{Bind as _, Color32F, DebugFlags, Frame as _, Renderer as _};
use smithay::output::OutputModeSource;
use smithay::reexports::calloop::RegistrationToken;
use smithay::reexports::drm::control::atomic::AtomicModeReq;
use smithay::reexports::drm::control::dumbbuffer::DumbBuffer;
use smithay::reexports::drm::control::{
    connector, crtc, plane, property, AtomicCommitFlags, Device as _, Mode as DrmMode, PlaneType,
    ResourceHandle,
};
use smithay::reexports::gbm::Modifier;
use smithay::utils::{DeviceFd, Physical, Rectangle, Scale, Size, Transform};
use smithay_drm_extras::drm_scanner::{DrmScanEvent, DrmScanner};

use super::convert;
use super::exec::Executor;
use super::protocol::{
    BlendParams, ColorState, ConnectorInfo, DevId, ElementState, Event, GpuTelemetry, HdrCaps,
    ModeDesc, OutputGeometry, OutputGpuTelemetry, OutputRef, PresentFlags, Presentation,
};
use super::scene::{self, NodeTracks};
use super::vello::VelloRenderer;

/// Scanout formats for SDR outputs: 8-bit only, like upstream niri. Asking for a 10-bit
/// framebuffer isn't free (some drivers, notably nvidia, hang the initial modeset on 2101010),
/// so outputs that did not opt into HDR / wide gamut stay 8-bit.
/// Include opaque formats themselves: legacy framebuffer creation may not retain
/// an exporter's requested alpha-to-opaque reinterpretation.
const SDR_COLOR_FORMATS: [Fourcc; 4] = [
    Fourcc::Argb8888,
    Fourcc::Xrgb8888,
    Fourcc::Abgr8888,
    Fourcc::Xbgr8888,
];
/// 10-bit formats tried (each probed for renderability) on HDR / wide-gamut outputs, ahead of
/// the 8-bit ones.
const TEN_BIT_COLOR_FORMATS: [Fourcc; 2] = [Fourcc::Abgr2101010, Fourcc::Argb2101010];

type GbmDrmCompositor =
    DrmCompositor<ExplicitGbmAllocator, GbmFramebufferExporter<DeviceFd>, u64, DeviceFd>;

/// Vulkan imports require a known layout, even when KMS only advertises implicit
/// modifiers. Request an explicitly linear allocation in that case; never label
/// an implicit allocation as linear after the fact.
#[derive(Clone)]
struct ExplicitGbmAllocator(GbmAllocator<DeviceFd>);

impl Allocator for ExplicitGbmAllocator {
    type Buffer = GbmBuffer;
    type Error = std::io::Error;

    fn create_buffer(
        &mut self,
        width: u32,
        height: u32,
        fourcc: Fourcc,
        modifiers: &[Modifier],
    ) -> Result<GbmBuffer, Self::Error> {
        let modifiers = if modifiers == [Modifier::Invalid] {
            &[Modifier::Linear]
        } else {
            modifiers
        };
        let buffer = self.0.create_buffer(width, height, fourcc, modifiers)?;
        if buffer.format().modifier == Modifier::Invalid {
            return Err(std::io::Error::other(
                "GBM did not provide an explicit modifier",
            ));
        }
        Ok(buffer)
    }
}

#[derive(Default)]
pub struct DrmState {
    devices: HashMap<DevId, Device>,
    /// Rendering is independent of KMS: a render-only GPU can feed a display-only card.
    renderer_dev: Option<DevId>,
    renderer_node: Option<DrmNode>,
    renderer_gbm: Option<GbmDevice<DeviceFd>>,
    render_only: HashSet<DevId>,
    debug_tint: bool,
}

struct Device {
    #[allow(dead_code)]
    node: DrmNode,
    drm: DrmDevice,
    gbm: GbmDevice<DeviceFd>,
    /// Render node associated with this DRM card; absent on display-only hardware.
    render_node: Option<DrmNode>,
    drm_scanner: DrmScanner,
    surfaces: HashMap<crtc::Handle, Surface>,
    token: RegistrationToken,
}

struct Surface {
    connector: connector::Handle,
    compositor: GbmDrmCompositor,
    gamma_props: Option<GammaProps>,
    ctm_props: Option<CtmProps>,
    /// CTM to apply once the device is active again.
    pending_ctm: Option<Option<[f64; 9]>>,
    /// Blend space of the last presented frame. A change alters what every shader outputs
    /// without any element damage, so it forces a full redraw.
    last_blend: Option<Option<BlendParams>>,
    geometry: OutputGeometry,
    /// Damage tracking state per core element id, so the DRM compositor sees real elements.
    elements: NodeTracks,
    /// Cumulative DRM scanout and frame-queue telemetry for this output.
    telemetry: OutputGpuTelemetry,
    /// Set while the CRTC is powered down via DPMS off (`clear_outputs`), cleared once the
    /// wake-up modeset commit succeeds in `present`.
    dpms_off: bool,
}

struct GammaProps {
    crtc: crtc::Handle,
    gamma_lut: property::Handle,
    gamma_lut_size: property::Handle,
    previous_blob: Option<NonZeroU64>,
}

/// Read-only snapshot of a connector's DRM properties.
struct ConnectorProperties {
    properties: Vec<(property::Info, property::RawValue)>,
}

struct CtmProps {
    crtc: crtc::Handle,
    ctm: property::Handle,
    previous_blob: Option<NonZeroU64>,
}

pub struct AddedDevice {
    /// Set when this device brought up the renderer: the render node it renders on.
    pub render_node: Option<DevId>,
}

fn output_ref(dev: DevId, crtc: crtc::Handle) -> OutputRef {
    OutputRef {
        dev,
        crtc: crtc.into(),
    }
}

/// The committed "max bpc" value, if the connector has the property.
fn read_max_bpc(drm: &DrmDevice, connector: connector::Handle) -> Option<u8> {
    let props = ConnectorProperties::try_new(drm, connector).ok()?;
    let (info, value) = props.find(c"max bpc").ok()?;
    info.value_type()
        .convert_value(*value)
        .as_unsigned_range()
        .map(|v| v as u8)
}

fn crtc_handle(crtc: u32) -> anyhow::Result<crtc::Handle> {
    NonZeroU32::new(crtc)
        .map(crtc::Handle::from)
        .ok_or_else(|| anyhow!("invalid crtc handle {crtc}"))
}

fn connector_handle(conn: u32) -> anyhow::Result<connector::Handle> {
    NonZeroU32::new(conn)
        .map(connector::Handle::from)
        .ok_or_else(|| anyhow!("invalid connector handle {conn}"))
}

fn mode_size(mode: &DrmMode) -> Size<i32, Physical> {
    let (w, h) = mode.size();
    Size::from((w as i32, h as i32))
}

fn mode_source(mode: &DrmMode, geometry: OutputGeometry) -> OutputModeSource {
    OutputModeSource::Static {
        size: mode_size(mode),
        scale: Scale::from(geometry.scale),
        transform: convert::to_transform(geometry.transform),
    }
}

impl DrmState {
    pub fn device_ids(&self) -> Vec<DevId> {
        self.devices
            .keys()
            .chain(self.render_only.iter())
            .copied()
            .collect()
    }

    /// Takes over a DRM device the core opened. Devices come in any order: the renderer is
    /// created on the first Vulkan-capable card matching `render_node_hint` (if
    /// the core has one); which device a display-only output allocates from is decided when
    /// the output is enabled.
    pub fn add_device(
        &mut self,
        exec: &mut Executor,
        fd: OwnedFd,
        dev: DevId,
        render_node_hint: Option<DevId>,
        register: impl FnOnce(DrmDeviceNotifier, DevId) -> anyhow::Result<RegistrationToken>,
    ) -> anyhow::Result<AddedDevice> {
        ensure!(
            !self.devices.contains_key(&dev) && !self.render_only.contains(&dev),
            "device already added"
        );
        let node = DrmNode::from_dev_id(dev).context("error creating DrmNode")?;
        let device_fd = DrmDeviceFd::new(DeviceFd::from(fd));
        let gbm = GbmDevice::new(device_fd.device_fd()).context("GbmDevice::new")?;
        let card_render_node = node
            .node_with_type(smithay::backend::drm::NodeType::Render)
            .and_then(Result::ok);
        let wanted = render_node_hint.is_none_or(|hint| {
            hint == node.dev_id() || card_render_node.is_some_and(|n| n.dev_id() == hint)
        });
        let mut render_node = None;
        if !exec.has_renderer() && wanted {
            // Render-only Vulkan drivers (including Honeykrisp) need not report a
            // primary node in VK_EXT_physical_device_drm. Match the card's render
            // node when available rather than requiring that optional alias.
            match VelloRenderer::new_for_node(card_render_node.unwrap_or(node)) {
                Ok(renderer) => {
                    let actual = renderer
                        .render_node()
                        .context("Vulkan adapter has no DRM node")?;
                    self.renderer_dev = Some(dev);
                    self.renderer_node = Some(actual);
                    self.renderer_gbm = Some(gbm.clone());
                    exec.set_renderer(renderer);
                    render_node = Some(actual.dev_id());
                    info!("Vello renderer created on {node} (render node {actual})");
                }
                Err(err) => {
                    debug!("no Vulkan renderer for {node}, using it as display-only: {err:?}")
                }
            }
        }

        // A render-only GPU need not expose KMS. Keep its allocator/renderer even when
        // DrmDevice cannot be constructed (for example Asahi's separate GPU/DCP devices).
        let (drm, notifier) = match DrmDevice::new(device_fd.clone(), false) {
            Ok(pair) => pair,
            Err(err) if self.renderer_dev == Some(dev) => {
                debug!("{node} is render-only: {err:?}");
                self.render_only.insert(dev);
                return Ok(AddedDevice { render_node });
            }
            Err(err) => return Err(err).context("DrmDevice::new"),
        };

        let token = register(notifier, dev)?;

        self.devices.insert(
            dev,
            Device {
                node,
                drm,
                gbm,
                render_node: card_render_node,
                drm_scanner: DrmScanner::new(),
                surfaces: HashMap::new(),
                token,
            },
        );

        Ok(AddedDevice { render_node })
    }

    /// Returns the device's event source token and whether it hosted the renderer, in which
    /// case the caller must drop the renderer too.
    pub fn remove_device(
        &mut self,
        dev: DevId,
        physically_removed: bool,
    ) -> anyhow::Result<Option<(Option<RegistrationToken>, bool)>> {
        if let Some(device) = self.devices.get(&dev).filter(|_| !physically_removed) {
            // Configuration can remove a card that is still scanning out. Its
            // client-buffer guards cannot be retired until every plane is off.
            let mut failure = None;
            for surface in device.surfaces.values() {
                if let Err(err) = surface
                    .compositor
                    .surface()
                    .disable()
                    .context("disabling output of removed device")
                {
                    failure.get_or_insert(err);
                }
            }
            if let Some(err) = failure {
                return Err(err);
            }
        }
        let device = self.devices.remove(&dev);
        let render_only = self.render_only.remove(&dev);
        if device.is_none() && !render_only {
            return Ok(None);
        }
        let was_renderer = self.renderer_dev == Some(dev);
        if was_renderer {
            self.renderer_dev = None;
            self.renderer_node = None;
            self.renderer_gbm = None;
        }
        Ok(Some((device.map(|d| d.token), was_renderer)))
    }

    pub fn pause(&mut self) {
        for device in self.devices.values_mut() {
            device.drm.pause();
        }
    }

    pub fn resume(&mut self, force_disable: bool) {
        for device in self.devices.values_mut() {
            if let Err(err) = device.drm.activate(force_disable) {
                warn!("error activating DRM device: {err:?}");
            }
            for surface in device.surfaces.values_mut() {
                // The connector color state (max bpc, HDR signalling) re-asserts itself via the
                // compositor's pending state on the next commit.
                if let Some(gamma_props) = &surface.gamma_props {
                    if let Err(err) = gamma_props.restore_gamma(&device.drm) {
                        warn!("error restoring gamma: {err:?}");
                    }
                }
                if let Some(ctm_props) = &mut surface.ctm_props {
                    let res = match surface.pending_ctm.take() {
                        Some(ctm) => ctm_props.set_ctm(&device.drm, ctm.as_ref()),
                        None => ctm_props.restore_ctm(&device.drm),
                    };
                    if let Err(err) = res {
                        warn!("error restoring CTM: {err:?}");
                    }
                }
            }
        }
    }

    /// Every surface's next frame is rendered and committed in full.
    pub fn redraw_all(&mut self) {
        for device in self.devices.values_mut() {
            for surface in device.surfaces.values_mut() {
                surface.compositor.reset_buffers();
            }
        }
    }

    fn device(&mut self, dev: DevId) -> anyhow::Result<&mut Device> {
        self.devices.get_mut(&dev).context("unknown device")
    }

    fn surface(&mut self, output: OutputRef) -> anyhow::Result<(&mut Device, crtc::Handle)> {
        let crtc = crtc_handle(output.crtc)?;
        let device = self.device(output.dev)?;
        ensure!(device.surfaces.contains_key(&crtc), "output is not enabled");
        Ok((device, crtc))
    }

    /// Re-reads connectors. Disconnected outputs are torn down here; the core learns about
    /// them from the reply.
    pub fn rescan(&mut self, dev: DevId) -> anyhow::Result<Event> {
        if self.render_only.contains(&dev) {
            return Ok(Event::Scan {
                connected: Vec::new(),
                changed: Vec::new(),
                disconnected: Vec::new(),
            });
        }
        let device = self.device(dev)?;
        let scan = device
            .drm_scanner
            .scan_connectors(&device.drm)
            .context("error scanning connectors")?;

        let mut connected = Vec::new();
        let mut changed = Vec::new();
        let mut disconnected = Vec::new();
        for event in scan {
            match event {
                DrmScanEvent::Connected {
                    connector,
                    crtc: Some(crtc),
                } => connected.push(device.connector_info(dev, &connector, crtc)),
                DrmScanEvent::Changed {
                    connector,
                    crtc: Some(crtc),
                } => changed.push(device.connector_info(dev, &connector, crtc)),
                DrmScanEvent::Disconnected {
                    crtc: Some(crtc), ..
                } => {
                    device.surfaces.remove(&crtc);
                    disconnected.push(output_ref(dev, crtc));
                }
                _ => (),
            }
        }
        Ok(Event::Scan {
            connected,
            changed,
            disconnected,
        })
    }

    pub fn cleanup(&mut self, dev: DevId, off: &[u32]) -> anyhow::Result<()> {
        if self.render_only.contains(&dev) {
            return Ok(());
        }
        let device = self.device(dev)?;
        let off: HashSet<u32> = off.iter().copied().collect();
        device.cleanup_mismatching_resources(&|crtc, _| off.contains(&u32::from(crtc)))?;
        for surface in device.surfaces.values_mut() {
            if let Err(err) = surface.compositor.reset_state() {
                warn!("error resetting DrmCompositor state: {err:?}");
            }
            surface.compositor.reset_buffers();
            surface.dpms_off = false;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enable_output(
        &mut self,
        exec: &mut Executor,
        output: OutputRef,
        connector: u32,
        mode: &ModeDesc,
        vrr: bool,
        color: ColorState,
        clear: bool,
        prefer_10bit: bool,
    ) -> anyhow::Result<Event> {
        let debug_tint = self.debug_tint;
        let crtc = crtc_handle(output.crtc)?;
        let connector = connector_handle(connector)?;
        let renderer = exec.renderer()?;
        let renderer_gbm = self.renderer_gbm().context("no rendering device")?;
        let renderer_node = self.renderer_node();
        let device = self
            .devices
            .get_mut(&output.dev)
            .context("unknown device")?;
        ensure!(
            !device.surfaces.contains_key(&crtc),
            "output is already enabled"
        );
        let mode = DrmMode::from(mode);

        // The connector color state (HDR signalling, max bpc) is staged on the compositor
        // below and rides the initial modeset; committing it standalone hangs some drivers.

        let mut gamma_props = GammaProps::new(&device.drm, crtc)
            .map_err(|err| debug!("couldn't get gamma properties: {err:?}"))
            .ok();
        let res = if let Some(gamma_props) = &mut gamma_props {
            gamma_props.set_gamma(&device.drm, None)
        } else {
            set_gamma_for_crtc(&device.drm, crtc, None)
        };
        if let Err(err) = res {
            debug!("couldn't reset gamma: {err:?}");
        }

        let mut ctm_props = CtmProps::new(&device.drm, crtc)
            .map_err(|err| debug!("couldn't get CTM properties: {err:?}"))
            .ok();
        if let Some(ctm_props) = &mut ctm_props {
            if let Err(err) = ctm_props.set_ctm(&device.drm, None) {
                debug!("couldn't reset CTM: {err:?}");
            }
        }

        let surface = device
            .drm
            .create_surface(crtc, mode, &[connector])
            .context("error creating DRM surface")?;

        let vrr_supported = match surface.vrr_supported(connector) {
            Ok(VrrSupport::Supported | VrrSupport::RequiresModeset) => {
                if let Err(err) = surface.use_vrr(vrr) {
                    warn!("error setting VRR: {err:?}");
                }
                true
            }
            Ok(VrrSupport::NotSupported) => {
                let _ = surface.use_vrr(false);
                false
            }
            Err(err) => {
                warn!("error querying for VRR support: {err:?}");
                false
            }
        };
        let vrr_setting = vrr_supported && vrr;

        // A device that renders on the renderer's GPU allocates its own scanout buffers; any
        // other device is display-only and scans out buffers allocated on the rendering device.
        let display_only = device.render_node.is_none() || device.render_node != renderer_node;
        let allocator = ExplicitGbmAllocator(GbmAllocator::new(
            if display_only {
                renderer_gbm
            } else {
                device.gbm.clone()
            },
            GbmBufferFlags::RENDERING | GbmBufferFlags::SCANOUT,
        ));
        let exporter_node = if display_only {
            None
        } else {
            device.render_node
        };
        let render_formats = renderer
            .dmabuf_render_formats()
            .iter()
            .copied()
            .filter(|format| {
                if display_only {
                    return format.modifier == Modifier::Linear;
                }
                // CCS modifiers can't be scanned out.
                !matches!(
                    format.modifier,
                    Modifier::I915_y_tiled_ccs
                        | Modifier::Unrecognized(0x100000000000005)
                        | Modifier::I915_y_tiled_gen12_rc_ccs
                        | Modifier::I915_y_tiled_gen12_mc_ccs
                        | Modifier::Unrecognized(0x100000000000008)
                        | Modifier::Unrecognized(0x10000000000000a)
                        | Modifier::Unrecognized(0x10000000000000b)
                        | Modifier::Unrecognized(0x10000000000000c)
                )
            })
            .collect::<FormatSet>();
        let geometry = OutputGeometry {
            scale: 1.,
            transform: convert::transform(Transform::Normal),
        };

        // 10-bit formats go first on outputs that asked for them. The display side proves a
        // format by allocating and test-committing; `buffer_test` proves the renderer can bind
        // it, because some drivers scan out AR30 but can't render into it (or vice versa).
        let color_formats: Vec<Fourcc> = if prefer_10bit {
            TEN_BIT_COLOR_FORMATS
                .into_iter()
                .chain(SDR_COLOR_FORMATS)
                .collect()
        } else {
            SDR_COLOR_FORMATS.to_vec()
        };
        let mode_size = mode_size(&mode);
        let mut make_compositor = |device: &Device,
                                   surface: DrmSurface,
                                   render_formats: FormatSet|
         -> anyhow::Result<GbmDrmCompositor> {
            DrmCompositor::new_with_buffer_test(
                mode_source(&mode, geometry),
                surface,
                None,
                allocator.clone(),
                GbmFramebufferExporter::new(device.gbm.clone(), exporter_node.into()),
                color_formats.iter().copied(),
                render_formats,
                device.drm.cursor_size(),
                Some(device.gbm.clone()),
                |buffer: &GbmBuffer| test_render(renderer, buffer, mode_size),
            )
            .map_err(|err| anyhow!("{err:?}"))
        };

        let mut compositor = match make_compositor(device, surface, render_formats.clone()) {
            Ok(x) => x,
            Err(err) => {
                warn!("error creating DRM compositor, will try with invalid modifier: {err:?}");
                let render_formats = render_formats
                    .iter()
                    .copied()
                    .filter(|format| format.modifier == Modifier::Invalid)
                    .collect::<FormatSet>();
                let surface = device
                    .drm
                    .create_surface(crtc, mode, &[connector])
                    .context("error creating DRM surface")?;
                if let Err(err) = surface.use_vrr(vrr_setting) {
                    warn!("error setting VRR: {err:?}");
                }
                make_compositor(device, surface, render_formats)
                    .context("error creating DRM compositor")?
            }
        };
        if prefer_10bit && !TEN_BIT_COLOR_FORMATS.contains(&compositor.format()) {
            warn!("no usable 10-bit scanout format; using an 8-bit framebuffer");
        }
        debug!(format = ?compositor.format(), "created DRM compositor");

        // Stage the initial connector color state so it rides the initial modeset.
        if let Err(err) = compositor.use_color_state(connector_color_state(color)) {
            warn!("error staging initial connector color state: {err:?}");
        }

        if debug_tint {
            compositor.set_debug_flags(DebugFlags::TINT);
        }
        let mut dpms_off = false;
        if clear {
            match compositor.clear() {
                Ok(()) => {
                    compositor.reset_buffers();
                    dpms_off = true;
                }
                Err(err) => warn!("error clearing drm surface: {err:?}"),
            }
        }

        let vrr_enabled = compositor.vrr_enabled();
        device.surfaces.insert(
            crtc,
            Surface {
                connector,
                compositor,
                gamma_props,
                ctm_props,
                pending_ctm: None,
                last_blend: None,
                geometry,
                elements: NodeTracks::default(),
                telemetry: OutputGpuTelemetry {
                    output,
                    ..Default::default()
                },
                dpms_off,
            },
        );

        Ok(Event::OutputState {
            output,
            mode: ModeDesc::from(mode),
            vrr_enabled,
            vrr_supported,
            max_bpc: read_max_bpc(&device.drm, connector),
        })
    }

    pub fn disable_output(&mut self, output: OutputRef) -> anyhow::Result<()> {
        let crtc = crtc_handle(output.crtc)?;
        let device = self.device(output.dev)?;
        if let Some(surface) = device.surfaces.get(&crtc) {
            // The core releases client buffers after our acknowledgement. Do not
            // acknowledge or forget the plane state if KMS still uses those buffers.
            surface
                .compositor
                .surface()
                .disable()
                .context("disabling CRTC")?;
        }
        device.surfaces.remove(&crtc);
        Ok(())
    }

    fn output_state(device: &Device, output: OutputRef, crtc: crtc::Handle) -> Event {
        let surface = &device.surfaces[&crtc];
        let vrr_supported = matches!(
            surface.compositor.vrr_supported(surface.connector),
            Ok(VrrSupport::Supported | VrrSupport::RequiresModeset)
        );
        Event::OutputState {
            output,
            mode: ModeDesc::from(surface.compositor.pending_mode()),
            vrr_enabled: surface.compositor.vrr_enabled(),
            vrr_supported,
            max_bpc: read_max_bpc(&device.drm, surface.connector),
        }
    }

    pub fn set_mode(&mut self, output: OutputRef, mode: &ModeDesc) -> anyhow::Result<Event> {
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        let mode = DrmMode::from(mode);
        surface
            .compositor
            .use_mode(mode)
            .context("error changing mode")?;
        surface
            .compositor
            .set_output_mode_source(mode_source(&mode, surface.geometry));
        Ok(Self::output_state(device, output, crtc))
    }

    pub fn set_vrr(&mut self, output: OutputRef, enable: bool) -> anyhow::Result<Event> {
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        if let Err(err) = surface.compositor.use_vrr(enable) {
            warn!("error setting VRR: {err:?}");
        }
        Ok(Self::output_state(device, output, crtc))
    }

    /// Stages the connector color state for the next commit (smithay tests it with a
    /// TEST_ONLY commit first, so a rejected state errors here).
    pub fn set_color_state(
        &mut self,
        output: OutputRef,
        state: ColorState,
    ) -> anyhow::Result<Event> {
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        let desired = connector_color_state(state);
        if surface.compositor.pending_color_state() != desired {
            surface
                .compositor
                .use_color_state(desired)
                .map_err(|err| anyhow!("error setting connector color state: {err}"))?;
            debug!(hdr = state.hdr.is_some(), max_bpc = ?state.max_bpc, "staged color state");
        }
        Ok(Self::output_state(device, output, crtc))
    }

    pub fn set_ctm(&mut self, output: OutputRef, matrix: Option<[f64; 9]>) -> anyhow::Result<()> {
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        if !device.drm.is_active() {
            surface.pending_ctm = Some(matrix);
            return Ok(());
        }
        match &mut surface.ctm_props {
            Some(ctm_props) => ctm_props.set_ctm(&device.drm, matrix.as_ref()),
            // No CTM support on this CRTC.
            None => Ok(()),
        }
    }

    pub fn set_geometry(
        &mut self,
        output: OutputRef,
        geometry: OutputGeometry,
    ) -> anyhow::Result<()> {
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        if surface.geometry != geometry {
            surface.geometry = geometry;
            let mode = surface.compositor.pending_mode();
            surface
                .compositor
                .set_output_mode_source(mode_source(&mode, geometry));
            // Everything moved; the old damage history is meaningless.
            surface.elements.clear();
        }
        Ok(())
    }

    pub fn set_gamma(&mut self, output: OutputRef, ramp: Option<&[u16]>) -> anyhow::Result<()> {
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        if let Some(gamma_props) = &mut surface.gamma_props {
            gamma_props.set_gamma(&device.drm, ramp)
        } else {
            set_gamma_for_crtc(&device.drm, crtc, ramp)
        }
    }

    pub fn clear_outputs(&mut self) -> anyhow::Result<()> {
        let mut failure = None;
        for device in self.devices.values_mut() {
            if !device.drm.is_active() {
                continue;
            }
            for surface in device.surfaces.values_mut() {
                if surface.dpms_off {
                    continue;
                }
                // On atomic KMS, `DrmCompositor::clear()` invokes `AtomicDrmSurface::disable()`,
                // committing CRTC ACTIVE=0, MODE_ID=0, connector CRTC_ID=0, and disabling all
                // planes with ALLOW_MODESET while keeping `pending` intact for re-enable.
                match surface
                    .compositor
                    .clear()
                    .context("disabling DRM surface (DPMS off)")
                {
                    Ok(()) => {
                        // Force age 0 on the wake-up frame so the primary plane always renders a
                        // fresh framebuffer with a valid sync fence.
                        surface.compositor.reset_buffers();
                        surface.dpms_off = true;
                    }
                    Err(err) => {
                        failure.get_or_insert(err);
                    }
                }
            }
        }
        match failure {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn set_debug_tint(&mut self, enable: bool) {
        self.debug_tint = enable;
        for device in self.devices.values_mut() {
            for surface in device.surfaces.values_mut() {
                let mut flags = surface.compositor.debug_flags();
                flags.set(DebugFlags::TINT, enable);
                surface.compositor.set_debug_flags(flags);
            }
        }
    }

    /// Draws the frame the core recorded for `output` and queues it for scanout. Returns
    /// whether anything was submitted plus what happened to each element.
    /// Allocates a render buffer on the primary device (for screencast / capture targets).
    pub fn allocate_dmabuf(
        &self,
        width: u32,
        height: u32,
        format: u32,
        modifiers: &[u64],
    ) -> anyhow::Result<Dmabuf> {
        let gbm = self.renderer_gbm().context("no rendering device")?;
        let fourcc = Fourcc::try_from(format).map_err(|_| anyhow!("unknown fourcc {format:#x}"))?;
        allocate_gbm_dmabuf(&gbm, width, height, fourcc, modifiers)
    }

    /// GBM handle of the rendering device, for allocating outside `DrmState`.
    pub fn renderer_gbm(&self) -> Option<GbmDevice<DeviceFd>> {
        self.renderer_gbm.clone()
    }

    /// The render node the renderer is on.
    fn renderer_node(&self) -> Option<DrmNode> {
        self.renderer_node
    }

    pub fn telemetry(&self, exec: &Executor) -> GpuTelemetry {
        let mut outputs: Vec<OutputGpuTelemetry> = self
            .devices
            .values()
            .flat_map(|dev| dev.surfaces.values().map(|s| s.telemetry.clone()))
            .collect();
        outputs.sort_by_key(|o| o.output);
        GpuTelemetry {
            vello: exec.renderer.as_ref().map(|r| r.telemetry()),
            outputs,
        }
    }

    pub fn present(
        &mut self,
        exec: &mut Executor,
        output: OutputRef,
        frame: u64,
        flags: PresentFlags,
    ) -> anyhow::Result<(bool, Vec<ElementState>, Option<OwnedFd>)> {
        let _span = tracy_client::span!("DrmState::present");
        let (device, crtc) = self.surface(output)?;
        let surface = device.surfaces.get_mut(&crtc).unwrap();
        ensure!(device.drm.is_active(), "device is inactive");

        if surface.dpms_off {
            // Re-sync kernel CRTC state and recreate mode/HDR property blobs before re-enabling
            // the display pipe (ACTIVE 0 -> 1), so waking up after DPMS off (or suspend while off)
            // always performs a clean full atomic modeset commit.
            if let Err(err) = surface.compositor.reset_state() {
                warn!("error resetting DrmCompositor state on DPMS wake: {err:?}");
            }
            if let Some(gamma_props) = &surface.gamma_props {
                if gamma_props.previous_blob.is_some() {
                    if let Err(err) = gamma_props.restore_gamma(&device.drm) {
                        warn!("error restoring gamma on DPMS wake: {err:?}");
                    }
                }
            }
            if let Some(ctm_props) = &mut surface.ctm_props {
                if let Some(ctm) = surface.pending_ctm.take() {
                    if let Err(err) = ctm_props.set_ctm(&device.drm, ctm.as_ref()) {
                        warn!("error applying pending CTM on DPMS wake: {err:?}");
                    }
                } else if ctm_props.previous_blob.is_some() {
                    if let Err(err) = ctm_props.restore_ctm(&device.drm) {
                        warn!("error restoring CTM on DPMS wake: {err:?}");
                    }
                }
            }
        }

        let frame_rec = exec
            .output_frames
            .remove(&output)
            .context("no frame recorded for this output")?;
        let blend = frame_rec.blend;
        if surface.last_blend != Some(blend) {
            surface.last_blend = Some(blend);
            surface.compositor.reset_buffers();
        }

        surface
            .elements
            .update(frame_rec.generation, &frame_rec.nodes);
        let id_map = surface.elements.id_map();
        let storages = scene::node_storages(&mut exec.tables.borrow_mut(), &frame_rec.nodes, blend);
        // smithay wants elements top to bottom; the core sends bottom to top.
        let elements =
            scene::scene_elements(&surface.elements, &frame_rec.nodes, &storages, &exec.tables);

        let mut frame_flags = FrameFlags::empty();
        if flags.primary_scanout {
            frame_flags |= if flags.primary_scanout_any_format {
                FrameFlags::ALLOW_PRIMARY_PLANE_SCANOUT_ANY
            } else {
                FrameFlags::ALLOW_PRIMARY_PLANE_SCANOUT
            };
        }
        if flags.overlay_planes {
            frame_flags |= FrameFlags::ALLOW_OVERLAY_PLANE_SCANOUT;
        }
        if flags.cursor_plane {
            frame_flags |= FrameFlags::ALLOW_CURSOR_PLANE_SCANOUT;
        }
        if flags.skip_cursor_only_updates {
            frame_flags |= FrameFlags::SKIP_CURSOR_ONLY_UPDATES;
        }

        let renderer = exec.renderer.as_mut().context("no renderer yet")?;
        renderer.set_blend(blend);
        let res = surface
            .compositor
            .render_frame(renderer, &elements, [0.; 4], frame_flags);
        if blend.is_some() {
            renderer.set_blend(None);
        }
        let res = res.map_err(|err| anyhow!("error rendering frame: {err}"))?;

        let states = res
            .states
            .states
            .iter()
            .filter_map(|(id, state)| {
                Some(ElementState {
                    id: *id_map.get(id)?,
                    presentation: match state.presentation_state {
                        RenderElementPresentationState::Rendering { .. } => Presentation::Rendering,
                        RenderElementPresentationState::ZeroCopy => Presentation::ZeroCopy,
                        RenderElementPresentationState::Skipped => Presentation::Skipped,
                    },
                    visible_area: state.visible_area as u64,
                })
            })
            .collect();

        let mut release_fence: Option<OwnedFd> = None;
        let is_direct_scanout = matches!(res.primary_element, PrimaryPlaneElement::Element(_));
        if let PrimaryPlaneElement::Swapchain(element) = &res.primary_element {
            if res.needs_sync() {
                let _span = tracy_client::span!("wait for completion");
                let sync_start = Instant::now();
                if let Err(err) = element.sync.wait() {
                    warn!("error waiting for frame completion: {err:?}");
                }
                surface.telemetry.cpu_sync_waits += 1;
                surface.telemetry.cpu_sync_wait_ns = surface
                    .telemetry
                    .cpu_sync_wait_ns
                    .saturating_add(sync_start.elapsed().as_nanos() as u64);
            }
            if !res.is_empty {
                release_fence = element.sync.export();
            }
        }
        if res.is_empty {
            surface.telemetry.empty_frames += 1;
            return Ok((false, states, None));
        }
        drop(res);
        if let Err(err) = surface.compositor.queue_frame(frame) {
            // Anything but "a flip is still pending" means the compositor's idea of the CRTC
            // state is stale (e.g. something else disabled it); re-read it so the next frame
            // does a full commit instead of failing the same way forever.
            let busy = matches!(
                &err,
                FrameError::DrmError(DrmError::Access(access))
                    if access.source.raw_os_error() == Some(libc::EBUSY)
            );
            if busy {
                surface.telemetry.queue_busy_errors += 1;
            } else {
                surface.telemetry.queue_other_errors += 1;
                warn!("error queueing frame, resetting the DRM surface state: {err}");
                if let Err(err) = surface.compositor.reset_state() {
                    warn!("error resetting DrmCompositor state: {err:?}");
                }
            }
            bail!("error queueing frame: {err}");
        }
        surface.dpms_off = false;
        if is_direct_scanout {
            surface.telemetry.direct_scanout_frames += 1;
        } else {
            surface.telemetry.composited_frames += 1;
        }
        Ok((true, states, release_fence))
    }

    /// Returns the event to forward to the core.
    pub fn on_vblank(
        &mut self,
        dev: DevId,
        crtc: crtc::Handle,
        meta: DrmEventMetadata,
    ) -> Option<Event> {
        let device = self.devices.get_mut(&dev)?;
        let surface = device.surfaces.get_mut(&crtc)?;
        let frame = match surface.compositor.frame_submitted() {
            Ok(frame) => frame,
            Err(err) => {
                warn!("error marking frame as submitted: {err}");
                None
            }
        };
        let time_ns = match meta.time {
            DrmEventTime::Monotonic(time) => Some(time.as_nanos() as u64),
            DrmEventTime::Realtime(_) => None,
        };
        Some(Event::Notify(super::protocol::GpuEvent::VBlank {
            output: output_ref(dev, crtc),
            sequence: meta.sequence as u64,
            time_ns,
            frame,
        }))
    }
}

impl Device {
    fn connector_info(
        &self,
        dev: DevId,
        connector: &connector::Info,
        crtc: crtc::Handle,
    ) -> ConnectorInfo {
        let name = format_connector_name(connector);
        let edid = get_edid_info(&self.drm, connector.handle())
            .map_err(|err| warn!("error getting EDID info for {name}: {err:?}"))
            .ok();
        let props = ConnectorProperties::try_new(&self.drm, connector.handle()).ok();
        let panel_orientation = props
            .as_ref()
            .and_then(|p| p.get_panel_orientation().ok())
            .map(convert::transform);
        let max_bpc = read_max_bpc(&self.drm, connector.handle());
        let max_bpc_range = props.as_ref().and_then(|p| p.max_bpc_range());
        let hdr = hdr_caps(props.as_ref(), edid.as_ref());
        let non_desktop = find_drm_property(&self.drm, connector.handle(), "non-desktop")
            .and_then(|(_, info, value)| info.value_type().convert_value(value).as_boolean())
            .unwrap_or(false);
        let gamma_size = match GammaProps::new(&self.drm, crtc) {
            Ok(props) => props.gamma_size(&self.drm).unwrap_or(0),
            Err(_) => self
                .drm
                .get_crtc(crtc)
                .map(|c| c.gamma_length())
                .unwrap_or(0),
        };
        ConnectorInfo {
            output: output_ref(dev, crtc),
            connector: connector.handle().into(),
            name,
            make: edid.as_ref().and_then(|e| e.make()),
            model: edid.as_ref().and_then(|e| e.model()),
            serial: edid.as_ref().and_then(|e| e.serial()),
            physical_size_mm: connector.size(),
            modes: connector
                .modes()
                .iter()
                .map(|m| ModeDesc::from(*m))
                .collect(),
            vrr_capable: is_vrr_capable(&self.drm, connector.handle()),
            non_desktop,
            panel_orientation,
            max_bpc,
            max_bpc_range,
            hdr,
            gamma_size,
        }
    }

    fn cleanup_mismatching_resources(
        &self,
        should_be_off: &dyn Fn(crtc::Handle, &connector::Info) -> bool,
    ) -> anyhow::Result<()> {
        let _span = tracy_client::span!("Device::cleanup_mismatching_resources");

        let res_handles = self
            .drm
            .resource_handles()
            .context("error getting plane handles")?;
        let plane_handles = self
            .drm
            .plane_handles()
            .context("error getting plane handles")?;

        let mut req = AtomicModeReq::new();

        // CRTCs we will disable; connectors that keep their CRTC are removed below.
        let mut cleanup = HashSet::<crtc::Handle>::new();
        cleanup.extend(res_handles.crtcs());

        for (conn, info) in self.drm_scanner.connectors() {
            if let Some(crtc) = self.drm_scanner.crtc_for_connector(conn) {
                let mut has_different_crtc = false;
                if let Some(enc) = info.current_encoder() {
                    match self.drm.get_encoder(enc) {
                        Ok(enc) => {
                            if let Some(current_crtc) = enc.crtc() {
                                if current_crtc != crtc {
                                    has_different_crtc = true;
                                }
                            }
                        }
                        Err(err) => {
                            debug!("couldn't get encoder: {err:?}");
                            has_different_crtc = true;
                        }
                    }
                }

                if !has_different_crtc && !should_be_off(crtc, info) {
                    cleanup.remove(&crtc);
                    continue;
                }
            }

            let Some((crtc_id, _, _)) = find_drm_property(&self.drm, *conn, "CRTC_ID") else {
                debug!("couldn't find connector CRTC_ID property");
                continue;
            };
            req.add_property(*conn, crtc_id, property::Value::CRTC(None));
        }

        if !self.drm.is_atomic() {
            for crtc in res_handles.crtcs() {
                #[allow(deprecated)]
                let _ = self.drm.set_cursor(*crtc, Option::<&DumbBuffer>::None);
            }
            for crtc in cleanup {
                let _ = self.drm.set_crtc(crtc, None, (0, 0), &[], None);
            }
            return Ok(());
        }

        let is_primary = |plane: plane::Handle| {
            if let Some((_, info, value)) = find_drm_property(&self.drm, plane, "type") {
                match info.value_type().convert_value(value) {
                    property::Value::Enum(Some(val)) => val.value() == PlaneType::Primary as u64,
                    _ => false,
                }
            } else {
                debug!("couldn't find plane type property");
                false
            }
        };

        for plane in plane_handles {
            let info = match self.drm.get_plane(plane) {
                Ok(x) => x,
                Err(err) => {
                    debug!("error getting plane: {err:?}");
                    continue;
                }
            };
            let Some(crtc) = info.crtc() else {
                continue;
            };
            if !cleanup.contains(&crtc) && is_primary(plane) {
                continue;
            }
            let Some((crtc_id, _, _)) = find_drm_property(&self.drm, plane, "CRTC_ID") else {
                debug!("couldn't find plane CRTC_ID property");
                continue;
            };
            let Some((fb_id, _, _)) = find_drm_property(&self.drm, plane, "FB_ID") else {
                debug!("couldn't find plane FB_ID property");
                continue;
            };
            req.add_property(plane, crtc_id, property::Value::CRTC(None));
            req.add_property(plane, fb_id, property::Value::Framebuffer(None));
        }

        for crtc in cleanup {
            let Some((mode_id, _, _)) = find_drm_property(&self.drm, crtc, "MODE_ID") else {
                debug!("couldn't find CRTC MODE_ID property");
                continue;
            };
            let Some((active, _, _)) = find_drm_property(&self.drm, crtc, "ACTIVE") else {
                debug!("couldn't find CRTC ACTIVE property");
                continue;
            };
            req.add_property(crtc, mode_id, property::Value::Unknown(0));
            req.add_property(crtc, active, property::Value::Boolean(false));
        }

        self.drm
            .atomic_commit(AtomicCommitFlags::ALLOW_MODESET, req)
            .context("error doing atomic commit")?;
        Ok(())
    }
}

/// Allocates a GBM render buffer and exports it as a dmabuf. A lone `Invalid` modifier means
/// "no modifiers" (implicit layout).
/// Binds a candidate scanout buffer and clears it, so a format the renderer can't use is
/// rejected before an output is built on it.
fn test_render(
    renderer: &mut VelloRenderer,
    buffer: &GbmBuffer,
    size: Size<i32, Physical>,
) -> Result<(), String> {
    let mut dmabuf = buffer.export().map_err(|err| format!("export: {err}"))?;
    let mut fb = renderer
        .bind(&mut dmabuf)
        .map_err(|err| format!("bind: {err}"))?;
    let mut frame = renderer
        .render(&mut fb, size, Transform::Normal)
        .map_err(|err| format!("render: {err}"))?;
    frame
        .clear(Color32F::TRANSPARENT, &[Rectangle::from_size(size)])
        .map_err(|err| format!("clear: {err}"))?;
    let sync = frame.finish().map_err(|err| format!("finish: {err}"))?;
    sync.wait().map_err(|err| format!("wait: {err:?}"))?;
    Ok(())
}

pub fn allocate_gbm_dmabuf(
    gbm: &GbmDevice<DeviceFd>,
    width: u32,
    height: u32,
    fourcc: Fourcc,
    modifiers: &[u64],
) -> anyhow::Result<Dmabuf> {
    let flags = GbmBufferFlags::RENDERING;
    let buffer = if modifiers.len() == 1 && Modifier::from(modifiers[0]) == Modifier::Invalid {
        let bo = gbm
            .create_buffer_object::<()>(width, height, fourcc, flags)
            .context("error creating GBM buffer object")?;
        GbmBuffer::from_bo(bo, true)
    } else {
        let modifiers = modifiers
            .iter()
            .map(|m| Modifier::from(*m))
            .filter(|m| *m != Modifier::Invalid);
        let bo = gbm
            .create_buffer_object_with_modifiers2::<()>(width, height, fourcc, modifiers, flags)
            .context("error creating GBM buffer object")?;
        GbmBuffer::from_bo(bo, false)
    };
    buffer
        .export()
        .context("error exporting GBM buffer object as dmabuf")
}

impl GammaProps {
    fn new(device: &DrmDevice, crtc: crtc::Handle) -> anyhow::Result<Self> {
        let mut gamma_lut = None;
        let mut gamma_lut_size = None;

        let props = device
            .get_properties(crtc)
            .context("error getting properties")?;
        for (prop, _) in props {
            let Ok(info) = device.get_property(prop) else {
                continue;
            };
            let Ok(name) = info.name().to_str() else {
                continue;
            };
            match name {
                "GAMMA_LUT" => {
                    ensure!(
                        matches!(info.value_type(), property::ValueType::Blob),
                        "wrong GAMMA_LUT value type"
                    );
                    gamma_lut = Some(prop);
                }
                "GAMMA_LUT_SIZE" => {
                    ensure!(
                        matches!(info.value_type(), property::ValueType::UnsignedRange(_, _)),
                        "wrong GAMMA_LUT_SIZE value type"
                    );
                    gamma_lut_size = Some(prop);
                }
                _ => (),
            }
        }

        Ok(Self {
            crtc,
            gamma_lut: gamma_lut.context("missing GAMMA_LUT property")?,
            gamma_lut_size: gamma_lut_size.context("missing GAMMA_LUT_SIZE property")?,
            previous_blob: None,
        })
    }

    fn gamma_size(&self, device: &DrmDevice) -> anyhow::Result<u32> {
        let value = get_drm_property(device, self.crtc, self.gamma_lut_size)
            .context("missing GAMMA_LUT_SIZE property")?;
        Ok(value as u32)
    }

    fn set_gamma(&mut self, device: &DrmDevice, gamma: Option<&[u16]>) -> anyhow::Result<()> {
        let _span = tracy_client::span!("GammaProps::set_gamma");

        let blob = if let Some(gamma) = gamma {
            let gamma_size = self
                .gamma_size(device)
                .context("error getting gamma size")? as usize;
            ensure!(gamma.len() == gamma_size * 3, "wrong gamma length");

            #[allow(non_camel_case_types)]
            #[repr(C)]
            #[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
            pub struct drm_color_lut {
                pub red: u16,
                pub green: u16,
                pub blue: u16,
                pub reserved: u16,
            }

            let (red, rest) = gamma.split_at(gamma_size);
            let (blue, green) = rest.split_at(gamma_size);
            let mut data = zip(zip(red, blue), green)
                .map(|((&red, &green), &blue)| drm_color_lut {
                    red,
                    green,
                    blue,
                    reserved: 0,
                })
                .collect::<Vec<_>>();
            let data = cast_slice_mut(&mut data);

            let blob = drm_ffi::mode::create_property_blob(device.as_fd(), data)
                .context("error creating property blob")?;
            NonZeroU64::new(u64::from(blob.blob_id))
        } else {
            None
        };

        {
            let blob = blob.map(NonZeroU64::get).unwrap_or(0);
            device
                .set_property(
                    self.crtc,
                    self.gamma_lut,
                    property::Value::Blob(blob).into(),
                )
                .context("error setting GAMMA_LUT")
                .inspect_err(|_| {
                    if blob != 0 {
                        if let Err(err) = device.destroy_property_blob(blob) {
                            warn!("error destroying GAMMA_LUT property blob: {err:?}");
                        }
                    }
                })?;
        }

        if let Some(blob) = mem::replace(&mut self.previous_blob, blob) {
            if let Err(err) = device.destroy_property_blob(blob.get()) {
                warn!("error destroying previous GAMMA_LUT blob: {err:?}");
            }
        }
        Ok(())
    }

    fn restore_gamma(&self, device: &DrmDevice) -> anyhow::Result<()> {
        let blob = self.previous_blob.map(NonZeroU64::get).unwrap_or(0);
        device
            .set_property(
                self.crtc,
                self.gamma_lut,
                property::Value::Blob(blob).into(),
            )
            .context("error setting GAMMA_LUT")?;
        Ok(())
    }
}

fn find_drm_property(
    drm: &DrmDevice,
    resource: impl ResourceHandle,
    name: &str,
) -> Option<(property::Handle, property::Info, property::RawValue)> {
    let props = match drm.get_properties(resource) {
        Ok(props) => props,
        Err(err) => {
            warn!("error getting properties: {err:?}");
            return None;
        }
    };
    props.into_iter().find_map(|(handle, value)| {
        let info = drm.get_property(handle).ok()?;
        let n = info.name().to_str().ok()?;
        (n == name).then_some((handle, info, value))
    })
}

fn get_drm_property(
    drm: &DrmDevice,
    resource: impl ResourceHandle,
    prop: property::Handle,
) -> Option<property::RawValue> {
    let props = match drm.get_properties(resource) {
        Ok(props) => props,
        Err(err) => {
            warn!("error getting properties: {err:?}");
            return None;
        }
    };
    props
        .into_iter()
        .find_map(|(handle, value)| (handle == prop).then_some(value))
}

fn get_edid_info(
    device: &DrmDevice,
    connector: connector::Handle,
) -> anyhow::Result<libdisplay_info::info::Info> {
    let (_, info, value) =
        find_drm_property(device, connector, "EDID").context("no EDID property")?;
    let blob = info
        .value_type()
        .convert_value(value)
        .as_blob()
        .context("EDID was not blob type")?;
    let data = device
        .get_property_blob(blob)
        .context("error getting EDID blob value")?;
    libdisplay_info::info::Info::parse_edid(&data).context("error parsing EDID")
}

impl ConnectorProperties {
    fn try_new(device: &DrmDevice, connector: connector::Handle) -> anyhow::Result<Self> {
        let prop_vals = device
            .get_properties(connector)
            .context("error getting properties")?;
        let mut properties = Vec::new();
        for (prop, value) in prop_vals {
            let info = device
                .get_property(prop)
                .context("error getting property")?;
            properties.push((info, value));
        }
        Ok(Self { properties })
    }

    fn find(&self, name: &std::ffi::CStr) -> anyhow::Result<&(property::Info, property::RawValue)> {
        self.properties
            .iter()
            .find(|prop| prop.0.name() == name)
            .ok_or_else(|| anyhow!("couldn't find property: {name:?}"))
    }

    fn get_panel_orientation(&self) -> anyhow::Result<Transform> {
        let (info, value) = self.find(c"panel orientation")?;
        match info.value_type().convert_value(*value) {
            property::Value::Enum(Some(val)) => match val.value() {
                0 => Ok(Transform::Normal),
                1 => Ok(Transform::_180),
                2 => Ok(Transform::_90),
                3 => Ok(Transform::_270),
                _ => bail!("panel orientation has invalid value: {:?}", val),
            },
            _ => bail!("panel orientation has wrong value type"),
        }
    }

    fn max_bpc_range(&self) -> Option<(u32, u32)> {
        let (info, _) = self.find(c"max bpc").ok()?;
        match info.value_type() {
            property::ValueType::UnsignedRange(min, max) => Some((min as u32, max as u32)),
            _ => None,
        }
    }

    /// Whether the driver exposes `Colorspace` with a BT2020_RGB choice.
    fn supports_bt2020_rgb(&self) -> bool {
        let Ok((info, _)) = self.find(c"Colorspace") else {
            return false;
        };
        match info.value_type() {
            property::ValueType::Enum(values) => values
                .values()
                .1
                .iter()
                .any(|v| v.name().to_bytes() == b"BT2020_RGB"),
            _ => false,
        }
    }

    fn supports_hdr_metadata(&self) -> bool {
        matches!(
            self.find(c"HDR_OUTPUT_METADATA")
                .map(|(info, _)| info.value_type()),
            Ok(property::ValueType::Blob)
        )
    }
}

/// HDR signalling needs `Colorspace` (with BT2020_RGB) and `HDR_OUTPUT_METADATA` from the
/// driver, plus a sink that accepts the PQ EOTF per its EDID.
fn hdr_caps(
    props: Option<&ConnectorProperties>,
    edid: Option<&libdisplay_info::info::Info>,
) -> HdrCaps {
    let Some(edid) = edid else {
        return HdrCaps::default();
    };
    let hdr = edid.hdr_static_metadata();
    let lum_u16 = |v: f32| v.clamp(0.0, u16::MAX as f32).round() as u16;
    let driver_ok = props.is_some_and(|p| p.supports_bt2020_rgb() && p.supports_hdr_metadata());
    HdrCaps {
        supported: driver_ok && hdr.pq,
        max_luminance: lum_u16(hdr.desired_content_max_luminance),
        // EDID reports cd/m²; the infoframe field is in 0.0001 cd/m² units.
        min_luminance: lum_u16(hdr.desired_content_min_luminance * 10000.),
        max_frame_avg_luminance: lum_u16(hdr.desired_content_max_frame_avg_luminance),
    }
}

fn connector_color_state(state: ColorState) -> ConnectorColorState {
    match state.hdr {
        Some(meta) => ConnectorColorState {
            colorspace: Colorspace::Bt2020Rgb,
            hdr_metadata: Some(HdrOutputMetadata::pq_bt2020(
                meta.max_luminance,
                meta.min_luminance,
                meta.max_cll,
                meta.max_fall,
            )),
            max_bpc: state.max_bpc,
        },
        None => ConnectorColorState {
            colorspace: Colorspace::Default,
            hdr_metadata: None,
            max_bpc: state.max_bpc,
        },
    }
}

impl CtmProps {
    fn new(device: &DrmDevice, crtc: crtc::Handle) -> anyhow::Result<Self> {
        let props = device
            .get_properties(crtc)
            .context("error getting properties")?;
        let mut ctm = None;
        for (prop, _) in props {
            let Ok(info) = device.get_property(prop) else {
                continue;
            };
            if info.name().to_bytes() == b"CTM" {
                ensure!(
                    matches!(info.value_type(), property::ValueType::Blob),
                    "wrong CTM value type"
                );
                ctm = Some(prop);
                break;
            }
        }
        Ok(Self {
            crtc,
            ctm: ctm.context("missing CTM property")?,
            previous_blob: None,
        })
    }

    fn set_ctm(&mut self, device: &DrmDevice, ctm: Option<&[f64; 9]>) -> anyhow::Result<()> {
        let _span = tracy_client::span!("CtmProps::set_ctm");

        let blob = if let Some(matrix) = ctm {
            // The kernel wants S31.32 fixed point with a sign bit.
            fn to_s3132(val: f64) -> u64 {
                let magnitude = (val.abs() * (1u64 << 32) as f64) as u64;
                if val < 0.0 {
                    magnitude | (1u64 << 63)
                } else {
                    magnitude
                }
            }

            #[allow(non_camel_case_types)]
            #[repr(C)]
            #[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
            pub struct drm_color_ctm {
                pub matrix: [u64; 9],
            }

            let mut data = drm_color_ctm {
                matrix: matrix.map(to_s3132),
            };
            let blob = drm_ffi::mode::create_property_blob(
                device.as_fd(),
                bytemuck::bytes_of_mut(&mut data),
            )
            .context("error creating CTM property blob")?;
            NonZeroU64::new(u64::from(blob.blob_id))
        } else {
            None
        };

        let blob_id = blob.map(NonZeroU64::get).unwrap_or(0);
        device
            .set_property(self.crtc, self.ctm, property::Value::Blob(blob_id).into())
            .context("error setting CTM")
            .inspect_err(|_| {
                if blob_id != 0 {
                    if let Err(err) = device.destroy_property_blob(blob_id) {
                        warn!("error destroying CTM property blob: {err:?}");
                    }
                }
            })?;

        if let Some(blob) = mem::replace(&mut self.previous_blob, blob) {
            if let Err(err) = device.destroy_property_blob(blob.get()) {
                warn!("error destroying previous CTM blob: {err:?}");
            }
        }
        Ok(())
    }

    fn restore_ctm(&self, device: &DrmDevice) -> anyhow::Result<()> {
        let blob = self.previous_blob.map(NonZeroU64::get).unwrap_or(0);
        device
            .set_property(self.crtc, self.ctm, property::Value::Blob(blob).into())
            .context("error restoring CTM")?;
        Ok(())
    }
}

fn is_vrr_capable(device: &DrmDevice, connector: connector::Handle) -> Option<bool> {
    let (_, info, value) = find_drm_property(device, connector, "vrr_capable")?;
    info.value_type().convert_value(value).as_boolean()
}

fn set_gamma_for_crtc(
    device: &DrmDevice,
    crtc: crtc::Handle,
    ramp: Option<&[u16]>,
) -> anyhow::Result<()> {
    let info = device.get_crtc(crtc).context("error getting crtc info")?;
    let gamma_length = info.gamma_length() as usize;
    ensure!(gamma_length != 0, "setting gamma is not supported");

    let mut temp;
    let ramp = if let Some(ramp) = ramp {
        ensure!(ramp.len() == gamma_length * 3, "wrong gamma length");
        ramp
    } else {
        temp = vec![0u16; gamma_length * 3];
        let (red, rest) = temp.split_at_mut(gamma_length);
        let (green, blue) = rest.split_at_mut(gamma_length);
        let denom = gamma_length as u64 - 1;
        for (i, ((r, g), b)) in zip(zip(red, green), blue).enumerate() {
            let value = (0xFFFFu64 * i as u64 / denom) as u16;
            *r = value;
            *g = value;
            *b = value;
        }
        &temp
    };

    let (red, ramp) = ramp.split_at(gamma_length);
    let (green, blue) = ramp.split_at(gamma_length);
    device
        .set_gamma(crtc, red, green, blue)
        .context("error setting gamma")?;
    Ok(())
}

fn format_connector_name(connector: &connector::Info) -> String {
    format!(
        "{}-{}",
        connector.interface().as_str(),
        connector.interface_id(),
    )
}
