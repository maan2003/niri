//! Vulkan DMA-buf interop. Never touch imported textures outside an acquire/submit/release bracket.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};

use anyhow::{ensure, Context as _};
use ash::vk;
use smithay::backend::allocator::dmabuf::Dmabuf;
use smithay::backend::allocator::format::FormatSet;
use smithay::backend::allocator::{Buffer, Format, Fourcc, Modifier};
use smithay::backend::drm::DrmNode;
use smithay::backend::renderer::sync::{Fence, Interrupted};

use super::renderer::{VelloError, VelloTexture};

// Linux `<linux/dma-buf.h>` sync_file interop constants (Linux 6.0+).
const DMA_BUF_SYNC_READ: u32 = 1 << 0;
const DMA_BUF_SYNC_WRITE: u32 = 1 << 1;
const DMA_BUF_SYNC_RW: u32 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;

#[repr(C)]
struct DmaBufSyncFile {
    flags: u32,
    fd: i32,
}

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> libc::Ioctl {
    (((dir) << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)) as libc::Ioctl
}

// _IOWR('b', 2, struct dma_buf_export_sync_file)
const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: libc::Ioctl =
    ioc(3, b'b', 2, std::mem::size_of::<DmaBufSyncFile>());
// _IOW('b', 3, struct dma_buf_import_sync_file)
const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: libc::Ioctl =
    ioc(1, b'b', 3, std::mem::size_of::<DmaBufSyncFile>());

/// Vulkan semaphores kept alive until the exported `sync_file` FD signals submission completion.
pub(super) struct PendingSemaphores {
    pub fence_fd: OwnedFd,
    pub semaphores: Vec<vk::Semaphore>,
}

/// Exportable [`Fence`] backed by a Linux `sync_file` FD exported from a Vulkan signal semaphore.
#[derive(Debug)]
pub(super) struct SyncFileFence {
    fd: OwnedFd,
}

impl SyncFileFence {
    pub(super) fn new(fd: OwnedFd) -> Self {
        Self { fd }
    }
}

pub(super) fn is_fd_signaled(fd: RawFd) -> bool {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut poll, 1, 0) };
    rc > 0 && (poll.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
}

pub(super) fn wait_fd(fd: RawFd, timeout_ms: i32) -> Result<(), Interrupted> {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut poll, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Interrupted);
        }
        if rc == 0 || (poll.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            return Err(Interrupted);
        }
        return Ok(());
    }
}

impl Fence for SyncFileFence {
    fn is_signaled(&self) -> bool {
        is_fd_signaled(self.fd.as_raw_fd())
    }

    fn wait(&self) -> Result<(), Interrupted> {
        wait_fd(self.fd.as_raw_fd(), 30_000)
    }

    fn is_exportable(&self) -> bool {
        true
    }

    fn export(&self) -> Option<OwnedFd> {
        self.fd.try_clone().ok()
    }
}

/// Returns whether the Vulkan physical device supports importing and exporting `SYNC_FD`
/// binary semaphores (`VK_KHR_external_semaphore_fd`).
pub(super) fn supports_sync_fd(adapter: &wgpu::Adapter) -> bool {
    let Some(hal) = (unsafe { adapter.as_hal::<wgpu::hal::api::Vulkan>() }) else {
        return false;
    };
    let raw = hal.shared_instance().raw_instance();
    let phd = hal.raw_physical_device();
    let Ok(extensions) = (unsafe { raw.enumerate_device_extension_properties(phd) }) else {
        return false;
    };
    let has_ext = extensions.iter().any(|ext| {
        let name = unsafe { std::ffi::CStr::from_ptr(ext.extension_name.as_ptr()) };
        name == ash::khr::external_semaphore_fd::NAME
    });
    if !has_ext {
        return false;
    }
    let info = vk::PhysicalDeviceExternalSemaphoreInfo::default()
        .handle_type(vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD);
    let mut props = vk::ExternalSemaphoreProperties::default();
    unsafe { raw.get_physical_device_external_semaphore_properties(phd, &info, &mut props) };
    props.external_semaphore_features.contains(
        vk::ExternalSemaphoreFeatureFlags::IMPORTABLE
            | vk::ExternalSemaphoreFeatureFlags::EXPORTABLE,
    )
}

/// Exports the current implicit fence(s) of a DMA-buf as a `sync_file` FD (Linux 6.0+).
pub(super) fn export_sync_file(dmabuf: &Dmabuf, writable: bool) -> io::Result<OwnedFd> {
    let fd = dmabuf
        .handles()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing DMA-buf fd"))?;
    let mut req = DmaBufSyncFile {
        flags: if writable {
            DMA_BUF_SYNC_RW
        } else {
            DMA_BUF_SYNC_READ
        },
        fd: -1,
    };
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if req.fd < 0 {
        return Err(io::Error::other("DMA_BUF_IOCTL_EXPORT_SYNC_FILE returned invalid fd"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(req.fd) })
}

/// Imports a `sync_file` FD as a write fence on a rendered DMA-buf so implicit-sync consumers
/// (such as legacy KMS or external readers) synchronize on the GPU without CPU stalls.
pub(super) fn import_sync_file(dmabuf: &Dmabuf, sync_fd: RawFd) -> io::Result<()> {
    let Some(fd) = dmabuf.handles().next() else {
        return Ok(());
    };
    let req = DmaBufSyncFile {
        flags: DMA_BUF_SYNC_WRITE,
        fd: sync_fd,
    };
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), DMA_BUF_IOCTL_IMPORT_SYNC_FILE, &req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Creates a binary Vulkan semaphore and imports `sync_fd` into it (temporary `SYNC_FD` payload).
pub(super) fn import_wait_semaphore(
    raw_device: &ash::Device,
    ext_sem_fd: &ash::khr::external_semaphore_fd::Device,
    sync_fd: OwnedFd,
) -> anyhow::Result<vk::Semaphore> {
    let sem = unsafe { raw_device.create_semaphore(&vk::SemaphoreCreateInfo::default(), None) }
        .context("creating DMA-buf wait semaphore")?;
    let raw_fd = sync_fd.into_raw_fd();
    let import_info = vk::ImportSemaphoreFdInfoKHR::default()
        .semaphore(sem)
        .flags(vk::SemaphoreImportFlags::TEMPORARY)
        .handle_type(vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD)
        .fd(raw_fd);
    if let Err(err) = unsafe { ext_sem_fd.import_semaphore_fd(&import_info) } {
        // Per Vulkan spec, FD ownership only transfers on success.
        unsafe {
            libc::close(raw_fd);
            raw_device.destroy_semaphore(sem, None);
        }
        return Err(anyhow::anyhow!(err).context("importing DMA-buf sync_file into Vulkan semaphore"));
    }
    Ok(sem)
}

/// Creates an exportable binary Vulkan semaphore (`SYNC_FD`) to signal on submission completion.
pub(super) fn create_export_semaphore(raw_device: &ash::Device) -> anyhow::Result<vk::Semaphore> {
    let mut export = vk::ExportSemaphoreCreateInfo::default()
        .handle_types(vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD);
    let info = vk::SemaphoreCreateInfo::default().push_next(&mut export);
    unsafe { raw_device.create_semaphore(&info, None) }
        .context("creating exportable SYNC_FD semaphore")
}

/// Exports the `SYNC_FD` from a binary semaphore that was just submitted as a signal semaphore.
///
/// Per the Vulkan `VK_KHR_external_semaphore_fd` specification for `SYNC_FD`, the driver may
/// return `fd == -1` when the semaphore is already signaled; this returns `Ok(None)` so callers
/// treat the submission as already complete (`SyncPoint::signaled()`).
pub(super) fn export_semaphore_fd(
    ext_sem_fd: &ash::khr::external_semaphore_fd::Device,
    semaphore: vk::Semaphore,
) -> anyhow::Result<Option<OwnedFd>> {
    let info = vk::SemaphoreGetFdInfoKHR::default()
        .semaphore(semaphore)
        .handle_type(vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD);
    let raw_fd = unsafe { ext_sem_fd.get_semaphore_fd(&info) }
        .context("exporting SYNC_FD from Vulkan signal semaphore")?;
    if raw_fd < 0 {
        return Ok(None);
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(raw_fd) }))
}

pub(super) const FORMATS: &[(Fourcc, wgpu::TextureFormat)] = &[
    (Fourcc::Argb8888, wgpu::TextureFormat::Bgra8Unorm),
    (Fourcc::Xrgb8888, wgpu::TextureFormat::Bgra8Unorm),
    (Fourcc::Abgr8888, wgpu::TextureFormat::Rgba8Unorm),
    (Fourcc::Xbgr8888, wgpu::TextureFormat::Rgba8Unorm),
    (Fourcc::Abgr2101010, wgpu::TextureFormat::Rgb10a2Unorm),
    (Fourcc::Xbgr2101010, wgpu::TextureFormat::Rgb10a2Unorm),
];
pub(super) fn texture_format(format: Fourcc) -> anyhow::Result<wgpu::TextureFormat> {
    FORMATS
        .iter()
        .find_map(|(f, t)| (*f == format).then_some(*t))
        .context("unsupported Vello pixel format")
}

pub(super) fn identity(dmabuf: &Dmabuf) -> anyhow::Result<(u64, u64)> {
    let fd = dmabuf.handles().next().context("missing DMA-buf fd")?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev as u64, stat.st_ino as u64))
}

pub(super) fn matches_node(adapter: &wgpu::Adapter, node: DrmNode) -> bool {
    let Some(hal) = (unsafe { adapter.as_hal::<wgpu::hal::api::Vulkan>() }) else {
        return false;
    };
    let raw = hal.shared_instance().raw_instance();
    let mut drm = vk::PhysicalDeviceDrmPropertiesEXT::default();
    let mut props = vk::PhysicalDeviceProperties2::default().push_next(&mut drm);
    unsafe { raw.get_physical_device_properties2(hal.raw_physical_device(), &mut props) };
    (drm.has_primary != 0
        && libc::makedev(drm.primary_major as _, drm.primary_minor as _) == node.dev_id())
        || (drm.has_render != 0
            && libc::makedev(drm.render_major as _, drm.render_minor as _) == node.dev_id())
}

/// Probe actual modifier image support, including external-memory importability and usage.
pub(super) fn formats(adapter: &wgpu::Adapter, render: bool) -> FormatSet {
    let Some(hal) = (unsafe { adapter.as_hal::<wgpu::hal::api::Vulkan>() }) else {
        return FormatSet::default();
    };
    let raw = hal.shared_instance().raw_instance();
    let phd = hal.raw_physical_device();
    let mut result = Vec::new();
    for &(code, format) in FORMATS {
        let vk_format = hal.texture_format_as_raw(format);
        let mut list = vk::DrmFormatModifierPropertiesListEXT::default();
        let mut props = vk::FormatProperties2::default().push_next(&mut list);
        unsafe { raw.get_physical_device_format_properties2(phd, vk_format, &mut props) };
        let mut modifiers = vec![
            vk::DrmFormatModifierPropertiesEXT::default();
            list.drm_format_modifier_count as usize
        ];
        list.p_drm_format_modifier_properties = modifiers.as_mut_ptr();
        let mut props = vk::FormatProperties2::default().push_next(&mut list);
        unsafe { raw.get_physical_device_format_properties2(phd, vk_format, &mut props) };
        for modifier in modifiers {
            if modifier.drm_format_modifier_plane_count != 1 {
                continue;
            }
            let mut features =
                vk::FormatFeatureFlags::SAMPLED_IMAGE | vk::FormatFeatureFlags::TRANSFER_SRC;
            let mut usage = vk::ImageUsageFlags::SAMPLED | vk::ImageUsageFlags::TRANSFER_SRC;
            if render {
                features |= vk::FormatFeatureFlags::COLOR_ATTACHMENT;
                usage |= vk::ImageUsageFlags::COLOR_ATTACHMENT;
            }
            if !modifier
                .drm_format_modifier_tiling_features
                .contains(features)
            {
                continue;
            }
            let mut modifier_info = vk::PhysicalDeviceImageDrmFormatModifierInfoEXT::default()
                .drm_format_modifier(modifier.drm_format_modifier)
                .sharing_mode(vk::SharingMode::EXCLUSIVE);
            let mut external = vk::PhysicalDeviceExternalImageFormatInfo::default()
                .handle_type(vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT);
            let info = vk::PhysicalDeviceImageFormatInfo2::default()
                .format(vk_format)
                .ty(vk::ImageType::TYPE_2D)
                .tiling(vk::ImageTiling::DRM_FORMAT_MODIFIER_EXT)
                .usage(usage)
                .push_next(&mut modifier_info)
                .push_next(&mut external);
            let mut external_props = vk::ExternalImageFormatProperties::default();
            let mut props = vk::ImageFormatProperties2::default().push_next(&mut external_props);
            if unsafe { raw.get_physical_device_image_format_properties2(phd, &info, &mut props) }
                .is_err()
            {
                continue;
            }
            if external_props
                .external_memory_properties
                .external_memory_features
                .contains(vk::ExternalMemoryFeatureFlags::IMPORTABLE)
            {
                result.push(Format {
                    code,
                    modifier: modifier.drm_format_modifier.into(),
                });
            }
        }
    }
    result.into_iter().collect()
}

pub(super) fn import(
    device: &wgpu::Device,
    dmabuf: &Dmabuf,
    render: bool,
) -> anyhow::Result<wgpu::Texture> {
    ensure!(
        dmabuf.num_planes() == 1,
        "only single-memory-plane DMA-bufs are supported"
    );
    let format = dmabuf.format();
    ensure!(
        format.modifier != Modifier::Invalid,
        "implicit DMA-buf modifiers are unsupported"
    );
    let mut usage = wgpu::TextureUses::RESOURCE | wgpu::TextureUses::COPY_SRC;
    let mut safe_usage = wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_SRC;
    let sentinel = if render {
        wgpu::TextureUses::COLOR_TARGET
    } else {
        wgpu::TextureUses::RESOURCE
    };
    if render {
        usage |= wgpu::TextureUses::COLOR_TARGET;
        safe_usage |= wgpu::TextureUsages::RENDER_ATTACHMENT;
    }
    let desc = wgpu::hal::TextureDescriptor {
        label: Some("niri imported DMA-buf"),
        size: wgpu::Extent3d {
            width: dmabuf.width(),
            height: dmabuf.height(),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: texture_format(format.code)?,
        usage,
        memory_flags: wgpu::hal::MemoryFlags::empty(),
        view_formats: vec![],
    };
    let hal =
        unsafe { device.as_hal::<wgpu::hal::api::Vulkan>() }.context("not a Vulkan device")?;
    let texture = unsafe {
        hal.texture_from_dmabuf_fd(
            dmabuf
                .handles()
                .next()
                .context("missing DMA-buf fd")?
                .try_clone_to_owned()?,
            &desc,
            format.modifier.into(),
            u64::from(dmabuf.strides().next().unwrap()),
            u64::from(dmabuf.offsets().next().unwrap()),
        )
    }
    .context("importing Vulkan DMA-buf")?;
    // The tracker sentinel describes the layout AFTER our acquire barrier, not the foreign layout.
    // No wgpu operation is allowed on this resource before that acquire. In particular a
    // queue.write_texture would add a pending upload before A, so imported textures never
    // include COPY_DST and ImportMem rejects them. A/Z are intentionally invisible to wgpu;
    // B restores the sentinel before Z so the next frame cannot insert a stale-layout barrier.
    Ok(unsafe {
        device.create_texture_from_hal::<wgpu::hal::api::Vulkan>(
            texture,
            &wgpu::TextureDescriptor {
                label: desc.label,
                size: desc.size,
                mip_level_count: 1,
                sample_count: 1,
                dimension: desc.dimension,
                format: desc.format,
                usage: safe_usage,
                view_formats: &[],
            },
            sentinel,
        )
    })
}

fn wait(dmabuf: &Dmabuf, writable: bool) -> anyhow::Result<()> {
    for fd in dmabuf.handles() {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: if writable {
                libc::POLLOUT
            } else {
                libc::POLLIN
            },
            revents: 0,
        };
        loop {
            let result = unsafe { libc::poll(&mut poll, 1, 30_000) };
            if result < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            ensure!(result > 0, "DMA-buf acquire timed out");
            ensure!(
                poll.revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP) == 0,
                "DMA-buf acquire failed"
            );
            ensure!(
                poll.revents & poll.events != 0,
                "DMA-buf acquire returned no readiness"
            );
            break;
        }
    }
    Ok(())
}

/// A and Z are raw-only encoders, B is normal wgpu. No resource transitions run after Z.
///
/// When `ext_sem_fd` is available, imported DMA-bufs are synchronized asynchronously on the GPU
/// via `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` + Vulkan external wait semaphores instead of blocking
/// the CPU in `libc::poll`. Returns `(Some((acquire, release)), wait_semaphores)`.
pub(super) fn bracket(
    device: &wgpu::Device,
    ext_sem_fd: Option<&ash::khr::external_semaphore_fd::Device>,
    textures: &[VelloTexture],
) -> Result<(Option<(wgpu::CommandBuffer, wgpu::CommandBuffer)>, Vec<vk::Semaphore>), VelloError> {
    let imported: Vec<_> = textures.iter().filter(|t| t.0.imported.is_some()).collect();
    if imported.is_empty() {
        return Ok((None, Vec::new()));
    }
    let hal =
        unsafe { device.as_hal::<wgpu::hal::api::Vulkan>() }.context("not a Vulkan device")?;
    let raw = hal.raw_device();
    let family = hal.queue_family_index();
    let mut acquire = Vec::new();
    let mut release = Vec::new();
    let mut wait_semaphores = Vec::new();
    let build_res: Result<(), VelloError> = (|| {
        for texture in imported {
            let imported = texture.0.imported.as_ref().unwrap();
            if let Some(ext) = ext_sem_fd {
                match export_sync_file(&imported.dmabuf, imported.render) {
                    Ok(sync_fd) => {
                        let sem = import_wait_semaphore(raw, ext, sync_fd)?;
                        wait_semaphores.push(sem);
                    }
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::ENOTTY | libc::ENOSYS | libc::EOPNOTSUPP)
                        ) =>
                    {
                        wait(&imported.dmabuf, imported.render)?;
                    }
                    Err(err) => {
                        return Err(
                            anyhow::Error::from(err).context("exporting DMA-buf sync_file").into()
                        );
                    }
                }
            } else {
                wait(&imported.dmabuf, imported.render)?;
            }
            let hal_texture = unsafe { texture.texture().as_hal::<wgpu::hal::api::Vulkan>() }
                .context("not a Vulkan texture")?;
            let image = unsafe { hal_texture.raw_handle() };
            let (layout, access) = if imported.render {
                (
                    vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL,
                    vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE,
                )
            } else {
                (
                    vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                    vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE,
                )
            };
            let range = vk::ImageSubresourceRange::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .level_count(1)
                .layer_count(1);
            acquire.push(
                vk::ImageMemoryBarrier::default()
                    .image(image)
                    .subresource_range(range)
                    .old_layout(vk::ImageLayout::GENERAL)
                    .new_layout(layout)
                    .src_queue_family_index(vk::QUEUE_FAMILY_FOREIGN_EXT)
                    .dst_queue_family_index(family)
                    .src_access_mask(vk::AccessFlags::empty())
                    .dst_access_mask(access),
            );
            release.push(
                vk::ImageMemoryBarrier::default()
                    .image(image)
                    .subresource_range(range)
                    .old_layout(layout)
                    .new_layout(vk::ImageLayout::GENERAL)
                    .src_queue_family_index(family)
                    .dst_queue_family_index(vk::QUEUE_FAMILY_FOREIGN_EXT)
                    .src_access_mask(access)
                    .dst_access_mask(vk::AccessFlags::empty()),
            );
        }
        Ok(())
    })();
    if let Err(err) = build_res {
        for sem in wait_semaphores {
            unsafe { raw.destroy_semaphore(sem, None) };
        }
        return Err(err);
    }
    let mut a = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
        label: Some("DMA-buf acquire"),
    });
    let mut z = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
        label: Some("DMA-buf release"),
    });
    // Separate encoders are mandatory: wgpu 30 forbids mixing raw and tracked recording.
    unsafe {
        a.as_hal_mut::<wgpu::hal::api::Vulkan, _, _>(|encoder| {
            raw.cmd_pipeline_barrier(
                encoder.unwrap().raw_handle(),
                vk::PipelineStageFlags::TOP_OF_PIPE,
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &acquire,
            );
        });
        z.as_hal_mut::<wgpu::hal::api::Vulkan, _, _>(|encoder| {
            raw.cmd_pipeline_barrier(
                encoder.unwrap().raw_handle(),
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::PipelineStageFlags::BOTTOM_OF_PIPE,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &release,
            );
        });
    }
    Ok((Some((a.finish(), z.finish())), wait_semaphores))
}

pub(super) fn restore(encoder: &mut wgpu::CommandEncoder, textures: &[VelloTexture]) {
    encoder.transition_resources(
        std::iter::empty(),
        textures.iter().filter_map(|texture| {
            texture
                .0
                .imported
                .as_ref()
                .map(|imported| wgpu::TextureTransition {
                    texture: texture.texture(),
                    selector: None,
                    state: if imported.render {
                        wgpu::TextureUses::COLOR_TARGET
                    } else {
                        wgpu::TextureUses::RESOURCE
                    },
                })
        }),
    );
}
