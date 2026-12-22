//! GPU-process side: owns resident Vulkan textures and executes Vello paint.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;

use anyhow::{anyhow, bail, ensure, Context as _};
use smithay::backend::allocator::dmabuf::{Dmabuf, DmabufFlags};
use smithay::backend::allocator::format::get_bpp;
use smithay::backend::allocator::{Buffer as _, Fourcc, Modifier};
use smithay::backend::renderer::element::memory::MemoryBuffer;
use smithay::backend::renderer::{
    Bind as _, Color32F, DebugFlags, ExportMem as _, Frame as _, ImportDma as _, ImportMem as _,
    Offscreen as _, Renderer as _, Texture as _,
};
use smithay::utils::{Buffer, Physical, Rectangle, Size};
use tracing::warn;

use super::convert;
use super::draw::draw_ops;
use super::protocol::{
    Caps, Command, CursorFrameDesc, DmabufDesc, Image, OutputRef, PlaneDesc, Rect, SceneFrame,
    Target, TexId, UiScene,
};
use super::vello::{effects, VelloRenderer, VelloTarget, VelloTexture};

/// Objects the core refers to by id.
#[derive(Default)]
pub(crate) struct Tables {
    pub textures: HashMap<TexId, VelloTexture>,
    /// Dmabufs behind imported textures, for direct scanout and for binding as render targets.
    pub dmabufs: HashMap<TexId, Dmabuf>,
    /// CPU copies of small memory/shm textures (cursor images), so the DRM compositor can put
    /// them on the cursor plane without compositing.
    pub memory: HashMap<TexId, MemoryBuffer>,
    /// Lazily populated Display P3-converted copies of `memory` entries for hardware cursor
    /// planes on `wide-gamut-p3` outputs. Invalidated whenever the underlying texture changes.
    pub memory_p3: HashMap<TexId, MemoryBuffer>,
    pools: ShmPools,
    pub(super) captures: HashMap<u64, VelloTexture>,
}

/// Textures up to this many pixels keep a CPU copy in `Tables::memory`.
const STAGING_MAX_PIXELS: i32 = 128 * 128;

fn keep_staging(size: Size<i32, Buffer>) -> bool {
    i64::from(size.w) * i64::from(size.h) <= i64::from(STAGING_MAX_PIXELS)
}

/// Copies `region` into `mem` from `src`, which points at the region's first pixel in memory
/// laid out with `src_stride` bytes per row. `region` must lie within `mem`.
///
/// # Safety
/// `src` must be readable for `(region.h - 1) * src_stride + region.w * bpp` bytes.
unsafe fn patch_memory(
    mem: &mut MemoryBuffer,
    region: Rectangle<i32, Buffer>,
    src: *const u8,
    src_stride: usize,
) {
    let bpp = get_bpp(mem.format()).unwrap_or(32) / 8;
    let Some(region) = region.intersection(Rectangle::from_size(mem.size())) else {
        return;
    };
    let row_len = region.size.w as usize * bpp;
    let stride = mem.stride() as usize;
    let bytes = mem.as_mut_slice();
    for (i, y) in (region.loc.y..region.loc.y + region.size.h).enumerate() {
        let start = y as usize * stride + region.loc.x as usize * bpp;
        std::ptr::copy_nonoverlapping(
            src.add(i * src_stride),
            bytes[start..start + row_len].as_mut_ptr(),
            row_len,
        );
    }
}

/// Linux `<linux/magic.h>` filesystem magic for `dma_buf` anonymous inodes (`dmabuf`).
const DMA_BUF_MAGIC: u64 = 0x444d_4142;

/// Linux `<linux/dma-buf.h>` `DMA_BUF_IOCTL_SYNC` flags and ioctl definition.
const DMA_BUF_SYNC_READ: u64 = 1 << 0;
const DMA_BUF_SYNC_START: u64 = 0 << 2;
const DMA_BUF_SYNC_END: u64 = 1 << 2;

#[repr(C)]
struct DmaBufSync {
    flags: u64,
}

const fn ioc_write(ty: u8, nr: u8, size: usize) -> libc::Ioctl {
    ((1u32 << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)) as libc::Ioctl
}

// _IOW('b', 0, struct dma_buf_sync)
const DMA_BUF_IOCTL_SYNC: libc::Ioctl = ioc_write(b'b', 0, std::mem::size_of::<DmaBufSync>());

fn dma_buf_sync(fd: RawFd, flags: u64) -> io::Result<()> {
    let sync = DmaBufSync { flags };
    loop {
        // SAFETY: `DMA_BUF_IOCTL_SYNC` takes a pointer to `struct dma_buf_sync`.
        let rc = unsafe { libc::ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Returns true if `fd` refers to a Linux `dma_buf` object (e.g. host `udmabuf` from
/// `crosvm`/`rutabaga_gfx`), whose backing size is immutable and therefore SIGBUS-safe to `mmap`.
fn is_dma_buf_fd(fd: RawFd) -> bool {
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: plain `fstatfs` on an open file descriptor.
    if unsafe { libc::fstatfs(fd, sfs.as_mut_ptr()) } == 0 {
        let sfs = unsafe { sfs.assume_init() };
        return (sfs.f_type as u64) == DMA_BUF_MAGIC;
    }
    // Fallback if `fstatfs` is unavailable: probe with a read-only `DMA_BUF_IOCTL_SYNC` pair.
    if dma_buf_sync(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ).is_ok() {
        let _ = dma_buf_sync(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        return true;
    }
    false
}

/// Brackets CPU reads from a `dma_buf` mmap with `DMA_BUF_IOCTL_SYNC` (`START | READ` before
/// upload, `END | READ` on drop) for cache coherency on non-coherent architectures (ARM64).
struct DmaBufReadSync<'a> {
    fd: RawFd,
    active: bool,
    _file: PhantomData<&'a File>,
}

impl<'a> DmaBufReadSync<'a> {
    fn begin(file: &'a File, is_dma_buf: bool) -> Self {
        let fd = file.as_raw_fd();
        let mut active = false;
        if is_dma_buf {
            match dma_buf_sync(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ) {
                Ok(()) => active = true,
                Err(err) => warn!("DMA_BUF_IOCTL_SYNC(START|READ) failed: {err}"),
            }
        }
        Self {
            fd,
            active,
            _file: PhantomData,
        }
    }
}

impl Drop for DmaBufReadSync<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Err(err) = dma_buf_sync(self.fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ) {
                warn!("DMA_BUF_IOCTL_SYNC(END|READ) failed: {err}");
            }
        }
    }
}

/// Mappings of client shm pools that cannot shrink (`F_SEAL_SHRINK` memfds and immutable
/// `dma_buf` FDs). A mapping of such a pool can never SIGBUS, so pixels are uploaded straight
/// from it (one mmap per pool, not per commit).
#[derive(Default)]
pub struct ShmPools {
    pools: HashMap<(u64, u64), PoolMap>,
    total_bytes: usize,
    tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MappedPool {
    ptr: *const u8,
    is_dma_buf: bool,
}

struct PoolMap {
    map: memmap2::MmapRaw,
    is_dma_buf: bool,
    last_used: u64,
}

const MAX_POOL_MAPS: usize = 24;
const MAX_POOL_BYTES: usize = 64 * 1024 * 1024;

impl ShmPools {
    /// Base pointer of a read-only mapping covering at least `len` bytes of the pool behind
    /// `file`, or `None` if the pool may shrink (caller falls back to `pread`).
    fn map_sealed(&mut self, file: &File, len: usize) -> Option<MappedPool> {
        self.map_sealed_with_limits(file, len, MAX_POOL_MAPS, MAX_POOL_BYTES)
    }

    fn map_sealed_with_limits(
        &mut self,
        file: &File,
        len: usize,
        max_maps: usize,
        max_bytes: usize,
    ) -> Option<MappedPool> {
        let stat = rustix::fs::fstat(file).ok()?;
        let key = (stat.st_dev as u64, stat.st_ino as u64);

        // Fast path: already verified and cached (while mapped, the kernel holds a file/inode
        // reference so `(st_dev, st_ino)` cannot be reused).
        if let Some(pool) = self.pools.get_mut(&key) {
            if pool.map.len() >= len {
                self.tick += 1;
                pool.last_used = self.tick;
                return Some(MappedPool {
                    ptr: pool.map.as_ptr(),
                    is_dma_buf: pool.is_dma_buf,
                });
            }
        }

        // SAFETY: plain fcntl on a valid fd.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        let is_sealed_memfd = seals >= 0 && (seals & libc::F_SEAL_SHRINK) != 0;
        let is_dma_buf = if is_sealed_memfd {
            false
        } else {
            is_dma_buf_fd(file.as_raw_fd())
        };
        if !is_sealed_memfd && !is_dma_buf {
            return None;
        }

        let mut file_len = usize::try_from(stat.st_size).ok()?;
        if file_len == 0 && is_dma_buf {
            // Defensive fallback: query dma_buf size via `lseek(SEEK_END)` if `st_size` was 0.
            let end = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_END) };
            let _ = unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_SET) };
            file_len = usize::try_from(end).ok()?;
        }
        if file_len == 0 || len > file_len {
            return None;
        }

        self.tick += 1;
        if let Some(old) = self.pools.remove(&key) {
            // The pool grew (allowed by F_SEAL_SHRINK); map it again at the new size.
            self.total_bytes = self.total_bytes.saturating_sub(old.map.len());
        }
        let map = memmap2::MmapOptions::new()
            .len(file_len)
            .map_raw_read_only(file)
            .ok()?;
        let map_len = map.len();
        self.evict_for(map_len, max_maps, max_bytes);
        let ptr = map.as_ptr();
        self.total_bytes = self.total_bytes.saturating_add(map_len);
        self.pools.insert(
            key,
            PoolMap {
                map,
                is_dma_buf,
                last_used: self.tick,
            },
        );
        Some(MappedPool { ptr, is_dma_buf })
    }

    /// Evicts least-recently-used pools until inserting `incoming_len` satisfies both `max_maps`
    /// and `max_bytes`. A single pool larger than `max_bytes` is still permitted alone once all
    /// prior entries have been evicted.
    fn evict_for(&mut self, incoming_len: usize, max_maps: usize, max_bytes: usize) {
        while !self.pools.is_empty()
            && (self.pools.len() >= max_maps
                || self.total_bytes.saturating_add(incoming_len) > max_bytes)
        {
            let Some(oldest) = self
                .pools
                .iter()
                .min_by_key(|(_, p)| p.last_used)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(removed) = self.pools.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.map.len());
            }
        }
    }
}

pub struct Executor {
    pub(super) renderer: Option<VelloRenderer>,
    pub(crate) tables: RefCell<Tables>,
    /// Frames sent for outputs, waiting for `Present`.
    pub output_frames: HashMap<OutputRef, SceneFrame>,
    /// Screencast frames found in the last `execute`, in order; the server hands them to the
    /// PipeWire side after the batch.
    pub deferred: Vec<Deferred>,
}

/// Frames whose target lives outside the executor (screencast streams).
pub enum Deferred {
    CastCursor(Box<SceneFrame>),
    CastFrame(Box<SceneFrame>),
}

fn fourcc(format: u32) -> anyhow::Result<Fourcc> {
    Fourcc::try_from(format).map_err(|_| anyhow!("unknown fourcc {format:#x}"))
}

/// The wire description of a dmabuf plus duplicated plane fds to attach.
pub fn describe_dmabuf(dmabuf: &Dmabuf) -> anyhow::Result<(DmabufDesc, Vec<OwnedFd>)> {
    let fds = dmabuf
        .handles()
        .map(|fd| fd.try_clone_to_owned())
        .collect::<Result<Vec<OwnedFd>, _>>()
        .context("duplicating dmabuf fds")?;
    let format = dmabuf.format();
    let desc = DmabufDesc {
        width: dmabuf.width(),
        height: dmabuf.height(),
        format: format.code as u32,
        modifier: u64::from(format.modifier),
        flags: dmabuf.flags().bits(),
        planes: dmabuf
            .offsets()
            .zip(dmabuf.strides())
            .map(|(offset, stride)| PlaneDesc { offset, stride })
            .collect(),
    };
    Ok((desc, fds))
}

pub fn build_dmabuf(desc: &DmabufDesc, fds: &mut VecDeque<OwnedFd>) -> anyhow::Result<Dmabuf> {
    if desc.planes.is_empty() || fds.len() < desc.planes.len() {
        bail!("ImportDmabuf expects one fd per plane");
    }
    let mut builder = Dmabuf::builder(
        (desc.width as i32, desc.height as i32),
        fourcc(desc.format)?,
        Modifier::from(desc.modifier),
        DmabufFlags::from_bits_retain(desc.flags),
    );
    for plane in &desc.planes {
        let fd = fds.pop_front().unwrap();
        if !builder.add_plane(Arc::new(fd), plane.offset, plane.stride) {
            bail!("too many dmabuf planes");
        }
    }
    builder.build().context("empty dmabuf")
}

impl Executor {
    pub(crate) fn new(renderer: Option<VelloRenderer>) -> Self {
        Self {
            renderer,
            tables: RefCell::new(Tables::default()),
            output_frames: HashMap::new(),
            deferred: Vec::new(),
        }
    }

    pub fn render_ui(&mut self, id: TexId, scene: UiScene) -> anyhow::Result<()> {
        let texture = self.renderer()?.render_ui(scene)?;
        self.tables.borrow_mut().textures.insert(id, texture);
        Ok(())
    }

    pub fn has_renderer(&self) -> bool {
        self.renderer.is_some()
    }

    pub(crate) fn set_renderer(&mut self, renderer: VelloRenderer) {
        self.renderer = Some(renderer);
    }

    /// Drops texture handles before the Vulkan renderer.
    pub fn clear_renderer(&mut self) {
        *self.tables.borrow_mut() = Tables::default();
        self.output_frames.clear();
        self.renderer = None;
    }

    pub(crate) fn renderer(&mut self) -> anyhow::Result<&mut VelloRenderer> {
        self.renderer.as_mut().context("no renderer yet")
    }

    pub fn caps(&mut self) -> anyhow::Result<Caps> {
        let renderer = self.renderer()?;
        Ok(Caps {
            renderer: "vello-vulkan".to_owned(),
            mem_formats: renderer.mem_formats().map(|f| f as u32).collect(),
            dmabuf_formats: renderer
                .dmabuf_formats()
                .iter()
                .map(|f| (f.code as u32, u64::from(f.modifier)))
                .collect(),
            dmabuf_render_formats: renderer
                .dmabuf_render_formats()
                .iter()
                .map(|f| (f.code as u32, u64::from(f.modifier)))
                .collect(),
        })
    }

    pub fn import_dmabuf(
        &mut self,
        id: TexId,
        desc: &DmabufDesc,
        fds: &mut VecDeque<OwnedFd>,
    ) -> anyhow::Result<()> {
        let dmabuf = build_dmabuf(desc, fds)?;
        let texture = self
            .renderer()?
            .import_dmabuf(&dmabuf, None)
            .context("import_dmabuf")?;
        let mut tables = self.tables.borrow_mut();
        tables.textures.insert(id, texture);
        tables.dmabufs.insert(id, dmabuf);
        Ok(())
    }

    pub fn read_texture(
        &mut self,
        id: TexId,
        region: Rect<i32>,
        format: u32,
    ) -> anyhow::Result<Image> {
        let format = fourcc(format)?;
        let renderer = self.renderer.as_mut().context("no renderer yet")?;
        let tables = self.tables.borrow();
        let texture = tables.textures.get(&id).context("unknown texture")?;
        let mapping = renderer
            .copy_texture(texture, convert::to_rect(region), format)
            .context("copy_texture")?;
        let data = renderer
            .map_texture(&mapping)
            .context("map_texture")?
            .to_vec();
        Ok(Image {
            width: region.w as u32,
            height: region.h as u32,
            format: format as u32,
            data,
        })
    }

    /// Uploads Xcursor frames as Argb8888 textures `first_id..`, keeping CPU copies so the
    /// cursor plane can take them.
    pub fn import_cursor(
        &mut self,
        images: &[xcursor::parser::Image],
        first_id: TexId,
    ) -> anyhow::Result<Vec<CursorFrameDesc>> {
        let renderer = self.renderer.as_mut().context("no renderer yet")?;
        let mut tables = self.tables.borrow_mut();
        let mut frames = Vec::with_capacity(images.len());
        for (i, img) in images.iter().enumerate() {
            let size: Size<i32, Buffer> = Size::from((img.width as i32, img.height as i32));
            ensure!(
                img.pixels_rgba.len() == img.width as usize * img.height as usize * 4,
                "cursor frame has the wrong data size"
            );
            let id = first_id + i as u64;
            let texture = renderer
                .import_memory(&img.pixels_rgba, Fourcc::Argb8888, size, false)
                .context("import_memory")?;
            if keep_staging(size) {
                tables.memory.insert(
                    id,
                    MemoryBuffer::from_slice(&img.pixels_rgba, Fourcc::Argb8888, size),
                );
                tables.memory_p3.remove(&id);
            }
            tables.textures.insert(id, texture);
            frames.push(CursorFrameDesc {
                width: img.width,
                height: img.height,
                xhot: img.xhot,
                yhot: img.yhot,
                delay: img.delay,
            });
        }
        Ok(frames)
    }

    pub fn execute(
        &mut self,
        commands: Vec<Command>,
        fds: &mut VecDeque<OwnedFd>,
    ) -> anyhow::Result<()> {
        let renderer = self.renderer.as_mut().context("no renderer yet")?;
        for cmd in commands {
            match cmd {
                Command::Frame(frame) => match frame.target {
                    // Kept until Present; drawn by the DRM compositor with real damage.
                    Target::Output(output) => {
                        self.output_frames.insert(output, *frame);
                    }
                    Target::Cast(_) => self.deferred.push(Deferred::CastFrame(frame)),
                    Target::CastCursor(_) => self.deferred.push(Deferred::CastCursor(frame)),
                    Target::Texture(_) | Target::Dmabuf(_) => {
                        render_offscreen(renderer, &self.tables, &frame)?;
                    }
                },
                cmd => {
                    let mut tables = self.tables.borrow_mut();
                    execute_one(renderer, &mut tables, cmd, fds)?;
                }
            }
        }
        Ok(())
    }
}

/// Renders a texture/dmabuf frame right away: full clear and unclipped draws, in order.
/// One-shot targets (screenshots, screencopy, effect buffers) have no damage history.
fn render_offscreen(
    renderer: &mut VelloRenderer,
    tables: &RefCell<Tables>,
    frame: &SceneFrame,
) -> anyhow::Result<()> {
    let size = Size::<i32, Physical>::from((frame.width, frame.height));
    let transform = convert::to_transform(frame.transform);
    let draw = |renderer: &mut VelloRenderer, fb: &mut VelloTarget<'_>| -> anyhow::Result<_> {
        let mut paint_frame = renderer.render(fb, size, transform).context("render")?;
        if let Some([r, g, b, a]) = frame.clear {
            let all = Rectangle::from_size(transform.transform_size(size));
            paint_frame
                .clear(Color32F::new(r, g, b, a), &[all])
                .context("clear")?;
        }
        for node in &frame.nodes {
            draw_ops(&mut paint_frame, tables, &node.capture, None)?;
            draw_ops(&mut paint_frame, tables, &node.draw, None)?;
        }
        paint_frame.finish().context("finish")
    };

    renderer.set_blend(frame.blend);
    let res = match frame.target {
        Target::Texture(id) => {
            let mut texture = tables
                .borrow()
                .textures
                .get(&id)
                .context("unknown target texture")?
                .clone();
            renderer
                .bind(&mut texture)
                .context("bind")
                .and_then(|mut fb| draw(renderer, &mut fb))
                .map(|_sync| None)
        }
        Target::Dmabuf(id) => {
            // Bind with render-target usage and the external ownership/sync contract.
            let mut dmabuf = tables
                .borrow()
                .dmabufs
                .get(&id)
                .context("unknown target dmabuf")?
                .clone();
            renderer
                .bind(&mut dmabuf)
                .context("bind dmabuf")
                .and_then(|mut fb| draw(renderer, &mut fb))
                .map(Some)
        }
        _ => unreachable!(),
    };
    if frame.blend.is_some() {
        renderer.set_blend(None);
    }
    if let Some(sync) = res? {
        // The buffer leaves for another process (PipeWire consumer, image-copy client) as
        // soon as the core's Sync returns, so finish it here.
        if let Err(err) = sync.wait() {
            warn!("error waiting for dmabuf render: {err:?}");
        }
    }
    Ok(())
}

/// Commands other than frames.
/// Commands valid outside a frame (and, via the frame's renderer guard, inside one).
fn execute_one(
    renderer: &mut VelloRenderer,
    tables: &mut Tables,
    cmd: Command,
    fds: &mut VecDeque<OwnedFd>,
) -> anyhow::Result<()> {
    match cmd {
        Command::CreateTexture {
            id,
            format,
            width,
            height,
        } => {
            let texture = renderer
                .create_buffer(fourcc(format)?, Size::from((width, height)))
                .context("create_buffer")?;
            tables.textures.insert(id, texture);
        }
        Command::ImportMemory {
            id,
            format,
            width,
            height,
            flipped,
            data,
        } => {
            let fourcc = fourcc(format)?;
            let size = Size::from((width, height));
            let texture = renderer
                .import_memory(&data, fourcc, size, flipped)
                .context("import_memory")?;
            if !flipped && keep_staging(size) && get_bpp(fourcc).is_some() {
                tables
                    .memory
                    .insert(id, MemoryBuffer::from_slice(&data, fourcc, size));
                tables.memory_p3.remove(&id);
            }
            tables.textures.insert(id, texture);
        }
        Command::UpdateMemory { id, region, data } => {
            let texture = tables.textures.get(&id).context("unknown texture")?;
            let region: Rectangle<i32, Buffer> = convert::to_rect(region);
            let bpp = texture
                .format()
                .and_then(get_bpp)
                .context("texture without a memory format")?
                / 8;
            ensure!(
                region.size.w > 0 && region.size.h > 0,
                "empty update region"
            );
            let row_len = region.size.w as usize * bpp;
            ensure!(
                data.len() >= row_len * region.size.h as usize,
                "update data too short"
            );
            // SAFETY: `data` holds `region.h` packed rows of `row_len` bytes (checked above).
            unsafe {
                renderer
                    .update_memory_strided(texture, data.as_ptr(), row_len as i32, region)
                    .context("update_memory")?;
                if let Some(mem) = tables.memory.get_mut(&id) {
                    patch_memory(mem, region, data.as_ptr(), row_len);
                    tables.memory_p3.remove(&id);
                }
            }
        }
        Command::ImportShm {
            id,
            format,
            width,
            height,
            stride,
            offset,
            damage,
        } => {
            let fd = fds.pop_front().context("ImportShm needs the pool fd")?;
            let fourcc = fourcc(format)?;
            let bpp = get_bpp(fourcc).context("shm format without bpp")? / 8;
            ensure!(width > 0 && height > 0, "empty shm buffer");
            ensure!(
                offset >= 0 && stride >= width * bpp as i32 && stride % bpp as i32 == 0,
                "bad shm buffer layout"
            );
            let file = File::from(fd);
            let size = Size::<i32, Buffer>::from((width, height));
            let full = Rectangle::from_size(size);
            let (stride_u, offset_u) = (stride as usize, offset as usize);
            let end = offset_u + (height as usize - 1) * stride_u + width as usize * bpp;
            let pixel_at = |region: Rectangle<i32, Buffer>| -> usize {
                offset_u + region.loc.y as usize * stride_u + region.loc.x as usize * bpp
            };

            let regions: Vec<Rectangle<i32, Buffer>> = match &damage {
                None => vec![full],
                Some(damage) => damage
                    .iter()
                    .filter_map(|r| convert::to_rect::<Buffer>(*r).intersection(full))
                    .collect(),
            };

            if let Some(mapped) = tables.pools.map_sealed(&file, end) {
                let _dma_sync = DmaBufReadSync::begin(&file, mapped.is_dma_buf);
                let base = mapped.ptr;
                // SAFETY: the pool is sealed against shrinking (or is an immutable dma_buf) and
                // the mapping covers `end` bytes, so every read below stays inside memory that
                // cannot SIGBUS. For dma_buf pools, `_dma_sync` brackets CPU reads with
                // `DMA_BUF_IOCTL_SYNC` (`START | READ` .. `END | READ`) for cache coherency.
                unsafe {
                    if damage.is_none() {
                        let texture = renderer
                            .import_memory_strided(base.add(offset_u), stride, fourcc, size, false)
                            .context("import_memory")?;
                        if keep_staging(size) {
                            let mut mem = MemoryBuffer::new(fourcc, size);
                            patch_memory(&mut mem, full, base.add(offset_u), stride_u);
                            tables.memory.insert(id, mem);
                            tables.memory_p3.remove(&id);
                        }
                        tables.textures.insert(id, texture);
                    } else {
                        let texture = tables
                            .textures
                            .get(&id)
                            .context("unknown shm texture")?
                            .clone();
                        for region in regions {
                            let src = base.add(pixel_at(region));
                            renderer
                                .update_memory_strided(&texture, src, stride, region)
                                .context("update_memory")?;
                            if let Some(mem) = tables.memory.get_mut(&id) {
                                patch_memory(mem, region, src, stride_u);
                                tables.memory_p3.remove(&id);
                            }
                        }
                    }
                }
            } else {
                // Unsealed pool (legacy shm_open clients): the client could shrink it under a
                // mapping, so copy with pread instead, which fails cleanly. A short pool yields
                // zeros for the missing rows rather than failing the whole batch.
                let read_rows = |region: Rectangle<i32, Buffer>| -> Vec<u8> {
                    let row_len = region.size.w as usize * bpp;
                    let mut data = vec![0u8; row_len * region.size.h as usize];
                    for (i, y) in (region.loc.y..region.loc.y + region.size.h).enumerate() {
                        let pos = offset_u as u64
                            + y as u64 * stride_u as u64
                            + region.loc.x as u64 * bpp as u64;
                        if let Err(err) =
                            file.read_exact_at(&mut data[i * row_len..(i + 1) * row_len], pos)
                        {
                            warn!("error reading shm pool at row {y}: {err}");
                            break;
                        }
                    }
                    data
                };
                if damage.is_none() {
                    let data = read_rows(full);
                    let texture = renderer
                        .import_memory(&data, fourcc, size, false)
                        .context("import_memory")?;
                    if keep_staging(size) {
                        tables
                            .memory
                            .insert(id, MemoryBuffer::from_slice(&data, fourcc, size));
                        tables.memory_p3.remove(&id);
                    }
                    tables.textures.insert(id, texture);
                } else {
                    let texture = tables
                        .textures
                        .get(&id)
                        .context("unknown shm texture")?
                        .clone();
                    for region in regions {
                        let data = read_rows(region);
                        let row_len = region.size.w as usize * bpp;
                        // SAFETY: `data` holds `region.h` packed rows of `row_len` bytes.
                        unsafe {
                            renderer
                                .update_memory_strided(
                                    &texture,
                                    data.as_ptr(),
                                    row_len as i32,
                                    region,
                                )
                                .context("update_memory")?;
                            if let Some(mem) = tables.memory.get_mut(&id) {
                                patch_memory(mem, region, data.as_ptr(), row_len);
                                tables.memory_p3.remove(&id);
                            }
                        }
                    }
                }
            }
        }
        Command::ImportDmabuf { id, desc, damage } => {
            let dmabuf = build_dmabuf(&desc, fds)?;
            let damage = damage.map(|d| convert::to_rects::<Buffer>(&d));
            let texture = renderer
                .import_dmabuf(&dmabuf, damage.as_deref())
                .context("import_dmabuf")?;
            tables.textures.insert(id, texture);
            tables.dmabufs.insert(id, dmabuf);
        }
        Command::DestroyTexture { id } => {
            tables.textures.remove(&id);
            tables.dmabufs.remove(&id);
            tables.memory.remove(&id);
            tables.memory_p3.remove(&id);
        }
        Command::DestroyCapture { key } => {
            tables.captures.remove(&key);
        }
        Command::Blur {
            key: _,
            src,
            dst,
            params,
        } => {
            let src = tables
                .textures
                .get(&src)
                .context("unknown texture")?
                .clone();
            let out = effects::blur(renderer, &src, params).context("blur")?;
            tables.textures.insert(dst, out);
        }
        Command::SetDebugFlags { flags } => {
            renderer.set_debug_flags(DebugFlags::from_bits_truncate(flags));
        }
        Command::Frame(_) => bail!("frame inside a frame"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed_memfd(size: u64) -> File {
        let fd = smithay::reexports::rustix::fs::memfd_create(
            "shm-pool-test",
            smithay::reexports::rustix::fs::MemfdFlags::ALLOW_SEALING,
        )
        .expect("memfd_create");
        smithay::reexports::rustix::fs::ftruncate(&fd, size).expect("ftruncate");
        smithay::reexports::rustix::fs::fcntl_add_seals(
            &fd,
            smithay::reexports::rustix::fs::SealFlags::SHRINK,
        )
        .expect("F_SEAL_SHRINK");
        File::from(fd)
    }

    #[test]
    fn keep_staging_respects_128x128_cap() {
        assert!(keep_staging(Size::from((64, 64))));
        assert!(keep_staging(Size::from((128, 128))));
        assert!(!keep_staging(Size::from((129, 128))));
        assert!(!keep_staging(Size::from((256, 256))));
    }

    #[test]
    fn shm_pools_byte_cap_lru_eviction_and_oversized_single_pool() {
        let mut pools = ShmPools::default();
        let page = 4096usize;
        let max_maps = 8;
        let max_bytes = 3 * page; // 12 KiB budget

        let f1 = sealed_memfd(page as u64);
        let f2 = sealed_memfd(page as u64);
        let f3 = sealed_memfd(page as u64);
        let f4 = sealed_memfd((2 * page) as u64);

        let p1 = pools
            .map_sealed_with_limits(&f1, page, max_maps, max_bytes)
            .unwrap();
        assert!(!p1.is_dma_buf);
        let _p2 = pools
            .map_sealed_with_limits(&f2, page, max_maps, max_bytes)
            .unwrap();
        let _p3 = pools
            .map_sealed_with_limits(&f3, page, max_maps, max_bytes)
            .unwrap();
        assert_eq!(pools.pools.len(), 3);
        assert_eq!(pools.total_bytes, 3 * page);

        // Touch f1 so f2 becomes the least-recently-used pool.
        let p1_again = pools
            .map_sealed_with_limits(&f1, page, max_maps, max_bytes)
            .unwrap();
        assert_eq!(p1, p1_again, "cache hit must reuse existing mapping");

        // Inserting a 2-page pool (f4) must evict f2 and f3 (LRU), keeping f1 + f4 = 3 pages.
        assert!(pools
            .map_sealed_with_limits(&f4, 2 * page, max_maps, max_bytes)
            .is_some());
        assert_eq!(pools.pools.len(), 2);
        assert_eq!(pools.total_bytes, 3 * page);
        // f1 must still be cached at the exact same pointer.
        assert_eq!(
            pools
                .map_sealed_with_limits(&f1, page, max_maps, max_bytes)
                .unwrap(),
            p1
        );

        // A single pool larger than max_bytes must still succeed alone without crashing.
        let huge = sealed_memfd((5 * page) as u64);
        assert!(pools
            .map_sealed_with_limits(&huge, 5 * page, max_maps, max_bytes)
            .is_some());
        assert_eq!(pools.pools.len(), 1);
        assert_eq!(pools.total_bytes, 5 * page);

        // The next normal pool insert evicts the oversized pool to restore the byte budget.
        assert!(pools
            .map_sealed_with_limits(&f2, page, max_maps, max_bytes)
            .is_some());
        assert_eq!(pools.pools.len(), 1);
        assert_eq!(pools.total_bytes, page);
    }

    #[test]
    fn shm_pools_rejects_unsealed_non_dmabuf_memfd() {
        let fd = smithay::reexports::rustix::fs::memfd_create(
            "shm-pool-unsealed-test",
            smithay::reexports::rustix::fs::MemfdFlags::empty(),
        )
        .expect("memfd_create");
        smithay::reexports::rustix::fs::ftruncate(&fd, 4096).expect("ftruncate");
        let file = File::from(fd);

        assert!(!is_dma_buf_fd(file.as_raw_fd()));
        let mut pools = ShmPools::default();
        assert!(pools
            .map_sealed_with_limits(&file, 4096, MAX_POOL_MAPS, MAX_POOL_BYTES)
            .is_none());
    }

    #[test]
    fn shm_pools_count_cap_and_growth_accounting() {
        let mut pools = ShmPools::default();
        let page = 4096usize;
        let max_maps = 2;
        let max_bytes = 64 * page;

        let f1 = sealed_memfd(page as u64);
        let f2 = sealed_memfd(page as u64);
        let f3 = sealed_memfd(page as u64);

        let p1 = pools
            .map_sealed_with_limits(&f1, page, max_maps, max_bytes)
            .unwrap();
        let _p2 = pools
            .map_sealed_with_limits(&f2, page, max_maps, max_bytes)
            .unwrap();
        // Touch f1 so f2 is LRU.
        assert_eq!(
            pools
                .map_sealed_with_limits(&f1, page, max_maps, max_bytes)
                .unwrap(),
            p1
        );
        // Inserting f3 hits count cap (2) and evicts f2, preserving f1.
        assert!(pools
            .map_sealed_with_limits(&f3, page, max_maps, max_bytes)
            .is_some());
        assert_eq!(pools.pools.len(), 2);
        assert_eq!(pools.total_bytes, 2 * page);
        assert_eq!(
            pools
                .map_sealed_with_limits(&f1, page, max_maps, max_bytes)
                .unwrap(),
            p1
        );

        // Growing f1 updates total_bytes accurately.
        smithay::reexports::rustix::fs::ftruncate(&f1, (3 * page) as u64).expect("grow");
        assert!(pools
            .map_sealed_with_limits(&f1, 3 * page, max_maps, max_bytes)
            .is_some());
        assert_eq!(pools.pools.len(), 2);
        assert_eq!(pools.total_bytes, 4 * page);
    }
}
