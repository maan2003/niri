//! Xcursor icon parsing for the GPU process. The core finds and opens the theme file (this
//! process has no filesystem access) and only learns frame sizes, hotspots and delays back.

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::sync::OnceLock;

use anyhow::{anyhow, ensure, Context};
use smithay::backend::allocator::Fourcc;
use smithay::backend::renderer::element::memory::MemoryBuffer;
use xcursor::parser::{parse_xcursor, Image};

use super::protocol::MAX_CURSOR_FRAMES;

/// Some default looking `left_ptr` icon.
static FALLBACK_CURSOR_DATA: &[u8] = include_bytes!("../../resources/cursor.rgba");

/// Parses `icon`, keeping the frames closest to `size`.
pub fn load_cursor(icon: Option<OwnedFd>, size: i32, fallback: bool) -> anyhow::Result<Vec<Image>> {
    let res = match icon {
        Some(fd) => parse_icon(File::from(fd), size),
        None => Err(anyhow!("no icon file")),
    };

    match res {
        Ok(images) => Ok(images),
        Err(err) if fallback => {
            warn!("error loading xcursor @{size}, using fallback: {err:?}");
            Ok(fallback_cursor())
        }
        Err(err) => Err(err),
    }
}

fn parse_icon(mut file: File, size: i32) -> anyhow::Result<Vec<Image>> {
    let _span = tracy_client::span!("parse_icon");

    let mut buf = vec![];
    file.read_to_end(&mut buf)
        .context("error reading cursor icon file")?;

    let mut images = parse_xcursor(&buf).context("error parsing cursor icon file")?;
    ensure!(!images.is_empty(), "cursor file has no images");

    let (width, height) = images
        .iter()
        .min_by_key(|image| (size - image.size as i32).abs())
        .map(|image| (image.width, image.height))
        .unwrap();

    images.retain(move |image| image.width == width && image.height == height);
    images.truncate(MAX_CURSOR_FRAMES as usize);

    Ok(images)
}

fn fallback_cursor() -> Vec<Image> {
    vec![Image {
        size: 32,
        width: 64,
        height: 64,
        xhot: 1,
        yhot: 1,
        delay: 0,
        pixels_rgba: Vec::from(FALLBACK_CURSOR_DATA),
        pixels_argb: vec![],
    }]
}

const ENCODE_LUT_SIZE: usize = 4096;

struct SrgbLuts {
    decode: [f32; 256],
    encode: [f32; ENCODE_LUT_SIZE + 1],
}

fn srgb_luts() -> &'static SrgbLuts {
    static LUTS: OnceLock<SrgbLuts> = OnceLock::new();
    LUTS.get_or_init(|| {
        let mut decode = [0.0f32; 256];
        for (i, slot) in decode.iter_mut().enumerate() {
            let c = i as f32 / 255.0;
            *slot = if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            };
        }
        let mut encode = [0.0f32; ENCODE_LUT_SIZE + 1];
        for (i, slot) in encode.iter_mut().enumerate() {
            let c = i as f32 / ENCODE_LUT_SIZE as f32;
            *slot = if c <= 0.0031308 {
                12.92 * c
            } else {
                1.055 * c.powf(1.0 / 2.4) - 0.055
            };
        }
        SrgbLuts { decode, encode }
    })
}

#[inline]
fn decode_srgb_f32(luts: &SrgbLuts, c: f32) -> f32 {
    let x = c.clamp(0.0, 1.0) * 255.0;
    let idx = (x as usize).min(254);
    let frac = x - idx as f32;
    luts.decode[idx] + (luts.decode[idx + 1] - luts.decode[idx]) * frac
}

#[inline]
fn encode_srgb_f32(luts: &SrgbLuts, c: f32) -> f32 {
    let x = c.clamp(0.0, 1.0) * ENCODE_LUT_SIZE as f32;
    let idx = (x as usize).min(ENCODE_LUT_SIZE - 1);
    let frac = x - idx as f32;
    luts.encode[idx] + (luts.encode[idx + 1] - luts.encode[idx]) * frac
}

#[inline]
fn convert_rgb_premul_srgb_to_p3(luts: &SrgbLuts, r: u8, g: u8, b: u8, a: u8) -> (u8, u8, u8) {
    if a == 0 {
        return (0, 0, 0);
    }
    // Every row of the D65 sRGB -> Display P3 matrix sums to 1.0, so neutral gray is invariant.
    if r == g && g == b && r <= a {
        return (r, g, b);
    }
    let (rl, gl, bl) = if a == 255 {
        (
            luts.decode[r as usize],
            luts.decode[g as usize],
            luts.decode[b as usize],
        )
    } else {
        let inv_a = 1.0 / a as f32;
        (
            decode_srgb_f32(luts, r as f32 * inv_a),
            decode_srgb_f32(luts, g as f32 * inv_a),
            decode_srgb_f32(luts, b as f32 * inv_a),
        )
    };

    // Exact IEC 61966-2-1 linear sRGB -> Display P3 matrix (D65).
    let r_p3 = 0.8224620 * rl + 0.1775380 * gl;
    let g_p3 = 0.0331942 * rl + 0.9668058 * gl;
    let b_p3 = 0.0170826 * rl + 0.0723974 * gl + 0.9105200 * bl;

    let af = a as f32;
    let er = (encode_srgb_f32(luts, r_p3) * af)
        .round()
        .clamp(0.0, af) as u8;
    let eg = (encode_srgb_f32(luts, g_p3) * af)
        .round()
        .clamp(0.0, af) as u8;
    let eb = (encode_srgb_f32(luts, b_p3) * af)
        .round()
        .clamp(0.0, af) as u8;
    (er, eg, eb)
}

/// Converts a premultiplied 8-bit sRGB pixel buffer in-place to Display P3 so hardware DRM
/// cursor planes (which scan out raw panel primaries without a CTM) display accurate colors.
///
/// Returns `false` for unsupported pixel formats.
pub fn convert_srgb_to_p3_pixels(pixels: &mut [u8], format: Fourcc) -> bool {
    let (r_idx, b_idx, has_alpha) = match format {
        // Little-endian ARGB8888 / XRGB8888: memory bytes are [B, G, R, A/X].
        Fourcc::Argb8888 => (2, 0, true),
        Fourcc::Xrgb8888 => (2, 0, false),
        // Little-endian ABGR8888 / XBGR8888: memory bytes are [R, G, B, A/X].
        Fourcc::Abgr8888 => (0, 2, true),
        Fourcc::Xbgr8888 => (0, 2, false),
        _ => return false,
    };
    let luts = srgb_luts();
    for px in pixels.chunks_exact_mut(4) {
        let a = if has_alpha { px[3] } else { 255 };
        let (r, g, b) = convert_rgb_premul_srgb_to_p3(luts, px[r_idx], px[1], px[b_idx], a);
        px[r_idx] = r;
        px[1] = g;
        px[b_idx] = b;
    }
    true
}

/// Returns a Display P3-encoded copy of an sRGB cursor [`MemoryBuffer`], or `None` if its format
/// cannot be converted on the CPU (in which case the caller falls back to shader compositing).
pub fn srgb_to_p3_memory_buffer(src: &MemoryBuffer) -> Option<MemoryBuffer> {
    let format = src.format();
    if !matches!(
        format,
        Fourcc::Argb8888 | Fourcc::Xrgb8888 | Fourcc::Abgr8888 | Fourcc::Xbgr8888
    ) {
        return None;
    }
    let mut bytes = src.to_vec();
    if !convert_srgb_to_p3_pixels(&mut bytes, format) {
        return None;
    }
    Some(MemoryBuffer::from_slice(&bytes, format, src.size()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srgb_to_p3_cursor_abgr8888_reference_pixels() {
        // ABGR8888 in memory is [R, G, B, A].
        let mut pixels: Vec<u8> = [
            [255, 255, 255, 255], // pure white
            [0, 0, 0, 255],       // pure black
            [0, 0, 0, 0],         // transparent
            [255, 0, 0, 255],     // pure sRGB red -> Display P3 (234, 51, 35, 255)
            [128, 0, 0, 128],     // 50% premultiplied sRGB red
            [64, 64, 64, 128],    // 50% premultiplied neutral gray
        ]
        .into_iter()
        .flatten()
        .collect();

        assert!(convert_srgb_to_p3_pixels(&mut pixels, Fourcc::Abgr8888));
        let got: Vec<[u8; 4]> = pixels
            .chunks_exact(4)
            .map(|c| c.try_into().unwrap())
            .collect();

        assert_eq!(got[0], [255, 255, 255, 255], "white must stay pure white");
        assert_eq!(got[1], [0, 0, 0, 255], "black must stay pure black");
        assert_eq!(got[2], [0, 0, 0, 0], "transparent must stay transparent");
        assert_eq!(
            got[3],
            [234, 51, 35, 255],
            "pure sRGB red must map to Display P3 red"
        );
        // Premultiplied 50% red: channels must stay <= alpha and match ~50% of (234, 51, 35).
        assert_eq!(got[4][3], 128, "alpha must be preserved");
        assert!(got[4][0] <= got[4][3] && got[4][1] <= got[4][3] && got[4][2] <= got[4][3]);
        assert!(got[4][0].abs_diff(117) <= 1, "got {:?}", got[4]);
        assert!(got[4][1].abs_diff(26) <= 1, "got {:?}", got[4]);
        assert!(got[4][2].abs_diff(18) <= 1, "got {:?}", got[4]);
        assert_eq!(got[5], [64, 64, 64, 128], "neutral gray must be invariant");
    }

    #[test]
    fn srgb_to_p3_cursor_argb8888_does_not_swap_r_and_b() {
        // ARGB8888 (XCursor / wl_shm default) in little-endian memory is [B, G, R, A].
        // Pure sRGB red is [0, 0, 255, 255] and must map to [35, 51, 234, 255].
        let buf = MemoryBuffer::from_slice(
            &[
                255, 255, 255, 255, // white
                0, 0, 0, 255,       // black
                0, 0, 0, 0,         // transparent
                0, 0, 255, 255,     // pure sRGB red in [B, G, R, A]
            ],
            Fourcc::Argb8888,
            (4, 1),
        );
        let converted = srgb_to_p3_memory_buffer(&buf).expect("Argb8888 supported");
        assert_eq!(converted.format(), Fourcc::Argb8888);
        assert_eq!(converted.size(), (4, 1).into());
        let got: Vec<[u8; 4]> = converted
            .chunks_exact(4)
            .map(|c| c.try_into().unwrap())
            .collect();
        assert_eq!(got[0], [255, 255, 255, 255]);
        assert_eq!(got[1], [0, 0, 0, 255]);
        assert_eq!(got[2], [0, 0, 0, 0]);
        assert_eq!(
            got[3],
            [35, 51, 234, 255],
            "ARGB8888 [B, G, R, A] pure red must map to [35, 51, 234, 255]"
        );
    }

    #[test]
    fn srgb_to_p3_cursor_xrgb8888_treats_opaque_and_preserves_x() {
        let mut pixels = [0u8, 0, 255, 0x42]; // pure red in [B, G, R, X]
        assert!(convert_srgb_to_p3_pixels(&mut pixels, Fourcc::Xrgb8888));
        assert_eq!(pixels, [35, 51, 234, 0x42]);
    }
}
