use qrcodegen::{QrCode, QrCodeEcc};
use rqrr::PreparedImage;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;

/// Reads all QR codes of an image given as one brightness byte per pixel, row by row. The
/// content often is an authenticator key, hence the secret type.
#[must_use]
pub fn read_qr_codes(brightness: &[u8], width: usize) -> Vec<SecretString> {
    if width == 0 || !brightness.len().is_multiple_of(width) {
        return Vec::new();
    }
    let height = brightness.len() / width;
    // Applications with a dark theme often show light codes on a dark background. Looking a
    // second time costs much in pictures full of noise, so only if nothing was found.
    let mut found: Vec<SecretString> = Vec::new();
    for inversion in [0x00, 0xFF] {
        if !found.is_empty() {
            break;
        }
        let mut image = PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            brightness.get(y * width + x).copied().unwrap_or(0xFF) ^ inversion
        });
        for grid in image.detect_grids() {
            let Ok((_, content)) = grid.decode() else {
                continue;
            };
            if !found.iter().any(|known| known.expose_secret() == content) {
                found.push(content.into());
            }
        }
    }
    found
}

/// A QR code as a square of `size` modules and the SVG path of its dark ones.
#[derive(Serialize)]
pub struct QrDrawing {
    /// Length of each side.
    pub size: i32,
    /// Content of the attribute `d`. Shows the text to anyone who sees it.
    pub path: String,
}

/// Draws a QR code. Fails only if the text is too long.
#[must_use]
pub fn draw_qr_code(text: &str) -> Option<QrDrawing> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let size = code.size();
    let path = (0..size)
        .flat_map(|y| (0..size).map(move |x| (x, y)))
        .filter(|(x, y)| code.get_module(*x, *y))
        .map(|(x, y)| format!("M{x} {y}h1v1h-1z"))
        .collect();
    Some(QrDrawing { size, path })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
mod tests {
    use super::*;

    const URI: &str = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Example";
    const PIXELS: usize = 4;

    /// Draws the code into a larger picture, like a screenshot of a window.
    fn screenshot(dark: u8, light: u8) -> (Vec<u8>, usize) {
        let code = QrCode::encode_text(URI, QrCodeEcc::Medium).unwrap();
        let (width, height) = (640, 480);
        let mut pixels = vec![light; width * height];
        for y in 0..code.size() as usize * PIXELS {
            for x in 0..code.size() as usize * PIXELS {
                if code.get_module((x / PIXELS) as i32, (y / PIXELS) as i32) {
                    pixels[(y + 90) * width + x + 210] = dark;
                }
            }
        }
        (pixels, width)
    }

    #[test]
    fn reads_dark_and_light_codes() {
        for (dark, light) in [(0, 255), (230, 25)] {
            let (pixels, width) = screenshot(dark, light);
            let codes = read_qr_codes(&pixels, width);
            assert_eq!(codes.len(), 1);
            assert_eq!(codes[0].expose_secret(), URI);
        }
    }

    #[test]
    fn reads_several_codes_of_one_picture() {
        let (width, height) = (900, 480);
        let mut pixels = vec![255; width * height];
        let texts = [URI, "second", "third"];
        for (index, text) in texts.iter().enumerate() {
            let code = QrCode::encode_text(text, QrCodeEcc::Medium).unwrap();
            for y in 0..code.size() as usize * PIXELS {
                for x in 0..code.size() as usize * PIXELS {
                    if code.get_module((x / PIXELS) as i32, (y / PIXELS) as i32) {
                        pixels[(y + 60) * width + x + 40 + index * 300] = 0;
                    }
                }
            }
        }
        let codes = read_qr_codes(&pixels, width);
        let mut found: Vec<_> = codes.iter().map(ExposeSecret::expose_secret).collect();
        found.sort_unstable();
        assert_eq!(found, texts);
    }

    #[test]
    fn finds_nothing_in_other_or_malformed_images() {
        assert!(read_qr_codes(&[], 0).is_empty());
        assert!(read_qr_codes(&[], 10).is_empty());
        assert!(read_qr_codes(&[0; 7], 2).is_empty());
        assert!(read_qr_codes(&[128; 10_000], 100).is_empty());
    }
}
