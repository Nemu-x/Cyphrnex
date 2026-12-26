use rqrr::PreparedImage;
use secrecy::SecretString;

/// Reads the first QR code of an image given as one brightness byte per pixel, row by
/// row. The content often is an authenticator key, hence the secret type.
#[must_use]
pub fn read_qr_code(brightness: &[u8], width: usize) -> Option<SecretString> {
    if width == 0 || !brightness.len().is_multiple_of(width) {
        return None;
    }
    let height = brightness.len() / width;
    // Applications with a dark theme often show light codes on a dark background.
    [0x00, 0xFF].into_iter().find_map(|inversion| {
        let mut image = PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            brightness.get(y * width + x).copied().unwrap_or(0xFF) ^ inversion
        });
        image
            .detect_grids()
            .iter()
            .find_map(|grid| grid.decode().ok())
            .map(|(_, content)| content.into())
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
mod tests {
    use super::*;
    use qrcodegen::{QrCode, QrCodeEcc};
    use secrecy::ExposeSecret;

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
            assert_eq!(read_qr_code(&pixels, width).unwrap().expose_secret(), URI);
        }
    }

    #[test]
    fn finds_nothing_in_other_or_malformed_images() {
        assert!(read_qr_code(&[], 0).is_none());
        assert!(read_qr_code(&[], 10).is_none());
        assert!(read_qr_code(&[0; 7], 2).is_none());
        assert!(read_qr_code(&[128; 10_000], 100).is_none());
    }
}
