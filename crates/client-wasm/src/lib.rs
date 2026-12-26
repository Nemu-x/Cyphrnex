//! WebAssembly interface of the client core.
//!
//! JavaScript receives opaque handles. Secrets go in, but only derived codes come
//! out: revealing an enrolment will be a separate, explicitly authorized call.

use cyphrnex_vault::{ExposeSecret, OtpAlgorithm, OtpError, TotpConfig};
use wasm_bindgen::prelude::*;

/// Handle to a TOTP configuration kept in WebAssembly memory.
#[wasm_bindgen]
pub struct Totp(TotpConfig);

#[wasm_bindgen]
impl Totp {
    /// Parses an `otpauth://totp/` URI. Throws an `Error` whose message is an error code.
    #[wasm_bindgen(js_name = fromUri)]
    pub fn from_uri(uri: &str) -> Result<Self, JsError> {
        TotpConfig::from_uri(uri).map(Self).map_err(to_js)
    }

    /// Creates a configuration from a Base32 secret with the usual defaults.
    /// Throws an `Error` whose message is an error code.
    #[wasm_bindgen(js_name = fromSecret)]
    pub fn from_secret(secret: &str, issuer: &str, account: &str) -> Result<Self, JsError> {
        let mut config = TotpConfig::with_defaults(secret).map_err(to_js)?;
        let issuer = issuer.trim();
        config.issuer = (!issuer.is_empty()).then(|| issuer.to_owned());
        account.trim().clone_into(&mut config.account);
        Ok(Self(config))
    }

    /// Issuer, or an empty string.
    #[wasm_bindgen(getter)]
    pub fn issuer(&self) -> String {
        self.0.issuer.clone().unwrap_or_default()
    }

    /// Account label.
    #[wasm_bindgen(getter)]
    pub fn account(&self) -> String {
        self.0.account.clone()
    }

    /// Hash function: `SHA1`, `SHA256` or `SHA512`.
    #[wasm_bindgen(getter)]
    pub fn algorithm(&self) -> String {
        OtpAlgorithm::as_str(self.0.algorithm()).to_owned()
    }

    /// Code lifetime in seconds.
    #[wasm_bindgen(getter)]
    pub fn period(&self) -> u32 {
        // The vault crate limits the period to one day.
        u32::try_from(self.0.period()).unwrap_or(u32::MAX)
    }

    /// The code for a time in milliseconds, as returned by `Date.now()`.
    #[wasm_bindgen(js_name = codeAt)]
    pub fn code_at(&self, now_ms: f64) -> String {
        self.0.code_at(seconds(now_ms)).expose_secret().to_owned()
    }

    /// Seconds until the code for the given time expires.
    #[wasm_bindgen(js_name = secondsRemaining)]
    pub fn seconds_remaining(&self, now_ms: f64) -> u32 {
        u32::try_from(self.0.seconds_remaining(seconds(now_ms))).unwrap_or(u32::MAX)
    }

    /// Whether both handles always produce the same codes.
    #[wasm_bindgen(js_name = isSameEnrolment)]
    pub fn is_same_enrolment(&self, other: &Self) -> bool {
        self.0.is_same_enrolment(&other.0)
    }
}

/// Float-to-integer casts saturate, so negative or invalid times become zero.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn seconds(now_ms: f64) -> u64 {
    (now_ms / 1000.0) as u64
}

fn to_js(error: OtpError) -> JsError {
    JsError::new(error_code(error))
}

/// Stable codes the interface translates. Keep in sync with `packages/client-core`.
const fn error_code(error: OtpError) -> &'static str {
    match error {
        OtpError::InvalidUri => "invalidUri",
        OtpError::UnsupportedType => "unsupportedType",
        OtpError::RepeatedParameter => "repeatedParameter",
        OtpError::MissingSecret => "missingSecret",
        OtpError::InvalidSecret => "invalidSecret",
        OtpError::UnsupportedAlgorithm => "unsupportedAlgorithm",
        OtpError::InvalidDigits => "invalidDigits",
        OtpError::InvalidPeriod => "invalidPeriod",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_milliseconds_and_tolerates_invalid_times() {
        assert_eq!(seconds(59_999.0), 59);
        assert_eq!(seconds(-1.0), 0);
        assert_eq!(seconds(f64::NAN), 0);
    }
}
