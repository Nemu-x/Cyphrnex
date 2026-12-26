//! QR codes of authenticator apps, also the export of Google Authenticator, which puts up
//! to ten enrolments into one code.

use std::collections::{HashMap, HashSet};

use cyphrnex_vault::{ItemKind, OtpAlgorithm, OtpError, TotpConfig};
use data_encoding::{BASE32_NOPAD, BASE64};
use zeroize::Zeroizing;

use crate::plan::{IssueKind, ParseError, Plan, Source, add_otp, empty_item};

const SEVERAL: &str = "otpauth-migration://offline?";

/// The enrolments of one QR code.
struct Codes {
    otps: Vec<Result<TotpConfig, OtpError>>,
    /// Of an export of several.
    part: Option<ExportPart>,
}

#[derive(Default)]
struct ExportPart {
    /// The same for all parts of one export.
    batch: u64,
    index: u64,
    /// How many parts there are.
    size: u64,
}

/// A field of the binary format of protocol buffers.
enum Part<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

struct Parts<'a>(&'a [u8]);

impl<'a> Parts<'a> {
    fn number(&mut self) -> Option<u64> {
        let mut number = 0u64;
        for shift in (0..64).step_by(7) {
            let (byte, rest) = self.0.split_first()?;
            self.0 = rest;
            number |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(number);
            }
        }
        None
    }

    /// The next field with its number. `None` for damaged data.
    fn next(&mut self) -> Option<(u64, Part<'a>)> {
        let key = self.number()?;
        let part = match key & 7 {
            0 => Part::Number(self.number()?),
            2 => {
                let length = usize::try_from(self.number()?).ok()?;
                let (bytes, rest) = self.0.split_at_checked(length)?;
                self.0 = rest;
                Part::Bytes(bytes)
            }
            _ => return None,
        };
        Some((key >> 3, part))
    }
}

fn read_enrolment(bytes: &[u8]) -> Result<TotpConfig, OtpError> {
    let mut parts = Parts(bytes);
    let mut secret = Zeroizing::new(String::new());
    let (mut name, mut issuer) = (String::new(), String::new());
    // Left out numbers mean zero, which stands for "not specified".
    let (mut algorithm, mut digits, mut kind) = (0, 0, 0);
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|_| OtpError::InvalidUri);
    while !parts.0.is_empty() {
        match parts.next().ok_or(OtpError::InvalidUri)? {
            (1, Part::Bytes(bytes)) => *secret = BASE32_NOPAD.encode(bytes),
            (2, Part::Bytes(bytes)) => name = text(bytes)?,
            (3, Part::Bytes(bytes)) => issuer = text(bytes)?,
            (4, Part::Number(number)) => algorithm = number,
            (5, Part::Number(number)) => digits = number,
            (6, Part::Number(number)) => kind = number,
            _ => {}
        }
    }
    let algorithm = match algorithm {
        0 | 1 => OtpAlgorithm::Sha1,
        2 => OtpAlgorithm::Sha256,
        3 => OtpAlgorithm::Sha512,
        _ => return Err(OtpError::UnsupportedAlgorithm),
    };
    let digits = match digits {
        0 | 1 => 6,
        2 => 8,
        _ => return Err(OtpError::InvalidDigits),
    };
    if kind != 2 {
        return Err(OtpError::UnsupportedType);
    }
    let mut otp = TotpConfig::new(&secret, algorithm, digits, 30)?;
    // The name often repeats the issuer in front.
    let account = name
        .strip_prefix(&issuer)
        .and_then(|rest| rest.strip_prefix(':'));
    otp.account = account.map_or(name.as_str(), str::trim).to_owned();
    otp.issuer = Some(issuer).filter(|issuer| !issuer.is_empty());
    Ok(otp)
}

fn read(text: &str) -> Option<Codes> {
    let text = text.trim();
    if !text.get(..SEVERAL.len())?.eq_ignore_ascii_case(SEVERAL) {
        let start = text.get(..8)?;
        return start.eq_ignore_ascii_case("otpauth:").then(|| Codes {
            otps: vec![TotpConfig::from_uri(text)],
            part: None,
        });
    }
    let url = url::Url::parse(text).ok()?;
    let (_, data) = url.query_pairs().find(|(name, _)| name == "data")?;
    // A plus sign that was not escaped arrives as a space.
    let data = Zeroizing::new(data.replace(' ', "+"));
    let data = Zeroizing::new(BASE64.decode(data.as_bytes()).ok()?);
    let mut parts = Parts(&data);
    let mut otps = Vec::new();
    let mut part = ExportPart::default();
    while !parts.0.is_empty() {
        match parts.next()? {
            (1, Part::Bytes(bytes)) => otps.push(read_enrolment(bytes)),
            (3, Part::Number(number)) => part.size = number,
            (4, Part::Number(number)) => part.index = number,
            (5, Part::Number(number)) => part.batch = number,
            _ => {}
        }
    }
    Some(Codes {
        otps,
        part: Some(part),
    })
}

/// All enrolments that can be used in the texts of QR codes, and how many of them cannot.
/// Other texts are left out.
#[must_use]
pub fn read_codes(texts: &[impl AsRef<str>]) -> (Vec<TotpConfig>, usize) {
    let codes = texts.iter().filter_map(|text| read(text.as_ref()));
    let all: Vec<_> = codes.flat_map(|codes| codes.otps).collect();
    let count = all.len();
    let usable: Vec<_> = all.into_iter().filter_map(Result::ok).collect();
    let unusable = count - usable.len();
    (usable, unusable)
}

/// Plans a record for each enrolment in the texts of QR codes.
pub fn plan_codes(texts: &[impl AsRef<str>]) -> Result<Plan, ParseError> {
    let mut plan = Plan::new(Source::Codes);
    // The parts that were seen and the size of each export.
    let mut exports: HashMap<u64, (HashSet<u64>, u64)> = HashMap::new();
    for text in texts {
        let Some(codes) = read(text.as_ref()) else {
            let kind = IssueKind::UnsupportedType("QR".to_owned());
            plan.add(&[], "QR", None, vec![kind])?;
            continue;
        };
        if let Some(part) = codes.part {
            let (seen, size) = exports.entry(part.batch).or_default();
            seen.insert(part.index);
            *size = part.size.max(*size);
        }
        for otp in codes.otps {
            let title = otp.as_ref().map_or_else(
                |_| "QR".to_owned(),
                |otp| {
                    let issuer = otp.issuer.clone().filter(|issuer| !issuer.is_empty());
                    let account = Some(otp.account.clone()).filter(|account| !account.is_empty());
                    issuer.or(account).unwrap_or_else(|| "QR".to_owned())
                },
            );
            let mut item = empty_item(ItemKind::Authenticator, title.clone());
            let mut issues = Vec::new();
            add_otp(&mut item, otp, &mut issues);
            plan.add(&[], &title, Some(item), issues)?;
        }
    }
    let missing = exports.values().fold(0, |sum: usize, (seen, size)| {
        let size = usize::try_from(*size).unwrap_or(usize::MAX);
        sum.saturating_add(size.saturating_sub(seen.len()))
    });
    if missing > 0 {
        plan.report(&[], IssueKind::MissingCodes(missing))?;
    }
    plan.report_duplicate_otps();
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyphrnex_vault::ExposeSecret;

    /// One field that contains bytes.
    fn bytes(number: u8, content: &[u8]) -> Vec<u8> {
        let length = u8::try_from(content.len()).unwrap();
        [&[number << 3 | 2, length], content].concat()
    }

    fn link(payload: &[u8]) -> String {
        let data = BASE64.encode(payload).replace('+', "%2B");
        format!("otpauth-migration://offline?data={data}")
    }

    fn enrolment(name: &str, issuer: &str, numbers: [u8; 3]) -> Vec<u8> {
        let [algorithm, digits, kind] = numbers;
        let parts = [
            bytes(1, b"12345678901234567890"),
            bytes(2, name.as_bytes()),
            bytes(3, issuer.as_bytes()),
            vec![4 << 3, algorithm, 5 << 3, digits, 6 << 3, kind],
        ];
        bytes(1, &parts.concat())
    }

    #[test]
    fn reads_several_enrolments_of_one_code() {
        let payload = [
            enrolment("Example:alice", "Example", [1, 1, 2]),
            enrolment("bob", "", [2, 2, 2]),
            // A counter, and MD5: refused instead of showing wrong codes.
            enrolment("counter", "", [1, 1, 1]),
            enrolment("md5", "", [4, 1, 2]),
            vec![2 << 3, 1, 3 << 3, 2, 4 << 3, 0],
        ];
        let text = link(&payload.concat());
        let (otps, unusable) = read_codes(&[text.as_str(), "https://example.com"]);
        assert_eq!((otps.len(), unusable), (2, 2));
        // The value from RFC 6238, shortened to six digits.
        assert_eq!(otps[0].code_at(59).expose_secret(), "287082");
        assert_eq!(otps[0].issuer.as_deref(), Some("Example"));
        assert_eq!(otps[0].account, "alice");
        assert_eq!(
            (otps[1].algorithm().as_str(), otps[1].digits()),
            ("SHA256", 8)
        );

        let plan = plan_codes(&[text.as_str(), "https://example.com"]).unwrap();
        assert_eq!((plan.items.len(), plan.blocked), (2, 3));
        assert_eq!(plan.items[1].item.title, "bob");
        let missing = plan.issues.last().unwrap();
        assert_eq!(missing.kind, IssueKind::MissingCodes(1));
    }

    #[test]
    fn damaged_codes_are_refused() {
        for text in [
            "",
            "otpauth-migration://offline?data=",
            "otpauth-migration://offline?data=%%%",
            &link(&[0xff; 12]),
            &link(&bytes(1, &[0x0a, 0x7f])),
            &link(&[0x0a, 0x7f]),
        ] {
            assert!(read_codes(&[text]).0.is_empty(), "{text}");
        }
        let usual = "otpauth://totp/A:b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=60";
        assert_eq!(read_codes(&[usual]).0[0].period(), 60);
    }

    #[test]
    fn parts_are_counted_for_each_export() {
        let part = |index: u8, size: u8, batch: u8| {
            let numbers = vec![2 << 3, 1, 3 << 3, size, 4 << 3, index, 5 << 3, batch];
            link(&[enrolment("a", "", [1, 1, 2]), numbers].concat())
        };
        let missing = |texts: &[String]| {
            let plan = plan_codes(texts).unwrap();
            let count = plan.issues.iter().find_map(|issue| match issue.kind {
                IssueKind::MissingCodes(count) => Some(count),
                _ => None,
            });
            count.unwrap_or_default()
        };
        assert_eq!(missing(&[part(0, 2, 7), part(1, 2, 7)]), 0);
        // Another code is no part of it, and neither is one of another export.
        let usual = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned();
        assert_eq!(missing(&[usual, part(1, 2, 7)]), 1);
        assert_eq!(missing(&[part(0, 2, 7), part(1, 2, 9)]), 2);
    }
}
