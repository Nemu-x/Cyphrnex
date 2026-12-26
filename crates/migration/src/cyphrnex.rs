//! The own format: records exactly as they are stored, with the names of their collections.
//! The client encrypts it, so nothing of it is ever written to a disk.

use cyphrnex_vault::{DocumentError, Item};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::plan::{IssueKind, ParseError, Plan, Source};

const FORMAT: &str = "cyphrnex-export";
const VERSION: u64 = 1;

/// Writes records with the names of the collections they are in, from the outermost.
pub fn write_export<'a>(
    records: impl Iterator<Item = (Vec<String>, &'a Item)>,
) -> Result<Zeroizing<Vec<u8>>, DocumentError> {
    // Written by hand, because the parts are JSON already and must not be copied around.
    let mut parts: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    for (folder, item) in records {
        let folder = serde_json::to_string(&folder).map_err(|_| DocumentError::Malformed)?;
        parts.push((folder, item.to_document()?));
    }
    let size: usize = parts.iter().map(|(f, d)| f.len() + d.len() + 32).sum();
    // Enough from the start: growing would leave copies in memory.
    let mut export = Zeroizing::new(Vec::with_capacity(size + 100));
    export.extend_from_slice(
        format!(r#"{{"format":"{FORMAT}","version":{VERSION},"items":["#).as_bytes(),
    );
    for (index, (folder, document)) in parts.iter().enumerate() {
        if index > 0 {
            export.push(b',');
        }
        export.extend_from_slice(br#"{"folder":"#);
        export.extend_from_slice(folder.as_bytes());
        export.extend_from_slice(br#","record":"#);
        export.extend_from_slice(document);
        export.push(b'}');
    }
    export.extend_from_slice(b"]}");
    Ok(export)
}

fn read_folder(value: &Value) -> Option<Vec<String>> {
    let names = value.as_array()?.iter();
    names.map(|name| name.as_str().map(str::to_owned)).collect()
}

pub(crate) fn read(root: &Map<String, Value>) -> Result<Plan, ParseError> {
    let get = |name: &str| root.get(name).unwrap_or(&Value::Null);
    if get("format") != FORMAT || get("version") != VERSION {
        return Err(ParseError::UnknownFormat);
    }
    let mut plan = Plan::new(Source::Cyphrnex);
    for entry in get("items").as_array().ok_or(ParseError::Malformed)? {
        let folder = entry.get("folder").and_then(read_folder);
        let folder = folder.ok_or(ParseError::Malformed)?;
        let record = entry.get("record").ok_or(ParseError::Malformed)?;
        let document = serde_json::to_vec(record).map(Zeroizing::new);
        let document = document.map_err(|_| ParseError::Malformed)?;
        match Item::from_document(&document) {
            Ok(item) => plan.add(&folder, item.title.clone(), Some(item), Vec::new()),
            Err(_) => {
                let title = record.get("title").and_then(Value::as_str);
                let title = title.unwrap_or("Unnamed entry").to_owned();
                let issue = IssueKind::MalformedField("record".to_owned());
                plan.add(&folder, title, None, vec![issue]);
            }
        }
    }
    Ok(plan)
}
