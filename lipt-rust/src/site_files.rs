// SPDX-License-Identifier: MPL-2.0
//! Read only explicitly published files at startup. Request paths never access the filesystem.
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::HeaderValue;
use serde::Deserialize;
use std::{collections::BTreeMap, fs::File, io::Read, path::Path};

const BUDGET: usize = 8 * 1024 * 1024;
#[derive(Clone)]
pub(crate) struct Document {
    pub data: Bytes,
    pub mime: HeaderValue,
}
pub(crate) type Documents = BTreeMap<String, Document>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    path: String,
    file: String,
    mime: String,
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "public site exceeds size limit");
    Ok(bytes)
}

pub(crate) fn load(doc: Option<&Path>, manifest: Option<&Path>) -> Result<Documents> {
    let mut docs = Documents::new();
    if let Some(path) = manifest {
        ensure!(doc.is_none(), "configure only one public site source");
        let parent = path.parent().context("missing site directory")?;
        let entries: Vec<Asset> = serde_json::from_slice(&read(path, 32768)?)?;
        ensure!(
            (1..=32).contains(&entries.len()),
            "invalid public resource count"
        );
        let mut budget = BUDGET;
        for (i, asset) in entries.into_iter().enumerate() {
            ensure!(asset.file == format!("asset{i}.bin"), "invalid public file");
            let path = asset.path;
            ensure!(
                path == "/"
                    || path.starts_with('/')
                        && path[1..].split('/').all(|segment| !segment.is_empty()
                            && !segment.starts_with('.')
                            && segment
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))),
                "invalid public path"
            );
            let data = read(&parent.join(asset.file), budget)?;
            budget -= data.len();
            let item = Document {
                data: data.into(),
                mime: HeaderValue::try_from(asset.mime)?,
            };
            ensure!(docs.insert(path, item).is_none(), "duplicate public path");
        }
        ensure!(docs.contains_key("/"), "public index required");
    } else {
        let data = match doc {
            Some(path) => Bytes::from(read(path, BUDGET)?),
            None => Bytes::from_static(b"Service online.\n"),
        };
        docs.insert(
            "/".into(),
            Document {
                data,
                mime: HeaderValue::from_static("application/octet-stream"),
            },
        );
    }
    Ok(docs)
}
