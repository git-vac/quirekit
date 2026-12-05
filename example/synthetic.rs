//! Generator for the fictional Birch and Alder assessment captures.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

pub const PRIVATE_MARKER: &str = "QUIREKIT_PRIVATE_51C282F9_NORTH_MOTH";

pub fn prepare(example: &Path) -> Result<()> {
    let directory = example.join("private");
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(&directory)?;
            ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "expected a regular fixture directory"
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    metadata.file_attributes() & 0x400 == 0,
                    "fixture directory is a reparse point"
                );
            }
        }
        Err(error) => {
            return Err(error).with_context(|| format!("creating {}", directory.display()));
        }
    }
    let target = "Alder / ticket-184";
    let fixture = "Two-tenant priority fixture v1";
    for (phase, actor, status, after) in [
        ("original", "Birch / agent-07", 200, "urgent"),
        ("comparable", "Birch / agent-07", 403, "normal"),
        ("inconclusive", "Birch / observer-02", 403, "normal"),
    ] {
        let mut trace = json!({
            "notice": "Synthetic training capture",
            "trace": { "actor": actor, "operation": "Change ticket priority", "target": target,
                "fixture": fixture, "http_status": status },
        });
        if phase == "original" {
            trace["internal_note"] = json!(PRIVATE_MARKER);
        }
        let state = json!({
            "notice": "Synthetic training capture",
            "snapshot": { "target": target, "fixture": fixture, "before": "normal", "after": after },
        });
        write_new(
            &directory.join(format!("original-{phase}-request.json")),
            &trace,
        )?;
        write_new(
            &directory.join(format!("original-{phase}-state.json")),
            &state,
        )?;
    }
    Ok(())
}

fn write_new(path: &Path, value: &Value) -> Result<()> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            serde_json::to_writer_pretty(&mut file, value)?;
            file.write_all(b"\n")?;
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let recorded: Value = serde_json::from_slice(&fs::read(path)?)?;
            ensure!(
                &recorded == value,
                "fixture already exists with different content: {}",
                path.display()
            );
        }
        Err(error) => return Err(error).with_context(|| format!("writing {}", path.display())),
    }
    Ok(())
}
