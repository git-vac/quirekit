#[path = "../example/synthetic.rs"]
mod synthetic;

use std::path::PathBuf;

use anyhow::{Context, Result};

fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .context("usage: prepare-fixtures <example-directory>")?;
    synthetic::prepare(&path)
}
