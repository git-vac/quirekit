mod bundle;
mod input;
mod model;
mod report;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

const VERIFICATION_LIMIT: &str = "Hashes detect changes against a trusted manifest. A rewritten unsigned manifest and matching files can pass verification. The reviewer and collection details are declarations.";

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a new offline review bundle from a case and its selected evidence.
    Build {
        #[arg(long)]
        case: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a bundle without access to the source case.
    Verify { bundle: PathBuf },
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Build { case, out } => {
            bundle::build(&case, &out)?;
            println!("Built {}", out.display());
        }
        Command::Verify { bundle: path } => {
            let count = bundle::verify(&path)?;
            println!("Verified {} ({count} evidence excerpts).", path.display());
            println!("{VERIFICATION_LIMIT}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}
