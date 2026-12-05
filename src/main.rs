mod bundle;
mod input;
mod model;
mod report;
mod signature;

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
    /// Validate an unsigned bundle, or require a signature from a trusted public key.
    Verify {
        bundle: PathBuf,
        /// Independently trusted Minisign public key file outside the bundle.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Expected SHA-256 of the decoded Minisign public key, received independently.
        #[arg(long, requires = "public_key")]
        fingerprint: Option<String>,
    },
    /// Verify an unsigned bundle and attach a Minisign signature to its exact manifest.
    Sign {
        bundle: PathBuf,
        /// Publisher's Minisign secret key file outside the bundle.
        #[arg(long)]
        secret_key: PathBuf,
    },
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Build { case, out } => {
            bundle::build(&case, &out)?;
            println!("Built {}", out.display());
        }
        Command::Verify {
            bundle: path,
            public_key,
            fingerprint,
        } => {
            let (count, publisher) =
                bundle::verify(&path, public_key.as_deref(), fingerprint.as_deref())?;
            println!("Verified {} ({count} evidence excerpts).", path.display());
            if let Some(fingerprint) = publisher {
                println!(
                    "Manifest signature verified with Minisign public key SHA-256 {fingerprint}."
                );
                println!(
                    "The signature authenticates the manifest against that key. Assessment claims and reviewer identity remain declarations."
                );
            } else {
                println!("Unsigned bundle. {VERIFICATION_LIMIT}");
            }
        }
        Command::Sign {
            bundle: path,
            secret_key,
        } => {
            let fingerprint = bundle::sign(&path, &secret_key)?;
            println!(
                "Signed {} with Minisign public key SHA-256 {fingerprint}.",
                path.display()
            );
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
