//! Single-binary CLI and gateway entrypoint for Spookbox.

use std::process::ExitCode;

use clap::Parser;
use spookbox_cli::cli::Cli;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match spookbox_cli::execute(cli).await {
        Ok(code) => {
            let clamped = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(err) => {
            eprintln!("error: {err}");
            let clamped = u8::try_from(err.exit_code().clamp(1, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
    }
}
