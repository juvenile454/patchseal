#![forbid(unsafe_code)]
//! `patchseal` CLI entrypoint.

mod cli;
mod format;

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let code = cli::run_with_args_io(
        std::env::args_os().skip(1),
        &mut stdout.lock(),
        &mut stderr.lock(),
    );
    ExitCode::from(code)
}
