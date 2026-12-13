//! `lexopt`-based CLI argument parsing, trusted `--policy` resolution, and command dispatch.

use crate::format::{OutputFormat, format_apply_summary, format_error, format_report};

/// Entrypoint invoked by `main` and unit tests.
pub fn run_with_args(args: Vec<String>) -> Result<u8, String> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        let _ = (
            OutputFormat::Text,
            OutputFormat::Json,
            format_report,
            format_apply_summary,
            format_error,
        );
        println!("patchseal {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("patchseal {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    Err("CLI subcommands are not yet implemented".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_returns_zero() {
        assert_eq!(run_with_args(vec!["--version".to_owned()]), Ok(0));
    }
}
