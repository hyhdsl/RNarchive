// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Thin command-line entry point for RNarchive.
//!
//! The binary owns only process concerns: parsing argv through clap, turning
//! parser diagnostics into the stable `[usage-error]` envelope, forwarding
//! valid commands to [`commands::execute`], and mapping results to the exit
//! codes documented by the public error model (0 success, 1 runtime failure,
//! 2 usage error). Archive logic lives in the library so future GUIs/TUIs can
//! reuse it without shelling out.

mod cli;
mod commands;
mod password;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;
use rnarchive::{CancelToken, RnError};

use crate::cli::Cli;

/// Process entry point: forwards the real argument iterator and maps the
/// numeric status into `std::process::ExitCode`.
fn main() -> ExitCode {
    let cancel = CancelToken::new();
    let handler_cancel = cancel.clone();
    if let Err(error) = ctrlc::set_handler(move || handler_cancel.cancel()) {
        eprintln!("rnarchive: warning: failed to install Ctrl+C handler: {error}");
    }
    ExitCode::from(run_with_cancel(std::env::args_os(), &cancel))
}

/// Runs one parsed command and returns the process status without exiting.
///
/// Kept generic over the argument iterator so unit tests can call it directly
/// without spawning a process. Clap classifies help/version as non-error output
/// (`use_stderr() == false`): those are printed to stdout and return 0. Parser
/// failures that ask for stderr are wrapped as `RnError::usage` so scripts see
/// the same `rnarchive: [usage-error] ...` envelope and exit code 2 as for
/// library-detected usage errors. Runtime errors are printed once to stderr and
/// return their stable exit code.
/// Test-only argv runner with a fresh cancellation token.
#[cfg(test)]
fn run(arguments: impl IntoIterator<Item = OsString>) -> u8 {
    run_with_cancel(arguments, &CancelToken::new())
}

/// Runs one parsed command with the supplied cancellation token.
///
/// `main` passes a token wired to the process signal handler. Unit tests use
/// the test-only argv runner with a fresh token so they do not install a
/// process-global handler.
fn run_with_cancel(arguments: impl IntoIterator<Item = OsString>, cancel: &CancelToken) -> u8 {
    let arguments: Vec<OsString> = arguments.into_iter().collect();
    // Runtime and usage failures are diagnostics on stderr. When the caller
    // requested JSON, keep that channel machine-readable; stdout stays reserved
    // for successful results and progress output.
    let json_error = arguments
        .iter()
        .any(|argument| argument == std::ffi::OsStr::new("--json"));
    match Cli::try_parse_from(arguments) {
        Ok(parsed) => match commands::execute(parsed.command, cancel) {
            Ok(()) => 0,
            Err(error) => {
                emit_error(&error, json_error);
                error.exit_code()
            }
        },
        Err(error) if error.use_stderr() => {
            let message = error.to_string();
            // clap already includes the program name and a newline; Trim only
            // the trailing line break, then use the same error prefix as
            // runtime failures so the CLI has one diagnostic shape.
            let error = RnError::usage(message.trim_end().to_owned());
            emit_error(&error, json_error);
            error.exit_code()
        }
        Err(error) => {
            // Help/version output is successful, not an error. `print!` keeps
            // clap's own formatting intact and returns exit status 0.
            print!("{error}");
            0
        }
    }
}

/// Writes one stable error line to standard error.
///
/// The exact prefix and bracketed code are parsed by tests and scripts; human
/// message wording after the code is intentionally not stable.
fn emit_error(error: &RnError, json: bool) {
    if json {
        eprintln!(
            "{{\"error\":{{\"code\":\"{}\",\"message\":\"{}\"}}}}",
            error.code().as_str(),
            commands::json_escape(error.message())
        );
    } else {
        eprintln!("rnarchive: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::run;
    use clap::CommandFactory;
    use std::ffi::OsString;

    #[test]
    /// Help and version are successful non-error output and return status 0.
    fn help_and_version_use_stdout_and_exit_zero() {
        let args = [OsString::from("rnarchive"), OsString::from("--help")];
        assert_eq!(run(args), 0);
        let args = [OsString::from("rnarchive"), OsString::from("--version")];
        assert_eq!(run(args), 0);
    }

    #[test]
    /// Invalid clap grammar maps to exit status 2.
    fn invalid_grammar_is_a_usage_error() {
        let args = [
            OsString::from("rnarchive"),
            OsString::from("create"),
            OsString::from("--level"),
            OsString::from("10"),
            OsString::from("-o"),
            OsString::from("out.zip"),
            OsString::from("input"),
        ];
        assert_eq!(run(args), 2);
    }

    #[test]
    /// A missing source path is a runtime failure, not a usage-parser error.
    fn missing_input_is_a_runtime_error() {
        let args = [
            OsString::from("rnarchive"),
            OsString::from("create"),
            OsString::from("-t"),
            OsString::from("7z"),
            OsString::from("-o"),
            OsString::from("out.7z"),
            OsString::from("input.txt"),
        ];
        assert_eq!(run(args), 1);
    }

    #[test]
    /// The generated clap command still carries the public binary name.
    fn command_factory_has_expected_name() {
        assert_eq!(super::Cli::command().get_name(), "rnarchive");
    }
}
