// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Thin command-line entry point for RNarchive.
//!
//! M2 provides the command grammar, help/version handling, stable error output,
//! and exit semantics. Archive operations return `unsupported-feature` until
//! their format milestones are implemented.

mod cli;
mod commands;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;
use rnarchive::RnError;

use crate::cli::Cli;

fn main() -> ExitCode {
    ExitCode::from(run(std::env::args_os()))
}

fn run(arguments: impl IntoIterator<Item = OsString>) -> u8 {
    match Cli::try_parse_from(arguments) {
        Ok(parsed) => match commands::execute(parsed.command) {
            Ok(()) => 0,
            Err(error) => {
                emit_error(&error);
                error.exit_code()
            }
        },
        Err(error) if error.use_stderr() => {
            let message = error.to_string();
            let error = RnError::usage(message.trim_end().to_owned());
            emit_error(&error);
            error.exit_code()
        }
        Err(error) => {
            print!("{error}");
            0
        }
    }
}

fn emit_error(error: &RnError) {
    eprintln!("rnarchive: {error}");
}

#[cfg(test)]
mod tests {
    use super::run;
    use clap::CommandFactory;
    use std::ffi::OsString;

    #[test]
    fn help_and_version_use_stdout_and_exit_zero() {
        let args = [OsString::from("rnarchive"), OsString::from("--help")];
        assert_eq!(run(args), 0);
        let args = [OsString::from("rnarchive"), OsString::from("--version")];
        assert_eq!(run(args), 0);
    }

    #[test]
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
    fn unsupported_formats_are_reported() {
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
    fn command_factory_has_expected_name() {
        assert_eq!(super::Cli::command().get_name(), "rnarchive");
    }
}
