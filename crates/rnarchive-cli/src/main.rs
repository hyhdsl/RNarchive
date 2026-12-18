// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Thin command-line entry point for RNarchive.
//!
//! This bootstrap binary only prints the package version. Archive subcommands
//! are not implemented yet.

fn main() {
    println!("rnarchive {}", rnarchive::VERSION);
}
