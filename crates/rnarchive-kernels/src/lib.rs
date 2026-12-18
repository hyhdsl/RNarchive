// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Portable compute kernels for RNarchive.
//!
//! Rust reference implementations remain the correctness baseline. x86 NASM
//! kernels will be added behind the same internal interface in later
//! milestones. No compute kernels are implemented during repository bootstrap.
