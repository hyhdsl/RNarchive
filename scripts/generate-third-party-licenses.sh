#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

cd "$(dirname "$0")/.."
cargo about generate --config about.toml -o THIRD_PARTY_LICENSES.md about.hbs
