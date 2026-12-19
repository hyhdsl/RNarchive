#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
    echo "usage: $0 <musl-binary> <version> <appimagetool> <output.AppImage> [runtime-file]" >&2
    exit 2
fi

binary="$(realpath "$1")"
version="$2"
tool="$(realpath "$3")"
output="$4"
runtime_file="${5:-}"
repository_root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
appdir="$work/rnarchive.AppDir"

install -Dm0755 "$binary" "$appdir/usr/bin/rnarchive"
install -Dm0644 "$repository_root/packaging/linux/rnarchive.desktop" "$appdir/rnarchive.desktop"
install -Dm0644 "$repository_root/packaging/linux/rnarchive.png" "$appdir/rnarchive.png"
install -Dm0755 "$repository_root/packaging/linux/AppRun" "$appdir/AppRun"
install -Dm0644 "$repository_root/README.md" "$appdir/usr/share/doc/rnarchive/README.md"
install -Dm0644 "$repository_root/NOTICE" "$appdir/usr/share/doc/rnarchive/NOTICE"
install -Dm0644 "$repository_root/LICENSE" "$appdir/usr/share/doc/rnarchive/LICENSE"
install -Dm0644 "$repository_root/THIRD_PARTY_LICENSES.md" "$appdir/usr/share/doc/rnarchive/THIRD_PARTY_LICENSES.md"
install -Dm0644 "$repository_root/packaging/linux/AppImageRuntime-LICENSE.txt" "$appdir/usr/share/doc/rnarchive/AppImageRuntime-LICENSE.txt"

mkdir -p "$(dirname "$output")"
cp "$tool" "$work/appimagetool"
chmod 0755 "$work/appimagetool"
args=(--no-appstream)
if [ -n "$runtime_file" ]; then
    args+=(--runtime-file "$(realpath "$runtime_file")")
fi
APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 "$work/appimagetool" "${args[@]}" "$appdir" "$output"
