#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <binary> <version> <output.deb>" >&2
    exit 2
fi

binary="$(realpath "$1")"
version="$2"
output="$3"
repository_root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

package_root="$work/rnarchive_${version}_amd64"
install -Dm0755 "$binary" "$package_root/usr/bin/rnarchive"
install -Dm0644 "$repository_root/README.md" "$package_root/usr/share/doc/rnarchive/README.md"
install -Dm0644 "$repository_root/NOTICE" "$package_root/usr/share/doc/rnarchive/NOTICE"
install -Dm0644 "$repository_root/THIRD_PARTY_LICENSES.md" "$package_root/usr/share/doc/rnarchive/THIRD_PARTY_LICENSES.md"
install -Dm0644 "$repository_root/LICENSE" "$package_root/usr/share/doc/rnarchive/copyright"

mkdir -p "$package_root/DEBIAN"
cat > "$package_root/DEBIAN/control" <<EOF
Package: rnarchive
Version: $version
Architecture: amd64
Maintainer: RNarchive contributors <contributors@rnarchive.invalid>
Section: utils
Priority: optional
Depends: libc6 (>= 2.36), libgcc-s1
Homepage: https://github.com/hyhdsl/RNarchive
Description: Small, security-minded command-line archive tool
 Create, extract, list, inspect and test ZIP, 7z and tar-family archives.
EOF

(cd "$package_root" && find usr -type f -printf 'usr/%P\0' | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
mkdir -p "$(dirname "$output")"
dpkg-deb --build --root-owner-group "$package_root" "$output"
