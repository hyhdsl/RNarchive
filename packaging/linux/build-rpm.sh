#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <musl-binary> <version> <output.rpm>" >&2
    exit 2
fi

binary="$(realpath "$1")"
version="$2"
output="$3"
repository_root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
top="$work/rpmbuild"
mkdir -p "$top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

install -Dm0755 "$binary" "$top/SOURCES/rnarchive"
for name in README.md NOTICE LICENSE THIRD_PARTY_LICENSES.md; do
    install -Dm0644 "$repository_root/$name" "$top/SOURCES/$name"
done

cat > "$top/SPECS/rnarchive.spec" <<EOF
Name: rnarchive
Version: $version
Release: 1
Summary: Small, security-minded command-line archive tool
License: GPL-3.0-or-later
URL: https://github.com/hyhdsl/RNarchive
BuildArch: x86_64
AutoReqProv: no

%description
Create, extract, list, inspect and test ZIP, 7z and tar-family archives.
This package contains the static musl x86_64 build for broad glibc compatibility.

%install
install -Dm0755 %{_sourcedir}/rnarchive %{buildroot}%{_bindir}/rnarchive
install -Dm0644 %{_sourcedir}/README.md %{buildroot}%{_docdir}/rnarchive/README.md
install -Dm0644 %{_sourcedir}/NOTICE %{buildroot}%{_docdir}/rnarchive/NOTICE
install -Dm0644 %{_sourcedir}/LICENSE %{buildroot}%{_docdir}/rnarchive/LICENSE
install -Dm0644 %{_sourcedir}/THIRD_PARTY_LICENSES.md %{buildroot}%{_docdir}/rnarchive/THIRD_PARTY_LICENSES.md

%files
%{_bindir}/rnarchive
%{_docdir}/rnarchive/README.md
%{_docdir}/rnarchive/NOTICE
%{_docdir}/rnarchive/LICENSE
%{_docdir}/rnarchive/THIRD_PARTY_LICENSES.md
EOF

rpmbuild -bb --define "_topdir $top" --define "dist %{nil}" "$top/SPECS/rnarchive.spec"
mkdir -p "$(dirname "$output")"
cp "$top/RPMS/x86_64/rnarchive-$version-1.x86_64.rpm" "$output"
