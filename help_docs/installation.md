# Installing RNarchive

The v0.1.0 release build workflow produces the following packages for the two
supported x86_64 platforms. No stable public release has been published yet;
these instructions describe the verified package layout and prerequisites.

## Windows (x86_64)

Two alternative MSI packages are produced:

- `rnarchive-0.1.0-x86_64-pc-windows-msvc-static-crt.msi`
- `rnarchive-0.1.0-x86_64-pc-windows-msvc-dynamic-crt.msi`

The MSI installs per machine under `Program Files` (`RNarchive Static CRT` or
`RNarchive Dynamic CRT`) and does **not** modify `PATH`. Run the installed
executable by its full path, or add the installation directory to `PATH`
yourself. The MSI also installs `README.md`, `LICENSE`, `NOTICE`, and
`THIRD_PARTY_LICENSES.md` beside `rnarchive.exe`.

- The **static CRT** package has no Visual C++ Redistributable prerequisite.
- The **dynamic CRT** package requires the Microsoft Visual C++ Redistributable
  2015–2022 x64 runtime to be installed separately; the MSI does not bundle it.
- Install one variant unless you intentionally need both; the installation
  directories are distinct.
- The MSIs are not Authenticode-signed in this release. Verify the downloaded
  file against `SHA256SUMS` and the GitHub build provenance attestation.

Two portable self-extracting EXE files are also produced:

- `rnarchive-0.1.0-x86_64-pc-windows-msvc-static-crt-portable.exe`
- `rnarchive-0.1.0-x86_64-pc-windows-msvc-dynamic-crt-portable.exe`

These are portable 7-Zip SFX packages. Run the EXE from the directory where you
want the files extracted; it extracts `rnarchive.exe`, `README.md`, `LICENSE`,
`NOTICE`, `THIRD_PARTY_LICENSES.md`, and `7-Zip-LICENSE.txt` into the current
directory. They do not install into Program Files and do not modify PATH. The
dynamic-CRT portable package has the same VC++ Redistributable prerequisite as
the dynamic-CRT MSI.

## Linux (x86_64)

Two tar archives are produced:

- `rnarchive-0.1.0-x86_64-unknown-linux-gnu.tar.gz` — glibc dynamic; Debian
  12.10 is the compatibility baseline.
- `rnarchive-0.1.0-x86_64-unknown-linux-musl.tar.gz` — musl static.

Extract the archive and run the `rnarchive` binary from its extracted directory.
Each archive contains `README.md`, `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.md`,
and the executable. Windows MSIs include the same documentation files.

Linux packages are also produced:

- `rnarchive_0.1.0_amd64.deb` — glibc dynamic build for Debian 12; install with
  `sudo dpkg -i` (depends on `libc6` and `libgcc-s1`).
- `rnarchive-0.1.0-1.x86_64.rpm` — static musl build; install with
  `sudo rpm -i` or `sudo dnf install`.
- `rnarchive-0.1.0-x86_64-unknown-linux-musl.AppImage` — static musl build;
  run after `chmod +x`. Normal execution needs FUSE 2; without it, set
  `APPIMAGE_EXTRACT_AND_RUN=1`. The AppImage also includes the AppImage runtime
  MIT notice (`AppImageRuntime-LICENSE.txt`).

The DEB/RPM packages install documentation under `/usr/share/doc/rnarchive/`.
The AppImage and portable SFX include documentation and license notices beside
the executable.

## Checksums and provenance

Each release run publishes a `SHA256SUMS` file covering all packages plus the
CycloneDX SBOM (`rnarchive-0.1.0.cdx.json`) and attaches GitHub build provenance
attestations. You can verify the checksum with
`sha256sum -c SHA256SUMS` (Linux) or `Get-FileHash` (PowerShell), and verify a
GitHub attestation with `gh attestation verify <file> --repo hyhdsl/RNarchive`.
Checksums and provenance attest the build/transfer integrity; they are not a
substitute for code signing or an independent security audit.
