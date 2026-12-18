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
yourself. The MSI also installs `README.md`, `LICENSE`, and `NOTICE` beside
`rnarchive.exe`.

- The **static CRT** package has no Visual C++ Redistributable prerequisite.
- The **dynamic CRT** package requires the Microsoft Visual C++ Redistributable
  2015–2022 x64 runtime to be installed separately; the MSI does not bundle it.
- Install one variant unless you intentionally need both; the installation
  directories are distinct.
- The MSIs are not Authenticode-signed in this release. Verify the downloaded
  file against `SHA256SUMS` and the GitHub build provenance attestation.

## Linux (x86_64)

Two tar archives are produced:

- `rnarchive-0.1.0-x86_64-unknown-linux-gnu.tar.gz` — glibc dynamic; Debian
  12.10 is the compatibility baseline.
- `rnarchive-0.1.0-x86_64-unknown-linux-musl.tar.gz` — musl static.

Extract the archive and run the `rnarchive` binary from its extracted directory.
Each archive contains `README.md`, `LICENSE`, and `NOTICE`.

## Checksums and provenance

Each release run publishes a `SHA256SUMS` file covering all four packages and
attaches GitHub build provenance attestations. You can verify the checksum with
`sha256sum -c SHA256SUMS` (Linux) or `Get-FileHash` (PowerShell), and verify a
GitHub attestation with `gh attestation verify <file> --repo hyhdsl/RNarchive`.
Checksums and provenance attest the build/transfer integrity; they are not a
substitute for code signing or an independent security audit.
