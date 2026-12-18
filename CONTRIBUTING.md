# Contributing to RNarchive

Thank you for considering a contribution. RNarchive is an early-stage project, so please discuss non-trivial changes before investing significant work.

## Communication

- Use English for commits, branches, pull requests, reviews, CI checks, code comments, test names, and source-level natural-language strings.
- Keep public explanatory documentation in `help_docs/` and the root `README.md` focused on project introduction, status, contributors, and upstream projects.
- Report security issues privately as described in [SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability.

## Development workflow

1. Open an issue or discussion for substantial behavior, interface, format, dependency, or security changes.
2. Create a short-lived branch from `main` with an English ASCII name.
3. Keep each change focused. Add tests and update public documentation in the same pull request.
4. Run the local checks before opening a pull request:

   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
   cargo test --workspace --locked
   ```

   CI also runs a pinned Gitleaks secret scan over git history. Do not commit
   credentials or tokens; if a deliberate test placeholder is needed, annotate
   only that line with `gitleaks:allow` and explain it in the pull request.

5. Make commits with a sign-off certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/):

   ```sh
   git commit -s
   ```

   The sign-off certifies that you have the right to submit the contribution under the project's license. A separate Contributor License Agreement is not required.
6. Open an English pull request describing the problem, the change, testing performed, and any checks that are not applicable.

## Code and documentation expectations

- Use clear, short source and directory names that reflect one primary responsibility. Avoid generic dumping grounds such as `utils`, `helpers`, `common`, or `misc`.
- Mark new project-authored source files with an SPDX license identifier for `GPL-3.0-or-later`.
- New dependencies require a clear reason, a compatible license, and a review of enabled features and transitive dependencies.
- New algorithms must fit the existing algorithm/filter/format-adapter/kernel boundaries. Adding an algorithm must not require changing the CLI or platform I/O layer, and it must not automatically widen the accepted format profile.
- Path traversal, overwrite, link, resource-limit, and archive-integrity changes need adversarial regression tests.
- Do not add private planning records, credentials, or generated build output to the repository.

## License of contributions

By contributing, you agree that your contributions are licensed under the GNU General Public License, version 3 or any later version (`GPL-3.0-or-later`), consistent with [LICENSE](LICENSE).
