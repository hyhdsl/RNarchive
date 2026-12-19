# AI Disclosure

RNarchive is developed with assistance from AI coding agents. This disclosure
explains how that assistance is used and what it means for users, contributors,
and reviewers.

## How AI is used

AI tools may assist with:

- exploring and drafting architecture, format, safety, and performance options;
- writing or refactoring source code, tests, scripts, and documentation;
- reviewing changes, summarizing issues, and preparing commit or pull-request
  descriptions;
- local analysis and benchmarking support.

AI tools may process repository content, issue and pull-request text, and
maintainer-provided planning notes. Do not provide secrets or third-party
confidential material to an AI tool.

## Runtime behavior

RNarchive itself is not an AI product. The released archive tooling does not
call an AI or large language model at runtime, and archive contents are not
sent to AI services as part of RNarchive's normal create, read, test, or
extract behavior.

## Human responsibility

The maintainer remains responsible for the repository's decisions, reviews,
commits, releases, security handling, and license compliance. AI output is
treated as a draft: it may contain errors, incomplete reasoning, or
provenance/licensing questions. A maintainer review is not a guarantee that
every line is correct or that no AI-assisted material exists.

Contributors must follow [CONTRIBUTING.md](CONTRIBUTING.md), including the
Developer Certificate of Origin and the project's license rules. Contributors
are responsible for the provenance, license compatibility, and correctness of
anything they submit, whether or not AI tools helped produce it.

## License and security

AI assistance does not change RNarchive's license: the project remains
GPL-3.0-or-later. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Security issues should be reported privately as described in
[SECURITY.md](SECURITY.md). AI-generated advice or code is not a substitute for
security review, legal advice, or professional judgment.

## Scope

This is a general disclosure, not a file-by-file attribution. It describes
the development process; individual third-party components keep their own
licenses and notices as listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
