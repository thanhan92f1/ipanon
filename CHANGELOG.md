# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-27

### Added

- `Reference vectors` CI workflow that downloads the sample trace files of
  the Crypto-PAn 1.0 reference implementation and checks every address pair
  against ipanon and against the vectors hard-coded in the tests (70 of 70
  match).
- `test_core` reads extra reference pairs from the file named by
  `IPANON_VECTORS` when that variable is set.

## [0.1.0] - 2026-12-27

### Added

- Crypto-PAn prefix-preserving anonymization with a self-contained AES-128
  (FIPS-197) implementation; IPv4 compatible with the reference
  implementation's published test vectors, IPv6 over all 128 bits.
- Library API `ipanon.h`: `ipanon_init`, `ipanon_v4`, `ipanon_v6`, prefix
  keeping (`*_prefix`) and de-anonymization (`*_reverse`), `ipanon_wipe`.
- `ipanon` command-line filter that rewrites IPv4/IPv6 literals in text
  (nginx/Apache/syslog style logs), with `--key-file` / `IPANON_KEY`,
  `--keep-v4`, `--keep-v6`, `--skip-private`, `--pairs`, `--decrypt` and
  `--genkey`.
- IPv4-mapped IPv6 addresses are anonymized consistently with plain IPv4.
- CMake and plain Makefile builds; release binaries for Linux (static,
  amd64/arm64), macOS (amd64/arm64) and Windows (amd64).

[Unreleased]: https://github.com/thanhan92f1/ipanon/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/thanhan92f1/ipanon/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/thanhan92f1/ipanon/releases/tag/v0.1.0
