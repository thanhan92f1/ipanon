# Contributing

Thanks for helping! Bug reports about addresses that were missed or text
that was wrongly treated as an address are especially welcome; please include
a (sanitised) sample line using documentation addresses (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).

## Development

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DIPANON_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

or `make check`. The code is plain C99 without dependencies and must build
warning-free with GCC, Clang and MSVC. CI also runs the tests under
AddressSanitizer and UndefinedBehaviorSanitizer, and runs cppcheck and
clang-tidy.

Tests live in `tests/`: `test_core.c` (AES and Crypto-PAn, including the
reference vectors and property tests), `test_text.c` (parsing, formatting,
detection in text, policy) and `cli_test.sh` (end-to-end). Please add a test
for every behaviour change; changes to detection should come with lines that
must and must not match.

## Pull requests

1. Keep changes focused; one topic per pull request.
2. Add an entry under `## [Unreleased]` in `CHANGELOG.md`.
3. All CI checks must pass before merging.

By contributing you agree that your work is licensed under the MIT license.
