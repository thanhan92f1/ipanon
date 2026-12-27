# ipanon

Prefix-preserving IP address anonymization for logs and traces, in portable
C99 with no dependencies.

`ipanon` implements **Crypto-PAn** (Xu, Fan, Ammar and Moon, ICNP 2002) with
AES-128 as the pseudo-random function. It ships as:

* a small library (`ipanon.h`) for IPv4 and IPv6, and
* a command-line filter that finds every IPv4/IPv6 literal in text (nginx and
  Apache access/error logs, syslog, firewall logs, CSV, ...) and replaces it
  with its anonymized form, leaving everything else byte-for-byte intact.

The IPv4 mapping is bit-for-bit compatible with the original Crypto-PAn
reference implementation: the test suite checks the published sample-trace
vectors. IPv6 uses the same construction over all 128 bits.

The 70 reference pairs hard-coded in `tests/test_core.c` were re-typed, so
the [Reference vectors](.github/workflows/reference-vectors.yml) workflow
checks them against the original data: it downloads `sample_trace_raw` and
`sample_trace_sanitized` from the Crypto-PAn 1.0 reference distribution (the
author's original archive when it is reachable, otherwise two independent
public copies at pinned commits, which must be byte-identical), extracts the
address pairs, and requires that ipanon reproduces every pair with the sample
key and that every hard-coded pair occurs in the files. All 70 distinct
pairs match. The sample files are not redistributed here because their
licence is not stated.

## Why prefix-preserving?

A plain hash or random renumbering hides addresses but also destroys the
network structure that makes logs useful. With Crypto-PAn, two addresses that
share their first *k* bits are mapped to two anonymized addresses that share
exactly their first *k* bits. Subnets stay subnets, so you can still count
clients per /24 or /48, see that a scan came from one network, or correlate
the same client across files, without publishing real addresses. The mapping
is a deterministic, keyed one-to-one function: the same key always gives the
same output, so logs anonymized on different days or hosts stay consistent.

## Install

Pre-built binaries for Linux (static, amd64/arm64), macOS (amd64/arm64) and
Windows (amd64) are attached to each
[GitHub release](https://github.com/thanhan92f1/ipanon/releases), together
with a source tarball and `SHA256SUMS`.

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar xzf ipanon_v0.1.0_linux_amd64.tar.gz
sudo install ipanon_v0.1.0_linux_amd64/ipanon /usr/local/bin/
```

From source, with CMake (any C99 compiler: GCC, Clang, MSVC):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build        # optional
sudo cmake --install build    # installs ipanon, libipanon.a and ipanon.h
```

or with the plain Makefile:

```sh
make            # builds ./ipanon
make check      # runs the tests
```

## Usage

Create a key once and keep it secret:

```sh
ipanon --genkey > ipanon.key
chmod 600 ipanon.key
```

Anonymize a log:

```console
$ cat access.log
192.0.2.10 - - [27/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 612 "-" "curl/8.5.0"
2001:db8::17 - - [27/Dec/2026:10:00:04 +0000] "GET /favicon.ico HTTP/2.0" 404 153 "-" "Mozilla/5.0"
Dec 27 10:00:07 web01 sshd[2412]: Failed password for invalid user admin from 203.0.113.77 port 52144 ssh2

$ ipanon -k ipanon.key access.log > access.anon.log
```

Every address is replaced in place; timestamps, ports, paths and the rest of
the line are untouched. The output differs per key, so no sample output is
shown here.

```text
ipanon [OPTIONS] [FILE...]

  -k, --key-file PATH  key file: 32 raw bytes, or 64 hex digits
  IPANON_KEY           environment variable with 64 hex digits
                       (used when --key-file is not given)
      --keep-v4 N      keep the first N bits (0-32) of IPv4 addresses
      --keep-v6 N      keep the first N bits (0-128) of IPv6 addresses
      --skip-private   leave private/reserved addresses unchanged
      --pairs          print 'ORIGINAL<TAB>ANONYMIZED' once per address
  -d, --decrypt        reverse a previous run (same key and options)
      --genkey         print a new random key
  -h, --help / -V, --version
```

Input is read from the files given, or from standard input when there are
none or a file is `-`. Output always goes to standard output.

More examples:

```sh
# Key from the environment, input from a pipe
export IPANON_KEY=$(cat ipanon.key)
journalctl -u sshd --since today | ipanon > sshd.anon.log

# Keep the /16 of IPv4 and the /32 of IPv6 so the provider stays visible
ipanon -k ipanon.key --keep-v4 16 --keep-v6 32 access.log

# Do not touch RFC 1918, loopback, link-local, ULA, multicast, ...
ipanon -k ipanon.key --skip-private firewall.log

# Mapping table for an incident report (one line per distinct address)
ipanon -k ipanon.key --pairs access.log > mapping.tsv

# Recover the original addresses later (needs the same key and options)
ipanon -k ipanon.key --decrypt access.anon.log
```

### What is recognised

* IPv4 dotted quads (`192.0.2.1`, also with a port: `192.0.2.1:8080`).
* IPv6 in every RFC 4291 text form, including `::` compression, embedded IPv4
  (`64:ff9b::192.0.2.1`), brackets (`[2001:db8::1]:443`) and zone indexes
  (`fe80::1%eth0`, the zone is kept).
* IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) are anonymized as the
  embedded IPv4 address, so they stay consistent with the plain IPv4 form.

Anonymized IPv6 addresses are written in RFC 5952 canonical form (lower case,
longest zero run compressed), which may differ from how the input wrote them.

Matches must stand on word boundaries, which keeps version strings
(`1.2.3.4.5`), reverse-DNS names (`4.3.2.1.in-addr.arpa`), MAC addresses and
clock times (`10:00:01`) intact.

`--skip-private` leaves these ranges alone: `0.0.0.0/8`, `10.0.0.0/8`,
`100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
`192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`,
`240.0.0.0/4`, `::`, `::1`, `fe80::/10`, `fc00::/7` and `ff00::/8` (and the
IPv4-mapped forms of the IPv4 ranges). The documentation ranges
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32` are
*not* skipped.

## Library

```c
#include <ipanon.h>

ipanon_ctx ctx;
uint8_t key[IPANON_KEY_SIZE];   /* 32 secret bytes */
/* ... fill key ... */
ipanon_init(&ctx, key);

uint32_t a = ipanon_v4(&ctx, 0xC0000201u);         /* 192.0.2.1, host order */
uint32_t b = ipanon_v4_prefix(&ctx, 0xC0000201u, 16); /* keep the /16 */
uint32_t c = ipanon_v4_reverse(&ctx, b, 16);        /* == 0xC0000201 */

uint8_t in[16] = {0x20, 0x01, 0x0d, 0xb8, /* ... */};
uint8_t out[16];
ipanon_v6(&ctx, in, out);

ipanon_wipe(&ctx);
```

A context is read-only after `ipanon_init()` and can be shared between
threads. Link with `libipanon.a` (CMake target `ipanon`).

The key layout follows the reference implementation: bytes 0-15 are the AES
key, bytes 16-31 are encrypted once to form the padding block.

Each anonymized address costs one AES block encryption per bit (32 for IPv4,
128 for IPv6). The CLI caches results, so repeated addresses in a log are
almost free.

## Threat model and limitations

Read this before publishing anonymized data.

* **The key is everything.** Anyone with the key can recompute the mapping
  for any address and reverse it completely (`--decrypt`). Generate keys with
  `--genkey`, store them like passwords, never commit them, and never publish
  data anonymized with a key that someone else can obtain. Use a different
  key for each dataset you release unless you deliberately want releases to
  be linkable.
* **Prefix-preserving anonymization is not unlinkable.** The output is a
  pseudonym, not anonymous data: the same address always maps to the same
  output, and the network structure is kept on purpose. Under data-protection
  law (for example the GDPR) the result is usually still personal data.
* **Structure leaks information.** An attacker who knows some real addresses
  in the data (for example their own, or well-known servers that appear in
  the trace) learns the mapping of every prefix those addresses share, and
  can use traffic patterns, subnet sizes and counts to match other prefixes.
  Published attacks recover significant parts of real traces this way. The
  more an attacker can inject or knows, the more is revealed.
* **Only addresses are changed.** Host names, user names, URLs, cookies,
  e-mail addresses, MAC addresses, user agents and everything else in a log
  line are left as they are. Scrub those separately.
* **Text detection is heuristic.** Anything that looks like an address is
  replaced, so a four-part version number written like `1.2.3.4` will be
  changed, and unusual notations (decimal or hex integers, `0x` forms, IPv4
  with fewer than four parts) are not recognised. Check the output on your
  own data before relying on it.
* **`--keep-v4`/`--keep-v6` and `--skip-private` reveal more.** Kept prefixes
  and skipped ranges are published in clear. A skipped address is
  indistinguishable from an anonymized address that happens to land in a
  special range, so `--decrypt` with `--skip-private` can be lossy.
* **CIDR prefixes.** In `192.0.2.0/24` the address is anonymized but the host
  bits of the result are not cleared, and the prefix length is kept.
* **Side channels.** The built-in AES uses table lookups whose timing depends
  on the key and data. This does not matter for offline log processing, but
  do not run ipanon on a machine where untrusted local users can measure its
  cache timing while it uses a valuable key.

## Development

Building and testing happen in GitHub Actions on Linux (GCC and Clang with
`-Werror`, AddressSanitizer + UndefinedBehaviorSanitizer, the plain
Makefile), Windows (MSVC), plus cppcheck, clang-tidy and gitleaks. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## References

* J. Xu, J. Fan, M. Ammar, S. B. Moon, "Prefix-Preserving IP Address
  Anonymization: Measurement-based Security Evaluation and a New
  Cryptography-based Scheme", ICNP 2002.
* FIPS-197, Advanced Encryption Standard (AES).
* RFC 4291 (IPv6 addressing architecture), RFC 5952 (IPv6 text
  representation), RFC 6890 (special-purpose address registries).

## License

MIT, see [LICENSE](LICENSE).
