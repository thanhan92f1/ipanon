# Security policy

## Supported versions

Only the latest released version receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security > Report a vulnerability** on
<https://github.com/thanhan92f1/ipanon/security/advisories/new>.

Please do not open a public issue for security problems. You should get a
first answer within a week. Once a fix is released, the advisory is
published with credit to the reporter unless you prefer otherwise.

Relevant areas include output that leaks original addresses (an address that
is not anonymized although it should be, or a mapping that differs from
Crypto-PAn), memory-safety bugs on hostile input, key handling, and problems
in the release artifacts.

The known limitations of prefix-preserving anonymization described in the
"Threat model and limitations" section of the README (linkability, structure
leaks, attacks using known addresses, table-based AES timing) are not
vulnerabilities in ipanon.
