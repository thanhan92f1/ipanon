/*
 * What to do with an address found in text: anonymize, reverse, keep a
 * prefix, or leave special-purpose addresses alone.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef IPANON_POLICY_H
#define IPANON_POLICY_H

#include "addrtext.h"
#include "ipanon.h"

typedef struct ia_policy {
    const ipanon_ctx *ctx;
    unsigned keep4;   /* leading IPv4 bits kept as is (0..32) */
    unsigned keep6;   /* leading IPv6 bits kept as is (0..128) */
    int skip_special; /* leave private/loopback/link-local/multicast/... alone */
    int reverse;      /* undo a previous anonymization with the same settings */
} ia_policy;

/* Private, loopback, link-local, CGNAT, multicast, reserved and similar
 * ranges (see README.md for the exact list). */
int ia_is_special_v4(const uint8_t a[4]);
int ia_is_special_v6(const uint8_t a[16]);

/*
 * Apply the policy to one address. IPv4-mapped IPv6 addresses are handled
 * as IPv4 (the ::ffff: prefix is kept), so they stay consistent with the
 * plain IPv4 form. Returns 1 if the address was transformed, 0 if it was
 * left unchanged because it is special and skip_special is set.
 */
int ia_apply(const ia_policy *p, const ia_addr *in, ia_addr *out);

#endif
