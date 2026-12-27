/* SPDX-License-Identifier: MIT */
#include "policy.h"

#include <string.h>

struct v4_range {
    uint32_t net;
    unsigned len;
};

/* Ranges that --skip-private leaves alone. Documentation ranges
 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are deliberately not in
 * the list: they are commonly used as stand-ins for real addresses. */
static const struct v4_range special_v4[] = {
    {0x00000000u, 8},  /* 0.0.0.0/8 "this network" */
    {0x0A000000u, 8},  /* 10.0.0.0/8 private */
    {0x64400000u, 10}, /* 100.64.0.0/10 shared address space (CGNAT) */
    {0x7F000000u, 8},  /* 127.0.0.0/8 loopback */
    {0xA9FE0000u, 16}, /* 169.254.0.0/16 link-local */
    {0xAC100000u, 12}, /* 172.16.0.0/12 private */
    {0xC0000000u, 24}, /* 192.0.0.0/24 IETF protocol assignments */
    {0xC0A80000u, 16}, /* 192.168.0.0/16 private */
    {0xC6120000u, 15}, /* 198.18.0.0/15 benchmarking */
    {0xE0000000u, 4},  /* 224.0.0.0/4 multicast */
    {0xF0000000u, 4},  /* 240.0.0.0/4 reserved, includes 255.255.255.255 */
};

int ia_is_special_v4(const uint8_t a[4])
{
    uint32_t v = ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) |
                 (uint32_t)a[3];
    size_t i;
    for (i = 0; i < sizeof special_v4 / sizeof special_v4[0]; i++) {
        uint32_t mask = 0xFFFFFFFFu << (32 - special_v4[i].len);
        if ((v & mask) == special_v4[i].net) {
            return 1;
        }
    }
    return 0;
}

int ia_is_special_v6(const uint8_t a[16])
{
    static const uint8_t zero[15] = {0};
    if (memcmp(a, zero, 15) == 0 && a[15] <= 1) {
        return 1; /* :: and ::1 */
    }
    if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) {
        return 1; /* fe80::/10 link-local */
    }
    if ((a[0] & 0xfe) == 0xfc) {
        return 1; /* fc00::/7 unique local */
    }
    if (a[0] == 0xff) {
        return 1; /* ff00::/8 multicast */
    }
    if (ia_is_v4mapped(a)) {
        return ia_is_special_v4(a + 12);
    }
    return 0;
}

static uint32_t load_u32(const uint8_t b[4])
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) |
           (uint32_t)b[3];
}

static void store_u32(uint32_t v, uint8_t b[4])
{
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

static void apply_v4(const ia_policy *p, uint8_t a[4])
{
    uint32_t v = load_u32(a);
    v = p->reverse ? ipanon_v4_reverse(p->ctx, v, p->keep4) : ipanon_v4_prefix(p->ctx, v, p->keep4);
    store_u32(v, a);
}

int ia_apply(const ia_policy *p, const ia_addr *in, ia_addr *out)
{
    *out = *in;
    if (in->family == 4) {
        if (p->skip_special && ia_is_special_v4(in->a)) {
            return 0;
        }
        apply_v4(p, out->a);
        return 1;
    }
    if (ia_is_v4mapped(in->a)) {
        if (p->skip_special && ia_is_special_v4(in->a + 12)) {
            return 0;
        }
        apply_v4(p, out->a + 12);
        return 1;
    }
    if (p->skip_special && ia_is_special_v6(in->a)) {
        return 0;
    }
    if (p->reverse) {
        ipanon_v6_reverse(p->ctx, in->a, out->a, p->keep6);
    } else {
        ipanon_v6_prefix(p->ctx, in->a, out->a, p->keep6);
    }
    return 1;
}
