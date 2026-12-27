/*
 * Crypto-PAn: prefix-preserving anonymization with AES-128 as the PRF.
 *
 * SPDX-License-Identifier: MIT
 *
 * For an address a = a_1 a_2 ... a_n (n = 32 or 128), the anonymized address
 * is b_i = a_i XOR f(a_1 ... a_{i-1}), where f takes the first i-1 bits of
 * the original address, fills the rest of a 128-bit block with the matching
 * bits of the padding block P = AES_K(key[16..31]), encrypts that block
 * with K = key[0..15] and keeps the most significant output bit. Because
 * bit i only depends on bits before it, two addresses that share a k-bit
 * prefix are mapped to addresses that share exactly a k-bit prefix.
 */
#include "ipanon.h"

#include "aes128.h"

#include <stddef.h>
#include <string.h>

int ipanon_init(ipanon_ctx *ctx, const uint8_t key[IPANON_KEY_SIZE])
{
    if (ctx == NULL || key == NULL) {
        return -1;
    }
    ia_aes128_expand(ctx->round_keys, key);
    ia_aes128_encrypt(ctx->round_keys, key + 16, ctx->pad);
    return 0;
}

void ipanon_wipe(ipanon_ctx *ctx)
{
    volatile uint8_t *p;
    size_t n;

    if (ctx == NULL) {
        return;
    }
    p = (volatile uint8_t *)ctx;
    for (n = sizeof *ctx; n > 0; n--) {
        *p++ = 0;
    }
}

/* f(first pos bits of prefix): the most significant bit of
 * AES_K(prefix[0..pos) || pad[pos..128)). */
static unsigned prf_bit(const ipanon_ctx *ctx, const uint8_t *prefix, unsigned pos)
{
    uint8_t in[16];
    uint8_t out[16];
    unsigned full = pos / 8;
    unsigned rem = pos % 8;

    memcpy(in, ctx->pad, sizeof in);
    if (full > 0) {
        memcpy(in, prefix, full);
    }
    if (rem != 0) {
        uint8_t mask = (uint8_t)(0xFFu << (8 - rem));
        in[full] = (uint8_t)((prefix[full] & mask) | (ctx->pad[full] & (uint8_t)~mask));
    }
    ia_aes128_encrypt(ctx->round_keys, in, out);
    return (unsigned)(out[0] >> 7);
}

static void flip_bit(uint8_t *a, unsigned i)
{
    a[i / 8] ^= (uint8_t)(0x80u >> (i % 8));
}

/* Anonymize nbits (32 or 128) bits; bits before keep are copied as is. */
static void anon_bits(const ipanon_ctx *ctx, const uint8_t *in, uint8_t *out, unsigned nbits,
                      unsigned keep)
{
    uint8_t orig[16];
    uint8_t res[16];
    unsigned pos;

    memcpy(orig, in, nbits / 8);
    memcpy(res, in, nbits / 8);
    for (pos = keep; pos < nbits; pos++) {
        if (prf_bit(ctx, orig, pos)) {
            flip_bit(res, pos);
        }
    }
    memcpy(out, res, nbits / 8);
}

/* Inverse of anon_bits(). Bit pos of the original only depends on original
 * bits before pos, which are already recovered when it is computed. */
static void unanon_bits(const ipanon_ctx *ctx, const uint8_t *in, uint8_t *out, unsigned nbits,
                        unsigned keep)
{
    uint8_t res[16];
    unsigned pos;

    memcpy(res, in, nbits / 8);
    for (pos = keep; pos < nbits; pos++) {
        if (prf_bit(ctx, res, pos)) {
            flip_bit(res, pos);
        }
    }
    memcpy(out, res, nbits / 8);
}

static void u32_to_bytes(uint32_t v, uint8_t b[4])
{
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

static uint32_t bytes_to_u32(const uint8_t b[4])
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) |
           (uint32_t)b[3];
}

uint32_t ipanon_v4_prefix(const ipanon_ctx *ctx, uint32_t addr, unsigned keep_bits)
{
    uint8_t b[4];
    u32_to_bytes(addr, b);
    anon_bits(ctx, b, b, 32, keep_bits > 32 ? 32 : keep_bits);
    return bytes_to_u32(b);
}

uint32_t ipanon_v4(const ipanon_ctx *ctx, uint32_t addr)
{
    return ipanon_v4_prefix(ctx, addr, 0);
}

uint32_t ipanon_v4_reverse(const ipanon_ctx *ctx, uint32_t anon, unsigned keep_bits)
{
    uint8_t b[4];
    u32_to_bytes(anon, b);
    unanon_bits(ctx, b, b, 32, keep_bits > 32 ? 32 : keep_bits);
    return bytes_to_u32(b);
}

void ipanon_v6_prefix(const ipanon_ctx *ctx, const uint8_t in[16], uint8_t out[16],
                      unsigned keep_bits)
{
    anon_bits(ctx, in, out, 128, keep_bits > 128 ? 128 : keep_bits);
}

void ipanon_v6(const ipanon_ctx *ctx, const uint8_t in[16], uint8_t out[16])
{
    ipanon_v6_prefix(ctx, in, out, 0);
}

void ipanon_v6_reverse(const ipanon_ctx *ctx, const uint8_t in[16], uint8_t out[16],
                       unsigned keep_bits)
{
    unanon_bits(ctx, in, out, 128, keep_bits > 128 ? 128 : keep_bits);
}
