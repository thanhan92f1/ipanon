/*
 * ipanon - prefix-preserving IP address anonymization (Crypto-PAn).
 *
 * SPDX-License-Identifier: MIT
 *
 * The scheme is the one described by Xu, Fan, Ammar and Moon,
 * "Prefix-Preserving IP Address Anonymization: Measurement-based Security
 * Evaluation and a New Cryptography-based Scheme" (ICNP 2002), with AES-128
 * as the pseudo-random function. The IPv4 mapping is bit-for-bit compatible
 * with the original Crypto-PAn reference implementation; IPv6 applies the
 * same construction over all 128 bits.
 */
#ifndef IPANON_H
#define IPANON_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IPANON_VERSION "0.1.0"

/* Size of a Crypto-PAn key: 16 bytes of AES key followed by 16 bytes that
 * are encrypted to produce the padding block. */
#define IPANON_KEY_SIZE 32

/*
 * Anonymization context. Treat the fields as private; they hold key
 * material, so call ipanon_wipe() when you are done with a context.
 * A context is never modified after ipanon_init(), so one context may be
 * shared by any number of threads.
 */
typedef struct ipanon_ctx {
    uint8_t round_keys[176];
    uint8_t pad[16];
} ipanon_ctx;

/* Initialise ctx from a 32-byte key. Returns 0, or -1 if an argument is NULL. */
int ipanon_init(ipanon_ctx *ctx, const uint8_t key[IPANON_KEY_SIZE]);

/* Overwrite the key material in ctx with zeros. */
void ipanon_wipe(ipanon_ctx *ctx);

/*
 * IPv4. Addresses are in host byte order, so 192.0.2.1 is 0xC0000201.
 *
 * ipanon_v4_prefix() leaves the first keep_bits bits untouched (values
 * above 32 are treated as 32) and anonymizes the rest. ipanon_v4_reverse()
 * undoes ipanon_v4_prefix() with the same key and keep_bits.
 */
uint32_t ipanon_v4(const ipanon_ctx *ctx, uint32_t addr);
uint32_t ipanon_v4_prefix(const ipanon_ctx *ctx, uint32_t addr, unsigned keep_bits);
uint32_t ipanon_v4_reverse(const ipanon_ctx *ctx, uint32_t anon, unsigned keep_bits);

/*
 * IPv6. Addresses are 16 bytes in network byte order. in and out may point
 * to the same buffer. keep_bits values above 128 are treated as 128.
 */
void ipanon_v6(const ipanon_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
void ipanon_v6_prefix(const ipanon_ctx *ctx, const uint8_t in[16], uint8_t out[16],
                      unsigned keep_bits);
void ipanon_v6_reverse(const ipanon_ctx *ctx, const uint8_t in[16], uint8_t out[16],
                       unsigned keep_bits);

#ifdef __cplusplus
}
#endif

#endif /* IPANON_H */
