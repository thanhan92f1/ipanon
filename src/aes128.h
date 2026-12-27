/* SPDX-License-Identifier: MIT */
#ifndef IPANON_AES128_H
#define IPANON_AES128_H

#include <stdint.h>

#define IA_AES128_RK_BYTES 176

/* The AES S-box, exported so the tests can check it. */
extern const uint8_t ia_aes_sbox[256];

/* Expand a 128-bit key into the 11 round keys used by ia_aes128_encrypt(). */
void ia_aes128_expand(uint8_t rk[IA_AES128_RK_BYTES], const uint8_t key[16]);

/* Encrypt one block (FIPS-197). in and out may overlap. */
void ia_aes128_encrypt(const uint8_t rk[IA_AES128_RK_BYTES], const uint8_t in[16],
                       uint8_t out[16]);

#endif
