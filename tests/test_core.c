/*
 * Tests for AES-128 and the Crypto-PAn core.
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "aes128.h"
#include "check.h"
#include "ipanon.h"

/* ---- helpers ------------------------------------------------------------ */

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rng_next(void)
{
    /* xorshift64* */
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1DULL;
}

static uint32_t parse_v4(const char *s)
{
    unsigned a, b, c, d;
    if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        fprintf(stderr, "bad test address %s\n", s);
        exit(2);
    }
    return (uint32_t)((a << 24) | (b << 16) | (c << 8) | d);
}

static void format_v4(uint32_t v, char *buf, size_t size)
{
    snprintf(buf, size, "%u.%u.%u.%u", (unsigned)(v >> 24), (unsigned)((v >> 16) & 255),
             (unsigned)((v >> 8) & 255), (unsigned)(v & 255));
}

static void unhex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "bad hex %s\n", s);
            exit(2);
        }
        out[i] = (uint8_t)v;
    }
}

static unsigned common_prefix(const uint8_t *a, const uint8_t *b, unsigned nbits)
{
    unsigned i;
    for (i = 0; i < nbits; i++) {
        unsigned x = (a[i / 8] >> (7 - i % 8)) & 1u;
        unsigned y = (b[i / 8] >> (7 - i % 8)) & 1u;
        if (x != y) {
            return i;
        }
    }
    return nbits;
}

static void u32_bytes(uint32_t v, uint8_t b[4])
{
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

/* ---- AES ---------------------------------------------------------------- */

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) {
            r ^= a;
        }
        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        b >>= 1;
    }
    return r;
}

static uint8_t rotl8(uint8_t x, unsigned n)
{
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

/* Recompute the S-box from its definition (multiplicative inverse in
 * GF(2^8) followed by the affine transform) and compare with the table. */
static void test_sbox(void)
{
    unsigned x;
    int bad = 0;
    for (x = 0; x < 256; x++) {
        uint8_t inv = 0;
        uint8_t s;
        unsigned y;
        if (x != 0) {
            for (y = 1; y < 256; y++) {
                if (gf_mul((uint8_t)x, (uint8_t)y) == 1) {
                    inv = (uint8_t)y;
                    break;
                }
            }
        }
        s = (uint8_t)(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63);
        if (s != ia_aes_sbox[x]) {
            fprintf(stderr, "sbox[%02x] = %02x, want %02x\n", x, ia_aes_sbox[x], s);
            bad = 1;
        }
    }
    CHECK(!bad);
}

static void aes_vector(const char *key_hex, const char *pt_hex, const char *ct_hex)
{
    uint8_t key[16], pt[16], want[16], got[16], rk[IA_AES128_RK_BYTES];
    unhex(key_hex, key, 16);
    unhex(pt_hex, pt, 16);
    unhex(ct_hex, want, 16);
    ia_aes128_expand(rk, key);
    ia_aes128_encrypt(rk, pt, got);
    CHECK(memcmp(got, want, 16) == 0);
    /* in-place */
    ia_aes128_encrypt(rk, pt, pt);
    CHECK(memcmp(pt, want, 16) == 0);
}

static void test_aes(void)
{
    uint8_t key[16], rk[IA_AES128_RK_BYTES], last[16];

    /* FIPS-197 Appendix B and Appendix C.1. */
    aes_vector("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
               "3925841d02dc09fbdc118597196a0b32");
    aes_vector("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
               "69c4e0d86a7b0430d8cdb78070b4c55a");
    /* NIST SP 800-38A F.1.1 (ECB-AES128), blocks 1 and 4. */
    aes_vector("2b7e151628aed2a6abf7158809cf4f3c", "6bc1bee22e409f96e93d7e117393172a",
               "3ad77bb40d7a3660a89ecaf32466ef97");
    aes_vector("2b7e151628aed2a6abf7158809cf4f3c", "f69f2445df4f9b17ad2b417be66c3710",
               "7b0c785e27e8ad3f8223207104725dd4");

    /* FIPS-197 Appendix A.1: last round key of the expansion. */
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    unhex("d014f9a8c9ee2589e13f0cc8b6630ca6", last, 16);
    ia_aes128_expand(rk, key);
    CHECK(memcmp(rk + 160, last, 16) == 0);
}

/* ---- Crypto-PAn reference vectors -------------------------------------- */

/* Key from the sample program of the original Crypto-PAn 1.0 reference
 * implementation. */
static const uint8_t ref_key[32] = {21,  34,  23,  141, 51,  164, 207, 128, 19, 10, 91,
                                    22,  73,  144, 125, 16,  216, 152, 143, 131, 121, 121,
                                    101, 39,  98,  87,  76,  45,  42,  132, 34, 2};

/* Pairs from the reference implementation's sample trace (raw address and
 * its anonymized form with ref_key). These are the published test vectors
 * that other Crypto-PAn implementations test against. */
static const char *const ref_pairs[][2] = {
    {"128.11.68.132", "135.242.180.132"},  {"129.118.74.4", "134.136.186.123"},
    {"130.132.252.244", "133.68.164.234"}, {"141.223.7.43", "141.167.8.160"},
    {"141.233.145.108", "141.129.237.235"}, {"152.163.225.39", "151.140.114.167"},
    {"156.29.3.236", "147.225.12.42"},     {"165.247.96.84", "162.9.99.234"},
    {"166.107.77.190", "160.132.178.185"}, {"192.102.249.13", "252.138.62.131"},
    {"192.215.32.125", "252.43.47.189"},   {"192.233.80.103", "252.25.108.8"},
    {"192.41.57.43", "252.222.221.184"},   {"193.150.244.223", "253.169.52.216"},
    {"195.205.63.100", "255.186.223.5"},   {"198.200.171.101", "249.199.68.213"},
    {"198.26.132.101", "249.36.123.202"},  {"198.36.213.5", "249.7.21.132"},
    {"198.51.77.238", "249.18.186.254"},   {"199.217.79.101", "248.38.184.213"},
    {"202.49.198.20", "245.206.7.234"},    {"203.12.160.252", "244.248.163.4"},
    {"204.184.162.189", "243.192.77.90"},  {"204.202.136.230", "243.178.4.198"},
    {"204.29.20.4", "243.33.20.123"},      {"205.178.38.67", "242.108.198.51"},
    {"205.188.147.153", "242.96.16.101"},  {"205.188.248.25", "242.96.88.27"},
    {"205.245.121.43", "242.21.121.163"},  {"207.105.49.5", "241.118.205.138"},
    {"207.135.65.238", "241.202.129.222"}, {"207.155.9.214", "241.220.250.22"},
    {"207.188.7.45", "241.255.249.220"},   {"207.25.71.27", "241.33.119.156"},
    {"207.33.151.131", "241.1.233.131"},   {"208.147.89.59", "227.237.98.191"},
    {"208.234.120.210", "227.154.67.17"},  {"208.28.185.184", "227.39.94.90"},
    {"208.52.56.122", "227.8.63.165"},     {"209.12.231.7", "226.243.167.8"},
    {"209.238.72.3", "226.6.119.243"},     {"209.246.74.109", "226.22.124.76"},
    {"209.68.60.238", "226.184.220.233"},  {"209.85.249.6", "226.170.70.6"},
    {"212.120.124.31", "228.135.163.231"}, {"212.146.8.236", "228.19.4.234"},
    {"212.186.227.154", "228.59.98.98"},   {"212.204.172.118", "228.71.195.169"},
    {"212.206.130.201", "228.69.242.193"}, {"216.148.237.145", "235.84.194.111"},
    {"216.157.30.252", "235.89.31.26"},    {"216.184.159.48", "235.96.225.78"},
    {"216.227.10.221", "235.28.253.36"},   {"216.254.18.172", "235.7.16.162"},
    {"216.32.132.250", "235.192.139.38"},  {"216.35.217.178", "235.195.157.81"},
    {"24.0.250.221", "100.15.198.226"},    {"24.13.62.231", "100.2.192.247"},
    {"24.14.213.138", "100.1.42.141"},     {"24.5.0.80", "100.9.15.210"},
    {"24.7.198.88", "100.10.6.25"},        {"24.94.26.44", "100.88.228.35"},
    {"38.15.67.68", "64.3.66.187"},        {"4.3.88.225", "124.60.155.63"},
    {"63.14.55.111", "95.9.215.7"},        {"63.195.241.44", "95.179.238.44"},
    {"63.97.7.140", "95.97.9.123"},        {"64.14.118.196", "0.255.183.58"},
    {"64.34.154.117", "0.221.154.117"},    {"64.39.15.238", "0.219.7.41"},
};

static void test_reference_vectors(void)
{
    ipanon_ctx ctx;
    size_t i;
    CHECK(ipanon_init(&ctx, ref_key) == 0);
    for (i = 0; i < sizeof ref_pairs / sizeof ref_pairs[0]; i++) {
        char got[16];
        uint32_t in = parse_v4(ref_pairs[i][0]);
        uint32_t out = ipanon_v4(&ctx, in);
        format_v4(out, got, sizeof got);
        CHECK_STR(got, ref_pairs[i][1]);
        CHECK(ipanon_v4_reverse(&ctx, out, 0) == in);
    }
    ipanon_wipe(&ctx);
}

/*
 * Optional cross-check against the sample files of the reference
 * implementation. When IPANON_VECTORS names a file of "RAW ANONYMIZED"
 * lines (extracted in CI from sample_trace_raw/sample_trace_sanitized),
 * every line must match ipanon_v4() with ref_key, and every pair hard-coded
 * above must occur in the file.
 */
static void test_reference_file(void)
{
    const char *path = getenv("IPANON_VECTORS");
    unsigned char found[sizeof ref_pairs / sizeof ref_pairs[0]];
    char raw[32], want[32];
    ipanon_ctx ctx;
    FILE *fp;
    size_t i, lines = 0, mismatches = 0, present = 0;

    if (path == NULL || path[0] == '\0') {
        printf("IPANON_VECTORS not set, skipping the reference file check\n");
        return;
    }
    fp = fopen(path, "r");
    CHECK(fp != NULL);
    if (fp == NULL) {
        return;
    }
    memset(found, 0, sizeof found);
    ipanon_init(&ctx, ref_key);
    while (fscanf(fp, "%31s %31s", raw, want) == 2) {
        char got[16];
        format_v4(ipanon_v4(&ctx, parse_v4(raw)), got, sizeof got);
        lines++;
        if (strcmp(got, want) != 0) {
            fprintf(stderr, "reference file: %s -> %s, want %s\n", raw, got, want);
            mismatches++;
        }
        for (i = 0; i < sizeof ref_pairs / sizeof ref_pairs[0]; i++) {
            if (strcmp(raw, ref_pairs[i][0]) == 0 && strcmp(want, ref_pairs[i][1]) == 0) {
                found[i] = 1;
            }
        }
    }
    fclose(fp);
    ipanon_wipe(&ctx);
    for (i = 0; i < sizeof ref_pairs / sizeof ref_pairs[0]; i++) {
        if (found[i]) {
            present++;
        } else {
            fprintf(stderr, "hard-coded pair %s -> %s not in the reference file\n",
                    ref_pairs[i][0], ref_pairs[i][1]);
        }
    }
    printf("reference file: %u pairs checked, %u mismatches; %u of %u hard-coded pairs present\n",
           (unsigned)lines, (unsigned)mismatches, (unsigned)present,
           (unsigned)(sizeof ref_pairs / sizeof ref_pairs[0]));
    CHECK(lines > 0);
    CHECK(mismatches == 0);
    CHECK(present == sizeof ref_pairs / sizeof ref_pairs[0]);
}

/* ---- properties --------------------------------------------------------- */

static void random_key(uint8_t key[32])
{
    size_t i;
    for (i = 0; i < 32; i++) {
        key[i] = (uint8_t)(rng_next() >> 56);
    }
}

/* Two addresses sharing exactly k leading bits must map to addresses
 * sharing exactly k leading bits. */
static void test_prefix_preservation_v4(const ipanon_ctx *ctx)
{
    int n;
    int bad = 0;
    for (n = 0; n < 3000; n++) {
        uint32_t a = (uint32_t)rng_next();
        unsigned k = (unsigned)(rng_next() % 32);
        /* flip bit k, randomise everything after it */
        uint32_t low = (k == 31) ? 0 : (0xFFFFFFFFu >> (k + 1));
        uint32_t b = (a ^ (0x80000000u >> k));
        uint8_t x[4], y[4];
        b = (b & ~low) | ((uint32_t)rng_next() & low);
        u32_bytes(ipanon_v4(ctx, a), x);
        u32_bytes(ipanon_v4(ctx, b), y);
        if (common_prefix(x, y, 32) != k) {
            bad++;
        }
    }
    CHECK(bad == 0);
}

static void test_prefix_preservation_v6(const ipanon_ctx *ctx)
{
    int n;
    int bad = 0;
    for (n = 0; n < 400; n++) {
        uint8_t a[16], b[16], x[16], y[16];
        unsigned k = (unsigned)(rng_next() % 128);
        unsigned i;
        for (i = 0; i < 16; i++) {
            a[i] = (uint8_t)(rng_next() >> 56);
        }
        memcpy(b, a, 16);
        b[k / 8] ^= (uint8_t)(0x80u >> (k % 8));
        for (i = k + 1; i < 128; i++) {
            if (rng_next() & 1) {
                b[i / 8] ^= (uint8_t)(0x80u >> (i % 8));
            }
        }
        ipanon_v6(ctx, a, x);
        ipanon_v6(ctx, b, y);
        if (common_prefix(x, y, 128) != k) {
            bad++;
        }
    }
    CHECK(bad == 0);
}

static int cmp_u32(const void *p, const void *q)
{
    uint32_t a = *(const uint32_t *)p;
    uint32_t b = *(const uint32_t *)q;
    return (a > b) - (a < b);
}

/* Every address of a /16 must map to a distinct address inside one
 * anonymized /16. */
static void test_bijective_on_slash16(const ipanon_ctx *ctx)
{
    uint32_t *out = (uint32_t *)malloc(65536 * sizeof *out);
    uint32_t base = 0xC6330000u; /* 198.51.0.0/16 */
    uint32_t i;
    int dup = 0, outside = 0;
    if (out == NULL) {
        CHECK(out != NULL);
        return;
    }
    for (i = 0; i < 65536; i++) {
        out[i] = ipanon_v4(ctx, base | i);
    }
    for (i = 1; i < 65536; i++) {
        if ((out[i] & 0xFFFF0000u) != (out[0] & 0xFFFF0000u)) {
            outside++;
        }
    }
    qsort(out, 65536, sizeof *out, cmp_u32);
    for (i = 1; i < 65536; i++) {
        if (out[i] == out[i - 1]) {
            dup++;
        }
    }
    CHECK(dup == 0);
    CHECK(outside == 0);
    free(out);
}

static void test_reverse_and_keep(const ipanon_ctx *ctx)
{
    static const unsigned keep4[] = {0, 1, 8, 16, 24, 31, 32, 40};
    static const unsigned keep6[] = {0, 7, 32, 48, 64, 100, 127, 128, 200};
    size_t k;
    int n;

    for (k = 0; k < sizeof keep4 / sizeof keep4[0]; k++) {
        unsigned keep = keep4[k];
        unsigned eff = keep > 32 ? 32 : keep;
        for (n = 0; n < 200; n++) {
            uint32_t a = (uint32_t)rng_next();
            uint32_t b = ipanon_v4_prefix(ctx, a, keep);
            uint32_t mask = eff == 0 ? 0 : (0xFFFFFFFFu << (32 - eff));
            CHECK(ipanon_v4_reverse(ctx, b, keep) == a);
            CHECK((a & mask) == (b & mask));
        }
    }
    for (k = 0; k < sizeof keep6 / sizeof keep6[0]; k++) {
        unsigned keep = keep6[k];
        unsigned eff = keep > 128 ? 128 : keep;
        for (n = 0; n < 40; n++) {
            uint8_t a[16], b[16], c[16];
            unsigned i;
            for (i = 0; i < 16; i++) {
                a[i] = (uint8_t)(rng_next() >> 56);
            }
            ipanon_v6_prefix(ctx, a, b, keep);
            ipanon_v6_reverse(ctx, b, c, keep);
            CHECK(memcmp(a, c, 16) == 0);
            CHECK(common_prefix(a, b, 128) >= eff);
            /* in place */
            memcpy(c, a, 16);
            ipanon_v6_prefix(ctx, c, c, keep);
            CHECK(memcmp(b, c, 16) == 0);
        }
    }
    /* keep = full width is the identity */
    CHECK(ipanon_v4_prefix(ctx, 0xC0000201u, 32) == 0xC0000201u);
}

/* The IPv6 construction restricted to the first 32 bits is the IPv4 one. */
static void test_v4_v6_consistency(const ipanon_ctx *ctx)
{
    int n;
    for (n = 0; n < 100; n++) {
        uint8_t a[16], b[16], v4[4];
        uint32_t x = (uint32_t)rng_next();
        unsigned i;
        u32_bytes(x, a);
        for (i = 4; i < 16; i++) {
            a[i] = (uint8_t)(rng_next() >> 56);
        }
        ipanon_v6(ctx, a, b);
        u32_bytes(ipanon_v4(ctx, x), v4);
        CHECK(memcmp(b, v4, 4) == 0);
    }
}

static void test_determinism_and_keys(void)
{
    uint8_t k1[32], k2[32], a[16], x[16], y[16];
    ipanon_ctx c1, c2, c3;
    unsigned i;
    int differ = 0;

    random_key(k1);
    memcpy(k2, k1, 32);
    k2[31] ^= 1; /* only the padding half differs */
    CHECK(ipanon_init(&c1, k1) == 0);
    CHECK(ipanon_init(&c2, k1) == 0);
    CHECK(ipanon_init(&c3, k2) == 0);
    for (i = 0; i < 64; i++) {
        uint32_t v = (uint32_t)rng_next();
        CHECK(ipanon_v4(&c1, v) == ipanon_v4(&c2, v));
        if (ipanon_v4(&c1, v) != ipanon_v4(&c3, v)) {
            differ++;
        }
    }
    CHECK(differ > 48);
    for (i = 0; i < 16; i++) {
        a[i] = (uint8_t)i;
    }
    ipanon_v6(&c1, a, x);
    ipanon_v6(&c2, a, y);
    CHECK(memcmp(x, y, 16) == 0);
    CHECK(memcmp(x, a, 16) != 0);

    CHECK(ipanon_init(NULL, k1) == -1);
    CHECK(ipanon_init(&c1, NULL) == -1);

    ipanon_wipe(&c1);
    {
        const uint8_t *p = (const uint8_t *)&c1;
        size_t j;
        int nonzero = 0;
        for (j = 0; j < sizeof c1; j++) {
            nonzero |= p[j];
        }
        CHECK(nonzero == 0);
    }
    ipanon_wipe(NULL);
}

int main(void)
{
    ipanon_ctx ctx;
    uint8_t key[32];

    test_sbox();
    test_aes();
    test_reference_vectors();
    test_reference_file();

    random_key(key);
    ipanon_init(&ctx, key);
    test_prefix_preservation_v4(&ctx);
    test_prefix_preservation_v6(&ctx);
    test_bijective_on_slash16(&ctx);
    test_reverse_and_keep(&ctx);
    test_v4_v6_consistency(&ctx);
    test_determinism_and_keys();

    return CHECK_DONE("test_core");
}
