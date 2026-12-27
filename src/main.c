/*
 * ipanon command-line tool: replace every IPv4/IPv6 literal in text with its
 * Crypto-PAn anonymized form.
 *
 * SPDX-License-Identifier: MIT
 */
#if defined(_WIN32)
#define _CRT_RAND_S
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "addrtext.h"
#include "ipanon.h"
#include "policy.h"

#define EXIT_RUNTIME 1
#define EXIT_USAGE 2

/* In normal mode the cache of already-seen addresses stops growing at this
 * many entries; --pairs needs every address and has no limit. */
#define CACHE_LIMIT ((size_t)1 << 18)

typedef struct {
    char *p;
    size_t len;
    size_t cap;
} buf_t;

typedef struct {
    int used;
    ia_addr in;
    ia_addr out;
} entry_t;

typedef struct {
    entry_t *slots;
    size_t cap; /* power of two */
    size_t count;
} table_t;

typedef struct {
    ia_policy policy;
    int pairs;
    table_t table;
    FILE *out;
} app_t;

static const char *prog = "ipanon";

static void usage(FILE *fp)
{
    fprintf(fp,
            "Usage: %s [OPTIONS] [FILE...]\n"
            "\n"
            "Replace every IPv4 and IPv6 address in the input (FILEs, or standard\n"
            "input when none or '-' is given) with its prefix-preserving\n"
            "Crypto-PAn anonymized form and write the result to standard output.\n"
            "\n"
            "Key (32 bytes; required except for --genkey):\n"
            "  -k, --key-file PATH  read the key from PATH: 32 raw bytes, or 64 hex\n"
            "                       digits optionally surrounded by whitespace\n"
            "  IPANON_KEY           environment variable with 64 hex digits, used\n"
            "                       when --key-file is not given\n"
            "\n"
            "Options:\n"
            "      --keep-v4 N      keep the first N bits (0-32) of IPv4 addresses\n"
            "      --keep-v6 N      keep the first N bits (0-128) of IPv6 addresses\n"
            "      --skip-private   leave private, loopback, link-local, multicast\n"
            "                       and reserved addresses unchanged\n"
            "      --pairs          print each distinct address once as\n"
            "                       'ORIGINAL<TAB>ANONYMIZED' instead of the text\n"
            "  -d, --decrypt        reverse a previous run (same key and options)\n"
            "      --genkey         print a new random key as 64 hex digits\n"
            "  -h, --help           show this help\n"
            "  -V, --version        show the version\n",
            prog);
}

static int buf_reserve(buf_t *b, size_t need)
{
    size_t cap;
    char *p;
    if (need <= b->cap) {
        return 0;
    }
    cap = b->cap ? b->cap : 256;
    while (cap < need) {
        cap *= 2;
    }
    p = (char *)realloc(b->p, cap);
    if (p == NULL) {
        return -1;
    }
    b->p = p;
    b->cap = cap;
    return 0;
}

/* Read one line including its '\n'. Returns 1 if anything was read, 0 at
 * end of file, -1 on error. */
static int read_line(FILE *fp, buf_t *b)
{
    int c;
    b->len = 0;
    while ((c = getc(fp)) != EOF) {
        if (b->len + 1 > b->cap && buf_reserve(b, b->len + 1) != 0) {
            return -1;
        }
        b->p[b->len++] = (char)c;
        if (c == '\n') {
            break;
        }
    }
    if (ferror(fp)) {
        return -1;
    }
    return b->len > 0 ? 1 : 0;
}

static size_t hash_addr(const ia_addr *a)
{
    /* FNV-1a */
    uint32_t h = 2166136261u;
    size_t i;
    h = (h ^ (uint32_t)a->family) * 16777619u;
    for (i = 0; i < sizeof a->a; i++) {
        h = (h ^ a->a[i]) * 16777619u;
    }
    return (size_t)h;
}

static int same_addr(const ia_addr *x, const ia_addr *y)
{
    return x->family == y->family && memcmp(x->a, y->a, sizeof x->a) == 0;
}

static int table_grow(table_t *t)
{
    size_t cap = t->cap ? t->cap * 2 : 1024;
    entry_t *slots = (entry_t *)calloc(cap, sizeof *slots);
    size_t i;
    if (slots == NULL) {
        return -1;
    }
    for (i = 0; i < t->cap; i++) {
        if (t->slots[i].used) {
            size_t j = hash_addr(&t->slots[i].in) & (cap - 1);
            while (slots[j].used) {
                j = (j + 1) & (cap - 1);
            }
            slots[j] = t->slots[i];
        }
    }
    free(t->slots);
    t->slots = slots;
    t->cap = cap;
    return 0;
}

static entry_t *table_find(const table_t *t, const ia_addr *a)
{
    size_t j;
    if (t->cap == 0) {
        return NULL;
    }
    j = hash_addr(a) & (t->cap - 1);
    while (t->slots[j].used) {
        if (same_addr(&t->slots[j].in, a)) {
            return &t->slots[j];
        }
        j = (j + 1) & (t->cap - 1);
    }
    return NULL;
}

/* Insert an address known to be absent. Returns NULL if out of memory. */
static entry_t *table_insert(table_t *t, const ia_addr *a)
{
    size_t j;
    if ((t->count + 1) * 2 > t->cap && table_grow(t) != 0) {
        return NULL;
    }
    j = hash_addr(a) & (t->cap - 1);
    while (t->slots[j].used) {
        j = (j + 1) & (t->cap - 1);
    }
    t->slots[j].used = 1;
    t->slots[j].in = *a;
    t->count++;
    return &t->slots[j];
}

/* Returns 0 on success, -1 if out of memory. */
static int handle_address(app_t *app, const ia_addr *addr)
{
    char a[IA_ADDRSTRLEN];
    char b[IA_ADDRSTRLEN];
    entry_t *e = table_find(&app->table, addr);
    ia_addr result;

    if (e != NULL) {
        if (!app->pairs) {
            ia_format(&e->out, b);
            fputs(b, app->out);
        }
        return 0;
    }
    ia_apply(&app->policy, addr, &result);
    if (app->pairs || app->table.count < CACHE_LIMIT) {
        e = table_insert(&app->table, addr);
        if (e == NULL) {
            return -1;
        }
        e->out = result;
    }
    if (app->pairs) {
        ia_format(addr, a);
        ia_format(&result, b);
        fprintf(app->out, "%s\t%s\n", a, b);
    } else {
        ia_format(&result, b);
        fputs(b, app->out);
    }
    return 0;
}

static int process_line(app_t *app, const char *s, size_t len)
{
    size_t i = 0;
    size_t copied = 0;
    ia_match m;

    while (i < len) {
        if (ia_match_at(s, len, i, &m)) {
            if (!app->pairs && m.start > copied) {
                fwrite(s + copied, 1, m.start - copied, app->out);
            }
            if (handle_address(app, &m.addr) != 0) {
                return -1;
            }
            i = m.end;
            copied = i;
        } else {
            i++;
        }
    }
    if (!app->pairs && len > copied) {
        fwrite(s + copied, 1, len - copied, app->out);
    }
    return 0;
}

static int process_stream(app_t *app, FILE *fp, const char *name, buf_t *line)
{
    int r;
    while ((r = read_line(fp, line)) > 0) {
        if (process_line(app, line->p, line->len) != 0) {
            fprintf(stderr, "%s: out of memory\n", prog);
            return -1;
        }
    }
    if (r < 0) {
        fprintf(stderr, "%s: %s: read error\n", prog, name);
        return -1;
    }
    return 0;
}

static int is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Decode exactly 64 hex digits, ignoring surrounding whitespace. */
static int parse_hex_key(const char *s, size_t n, uint8_t key[IPANON_KEY_SIZE])
{
    size_t i;
    while (n > 0 && is_space(s[0])) {
        s++;
        n--;
    }
    while (n > 0 && is_space(s[n - 1])) {
        n--;
    }
    if (n != 2 * IPANON_KEY_SIZE) {
        return -1;
    }
    for (i = 0; i < IPANON_KEY_SIZE; i++) {
        int hi = hex_digit(s[2 * i]);
        int lo = hex_digit(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        key[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int load_key_file(const char *path, uint8_t key[IPANON_KEY_SIZE])
{
    char data[256];
    size_t n;
    FILE *fp = fopen(path, "rb");
    int rc = -1;

    if (fp == NULL) {
        fprintf(stderr, "%s: %s: %s\n", prog, path, strerror(errno));
        return -1;
    }
    n = fread(data, 1, sizeof data, fp);
    if (ferror(fp)) {
        fprintf(stderr, "%s: %s: read error\n", prog, path);
    } else if (n == IPANON_KEY_SIZE) {
        memcpy(key, data, IPANON_KEY_SIZE);
        rc = 0;
    } else if (n < sizeof data && parse_hex_key(data, n, key) == 0) {
        rc = 0;
    } else {
        fprintf(stderr, "%s: %s: expected 32 raw bytes or 64 hex digits\n", prog, path);
    }
    fclose(fp);
    memset(data, 0, sizeof data);
    return rc;
}

static int random_bytes(uint8_t *b, size_t n)
{
#if defined(_WIN32)
    size_t i = 0;
    while (i < n) {
        unsigned int v;
        size_t k;
        if (rand_s(&v) != 0) {
            return -1;
        }
        for (k = 0; k < sizeof v && i < n; k++) {
            b[i++] = (uint8_t)(v >> (8 * k));
        }
    }
    return 0;
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    size_t got;
    if (fp == NULL) {
        return -1;
    }
    got = fread(b, 1, n, fp);
    fclose(fp);
    return got == n ? 0 : -1;
#endif
}

static int genkey(void)
{
    uint8_t key[IPANON_KEY_SIZE];
    size_t i;
    if (random_bytes(key, sizeof key) != 0) {
        fprintf(stderr, "%s: cannot read random bytes from the operating system\n", prog);
        return EXIT_RUNTIME;
    }
    for (i = 0; i < sizeof key; i++) {
        printf("%02x", (unsigned)key[i]);
    }
    printf("\n");
    memset(key, 0, sizeof key);
    return fflush(stdout) == 0 ? 0 : EXIT_RUNTIME;
}

/*
 * Match "-x VALUE", "--long VALUE" or "--long=VALUE". Returns 1 and sets
 * *val on a match, 0 if arg is a different option, -1 if the value is
 * missing.
 */
static int option_value(int argc, char **argv, int *i, const char *shortname,
                        const char *longname, const char **val)
{
    const char *arg = argv[*i];
    size_t ln = strlen(longname);

    if ((shortname != NULL && strcmp(arg, shortname) == 0) || strcmp(arg, longname) == 0) {
        if (*i + 1 >= argc) {
            fprintf(stderr, "%s: option %s needs a value\n", prog, arg);
            return -1;
        }
        *i += 1;
        *val = argv[*i];
        return 1;
    }
    if (strncmp(arg, longname, ln) == 0 && arg[ln] == '=') {
        *val = arg + ln + 1;
        return 1;
    }
    return 0;
}

static int parse_bits(const char *opt, const char *s, unsigned max, unsigned *out)
{
    char *end;
    unsigned long v;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (s[0] < '0' || s[0] > '9' || *end != '\0' || errno != 0 || v > max) {
        fprintf(stderr, "%s: %s: expected a number from 0 to %u, got '%s'\n", prog, opt, max, s);
        return -1;
    }
    *out = (unsigned)v;
    return 0;
}

int main(int argc, char **argv)
{
    app_t app;
    ipanon_ctx ctx;
    uint8_t key[IPANON_KEY_SIZE];
    const char *key_file = NULL;
    const char **files;
    int nfiles = 0;
    int opts_done = 0;
    int want_genkey = 0;
    int i;
    int rc = 0;
    buf_t line = {NULL, 0, 0};

    memset(&app, 0, sizeof app);
    app.out = stdout;
    app.policy.ctx = &ctx;

    files = (const char **)calloc((size_t)argc + 1, sizeof *files);
    if (files == NULL) {
        fprintf(stderr, "%s: out of memory\n", prog);
        return EXIT_RUNTIME;
    }

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *val = NULL;
        int r;

        if (opts_done || arg[0] != '-' || arg[1] == '\0') {
            files[nfiles++] = arg;
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            opts_done = 1;
            continue;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout);
            free((void *)files);
            return 0;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            printf("ipanon %s\n", IPANON_VERSION);
            free((void *)files);
            return 0;
        }
        if (strcmp(arg, "--skip-private") == 0) {
            app.policy.skip_special = 1;
            continue;
        }
        if (strcmp(arg, "--pairs") == 0) {
            app.pairs = 1;
            continue;
        }
        if (strcmp(arg, "-d") == 0 || strcmp(arg, "--decrypt") == 0) {
            app.policy.reverse = 1;
            continue;
        }
        if (strcmp(arg, "--genkey") == 0) {
            want_genkey = 1;
            continue;
        }
        r = option_value(argc, argv, &i, "-k", "--key-file", &val);
        if (r != 0) {
            if (r < 0) {
                goto usage_error;
            }
            key_file = val;
            continue;
        }
        r = option_value(argc, argv, &i, NULL, "--keep-v4", &val);
        if (r != 0) {
            if (r < 0 || parse_bits("--keep-v4", val, 32, &app.policy.keep4) != 0) {
                goto usage_error;
            }
            continue;
        }
        r = option_value(argc, argv, &i, NULL, "--keep-v6", &val);
        if (r != 0) {
            if (r < 0 || parse_bits("--keep-v6", val, 128, &app.policy.keep6) != 0) {
                goto usage_error;
            }
            continue;
        }
        fprintf(stderr, "%s: unknown option '%s'\n", prog, arg);
        goto usage_error;
    }

    if (want_genkey) {
        free((void *)files);
        return genkey();
    }

    if (key_file != NULL) {
        if (load_key_file(key_file, key) != 0) {
            free((void *)files);
            return EXIT_USAGE;
        }
    } else {
        const char *env = getenv("IPANON_KEY");
        if (env == NULL || env[0] == '\0') {
            fprintf(stderr, "%s: no key: use --key-file or set IPANON_KEY "
                            "(create one with --genkey)\n", prog);
            free((void *)files);
            return EXIT_USAGE;
        }
        if (parse_hex_key(env, strlen(env), key) != 0) {
            fprintf(stderr, "%s: IPANON_KEY must be exactly 64 hex digits\n", prog);
            free((void *)files);
            return EXIT_USAGE;
        }
    }
    ipanon_init(&ctx, key);
    memset(key, 0, sizeof key);

    if (nfiles == 0) {
        files[nfiles++] = "-";
    }
    for (i = 0; i < nfiles && rc == 0; i++) {
        if (strcmp(files[i], "-") == 0) {
            if (process_stream(&app, stdin, "<stdin>", &line) != 0) {
                rc = EXIT_RUNTIME;
            }
        } else {
            FILE *fp = fopen(files[i], "r");
            if (fp == NULL) {
                fprintf(stderr, "%s: %s: %s\n", prog, files[i], strerror(errno));
                rc = EXIT_RUNTIME;
                break;
            }
            if (process_stream(&app, fp, files[i], &line) != 0) {
                rc = EXIT_RUNTIME;
            }
            fclose(fp);
        }
    }

    if (fflush(app.out) != 0 || ferror(app.out)) {
        fprintf(stderr, "%s: write error\n", prog);
        rc = EXIT_RUNTIME;
    }
    ipanon_wipe(&ctx);
    free(line.p);
    free(app.table.slots);
    free((void *)files);
    return rc;

usage_error:
    fprintf(stderr, "Try '%s --help' for more information.\n", prog);
    free((void *)files);
    return EXIT_USAGE;
}
