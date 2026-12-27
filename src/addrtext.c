/* SPDX-License-Identifier: MIT */
#include "addrtext.h"

#include <stdio.h>
#include <string.h>

static int is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int hex_val(char c)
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

static int is_alnum(char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int in_addr_charset(char c)
{
    return hex_val(c) >= 0 || c == ':' || c == '.';
}

/* Read a dotted quad from the start of s; return its length or 0. */
static size_t scan_v4(const char *s, size_t n, uint8_t out[4])
{
    size_t i = 0;
    unsigned part;

    for (part = 0; part < 4; part++) {
        unsigned v = 0;
        unsigned digits = 0;
        if (part > 0) {
            if (i >= n || s[i] != '.') {
                return 0;
            }
            i++;
        }
        while (i < n && is_digit(s[i]) && digits < 3) {
            v = v * 10u + (unsigned)(s[i] - '0');
            digits++;
            i++;
        }
        if (digits == 0 || v > 255) {
            return 0;
        }
        out[part] = (uint8_t)v;
    }
    return i;
}

int ia_parse_v4(const char *s, size_t n, uint8_t out[4])
{
    uint8_t tmp[4];
    size_t used = scan_v4(s, n, tmp);
    if (used == 0 || used != n) {
        return 0;
    }
    memcpy(out, tmp, 4);
    return 1;
}

int ia_parse_v6(const char *s, size_t n, uint8_t out[16])
{
    unsigned groups[8];
    unsigned ng = 0;
    int gap = -1; /* index in groups[] where "::" was seen */
    size_t i = 0;
    unsigned k;

    if (n < 2) {
        return 0;
    }
    if (s[0] == ':') {
        if (s[1] != ':') {
            return 0;
        }
        gap = 0;
        i = 2;
    }
    while (i < n) {
        size_t start = i;
        unsigned v = 0;
        unsigned digits = 0;

        while (i < n && hex_val(s[i]) >= 0 && digits < 5) {
            v = v * 16u + (unsigned)hex_val(s[i]);
            digits++;
            i++;
        }
        if (digits == 0) {
            return 0;
        }
        if (i < n && s[i] == '.') {
            /* Trailing IPv4 part: must be the rest of the string. */
            uint8_t q[4];
            if (ng > 6 || !ia_parse_v4(s + start, n - start, q)) {
                return 0;
            }
            groups[ng++] = ((unsigned)q[0] << 8) | q[1];
            groups[ng++] = ((unsigned)q[2] << 8) | q[3];
            i = n;
            break;
        }
        if (digits > 4 || ng >= 8) {
            return 0;
        }
        groups[ng++] = v;
        if (i == n) {
            break;
        }
        if (s[i] != ':') {
            return 0;
        }
        i++;
        if (i < n && s[i] == ':') {
            if (gap >= 0) {
                return 0;
            }
            gap = (int)ng;
            i++;
        } else if (i == n) {
            return 0; /* a single trailing colon */
        }
    }

    if (gap < 0) {
        if (ng != 8) {
            return 0;
        }
    } else if (ng > 7) {
        return 0; /* "::" must stand for at least one zero group */
    }

    memset(out, 0, 16);
    if (gap < 0) {
        for (k = 0; k < 8; k++) {
            out[2 * k] = (uint8_t)(groups[k] >> 8);
            out[2 * k + 1] = (uint8_t)groups[k];
        }
    } else {
        unsigned head = (unsigned)gap;
        unsigned tail = ng - head;
        for (k = 0; k < head; k++) {
            out[2 * k] = (uint8_t)(groups[k] >> 8);
            out[2 * k + 1] = (uint8_t)groups[k];
        }
        for (k = 0; k < tail; k++) {
            unsigned pos = 8 - tail + k;
            out[2 * pos] = (uint8_t)(groups[head + k] >> 8);
            out[2 * pos + 1] = (uint8_t)groups[head + k];
        }
    }
    return 1;
}

int ia_parse_addr(const char *s, size_t n, ia_addr *out)
{
    memset(out, 0, sizeof *out);
    if (ia_parse_v4(s, n, out->a)) {
        out->family = 4;
        return 1;
    }
    if (ia_parse_v6(s, n, out->a)) {
        out->family = 6;
        return 1;
    }
    return 0;
}

int ia_is_v4mapped(const uint8_t a[16])
{
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(a, prefix, sizeof prefix) == 0;
}

static size_t format_v4(const uint8_t a[4], char *buf, size_t size)
{
    int n = snprintf(buf, size, "%u.%u.%u.%u", (unsigned)a[0], (unsigned)a[1],
                     (unsigned)a[2], (unsigned)a[3]);
    return n > 0 ? (size_t)n : 0;
}

size_t ia_format(const ia_addr *a, char buf[IA_ADDRSTRLEN])
{
    unsigned g[8];
    int best = -1;
    unsigned best_len = 0;
    unsigned i;
    size_t len = 0;

    if (a->family == 4) {
        return format_v4(a->a, buf, IA_ADDRSTRLEN);
    }
    if (ia_is_v4mapped(a->a)) {
        memcpy(buf, "::ffff:", 8); /* includes the NUL */
        return 7 + format_v4(a->a + 12, buf + 7, IA_ADDRSTRLEN - 7);
    }

    for (i = 0; i < 8; i++) {
        g[i] = ((unsigned)a->a[2 * i] << 8) | a->a[2 * i + 1];
    }
    /* RFC 5952 section 4.2: compress the longest run of two or more zero
     * groups, the first one if there is a tie. */
    i = 0;
    while (i < 8) {
        if (g[i] == 0) {
            unsigned j = i;
            while (j < 8 && g[j] == 0) {
                j++;
            }
            if (j - i > best_len) {
                best = (int)i;
                best_len = j - i;
            }
            i = j;
        } else {
            i++;
        }
    }
    if (best_len < 2) {
        best = -1;
    }

    i = 0;
    while (i < 8) {
        if (best >= 0 && i == (unsigned)best) {
            buf[len++] = ':';
            buf[len++] = ':';
            i += best_len;
            continue;
        }
        if (len > 0 && buf[len - 1] != ':') {
            buf[len++] = ':';
        }
        {
            int n = snprintf(buf + len, IA_ADDRSTRLEN - len, "%x", g[i]);
            if (n > 0) {
                len += (size_t)n;
            }
        }
        i++;
    }
    buf[len] = '\0';
    return len;
}

/* Characters that may not touch the start of an address. A colon is
 * allowed so that "client:192.0.2.1" and "src:2001:db8::1" are found. */
static int boundary_before(const char *s, size_t i)
{
    char p;
    if (i == 0) {
        return 1;
    }
    p = s[i - 1];
    return !(is_alnum(p) || p == '_' || p == '.');
}

/* After an IPv4 address: no letter, digit or underscore, and no dot that is
 * followed by one (1.2.3.4.5, 4.3.2.1.in-addr.arpa). A colon (port) is fine. */
static int v4_end_ok(const char *s, size_t len, size_t e)
{
    char c;
    if (e >= len) {
        return 1;
    }
    c = s[e];
    if (is_alnum(c) || c == '_') {
        return 0;
    }
    if (c == '.' && e + 1 < len && (is_alnum(s[e + 1]) || s[e + 1] == '_')) {
        return 0;
    }
    return 1;
}

/* After an IPv6 address: like IPv4, and a colon may not be followed by
 * something that would continue the address. */
static int v6_end_ok(const char *s, size_t len, size_t e)
{
    char c;
    if (e >= len) {
        return 1;
    }
    c = s[e];
    if (is_alnum(c) || c == '_') {
        return 0;
    }
    if (e + 1 < len) {
        char d = s[e + 1];
        if (c == '.' && (is_alnum(d) || d == '_')) {
            return 0;
        }
        if (c == ':' && (hex_val(d) >= 0 || d == ':')) {
            return 0;
        }
    }
    return 1;
}

static int has_hex_digit(const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (hex_val(s[i]) >= 0) {
            return 1;
        }
    }
    return 0;
}

int ia_match_at(const char *s, size_t len, size_t i, ia_match *m)
{
    size_t run;
    size_t limit;
    size_t e;
    int has_colon = 0;

    if (i >= len || s[i] == '.' || !in_addr_charset(s[i]) || !boundary_before(s, i)) {
        return 0;
    }

    limit = (len - i > IA_MAX_V6_TEXT + 1) ? i + IA_MAX_V6_TEXT + 1 : len;
    for (run = i; run < limit && in_addr_charset(s[run]); run++) {
        if (s[run] == ':') {
            has_colon = 1;
        }
    }

    if (has_colon) {
        /* Longest candidate first. A literal can only end where the run of
         * address characters ends or before a ':' or '.' that is not part
         * of it (e.g. "2001:db8::1:" at the end of a syslog tag). */
        for (e = run; e >= i + 2; e--) {
            if (e - i > IA_MAX_V6_TEXT) {
                continue;
            }
            if (e < run && s[e] != ':' && s[e] != '.') {
                continue;
            }
            if (!v6_end_ok(s, len, e) || !has_hex_digit(s + i, e - i)) {
                continue;
            }
            if (ia_parse_v6(s + i, e - i, m->addr.a)) {
                m->addr.family = 6;
                m->start = i;
                m->end = e;
                return 1;
            }
        }
    }

    if (is_digit(s[i])) {
        uint8_t q[4];
        size_t used = scan_v4(s + i, len - i, q);
        if (used > 0 && v4_end_ok(s, len, i + used)) {
            memset(&m->addr, 0, sizeof m->addr);
            m->addr.family = 4;
            memcpy(m->addr.a, q, 4);
            m->start = i;
            m->end = i + used;
            return 1;
        }
    }
    return 0;
}
