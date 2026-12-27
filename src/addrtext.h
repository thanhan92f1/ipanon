/*
 * Parsing, formatting and finding IP address literals in text.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef IPANON_ADDRTEXT_H
#define IPANON_ADDRTEXT_H

#include <stddef.h>
#include <stdint.h>

/* Large enough for any formatted address plus the terminating NUL. */
#define IA_ADDRSTRLEN 48

/* Longest IPv6 literal we look for: 8 groups written with an embedded
 * IPv4 address, e.g. "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255". */
#define IA_MAX_V6_TEXT 45

typedef struct ia_addr {
    int family;    /* 4 or 6 */
    uint8_t a[16]; /* network byte order; IPv4 uses a[0..3], the rest is 0 */
} ia_addr;

typedef struct ia_match {
    size_t start; /* offset of the first character of the literal */
    size_t end;   /* offset just past the literal */
    ia_addr addr;
} ia_match;

/* Parse a complete dotted-quad IPv4 address of exactly n characters. */
int ia_parse_v4(const char *s, size_t n, uint8_t out[4]);

/* Parse a complete IPv6 address of exactly n characters (RFC 4291 text
 * forms, including "::" and a trailing dotted IPv4 part; no zone index). */
int ia_parse_v6(const char *s, size_t n, uint8_t out[16]);

/* Parse either family. Returns 1 on success. */
int ia_parse_addr(const char *s, size_t n, ia_addr *out);

/* 1 if a is an IPv4-mapped IPv6 address (::ffff:0:0/96). */
int ia_is_v4mapped(const uint8_t a[16]);

/* Format an address: dotted quad for IPv4, RFC 5952 canonical text for
 * IPv6 (IPv4-mapped addresses as ::ffff:a.b.c.d). Returns the length. */
size_t ia_format(const ia_addr *a, char buf[IA_ADDRSTRLEN]);

/*
 * Check whether an address literal starts exactly at s[i] in a line of len
 * bytes. Word boundaries are checked on both sides so that, for example,
 * version numbers such as 1.2.3.4.5, MAC addresses and clock times are not
 * matched. Returns 1 and fills m on a match.
 */
int ia_match_at(const char *s, size_t len, size_t i, ia_match *m);

#endif
