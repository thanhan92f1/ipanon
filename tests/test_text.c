/*
 * Tests for address parsing, formatting, detection in text and the policy.
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <string.h>

#include "addrtext.h"
#include "check.h"
#include "ipanon.h"
#include "policy.h"

static const char *fmt(const char *text)
{
    static char buf[IA_ADDRSTRLEN];
    ia_addr a;
    if (!ia_parse_addr(text, strlen(text), &a)) {
        return "(invalid)";
    }
    ia_format(&a, buf);
    return buf;
}

static void test_parse_format(void)
{
    static const char *const cases[][2] = {
        /* IPv4 */
        {"192.0.2.1", "192.0.2.1"},
        {"0.0.0.0", "0.0.0.0"},
        {"255.255.255.255", "255.255.255.255"},
        {"192.000.002.001", "192.0.2.1"},
        {"256.0.0.1", "(invalid)"},
        {"1.2.3", "(invalid)"},
        {"1.2.3.4.", "(invalid)"},
        {"1.2.3.4.5", "(invalid)"},
        {"1..2.3", "(invalid)"},
        {"1234.1.1.1", "(invalid)"},
        {"", "(invalid)"},
        /* IPv6, RFC 5952 canonical output */
        {"2001:db8::1", "2001:db8::1"},
        {"2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
        {"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
        {"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
        {"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
        {"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
        {"2001:db8::", "2001:db8::"},
        {"::", "::"},
        {"::1", "::1"},
        {"1::", "1::"},
        {"fe80::1:2", "fe80::1:2"},
        {"::ffff:192.0.2.1", "::ffff:192.0.2.1"},
        {"::FFFF:c000:0201", "::ffff:192.0.2.1"},
        {"64:ff9b::192.0.2.33", "64:ff9b::c000:221"},
        {"1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"},
        {"1:2:3:4:5:6:192.0.2.1", "1:2:3:4:5:6:c000:201"},
        {"1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"},
        {"::2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"},
        {"1:2:3:4:5:6:7:8:9", "(invalid)"},
        {"1:2:3:4:5:6:7", "(invalid)"},
        {"1::2::3", "(invalid)"},
        {":1:2:3:4:5:6:7", "(invalid)"},
        {"1:2:3:4:5:6:7:", "(invalid)"},
        {"12345::1", "(invalid)"},
        {"g::1", "(invalid)"},
        {":::1", "(invalid)"},
        {"1:2:3:4:5:6:7:1.2.3.4", "(invalid)"},
        {"::1.2.3", "(invalid)"},
        {"1::2:3:4:5:6:7:8", "(invalid)"},
        {":", "(invalid)"},
    };
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const char *got = fmt(cases[i][0]);
        if (strcmp(got, cases[i][1]) != 0) {
            fprintf(stderr, "input \"%s\"\n", cases[i][0]);
        }
        CHECK_STR(got, cases[i][1]);
    }
}

/* Mark every detected address as <canonical form>. */
static const char *mark(const char *line)
{
    static char out[512];
    size_t len = strlen(line);
    size_t i = 0, copied = 0, o = 0;
    ia_match m;

    while (i < len) {
        if (ia_match_at(line, len, i, &m)) {
            char buf[IA_ADDRSTRLEN];
            memcpy(out + o, line + copied, m.start - copied);
            o += m.start - copied;
            ia_format(&m.addr, buf);
            o += (size_t)snprintf(out + o, sizeof out - o, "<%s>", buf);
            i = copied = m.end;
        } else {
            i++;
        }
    }
    memcpy(out + o, line + copied, len - copied);
    o += len - copied;
    out[o] = '\0';
    return out;
}

static void test_detection(void)
{
    static const char *const cases[][2] = {
        {"192.0.2.10 - - [27/Dec/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 200 612",
         "<192.0.2.10> - - [27/Dec/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 200 612"},
        {"2001:db8::17 - - [27/Dec/2026:10:00:04 +0000]", "<2001:db8::17> - - [27/Dec/2026:10:00:04 +0000]"},
        {"Failed password for root from 203.0.113.77 port 52144 ssh2",
         "Failed password for root from <203.0.113.77> port 52144 ssh2"},
        {"[client 198.51.100.23:51234] AH00898: Error", "[client <198.51.100.23>:51234] AH00898: Error"},
        {"upstream: \"http://[2001:db8::80]:8080/\"", "upstream: \"http://[<2001:db8::80>]:8080/\""},
        {"SRC=198.51.100.99 DST=192.0.2.1 PROTO=TCP", "SRC=<198.51.100.99> DST=<192.0.2.1> PROTO=TCP"},
        {"ip=198.51.100.7,", "ip=<198.51.100.7>,"},
        {"host 2001:DB8:0:0:0:0:0:1.", "host <2001:db8::1>."},
        {"end 203.0.113.5.", "end <203.0.113.5>."},
        {"tag 2001:db8::1: message", "tag <2001:db8::1>: message"},
        {"via ::ffff:192.0.2.10 ok", "via <::ffff:192.0.2.10> ok"},
        {"fe80::1%eth0", "<fe80::1>%eth0"},
        {"src:2001:db8::5", "src:<2001:db8::5>"},
        {"client:192.0.2.9", "client:<192.0.2.9>"},
        {"(192.0.2.1)", "(<192.0.2.1>)"},
        {"192.0.2.1/24", "<192.0.2.1>/24"},
        {"192.0.2.1\r\n", "<192.0.2.1>\r\n"},
        {"[::1]:80", "[<::1>]:80"},
        /* things that must not be touched */
        {"version 1.2.3.4.5", "version 1.2.3.4.5"},
        {"1.2.0.192.in-addr.arpa", "1.2.0.192.in-addr.arpa"},
        {"abc192.0.2.1", "abc192.0.2.1"},
        {"192.0.2.1x", "192.0.2.1x"},
        {"999.1.1.1", "999.1.1.1"},
        {"mac aa:bb:cc:dd:ee:ff", "mac aa:bb:cc:dd:ee:ff"},
        {"time 12:34:56", "time 12:34:56"},
        {"std::vector<int>", "std::vector<int>"},
        {"a :: b", "a :: b"},
        {"HTTP/1.1 curl/8.5.0", "HTTP/1.1 curl/8.5.0"},
        {"10:00:11.123456 2026", "10:00:11.123456 2026"},
        {"deadbeef", "deadbeef"},
        {"", ""},
    };
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        CHECK_STR(mark(cases[i][0]), cases[i][1]);
    }
}

static ia_addr addr(const char *s)
{
    ia_addr a;
    if (!ia_parse_addr(s, strlen(s), &a)) {
        fprintf(stderr, "bad test address %s\n", s);
        memset(&a, 0, sizeof a);
    }
    return a;
}

static void test_special_ranges(void)
{
    static const char *const special[] = {
        "0.1.2.3",     "10.0.0.1",      "100.64.0.1",  "100.127.255.255", "127.0.0.1",
        "169.254.1.1", "172.16.0.1",    "172.31.255.255", "192.0.0.8",    "192.168.1.1",
        "198.18.0.1",  "198.19.255.255", "224.0.0.1",  "239.255.255.250", "240.0.0.1",
        "255.255.255.255", "::",        "::1",          "fe80::1",        "febf::1",
        "fc00::1",     "fd12:3456::1",  "ff02::1",      "::ffff:10.0.0.1",
    };
    static const char *const normal[] = {
        "192.0.2.1", "198.51.100.1", "203.0.113.1", "100.63.255.255", "100.128.0.0",
        "172.15.255.255", "172.32.0.0", "192.0.1.1", "198.17.255.255", "198.20.0.0",
        "223.255.255.255", "11.0.0.1", "2001:db8::1", "fec0::1", "::2", "::ffff:192.0.2.1",
        "64:ff9b::192.0.2.1",
    };
    size_t i;
    for (i = 0; i < sizeof special / sizeof special[0]; i++) {
        ia_addr a = addr(special[i]);
        int got = a.family == 4 ? ia_is_special_v4(a.a) : ia_is_special_v6(a.a);
        if (!got) {
            fprintf(stderr, "%s should be special\n", special[i]);
        }
        CHECK(got);
    }
    for (i = 0; i < sizeof normal / sizeof normal[0]; i++) {
        ia_addr a = addr(normal[i]);
        int got = a.family == 4 ? ia_is_special_v4(a.a) : ia_is_special_v6(a.a);
        if (got) {
            fprintf(stderr, "%s should not be special\n", normal[i]);
        }
        CHECK(!got);
    }
}

static void test_policy(void)
{
    static const uint8_t key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11,
                                    12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                                    23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    static const char *const samples[] = {"192.0.2.1", "10.1.2.3", "2001:db8::1",
                                          "fe80::1", "::ffff:198.51.100.7", "::ffff:10.0.0.1"};
    ipanon_ctx ctx;
    ia_policy p;
    ia_addr in, out, back;
    size_t i;

    ipanon_init(&ctx, key);
    memset(&p, 0, sizeof p);
    p.ctx = &ctx;

    /* Mapped addresses are anonymized like the embedded IPv4 address. */
    in = addr("::ffff:198.51.100.7");
    CHECK(ia_apply(&p, &in, &out) == 1);
    CHECK(ia_is_v4mapped(out.a));
    {
        ia_addr v4 = addr("198.51.100.7"), v4out;
        ia_apply(&p, &v4, &v4out);
        CHECK(memcmp(v4out.a, out.a + 12, 4) == 0);
        CHECK(v4out.family == 4);
    }

    /* skip_special leaves special addresses alone and nothing else. */
    p.skip_special = 1;
    in = addr("10.1.2.3");
    CHECK(ia_apply(&p, &in, &out) == 0);
    CHECK(memcmp(in.a, out.a, 16) == 0);
    in = addr("fe80::1");
    CHECK(ia_apply(&p, &in, &out) == 0);
    in = addr("::ffff:10.0.0.1");
    CHECK(ia_apply(&p, &in, &out) == 0);
    in = addr("192.0.2.1");
    CHECK(ia_apply(&p, &in, &out) == 1);
    CHECK(memcmp(in.a, out.a, 4) != 0);

    /* keep bits */
    p.skip_special = 0;
    p.keep4 = 24;
    p.keep6 = 48;
    in = addr("192.0.2.1");
    ia_apply(&p, &in, &out);
    CHECK(memcmp(in.a, out.a, 3) == 0);
    in = addr("2001:db8:1::1");
    ia_apply(&p, &in, &out);
    CHECK(memcmp(in.a, out.a, 6) == 0);
    CHECK(memcmp(in.a, out.a, 16) != 0);

    /* reverse undoes forward with the same settings */
    for (i = 0; i < sizeof samples / sizeof samples[0]; i++) {
        ia_policy r = p;
        r.reverse = 1;
        in = addr(samples[i]);
        ia_apply(&p, &in, &out);
        ia_apply(&r, &out, &back);
        CHECK(back.family == in.family);
        CHECK(memcmp(back.a, in.a, 16) == 0);
    }
    ipanon_wipe(&ctx);
}

int main(void)
{
    test_parse_format();
    test_detection();
    test_special_ranges();
    test_policy();
    return CHECK_DONE("test_text");
}
