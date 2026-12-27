/* Tiny test helpers shared by the test programs. SPDX-License-Identifier: MIT */
#ifndef IPANON_CHECK_H
#define IPANON_CHECK_H

#include <stdio.h>
#include <string.h>

static int check_failures;
static int check_count;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        check_count++;                                                              \
        if (!(cond)) {                                                              \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            check_failures++;                                                       \
        }                                                                           \
    } while (0)

#define CHECK_STR(got, want)                                                          \
    do {                                                                              \
        const char *got_ = (got);                                                     \
        const char *want_ = (want);                                                   \
        check_count++;                                                                \
        if (strcmp(got_, want_) != 0) {                                               \
            fprintf(stderr, "%s:%d: got \"%s\", want \"%s\"\n", __FILE__, __LINE__, got_, \
                    want_);                                                           \
            check_failures++;                                                         \
        }                                                                             \
    } while (0)

/* Print a summary; evaluates to the process exit status. */
#define CHECK_DONE(name) \
    (printf("%s: %d checks, %d failures\n", (name), check_count, check_failures), \
     check_failures == 0 ? 0 : 1)

#endif
