/**
 * test_main.c — Test runner entry point
 */
#include <stdio.h>
#include <stdlib.h>

/* Forward declarations */
extern int test_sm4(void);
extern int test_aes(void);
extern int test_gift(void);
extern int test_twine(void);
extern int test_modes(void);
extern int test_sm3(void);

#define RUN(name) do {                              \
    printf("── Running " #name " tests ──\n");       \
    int failed = test_##name();                      \
    if (failed) {                                    \
        printf("❌ " #name ": %d test(s) FAILED\n", failed); \
        total_failed += failed;                      \
    } else {                                         \
        printf("✅ " #name ": all tests passed\n");   \
    }                                                \
    total_run++;                                     \
} while(0)

int main(void)
{
    int total_run = 0, total_failed = 0;

    printf("═══════════════════════════════════════\n");
    printf("  Cryptographic Algorithm Test Suite\n");
    printf("═══════════════════════════════════════\n\n");

    RUN(sm4);
    RUN(aes);
    RUN(gift);
    RUN(twine);
    RUN(modes);
    RUN(sm3);

    printf("\n── Summary: %d/%d test suites passed ──\n",
           total_run - total_failed, total_run);

    return total_failed > 0 ? 1 : 0;
}
