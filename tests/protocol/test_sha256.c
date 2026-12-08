/* sha256 tests -- the bundled hash both secret stores build on
 * (core/secret_util.h).
 *
 * Every assertion here is a FIPS 180-4 test vector: fixed input, fixed
 * digest, compared as hex. A bundled primitive with no vectors is self-
 * consistent by construction -- a wrong hash would still "work" everywhere
 * it is used while silently not being SHA-256 -- so the vectors are the
 * whole of what ties this code to the algorithm it claims. The set covers
 * the padding edges that break naive implementations: empty input, one
 * block, two blocks, and a megabyte stream, plus a split update proving
 * the streaming calls compose. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "core/secret_util.h"

static void hex_of(const unsigned char digest[SECRET_HASH_LEN], char *out)
{
    static const char hexd[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < SECRET_HASH_LEN; i++) {
        out[2u * i] = hexd[(digest[i] >> 4) & 0xFu];
        out[2u * i + 1u] = hexd[digest[i] & 0xFu];
    }
    out[2u * SECRET_HASH_LEN] = '\0';
}

static void check_vector(const char *input, size_t len, const char *want)
{
    secret_sha256_t ctx;
    unsigned char digest[SECRET_HASH_LEN];
    char got[2u * SECRET_HASH_LEN + 1u];

    secret_sha256_init(&ctx);
    secret_sha256_update(&ctx, (const unsigned char *)input, len);
    secret_sha256_final(&ctx, digest);
    hex_of(digest, got);
    assert(strcmp(got, want) == 0);
}

int main(void)
{
    /* FIPS 180-4 section 8 vectors. */
    check_vector("", 0u,
                 "e3b0c44298fc1c149afbf4c8996fb924"
                 "27ae41e4649b934ca495991b7852b855");
    check_vector("abc", 3u,
                 "ba7816bf8f01cfea414140de5dae2223"
                 "b00361a396177a9cb410ff61f20015ad");
    check_vector("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                 56u,
                 "248d6a61d20638b8e5c026930c3e6039"
                 "a33ce45964ff2167f6ecedd419db06c1");
    /* The 56-byte input is the padding edge: 56 bytes plus the 0x80 byte
     * plus the 8-byte length total 65, past one 64-byte block, so the
     * length spills into a second block. */
    {
        static char ones[1000000];
        secret_sha256_t ctx;
        unsigned char digest[SECRET_HASH_LEN];
        char got[2u * SECRET_HASH_LEN + 1u];

        memset(ones, 'a', sizeof ones);
        secret_sha256_init(&ctx);
        secret_sha256_update(&ctx, (const unsigned char *)ones, sizeof ones);
        secret_sha256_final(&ctx, digest);
        hex_of(digest, got);
        assert(strcmp(got, "cdc76e5c9914fb9281a1c7e284d73e67f"
                           "1809a48a497200e046d39ccc7112cd0") == 0);
    }
    /* Split updates compose: "a" + "bc" hashes as "abc". */
    {
        secret_sha256_t ctx;
        unsigned char digest[SECRET_HASH_LEN];
        char got[2u * SECRET_HASH_LEN + 1u];

        secret_sha256_init(&ctx);
        secret_sha256_update(&ctx, (const unsigned char *)"a", 1u);
        secret_sha256_update(&ctx, (const unsigned char *)"bc", 2u);
        secret_sha256_final(&ctx, digest);
        hex_of(digest, got);
        assert(strcmp(got, "ba7816bf8f01cfea414140de5dae2223"
                           "b00361a396177a9cb410ff61f20015ad") == 0);
    }

    printf("sha256 vectors: 5/5\n");
    return 0;
}
