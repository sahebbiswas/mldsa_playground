#include "sign.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Public test fixture only: key generation consumes 00..1f; signing consumes zeros. */
void randombytes(unsigned char *out, size_t n) {
    static unsigned int call;
    if (n != 32 || call > 1) abort();
    for (size_t i = 0; i < n; ++i) out[i] = call ? 0 : (unsigned char)i;
    ++call;
}
int main(void) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES];
    const unsigned char msg[] = "offline interop", ctx[] = "mldsa-playground";
    size_t sig_len = 0;
    if (crypto_sign_keypair(pk, sk) ||
        crypto_sign_signature(sig, &sig_len, msg, sizeof(msg)-1, ctx, sizeof(ctx)-1, sk) ||
        sig_len != CRYPTO_BYTES ||
        crypto_sign_verify(sig, sig_len, msg, sizeof(msg)-1, ctx, sizeof(ctx)-1, pk)) return 1;
    return fwrite(pk, 1, sizeof(pk), stdout) != sizeof(pk) ||
           fwrite(sig, 1, sig_len, stdout) != sig_len;
}
