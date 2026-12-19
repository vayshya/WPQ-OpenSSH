// SPDX-License-Identifier: MIT
/* Direct L1 test of the MAYO component API in mayo.c; bypasses api.c. */
#include <mayo.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void secure_clear(void *memory, size_t length) {
    volatile uint8_t *p = (volatile uint8_t *)memory;
    while (length-- != 0) *p++ = 0;
}

int main(void) {
    static const uint8_t message[] = "WPQ-OpenSSH L1 direct mayo.c component test";
    const size_t pk_bytes = (size_t)PARAM_cpk_bytes(NULL);
    const size_t sk_bytes = (size_t)PARAM_csk_bytes(NULL);
    const size_t expected_sig_bytes = (size_t)PARAM_sig_bytes(NULL);
    uint8_t modified_message[sizeof(message)];
    uint8_t *pk = NULL, *sk = NULL, *sig = NULL;
    size_t siglen = 0;
    int result = 1;

    printf("component: %s\n", PARAM_name(NULL));
    fflush(stdout);
    pk = (uint8_t *)calloc(1, pk_bytes);
    sk = (uint8_t *)calloc(1, sk_bytes);
    sig = (uint8_t *)calloc(1, expected_sig_bytes);
    if (pk == NULL || sk == NULL || sig == NULL) {
        fprintf(stderr, "allocation: FAIL\n");
        goto cleanup;
    }

    if (mayo_keypair(NULL, pk, sk) != MAYO_OK) {
        fprintf(stderr, "mayo_keypair: FAIL\n");
        goto cleanup;
    }
    puts("mayo_keypair: PASS");
    fflush(stdout);

    puts("mayo_sign_signature: START");
    fflush(stdout);
    if (mayo_sign_signature(NULL, sig, &siglen, message, sizeof(message) - 1, sk) != MAYO_OK) {
        fprintf(stderr, "mayo_sign_signature: FAIL (non-MAYO_OK result)\n");
        goto cleanup;
    }
    if (siglen != expected_sig_bytes) {
        fprintf(stderr, "signature_length: FAIL (actual=%zu expected=%zu)\n", siglen, expected_sig_bytes);
        goto cleanup;
    }
    puts("mayo_sign_signature: PASS");
    fflush(stdout);

    if (mayo_verify(NULL, message, sizeof(message) - 1, sig, pk) != MAYO_OK) {
        fprintf(stderr, "mayo_verify: FAIL (valid signature rejected)\n");
        goto cleanup;
    }
    puts("mayo_verify: PASS");
    fflush(stdout);

    memcpy(modified_message, message, sizeof(message));
    modified_message[0] ^= 0x01;
    if (mayo_verify(NULL, modified_message, sizeof(message) - 1, sig, pk) == MAYO_OK) {
        fprintf(stderr, "modified_message_rejection: FAIL\n");
        goto cleanup;
    }
    puts("modified_message_rejection: PASS");
    fflush(stdout);

    sig[0] ^= 0x01;
    if (mayo_verify(NULL, message, sizeof(message) - 1, sig, pk) == MAYO_OK) {
        fprintf(stderr, "tamper_rejection: FAIL\n");
        goto cleanup;
    }
    puts("tamper_rejection: PASS");
    fflush(stdout);
    result = 0;

cleanup:
    secure_clear(modified_message, sizeof(modified_message));
    if (pk != NULL) { secure_clear(pk, pk_bytes); free(pk); }
    if (sk != NULL) { secure_clear(sk, sk_bytes); free(sk); }
    if (sig != NULL) { secure_clear(sig, expected_sig_bytes); free(sig); }
    return result;
}
