#ifndef SOVEREIGN_CRYPTO_H
#define SOVEREIGN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* AlgorithmSuiteId codes */
#define SOVEREIGN_SUITE_HYBRID_STANDARD_V1 1
#define SOVEREIGN_SUITE_HYBRID_HIGH_V1 2
#define SOVEREIGN_SUITE_PQ_ROOT_SLHDSA_128S_V1 3
#define SOVEREIGN_SUITE_PQ_ROOT_SLHDSA_256S_V1 4

int32_t sovereign_blake3(const uint8_t* input, size_t input_len, uint8_t* out32);

int32_t sovereign_sign_keygen(
    uint8_t suite_id,
    const uint8_t* seed,
    size_t seed_len,
    uint8_t* pub_out,
    size_t* pub_len,
    uint8_t* sec_out,
    size_t* sec_len
);

int32_t sovereign_sign_digest(
    uint8_t suite_id,
    const uint8_t* digest32,
    const uint8_t* sec,
    size_t sec_len,
    uint8_t* sig_out,
    size_t* sig_len
);

int32_t sovereign_verify_digest(
    uint8_t suite_id,
    const uint8_t* digest32,
    const uint8_t* sig,
    size_t sig_len,
    const uint8_t* pub,
    size_t pub_len
);

int32_t sovereign_kem_keygen(
    uint8_t suite_id,
    const uint8_t* seed,
    size_t seed_len,
    uint8_t* pub_out,
    size_t* pub_len,
    uint8_t* sec_out,
    size_t* sec_len
);

int32_t sovereign_kem_encapsulate(
    uint8_t suite_id,
    const uint8_t* pub,
    size_t pub_len,
    const uint8_t* dek32,
    uint8_t* ct_out,
    size_t* ct_len
);

int32_t sovereign_kem_decapsulate(
    uint8_t suite_id,
    const uint8_t* ct,
    size_t ct_len,
    const uint8_t* sec,
    size_t sec_len,
    uint8_t* dek32_out
);

#ifdef __cplusplus
}
#endif

#endif /* SOVEREIGN_CRYPTO_H */
