#include "junq/crypto.h"

#include <string.h>

#include "test.h"

static void test_sha256(void)
{
    static const uint8_t empty_hash[JUNQ_HASH_SIZE] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    uint8_t hash[JUNQ_HASH_SIZE];

    JUNQ_TEST_CHECK_EQ(junq_sha256(NULL, 0u, hash), JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(hash, empty_hash, JUNQ_HASH_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_sha256(NULL, 1u, hash), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_sha256((const uint8_t *)"x", 1u, NULL),
                       JUNQ_ERR_INVALID);
}

static void test_aead(void)
{
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    uint8_t aad[4] = {0x01, 0x02, 0x03, 0x04};
    uint8_t plaintext[32];
    uint8_t ciphertext[32 + JUNQ_TAG_SIZE];
    uint8_t opened[32];
    size_t ciphertext_len = sizeof(ciphertext);
    size_t opened_len = sizeof(opened);
    size_t i;

    memset(key, 0x11, sizeof(key));
    memset(nonce, 0x22, sizeof(nonce));
    for (i = 0u; i < sizeof(plaintext); i++) {
        plaintext[i] = (uint8_t)i;
    }

    JUNQ_TEST_CHECK_EQ(junq_aead_seal(key, nonce, aad, sizeof(aad),
                                      plaintext, sizeof(plaintext),
                                      ciphertext, &ciphertext_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(ciphertext_len, sizeof(plaintext) + JUNQ_TAG_SIZE);
    JUNQ_TEST_CHECK_EQ(junq_aead_open(key, nonce, aad, sizeof(aad),
                                      ciphertext, ciphertext_len, opened,
                                      &opened_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(plaintext));
    JUNQ_TEST_CHECK(memcmp(opened, plaintext, sizeof(plaintext)) == 0);

    ciphertext[0] ^= 0x01u;
    opened_len = sizeof(opened);
    JUNQ_TEST_CHECK_EQ(junq_aead_open(key, nonce, aad, sizeof(aad),
                                      ciphertext, ciphertext_len, opened,
                                      &opened_len),
                       JUNQ_ERR_CRYPTO);
}

static void test_x25519(void)
{
    uint8_t a_pk[JUNQ_KEY_SIZE];
    uint8_t a_sk[JUNQ_KEY_SIZE];
    uint8_t b_pk[JUNQ_KEY_SIZE];
    uint8_t b_sk[JUNQ_KEY_SIZE];
    uint8_t eph_pub[JUNQ_KEY_SIZE];
    uint8_t sender_secret[JUNQ_KEY_SIZE];
    uint8_t receiver_secret[JUNQ_KEY_SIZE];

    JUNQ_TEST_CHECK_EQ(junq_x25519_keypair(a_pk, a_sk), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_x25519_keypair(b_pk, b_sk), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_x25519_encaps(b_pk, eph_pub, sender_secret),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_x25519_decaps(b_sk, eph_pub, receiver_secret),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_ct_equal(sender_secret, receiver_secret,
                                  JUNQ_KEY_SIZE));

    receiver_secret[0] ^= 0x01u;
    JUNQ_TEST_CHECK(!junq_ct_equal(sender_secret, receiver_secret,
                                   JUNQ_KEY_SIZE));
}

static void test_ed25519(void)
{
    uint8_t pk[JUNQ_KEY_SIZE];
    uint8_t sk[JUNQ_KEY_SIZE];
    uint8_t sig[JUNQ_SIGNATURE_SIZE];
    static const uint8_t message[] = "junq identity test";

    JUNQ_TEST_CHECK_EQ(junq_ed25519_keypair(pk, sk), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_ed25519_sign(sk, message, sizeof(message) - 1u,
                                         sig),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_ed25519_verify(pk, message, sizeof(message) - 1u,
                                           sig),
                       JUNQ_OK);

    sig[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_ed25519_verify(pk, message, sizeof(message) - 1u,
                                           sig),
                       JUNQ_ERR_CRYPTO);
}

static void test_hybrid(void)
{
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    uint8_t sign_sk[JUNQ_HYBRID_SIGN_SECRET_SIZE];
    uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE];
    uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
    uint8_t kem_sk[JUNQ_HYBRID_KEM_SECRET_SIZE];
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t sender_secret[JUNQ_KEY_SIZE];
    uint8_t receiver_secret[JUNQ_KEY_SIZE];
    static const uint8_t message[] = "post-quantum junq";

    JUNQ_TEST_CHECK(junq_hybrid_crypto_available());
    JUNQ_TEST_CHECK_EQ(junq_hybrid_sign_keypair(sign_pk, sign_sk), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_hybrid_sign(sign_sk, message,
                                        sizeof(message) - 1u, sig),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_hybrid_verify(sign_pk, message,
                                          sizeof(message) - 1u, sig),
                       JUNQ_OK);
    sig[JUNQ_SIGNATURE_SIZE] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_hybrid_verify(sign_pk, message,
                                          sizeof(message) - 1u, sig),
                       JUNQ_ERR_CRYPTO);

    JUNQ_TEST_CHECK_EQ(junq_hybrid_kem_keypair(kem_pk, kem_sk), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_hybrid_kem_encaps(kem_pk, kem_ct,
                                              sender_secret),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_hybrid_kem_decaps(kem_sk, kem_ct,
                                              receiver_secret),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_ct_equal(sender_secret, receiver_secret,
                                  JUNQ_KEY_SIZE));
    kem_ct[JUNQ_KEY_SIZE] ^= 0x01u;
    {
        junq_status tampered = junq_hybrid_kem_decaps(kem_sk, kem_ct,
                                                      receiver_secret);

        JUNQ_TEST_CHECK(tampered != JUNQ_OK ||
                        !junq_ct_equal(sender_secret, receiver_secret,
                                       JUNQ_KEY_SIZE));
    }
}

static void test_hkdf_and_argon2(void)
{
    uint8_t salt[16];
    uint8_t ikm[32];
    uint8_t out1[JUNQ_KEY_SIZE];
    uint8_t out2[JUNQ_KEY_SIZE];
    uint8_t argon1[32];
    uint8_t argon2[32];

    memset(salt, 0x33, sizeof(salt));
    memset(ikm, 0x44, sizeof(ikm));
    JUNQ_TEST_CHECK_EQ(junq_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm),
                                        (const uint8_t *)"info", 4u, out1),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm),
                                        (const uint8_t *)"info", 4u, out2),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_ct_equal(out1, out2, JUNQ_KEY_SIZE));

    JUNQ_TEST_CHECK_EQ(junq_argon2id((const uint8_t *)"password", 8u, salt,
                                     sizeof(salt), 1u, 64u, 1u, argon1,
                                     sizeof(argon1)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_argon2id((const uint8_t *)"password", 8u, salt,
                                     sizeof(salt), 1u, 64u, 1u, argon2,
                                     sizeof(argon2)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_ct_equal(argon1, argon2, sizeof(argon1)));

    JUNQ_TEST_CHECK_EQ(junq_argon2id((const uint8_t *)"password", 8u, salt,
                                     sizeof(salt), 0u, 64u, 1u, argon1, 8u),
                       JUNQ_ERR_INVALID);
}

int main(void)
{
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    test_sha256();
    test_aead();
    test_x25519();
    test_ed25519();
    test_hybrid();
    test_hkdf_and_argon2();
    return junq_test_finish("test_crypto");
}
