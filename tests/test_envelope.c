#include "junq/envelope.h"

#include <string.h>

#include "test.h"

static void test_profile(const junq_policy *policy, size_t payload_cap)
{
    junq_identity sender;
    junq_identity recipient;
    junq_identity stranger;
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    uint8_t opened[256];
    uint8_t message_id[JUNQ_MESSAGE_ID_SIZE];
    junq_envelope_info info;
    size_t envelope_len = 0u;
    size_t opened_len = 0u;
    size_t header_size;
    size_t sig_len;
    static const uint8_t message[] = "hello dynamic envelope";
    size_t i;

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&stranger), JUNQ_OK);

    for (i = 0u; i < sizeof(message_id); i++) {
        message_id[i] = (uint8_t)(0x10u + i);
    }
    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, &recipient, policy, JUNQ_ENVELOPE_DATA,
                           0u, message, sizeof(message) - 1u, 1000u, 5000u,
                           message_id, envelope, sizeof(envelope),
                           &envelope_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(envelope_len <= sizeof(envelope));

    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, envelope, envelope_len, 2000u,
                           opened, sizeof(opened), &opened_len, &info),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, message, opened_len) == 0);
    JUNQ_TEST_CHECK_EQ(info.type, JUNQ_ENVELOPE_DATA);
    JUNQ_TEST_CHECK_EQ(info.kem_alg, policy->e2e_kem);
    JUNQ_TEST_CHECK_EQ(info.sig_alg, policy->e2e_sig);
    JUNQ_TEST_CHECK_EQ(info.created_at_ms, 1000u);
    JUNQ_TEST_CHECK_EQ(info.expires_at_ms, 5000u);
    JUNQ_TEST_CHECK(memcmp(info.message_id, message_id,
                           JUNQ_MESSAGE_ID_SIZE) == 0);

    opened_len = 0u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &stranger, &sender, envelope, envelope_len, 2000u,
                           opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &stranger, envelope, envelope_len,
                           2000u, opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, envelope, envelope_len, 5000u,
                           opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_TTL);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, envelope, envelope_len, 2000u,
                           opened, payload_cap, &opened_len, NULL),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);

    header_size = JUNQ_ENVELOPE_COMMON_SIZE +
                  junq_kem_ciphertext_size(policy->e2e_kem);
    sig_len = junq_signature_size(policy->e2e_sig);
    envelope[header_size + 10u] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, envelope, envelope_len, 2000u,
                           opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    envelope[header_size + 10u] ^= 0x01u;

    envelope[envelope_len - sig_len] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, envelope, envelope_len, 2000u,
                           opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    envelope[envelope_len - sig_len] ^= 0x01u;

    envelope[0] = 0xFFu;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, envelope, envelope_len, 2000u,
                           opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_INVALID);

    junq_identity_clear(&stranger);
    junq_identity_clear(&recipient);
    junq_identity_clear(&sender);
}

int main(void)
{
    junq_policy policy;

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    junq_policy_default(&policy);
    test_profile(&policy, 4u);

    memset(&policy, 0, sizeof(policy));
    policy.onion_kem = JUNQ_KEM_X25519;
    policy.e2e_kem = JUNQ_KEM_X25519;
    policy.e2e_sig = JUNQ_SIG_ED25519;
    policy.cell_size = 4096u;
    policy.plaintext_size = 2048u;
    policy.hop_count = 3u;
    test_profile(&policy, 4u);

    junq_policy_default(&policy);
    {
        junq_identity sender;
        junq_identity recipient;
        uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
        uint8_t huge[JUNQ_ENVELOPE_MAX_PLAINTEXT];
        size_t envelope_len = 0u;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
        memset(huge, 0x41, sizeof(huge));
        JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                               &sender, &recipient, &policy,
                               JUNQ_ENVELOPE_DATA, 0u, huge,
                               policy.plaintext_size - 1u, 1u, 0u, NULL,
                               envelope, sizeof(envelope), &envelope_len),
                           JUNQ_ERR_LIMIT);
        JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                               &sender, &recipient, &policy,
                               JUNQ_ENVELOPE_DATA, 0u,
                               (const uint8_t *)"x", 1u, 100u, 50u, NULL,
                               envelope, sizeof(envelope), &envelope_len),
                           JUNQ_ERR_INVALID);
        junq_identity_clear(&recipient);
        junq_identity_clear(&sender);
    }

    return junq_test_finish("test_envelope");
}
