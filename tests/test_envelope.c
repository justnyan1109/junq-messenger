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
                       JUNQ_ERR_CRYPTO);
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

static void test_open_any(void)
{
    junq_identity recipient;
    junq_identity sender1;
    junq_identity sender2;
    junq_identity contacts[2];
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    uint8_t opened[256];
    junq_envelope_info info;
    size_t envelope_len = 0u;
    size_t opened_len = 0u;
    size_t sender_index = 99u;
    junq_policy policy;

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender1), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender2), JUNQ_OK);
    contacts[0] = sender1;
    contacts[1] = sender2;
    junq_policy_default(&policy);

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender2, &recipient, &policy,
                           JUNQ_ENVELOPE_DATA, 0u,
                           (const uint8_t *)"sealed sender", 13u, 1000u,
                           5000u, NULL, envelope, sizeof(envelope),
                           &envelope_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           &recipient, contacts, 2u, envelope, envelope_len,
                           2000u, opened, sizeof(opened), &opened_len, &info,
                           &sender_index),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(sender_index, 1u);
    JUNQ_TEST_CHECK_EQ(opened_len, 13u);
    JUNQ_TEST_CHECK(memcmp(opened, "sealed sender", 13u) == 0);
    JUNQ_TEST_CHECK_EQ(info.type, JUNQ_ENVELOPE_DATA);

    sender_index = 99u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           &recipient, contacts, 1u, envelope, envelope_len,
                           2000u, opened, sizeof(opened), &opened_len, NULL,
                           &sender_index),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(sender_index, 99u);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           &recipient, contacts, 0u, envelope, envelope_len,
                           2000u, opened, sizeof(opened), &opened_len, NULL,
                           NULL),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           &recipient, contacts, JUNQ_ENVELOPE_TRIAL_MAX + 1u,
                           envelope, envelope_len, 2000u, opened,
                           sizeof(opened), &opened_len, NULL, NULL),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           &recipient, contacts, 2u, envelope, envelope_len,
                           2000u, opened, 4u, &opened_len, NULL, NULL),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           NULL, contacts, 2u, envelope, envelope_len, 2000u,
                           opened, sizeof(opened), &opened_len, NULL, NULL),
                       JUNQ_ERR_INVALID);

    junq_identity_clear(&sender2);
    junq_identity_clear(&sender1);
    junq_identity_clear(&recipient);
}

static void test_public_recipient(void)
{
    junq_identity sender;
    junq_identity recipient;
    junq_identity recipient_pub;
    junq_identity sender_pub;
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    uint8_t opened[64];
    junq_envelope_info info;
    size_t envelope_len = 0u;
    size_t opened_len = 0u;
    size_t sender_index = 99u;
    junq_policy policy;

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    recipient_pub = recipient;
    memset(recipient_pub.kem_sk, 0, sizeof(recipient_pub.kem_sk));
    recipient_pub.kem_sk_len = 0u;
    sender_pub = sender;
    memset(sender_pub.sign_sk, 0, sizeof(sender_pub.sign_sk));
    sender_pub.sign_sk_len = 0u;
    memset(sender_pub.kem_sk, 0, sizeof(sender_pub.kem_sk));
    sender_pub.kem_sk_len = 0u;
    JUNQ_TEST_CHECK_EQ(junq_identity_has_public(&recipient_pub), 1);
    JUNQ_TEST_CHECK_EQ(junq_identity_is_complete(&recipient_pub), 0);
    junq_policy_default(&policy);

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, &recipient_pub, &policy,
                           JUNQ_ENVELOPE_DATA, 0u,
                           (const uint8_t *)"public contact", 14u, 1000u,
                           5000u, NULL, envelope, sizeof(envelope),
                           &envelope_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender_pub, envelope, envelope_len,
                           2000u, opened, sizeof(opened), &opened_len, &info),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, 14u);
    JUNQ_TEST_CHECK(memcmp(opened, "public contact", 14u) == 0);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open_any(
                           &recipient, &sender_pub, 1u, envelope,
                           envelope_len, 2000u, opened, sizeof(opened),
                           &opened_len, NULL, &sender_index),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(sender_index, 0u);

    junq_identity_clear(&recipient);
    junq_identity_clear(&sender);
}

int main(void)
{
    junq_policy policy;

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    junq_policy_default(&policy);
    test_profile(&policy, 4u);
    test_open_any();
    test_public_recipient();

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
