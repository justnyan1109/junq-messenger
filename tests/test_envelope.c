#include "junq/envelope.h"

#include <string.h>

#include "test.h"

static void test_roundtrip(void)
{
    junq_identity sender;
    junq_identity recipient;
    junq_identity stranger;
    uint8_t envelope[JUNQ_ENVELOPE_SIZE];
    uint8_t opened[64];
    uint8_t sender_id[JUNQ_HASH_SIZE];
    uint8_t recipient_id[JUNQ_HASH_SIZE];
    uint8_t message_id[JUNQ_MESSAGE_ID_SIZE];
    junq_envelope_info info;
    size_t opened_len = 0u;
    static const uint8_t message[] = "hello post-quantum onion";
    size_t i;

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&stranger), JUNQ_OK);

    for (i = 0u; i < sizeof(message_id); i++) {
        message_id[i] = (uint8_t)(0x10u + i);
    }
    JUNQ_TEST_CHECK_EQ(junq_envelope_user_id(sender.sign_pk,
                                             sender.sign_pk_len, sender_id),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_envelope_user_id(recipient.kem_pk,
                                             recipient.kem_pk_len,
                                             recipient_id),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, recipient.kem_pk, JUNQ_ENVELOPE_DATA, 0u,
                           message, sizeof(message) - 1u, 1000u, 5000u,
                           message_id, envelope),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk, envelope,
                                          2000u, opened, sizeof(opened),
                                          &opened_len, &info),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, message, opened_len) == 0);
    JUNQ_TEST_CHECK_EQ(info.type, JUNQ_ENVELOPE_DATA);
    JUNQ_TEST_CHECK_EQ(info.created_at_ms, 1000u);
    JUNQ_TEST_CHECK_EQ(info.expires_at_ms, 5000u);
    JUNQ_TEST_CHECK(memcmp(info.sender_user, sender_id, JUNQ_HASH_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(info.recipient_user, recipient_id,
                           JUNQ_HASH_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(info.message_id, message_id,
                           JUNQ_MESSAGE_ID_SIZE) == 0);

    opened_len = 0u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&stranger, sender.sign_pk, envelope,
                                          2000u, opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, stranger.sign_pk,
                                          envelope, 2000u, opened,
                                          sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk, envelope,
                                          5000u, opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_TTL);

    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk, envelope,
                                          2000u, opened, 4u, &opened_len,
                                          NULL),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);

    junq_identity_clear(&stranger);
    junq_identity_clear(&recipient);
    junq_identity_clear(&sender);
}

static void test_tamper_and_limits(void)
{
    junq_identity sender;
    junq_identity recipient;
    uint8_t envelope[JUNQ_ENVELOPE_SIZE];
    uint8_t opened[JUNQ_ENVELOPE_MAX_MESSAGE];
    size_t opened_len = 0u;
    uint8_t huge[JUNQ_ENVELOPE_MAX_MESSAGE + 1u];

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    memset(huge, 0x41, sizeof(huge));

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, recipient.kem_pk, JUNQ_ENVELOPE_DATA, 0u,
                           (const uint8_t *)"tamper", 6u, 1u, 0u, NULL,
                           envelope),
                       JUNQ_OK);

    envelope[JUNQ_ENVELOPE_HEADER_SIZE + 10u] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk, envelope,
                                          2u, opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);

    envelope[JUNQ_ENVELOPE_HEADER_SIZE + 10u] ^= 0x01u;
    envelope[JUNQ_ENVELOPE_HEADER_SIZE + JUNQ_ENVELOPE_PAYLOAD_SIZE] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk, envelope,
                                          2u, opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);

    envelope[JUNQ_ENVELOPE_HEADER_SIZE + JUNQ_ENVELOPE_PAYLOAD_SIZE] ^= 0x01u;
    envelope[0] = 0xFFu;
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk, envelope,
                                          2u, opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, recipient.kem_pk, JUNQ_ENVELOPE_DATA, 0u,
                           huge, sizeof(huge), 1u, 0u, NULL, envelope),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_envelope_open(NULL, sender.sign_pk, envelope, 2u,
                                          opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, NULL, envelope, 2u,
                                          opened, sizeof(opened),
                                          &opened_len, NULL),
                       JUNQ_ERR_INVALID);

    junq_identity_clear(&recipient);
    junq_identity_clear(&sender);
}

int main(void)
{
    test_roundtrip();
    test_tamper_and_limits();
    return junq_test_finish("test_envelope");
}
