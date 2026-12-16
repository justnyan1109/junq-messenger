#include "junq/identity.h"

#include <string.h>

#include "test.h"

int main(void)
{
    junq_identity identity;
    junq_identity other;
    uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE];
    static const uint8_t message[] = "signed by junq identity";

    memset(&identity, 0, sizeof(identity));
    JUNQ_TEST_CHECK(!junq_identity_is_complete(&identity));
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);
    JUNQ_TEST_CHECK(junq_identity_is_complete(&identity));
    JUNQ_TEST_CHECK_EQ(identity.sign_pk_len, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    JUNQ_TEST_CHECK_EQ(identity.kem_pk_len, JUNQ_HYBRID_KEM_PUBLIC_SIZE);

    JUNQ_TEST_CHECK_EQ(junq_identity_sign(&identity, message,
                                          sizeof(message) - 1u, sig),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_verify(identity.sign_pk, message,
                                            sizeof(message) - 1u, sig),
                       JUNQ_OK);

    sig[10] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_identity_verify(identity.sign_pk, message,
                                            sizeof(message) - 1u, sig),
                       JUNQ_ERR_CRYPTO);

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&other), JUNQ_OK);
    JUNQ_TEST_CHECK(!junq_ct_equal(identity.sign_pk, other.sign_pk,
                                   JUNQ_HYBRID_SIGN_PUBLIC_SIZE));
    JUNQ_TEST_CHECK(!junq_ct_equal(identity.kem_pk, other.kem_pk,
                                   JUNQ_HYBRID_KEM_PUBLIC_SIZE));

    junq_identity_clear(&identity);
    JUNQ_TEST_CHECK(!junq_identity_is_complete(&identity));
    JUNQ_TEST_CHECK_EQ(junq_identity_sign(&identity, message,
                                          sizeof(message) - 1u, sig),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(NULL), JUNQ_ERR_INVALID);
    junq_identity_clear(NULL);

    junq_identity_clear(&other);
    return junq_test_finish("test_identity");
}
