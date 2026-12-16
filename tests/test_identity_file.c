#include "junq/identity_file.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

int main(void)
{
    junq_identity identity;
    junq_identity loaded;
    junq_identity contact;
    junq_identity stranger;
    const char *path = "test_identity_file.key";
    const char *public_path = "test_identity_file.pub";

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_identity_save(path, &identity, "correct horse"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_load(path, "correct horse", &loaded),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(loaded.sign_pk_len, identity.sign_pk_len);
    JUNQ_TEST_CHECK_EQ(loaded.sign_sk_len, identity.sign_sk_len);
    JUNQ_TEST_CHECK_EQ(loaded.kem_pk_len, identity.kem_pk_len);
    JUNQ_TEST_CHECK_EQ(loaded.kem_sk_len, identity.kem_sk_len);
    JUNQ_TEST_CHECK(memcmp(loaded.sign_pk, identity.sign_pk,
                           identity.sign_pk_len) == 0);
    JUNQ_TEST_CHECK(memcmp(loaded.sign_sk, identity.sign_sk,
                           identity.sign_sk_len) == 0);
    JUNQ_TEST_CHECK(memcmp(loaded.kem_pk, identity.kem_pk,
                           identity.kem_pk_len) == 0);
    JUNQ_TEST_CHECK(memcmp(loaded.kem_sk, identity.kem_sk,
                           identity.kem_sk_len) == 0);

    JUNQ_TEST_CHECK_EQ(junq_identity_load(path, "wrong", &stranger),
                       JUNQ_ERR_CRYPTO);
    JUNQ_TEST_CHECK_EQ(junq_identity_is_complete(&stranger), 0);
    JUNQ_TEST_CHECK_EQ(junq_identity_load("missing.key", "x", &stranger),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_identity_load(path, "", &stranger),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_identity_save(path, &identity, ""),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_identity_public_save(public_path, &identity),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_public_load(public_path, &contact),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_has_public(&contact), 1);
    JUNQ_TEST_CHECK_EQ(junq_identity_is_complete(&contact), 0);
    JUNQ_TEST_CHECK(memcmp(contact.sign_pk, identity.sign_pk,
                           identity.sign_pk_len) == 0);
    JUNQ_TEST_CHECK(memcmp(contact.kem_pk, identity.kem_pk,
                           identity.kem_pk_len) == 0);

    (void)remove(path);
    (void)remove(public_path);
    junq_identity_clear(&loaded);
    junq_identity_clear(&identity);
    return junq_test_finish("test_identity_file");
}
