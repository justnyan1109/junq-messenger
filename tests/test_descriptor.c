#include "junq/descriptor.h"

#include <string.h>

#include "test.h"

int main(void)
{
    junq_identity identity;
    junq_node_id node_id = {{0u}};
    uint8_t data[JUNQ_DESCRIPTOR_SIZE];
    junq_service_descriptor descriptor;

    node_id.bytes[0] = 0x42u;
    node_id.bytes[31] = 0x99u;
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_descriptor_create_ex(&identity, &node_id,
                                                 JUNQ_ROLE_RELAY, 1000u,
                                                 5000u, 42u, data),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_descriptor_verify(data, 2000u, &descriptor),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_node_id_equal(&descriptor.node_id, &node_id));
    JUNQ_TEST_CHECK_EQ(descriptor.roles, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK_EQ(descriptor.issued_ms, 1000u);
    JUNQ_TEST_CHECK_EQ(descriptor.expires_ms, 5000u);
    JUNQ_TEST_CHECK_EQ(descriptor.seq, 42u);
    JUNQ_TEST_CHECK_EQ(descriptor.port, 0u);
    JUNQ_TEST_CHECK_EQ(descriptor.host[0], '\0');
    {
        uint8_t endpoint_data[JUNQ_DESCRIPTOR_SIZE];

        JUNQ_TEST_CHECK_EQ(junq_descriptor_create_v3(
                               &identity, &node_id, JUNQ_ROLE_RELAY, 1000u,
                               5000u, 43u, "vps.example.org", 19000u,
                               endpoint_data),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_descriptor_verify(endpoint_data, 2000u,
                                                  &descriptor),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(descriptor.seq, 43u);
        JUNQ_TEST_CHECK_EQ(descriptor.port, 19000u);
        JUNQ_TEST_CHECK(strcmp(descriptor.host, "vps.example.org") == 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_descriptor_create(&identity, &node_id,
                                              JUNQ_ROLE_RELAY, 1000u, 5000u,
                                              data),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_descriptor_verify(data, 2000u, &descriptor),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(descriptor.seq, 0u);
    JUNQ_TEST_CHECK(memcmp(descriptor.sign_pk, identity.sign_pk,
                           JUNQ_HYBRID_SIGN_PUBLIC_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(descriptor.kem_pk, identity.kem_pk,
                           JUNQ_HYBRID_KEM_PUBLIC_SIZE) == 0);

    JUNQ_TEST_CHECK_EQ(junq_descriptor_verify(data, 5001u, &descriptor),
                       JUNQ_ERR_TTL);
    data[100] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_descriptor_verify(data, 2000u, &descriptor),
                       JUNQ_ERR_CRYPTO);
    data[100] ^= 0x01u;
    data[0] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_descriptor_verify(data, 2000u, &descriptor),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_descriptor_create(&identity, &node_id,
                                              JUNQ_ROLE_CLIENT, 1000u, 900u,
                                              data),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_descriptor_create(&identity, &node_id,
                                              JUNQ_ROLE_NONE, 1000u, 5000u,
                                              data),
                       JUNQ_ERR_INVALID);
    junq_identity_clear(&identity);
    return junq_test_finish("test_descriptor");
}
