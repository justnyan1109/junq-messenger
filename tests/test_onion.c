#include "junq/onion.h"

#include <string.h>

#include "test.h"

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0x77u;
    id.bytes[31] = tag;
    return id;
}

static void make_ticket(junq_route_ticket *ticket)
{
    size_t i;

    memset(ticket, 0, sizeof(*ticket));
    for (i = 0u; i < JUNQ_ROUTE_ID_SIZE; i++) {
        ticket->route_id[i] = (uint8_t)(0x40u + i);
    }
    ticket->epoch = 42u;
    ticket->params_id = 0u;
    for (i = 0u; i < JUNQ_KEY_SIZE; i++) {
        ticket->ticket[i] = (uint8_t)(0x90u + i);
    }
}

static void test_profile(const junq_policy *policy)
{
    junq_identity relays[3];
    junq_identity sender;
    junq_identity recipient;
    junq_onion_route route;
    junq_route_ticket ticket;
    junq_route_ticket decoded;
    uint8_t ticket_wire[JUNQ_ROUTE_TICKET_SIZE];
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len = 0u;
    uint8_t opened[128];
    size_t opened_len = 0u;
    junq_cell cell;
    junq_onion_peeled peeled1;
    junq_onion_peeled peeled2;
    junq_onion_peeled peeled3;
    static const uint8_t message[] = "onion dynamic profile";
    size_t i;

    memset(&route, 0, sizeof(route));
    route.hop_count = policy->hop_count;
    for (i = 0u; i < 3u; i++) {
        size_t pk_len = 0u;
        const uint8_t *pk;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&relays[i]), JUNQ_OK);
        route.hops[i].node_id = make_id((uint8_t)(1u + i));
        pk = junq_identity_kem_pk_for(&relays[i], policy->onion_kem, &pk_len);
        JUNQ_TEST_CHECK(pk != NULL);
        if (pk == NULL) {
            return;
        }
        memcpy(route.hops[i].kem_pk, pk, pk_len);
        route.hops[i].kem_pk_len = pk_len;
    }
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, &recipient, policy, JUNQ_ENVELOPE_DATA,
                           0u, message, sizeof(message) - 1u, 1000u, 0u,
                           NULL, envelope, sizeof(envelope), &envelope_len),
                       JUNQ_OK);
    make_ticket(&ticket);
    JUNQ_TEST_CHECK_EQ(junq_route_ticket_encode(&ticket, ticket_wire),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_route_ticket_decode(ticket_wire, &decoded),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, policy, envelope,
                                        envelope_len, &ticket, &cell),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cell.len, policy->cell_size);

    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(peeled1.is_final, 0);
    JUNQ_TEST_CHECK_EQ(peeled1.has_ticket, 1);
    JUNQ_TEST_CHECK_EQ(peeled1.payload_len, 0u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&peeled1.next_hop,
                                       &route.hops[1].node_id));

    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[1], &peeled1.next_cell,
                                        &peeled2),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(peeled2.is_final, 0);
    JUNQ_TEST_CHECK_EQ(peeled2.has_ticket, 0);
    JUNQ_TEST_CHECK_EQ(peeled2.payload_len, 0u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&peeled2.next_hop,
                                       &route.hops[2].node_id));

    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[2], &peeled2.next_cell,
                                        &peeled3),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(peeled3.is_final, 1);
    JUNQ_TEST_CHECK_EQ(peeled3.payload_len, envelope_len);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(
                           &recipient, &sender, peeled3.payload,
                           peeled3.payload_len, 2000u, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, message, opened_len) == 0);

    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, policy, envelope,
                                        envelope_len, &ticket, &cell),
                       JUNQ_OK);
    cell.bytes[junq_cell_header_size(policy->onion_kem) + 3u] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1),
                       JUNQ_ERR_CRYPTO);

    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, policy, envelope,
                                        envelope_len, &ticket, &cell),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[1], &cell, &peeled1),
                       JUNQ_ERR_CRYPTO);

    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, policy, envelope,
                                        envelope_len, &ticket, &cell),
                       JUNQ_OK);
    cell.bytes[JUNQ_CELL_TTL_OFFSET] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1),
                       JUNQ_ERR_TTL);

    for (i = 0u; i < 3u; i++) {
        junq_identity_clear(&relays[i]);
    }
    junq_identity_clear(&recipient);
    junq_identity_clear(&sender);
}

int main(void)
{
    junq_policy policy;

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    junq_policy_default(&policy);
    test_profile(&policy);

    memset(&policy, 0, sizeof(policy));
    policy.onion_kem = JUNQ_KEM_X25519;
    policy.e2e_kem = JUNQ_KEM_X25519_MLKEM768;
    policy.e2e_sig = JUNQ_SIG_ED25519_MLDSA65;
    policy.cell_size = 8192u;
    policy.plaintext_size = 2048u;
    policy.hop_count = 3u;
    test_profile(&policy);

    memset(&policy, 0, sizeof(policy));
    policy.onion_kem = JUNQ_KEM_X25519;
    policy.e2e_kem = JUNQ_KEM_X25519;
    policy.e2e_sig = JUNQ_SIG_ED25519;
    policy.cell_size = 4096u;
    policy.plaintext_size = 2048u;
    policy.hop_count = 3u;
    test_profile(&policy);

    return junq_test_finish("test_onion");
}
