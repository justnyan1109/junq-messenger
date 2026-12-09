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

int main(void)
{
    junq_identity relays[3];
    junq_identity sender;
    junq_identity recipient;
    junq_onion_route route;
    junq_route_ticket ticket;
    uint8_t envelope[JUNQ_ENVELOPE_SIZE];
    uint8_t opened[128];
    size_t opened_len = 0u;
    junq_cell cell;
    junq_onion_peeled peeled1;
    junq_onion_peeled peeled2;
    junq_onion_peeled peeled3;
    junq_route_ticket decoded;
    uint8_t ticket_wire[JUNQ_ROUTE_TICKET_SIZE];
    static const uint8_t message[] = "onion through three PQ relays";
    size_t i;

    memset(&route, 0, sizeof(route));
    route.hop_count = 3u;
    for (i = 0u; i < 3u; i++) {
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&relays[i]), JUNQ_OK);
        route.hops[i].node_id = make_id((uint8_t)(1u + i));
        memcpy(route.hops[i].kem_pk, relays[i].kem_pk,
               JUNQ_HYBRID_KEM_PUBLIC_SIZE);
    }
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &sender, recipient.kem_pk, JUNQ_ENVELOPE_DATA, 0u,
                           message, sizeof(message) - 1u, 1000u, 0u, NULL,
                           envelope),
                       JUNQ_OK);
    make_ticket(&ticket);
    JUNQ_TEST_CHECK_EQ(junq_route_ticket_encode(&ticket, ticket_wire),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_route_ticket_decode(ticket_wire, &decoded),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(decoded.route_id, ticket.route_id,
                           JUNQ_ROUTE_ID_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(decoded.epoch, ticket.epoch);
    JUNQ_TEST_CHECK_EQ(decoded.params_id, ticket.params_id);
    JUNQ_TEST_CHECK(memcmp(decoded.ticket, ticket.ticket,
                           JUNQ_KEY_SIZE) == 0);

    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(peeled1.is_final, 0);
    JUNQ_TEST_CHECK_EQ(peeled1.has_ticket, 1);
    JUNQ_TEST_CHECK_EQ(peeled1.payload_len, 0u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&peeled1.next_hop,
                                       &route.hops[1].node_id));
    JUNQ_TEST_CHECK(memcmp(peeled1.ticket.route_id, ticket.route_id,
                           JUNQ_ROUTE_ID_SIZE) == 0);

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
    JUNQ_TEST_CHECK_EQ(peeled3.payload_len, JUNQ_ENVELOPE_SIZE);
    JUNQ_TEST_CHECK_EQ(junq_envelope_open(&recipient, sender.sign_pk,
                                          peeled3.payload, 2000u, opened,
                                          sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, message, opened_len) == 0);

    /* Tampered ciphertext. */
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_OK);
    cell.bytes[JUNQ_CELL_HEADER_SIZE + 3u] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1),
                       JUNQ_ERR_CRYPTO);

    /* Wrong relay key. */
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[1], &cell, &peeled1),
                       JUNQ_ERR_CRYPTO);

    /* TTL zero at ingress. */
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_OK);
    cell.bytes[JUNQ_CELL_TTL_OFFSET] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1),
                       JUNQ_ERR_TTL);

    /* The header is authenticated AAD, so TTL tampering fails the MAC. */
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[0], &cell, &peeled1), JUNQ_OK);
    peeled1.next_cell.bytes[JUNQ_CELL_TTL_OFFSET] = 5u;
    JUNQ_TEST_CHECK_EQ(junq_onion_peel(&relays[1], &peeled1.next_cell,
                                        &peeled2),
                       JUNQ_ERR_CRYPTO);

    /* Invalid route/envelope sizes. */
    route.hop_count = 0u;
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_ERR_INVALID);
    route.hop_count = 4u;
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope),
                                        &ticket, &cell),
                       JUNQ_ERR_INVALID);
    route.hop_count = 3u;
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, envelope, sizeof(envelope) - 1u,
                                        &ticket, &cell),
                       JUNQ_ERR_INVALID);

    for (i = 0u; i < 3u; i++) {
        junq_identity_clear(&relays[i]);
    }
    junq_identity_clear(&recipient);
    junq_identity_clear(&sender);
    return junq_test_finish("test_onion");
}
