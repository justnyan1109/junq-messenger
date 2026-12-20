#include "junq/onion.h"

#include <string.h>

#define JUNQ_TICKET_OFF_ROUTE_ID 0u
#define JUNQ_TICKET_OFF_EPOCH 16u
#define JUNQ_TICKET_OFF_PARAMS 24u
#define JUNQ_TICKET_OFF_TICKET 32u

static void junq_onion_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_onion_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_onion_wr64(uint8_t *out, uint64_t value)
{
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static uint64_t junq_onion_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static int junq_onion_bytes_zero(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (data[i] != 0u) {
            return 0;
        }
    }
    return 1;
}

junq_status junq_route_ticket_encode(const junq_route_ticket *ticket,
                                     uint8_t out[JUNQ_ROUTE_TICKET_SIZE])
{
    if (ticket == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, JUNQ_ROUTE_TICKET_SIZE);
    memcpy(out + JUNQ_TICKET_OFF_ROUTE_ID, ticket->route_id,
           JUNQ_ROUTE_ID_SIZE);
    junq_onion_wr64(out + JUNQ_TICKET_OFF_EPOCH, ticket->epoch);
    out[JUNQ_TICKET_OFF_PARAMS] = ticket->params_id;
    memcpy(out + JUNQ_TICKET_OFF_TICKET, ticket->ticket, JUNQ_KEY_SIZE);
    return JUNQ_OK;
}

junq_status junq_route_ticket_decode(const uint8_t in[JUNQ_ROUTE_TICKET_SIZE],
                                     junq_route_ticket *out_ticket)
{
    if (in == NULL || out_ticket == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(out_ticket, 0, sizeof(*out_ticket));
    memcpy(out_ticket->route_id, in + JUNQ_TICKET_OFF_ROUTE_ID,
           JUNQ_ROUTE_ID_SIZE);
    out_ticket->epoch = junq_onion_rd64(in + JUNQ_TICKET_OFF_EPOCH);
    out_ticket->params_id = in[JUNQ_TICKET_OFF_PARAMS];
    memcpy(out_ticket->ticket, in + JUNQ_TICKET_OFF_TICKET, JUNQ_KEY_SIZE);
    return JUNQ_OK;
}

static junq_status junq_onion_derive(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE], uint8_t nonce[JUNQ_NONCE_SIZE])
{
    static const uint8_t info[] = "junq-onion-layer-v1";
    static const uint8_t nonce_info[] = "junq-onion-nonce-v1";
    uint8_t salt_input[JUNQ_CELL_ID_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t nonce_input[sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE +
                        JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t salt[JUNQ_HASH_SIZE];
    uint8_t nonce_hash[JUNQ_HASH_SIZE];
    junq_status status;

    if (kem_ct_len > JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE) {
        return JUNQ_ERR_LIMIT;
    }
    memcpy(salt_input, cell_id, JUNQ_CELL_ID_SIZE);
    memcpy(salt_input + JUNQ_CELL_ID_SIZE, kem_ct, kem_ct_len);
    status = junq_sha256(salt_input, JUNQ_CELL_ID_SIZE + kem_ct_len, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE, info,
                              sizeof(info) - 1u, key);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce_input, nonce_info, sizeof(nonce_info) - 1u);
    memcpy(nonce_input + sizeof(nonce_info) - 1u, cell_id,
           JUNQ_CELL_ID_SIZE);
    memcpy(nonce_input + sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE, kem_ct,
           kem_ct_len);
    status = junq_sha256(nonce_input,
                         sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE +
                             kem_ct_len,
                         nonce_hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce, nonce_hash, JUNQ_NONCE_SIZE);
    junq_secure_zero(nonce_hash, sizeof(nonce_hash));
    return JUNQ_OK;
}

junq_status junq_onion_build(const junq_onion_route *route,
                             const junq_policy *policy,
                             const uint8_t *envelope, size_t envelope_len,
                             const junq_route_ticket *ticket,
                             junq_cell *out_cell)
{
    return junq_onion_build_ex(route, policy, envelope, envelope_len,
                               ticket, 0u, out_cell);
}

junq_status junq_onion_build_ex(const junq_onion_route *route,
                                const junq_policy *policy,
                                const uint8_t *envelope, size_t envelope_len,
                                const junq_route_ticket *ticket,
                                uint16_t cell_flags,
                                junq_cell *out_cell)
{
    uint8_t kem_ct[JUNQ_ONION_MAX_HOPS][JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t shared[JUNQ_ONION_MAX_HOPS][JUNQ_KEY_SIZE];
    uint8_t cell_id[JUNQ_ONION_MAX_HOPS][JUNQ_CELL_ID_SIZE];
    uint8_t plaintext[JUNQ_ONION_MAX_PLAINTEXT];
    uint8_t buf1[JUNQ_CELL_MAX_CIPHER];
    uint8_t buf2[JUNQ_CELL_MAX_CIPHER];
    uint8_t aad[JUNQ_CELL_MAX_HEADER];
    size_t aad_len = 0u;
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    const uint8_t *inner = envelope;
    size_t inner_len = envelope_len;
    uint8_t *work = buf1;
    size_t ct_len;
    size_t header_size;
    size_t idx;
    junq_status status = JUNQ_OK;

    if (route == NULL || policy == NULL || envelope == NULL ||
        out_cell == NULL || route->hop_count == 0u ||
        route->hop_count > JUNQ_ONION_MAX_HOPS ||
        route->hop_count != policy->hop_count ||
        (cell_flags & ~JUNQ_CELL_FLAG_INSTANT) != 0u) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_policy_validate(policy);
    if (status != JUNQ_OK) {
        return status;
    }
    ct_len = junq_kem_ciphertext_size(policy->onion_kem);
    header_size = junq_cell_header_size(policy->onion_kem);
    if (ct_len == 0u || header_size == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    for (idx = 0u; idx < route->hop_count; idx++) {
        if (junq_node_id_is_zero(&route->hops[idx].node_id) ||
            route->hops[idx].kem_pk_len !=
                junq_kem_public_size(policy->onion_kem) ||
            junq_onion_bytes_zero(route->hops[idx].kem_pk,
                                  route->hops[idx].kem_pk_len)) {
            return JUNQ_ERR_INVALID;
        }
    }

    for (idx = 0u; idx < route->hop_count; idx++) {
        status = junq_kem_encaps_alg(policy->onion_kem,
                                     route->hops[idx].kem_pk, kem_ct[idx],
                                     shared[idx]);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_random(cell_id[idx], JUNQ_CELL_ID_SIZE);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
    }

    for (idx = route->hop_count; idx-- > 0u;) {
        junq_cell_header header;
        size_t ttl = route->hop_count - idx;
        int with_ticket = (idx == 0u && ticket != NULL);
        size_t inner_off = JUNQ_ONION_LAYER_COMMON + ct_len +
                           (with_ticket ? JUNQ_ONION_TICKET_OVERHEAD : 0u);
        size_t plaintext_len = inner_off + inner_len;
        size_t cipher_len;

        if (ttl > 255u || inner_len > 0xFFFFu ||
            plaintext_len > JUNQ_ONION_MAX_PLAINTEXT ||
            plaintext_len + JUNQ_TAG_SIZE > JUNQ_CELL_MAX_CIPHER ||
            header_size + plaintext_len + JUNQ_TAG_SIZE >
                policy->cell_size) {
            status = JUNQ_ERR_LIMIT;
            goto cleanup;
        }
        memset(plaintext, 0, plaintext_len);
        if (idx + 1u < route->hop_count) {
            memcpy(plaintext, route->hops[idx + 1u].node_id.bytes,
                   JUNQ_NODE_ID_SIZE);
            memcpy(plaintext + 32u, cell_id[idx + 1u], JUNQ_CELL_ID_SIZE);
            plaintext[48] = (uint8_t)(ttl - 1u);
            plaintext[49] = with_ticket ? 1u : 0u;
            memcpy(plaintext + 50u, kem_ct[idx + 1u], ct_len);
        } else {
            plaintext[49] = with_ticket ? 1u : 0u;
        }
        junq_onion_wr16(plaintext + 50u + ct_len, (uint16_t)inner_len);
        if (with_ticket) {
            status = junq_route_ticket_encode(
                ticket, plaintext + JUNQ_ONION_LAYER_COMMON + ct_len);
            if (status != JUNQ_OK) {
                goto cleanup;
            }
        }
        memcpy(plaintext + inner_off, inner, inner_len);

        memset(&header, 0, sizeof(header));
        header.version = JUNQ_CELL_VERSION;
        header.kem_alg = policy->onion_kem;
        header.type = JUNQ_CELL_DATA;
        header.flags = cell_flags;
        memcpy(header.cell_id, cell_id[idx], JUNQ_CELL_ID_SIZE);
        header.ttl = (uint8_t)ttl;
        header.cell_size = policy->cell_size;
        memcpy(header.kem_ct, kem_ct[idx], ct_len);

        status = junq_onion_derive(cell_id[idx], kem_ct[idx], ct_len,
                                   shared[idx], key, nonce);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_cell_header_encode(
            &header, (uint16_t)(plaintext_len + JUNQ_TAG_SIZE), aad,
            &aad_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        cipher_len = plaintext_len + JUNQ_TAG_SIZE;
        status = junq_aead_seal(key, nonce, aad, aad_len, plaintext,
                                plaintext_len, work, &cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_cell_create(out_cell, policy->cell_size, &header, work,
                                  cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        inner = work;
        inner_len = cipher_len;
        work = (work == buf1) ? buf2 : buf1;
    }

cleanup:
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(nonce, sizeof(nonce));
    junq_secure_zero(plaintext, sizeof(plaintext));
    junq_secure_zero(buf1, sizeof(buf1));
    junq_secure_zero(buf2, sizeof(buf2));
    return status;
}

junq_status junq_onion_peel(const junq_identity *relay,
                            const junq_cell *cell,
                            junq_onion_peeled *out)
{
    uint8_t plaintext[JUNQ_ONION_MAX_PLAINTEXT];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    junq_cell_header header;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;
    size_t plaintext_len = sizeof(plaintext);
    size_t ct_len;
    size_t header_size;
    size_t layer_off;
    size_t inner_off;
    uint16_t inner_len;
    junq_node_id next_hop;
    uint8_t next_cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t next_kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t next_ttl;
    uint8_t flags;
    junq_status status;

    if (relay == NULL || !junq_identity_is_complete(relay) || cell == NULL ||
        out == NULL || cell->len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_cell_parse(cell->bytes, cell->len, &header, &cipher,
                             &cipher_len);
    if (status != JUNQ_OK) {
        return status;
    }
    if (header.type != JUNQ_CELL_DATA) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    if (header.ttl == 0u) {
        return JUNQ_ERR_TTL;
    }
    ct_len = junq_kem_ciphertext_size(header.kem_alg);
    header_size = junq_cell_header_size(header.kem_alg);
    if (ct_len == 0u || header_size == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }

    {
        const uint8_t *kem_sk;
        size_t kem_sk_len = 0u;

        kem_sk = junq_identity_kem_sk_for(relay, header.kem_alg, &kem_sk_len);
        if (kem_sk == NULL || kem_sk_len != junq_kem_secret_size(header.kem_alg)) {
            return JUNQ_ERR_UNSUPPORTED;
        }
        status = junq_kem_decaps_alg(header.kem_alg, kem_sk, header.kem_ct,
                                     shared);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    status = junq_onion_derive(header.cell_id, header.kem_ct, ct_len, shared,
                               key, nonce);
    if (status != JUNQ_OK) {
        junq_secure_zero(shared, sizeof(shared));
        return status;
    }
    status = junq_aead_open(key, nonce, cell->bytes, header_size, cipher,
                            cipher_len, plaintext, &plaintext_len);
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(nonce, sizeof(nonce));
    if (status != JUNQ_OK) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return status;
    }
    layer_off = JUNQ_ONION_LAYER_COMMON + ct_len;
    if (plaintext_len < layer_off) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_INVALID;
    }

    memcpy(next_hop.bytes, plaintext, JUNQ_NODE_ID_SIZE);
    memcpy(next_cell_id, plaintext + 32u, JUNQ_CELL_ID_SIZE);
    next_ttl = plaintext[48];
    flags = plaintext[49];
    memcpy(next_kem_ct, plaintext + 50u, ct_len);
    inner_len = junq_onion_rd16(plaintext + 50u + ct_len);
    inner_off = layer_off +
                ((flags & 1u) ? JUNQ_ONION_TICKET_OVERHEAD : 0u);

    if ((flags & ~1u) != 0u || inner_off + (size_t)inner_len > plaintext_len) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    out->has_ticket = (flags & 1u) ? 1 : 0;
    if (out->has_ticket) {
        status = junq_route_ticket_decode(plaintext + layer_off,
                                          &out->ticket);
        if (status != JUNQ_OK) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return status;
        }
    }

    if (junq_node_id_is_zero(&next_hop)) {
        if (header.ttl != 1u) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_TTL;
        }
        if ((size_t)inner_len > sizeof(out->payload)) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_LIMIT;
        }
        memcpy(out->payload, plaintext + inner_off, inner_len);
        out->payload_len = inner_len;
        out->is_final = 1;
    } else {
        junq_cell_header next_header;

        if (header.ttl <= 1u || next_ttl == 0u ||
            next_ttl != (uint8_t)(header.ttl - 1u)) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_TTL;
        }
        if (inner_len < JUNQ_CELL_TAG_SIZE ||
            inner_len > JUNQ_CELL_MAX_CIPHER) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_INVALID;
        }
        memset(&next_header, 0, sizeof(next_header));
        next_header.version = JUNQ_CELL_VERSION;
        next_header.kem_alg = header.kem_alg;
        next_header.type = JUNQ_CELL_DATA;
        next_header.flags = header.flags & JUNQ_CELL_FLAG_INSTANT;
        memcpy(next_header.cell_id, next_cell_id, JUNQ_CELL_ID_SIZE);
        next_header.ttl = next_ttl;
        next_header.cell_size = (uint32_t)cell->len;
        memcpy(next_header.kem_ct, next_kem_ct, ct_len);
        status = junq_cell_create(&out->next_cell, (uint32_t)cell->len,
                                  &next_header, plaintext + inner_off,
                                  inner_len);
        if (status != JUNQ_OK) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return status;
        }
        out->next_hop = next_hop;
        out->is_final = 0;
        out->payload_len = 0u;
    }

    junq_secure_zero(plaintext, sizeof(plaintext));
    return JUNQ_OK;
}
