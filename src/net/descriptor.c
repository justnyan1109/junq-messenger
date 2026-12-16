#include "junq/descriptor.h"

#include <string.h>

#define JUNQ_DESC_OFF_VERSION 4u
#define JUNQ_DESC_OFF_FLAGS 5u
#define JUNQ_DESC_OFF_NODE_ID 7u
#define JUNQ_DESC_OFF_ROLES 39u
#define JUNQ_DESC_OFF_ISSUED 43u
#define JUNQ_DESC_OFF_EXPIRES 51u
#define JUNQ_DESC_OFF_SEQ 59u
#define JUNQ_DESC_OFF_PORT 67u
#define JUNQ_DESC_OFF_HOST 69u
#define JUNQ_DESC_OFF_SIGN_PK 133u
#define JUNQ_DESC_OFF_KEM_PK 2117u
#define JUNQ_DESC_OFF_SIG 3333u

static void junq_desc_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void junq_desc_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_desc_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static void junq_desc_wr64(uint8_t *out, uint64_t value)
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

static uint64_t junq_desc_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

junq_status junq_descriptor_create_v3(
    const junq_identity *identity, const junq_node_id *node_id,
    junq_role_flags roles, uint64_t issued_ms, uint64_t expires_ms,
    uint64_t seq, const char *host, uint16_t port,
    uint8_t out[JUNQ_DESCRIPTOR_SIZE])
{
    size_t host_len = 0u;
    junq_status status;

    if (identity == NULL || node_id == NULL || out == NULL ||
        !junq_identity_is_complete(identity) ||
        junq_node_id_is_zero(node_id) ||
        (junq_roles_validate_client(roles) != JUNQ_OK &&
         junq_roles_validate_service(roles) != JUNQ_OK) ||
        expires_ms <= issued_ms) {
        return JUNQ_ERR_INVALID;
    }
    if (port != 0u) {
        if (host == NULL) {
            return JUNQ_ERR_INVALID;
        }
        host_len = strlen(host);
        if (host_len == 0u || host_len >= JUNQ_DESCRIPTOR_HOST_MAX) {
            return JUNQ_ERR_INVALID;
        }
    } else if (host != NULL) {
        host_len = strlen(host);
        if (host_len >= JUNQ_DESCRIPTOR_HOST_MAX) {
            return JUNQ_ERR_INVALID;
        }
    }
    memset(out, 0, JUNQ_DESCRIPTOR_SIZE);
    out[0] = 'J';
    out[1] = 'D';
    out[2] = 'S';
    out[3] = '3';
    out[JUNQ_DESC_OFF_VERSION] = JUNQ_DESCRIPTOR_VERSION;
    junq_desc_wr16(out + JUNQ_DESC_OFF_FLAGS, 0u);
    memcpy(out + JUNQ_DESC_OFF_NODE_ID, node_id->bytes, JUNQ_NODE_ID_SIZE);
    junq_desc_wr32(out + JUNQ_DESC_OFF_ROLES, roles);
    junq_desc_wr64(out + JUNQ_DESC_OFF_ISSUED, issued_ms);
    junq_desc_wr64(out + JUNQ_DESC_OFF_EXPIRES, expires_ms);
    junq_desc_wr64(out + JUNQ_DESC_OFF_SEQ, seq);
    junq_desc_wr16(out + JUNQ_DESC_OFF_PORT, port);
    if (host_len != 0u) {
        memcpy(out + JUNQ_DESC_OFF_HOST, host, host_len);
    }
    memcpy(out + JUNQ_DESC_OFF_SIGN_PK, identity->sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    memcpy(out + JUNQ_DESC_OFF_KEM_PK, identity->kem_pk,
           JUNQ_HYBRID_KEM_PUBLIC_SIZE);
    status = junq_identity_sign(identity, out, JUNQ_DESC_OFF_SIG,
                                out + JUNQ_DESC_OFF_SIG);
    return status;
}

junq_status junq_descriptor_create_ex(
    const junq_identity *identity, const junq_node_id *node_id,
    junq_role_flags roles, uint64_t issued_ms, uint64_t expires_ms,
    uint64_t seq, uint8_t out[JUNQ_DESCRIPTOR_SIZE])
{
    return junq_descriptor_create_v3(identity, node_id, roles, issued_ms,
                                     expires_ms, seq, NULL, 0u, out);
}

junq_status junq_descriptor_create(
    const junq_identity *identity, const junq_node_id *node_id,
    junq_role_flags roles, uint64_t issued_ms, uint64_t expires_ms,
    uint8_t out[JUNQ_DESCRIPTOR_SIZE])
{
    return junq_descriptor_create_ex(identity, node_id, roles, issued_ms,
                                     expires_ms, 0u, out);
}

junq_status junq_descriptor_verify(
    const uint8_t data[JUNQ_DESCRIPTOR_SIZE], uint64_t now_ms,
    junq_service_descriptor *out)
{
    junq_role_flags roles;
    uint64_t issued;
    uint64_t expires;
    junq_status status;

    if (data == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (data[0] != 'J' || data[1] != 'D' || data[2] != 'S' ||
        data[3] != '3' || data[JUNQ_DESC_OFF_VERSION] != JUNQ_DESCRIPTOR_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    roles = (junq_role_flags)junq_desc_rd32(data + JUNQ_DESC_OFF_ROLES);
    if (junq_roles_validate_client(roles) != JUNQ_OK &&
        junq_roles_validate_service(roles) != JUNQ_OK) {
        return JUNQ_ERR_ROLE;
    }
    issued = junq_desc_rd64(data + JUNQ_DESC_OFF_ISSUED);
    expires = junq_desc_rd64(data + JUNQ_DESC_OFF_EXPIRES);
    if (expires <= issued || now_ms > expires) {
        return JUNQ_ERR_TTL;
    }
    status = junq_identity_verify(data + JUNQ_DESC_OFF_SIGN_PK, data,
                                  JUNQ_DESC_OFF_SIG,
                                  data + JUNQ_DESC_OFF_SIG);
    if (status != JUNQ_OK) {
        return status;
    }

    memset(out, 0, sizeof(*out));
    out->flags = (uint16_t)(((uint16_t)data[JUNQ_DESC_OFF_FLAGS] << 8) |
                            data[JUNQ_DESC_OFF_FLAGS + 1u]);
    memcpy(out->node_id.bytes, data + JUNQ_DESC_OFF_NODE_ID,
           JUNQ_NODE_ID_SIZE);
    if (junq_node_id_is_zero(&out->node_id)) {
        return JUNQ_ERR_INVALID;
    }
    out->roles = roles;
    out->issued_ms = issued;
    out->expires_ms = expires;
    out->seq = junq_desc_rd64(data + JUNQ_DESC_OFF_SEQ);
    out->port = (uint16_t)(((uint16_t)data[JUNQ_DESC_OFF_PORT] << 8) |
                           data[JUNQ_DESC_OFF_PORT + 1u]);
    if (memchr(data + JUNQ_DESC_OFF_HOST, '\0',
               JUNQ_DESCRIPTOR_HOST_MAX) == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(out->host, data + JUNQ_DESC_OFF_HOST, JUNQ_DESCRIPTOR_HOST_MAX);
    if (out->port != 0u && out->host[0] == '\0') {
        return JUNQ_ERR_INVALID;
    }
    memcpy(out->sign_pk, data + JUNQ_DESC_OFF_SIGN_PK,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    memcpy(out->kem_pk, data + JUNQ_DESC_OFF_KEM_PK,
           JUNQ_HYBRID_KEM_PUBLIC_SIZE);
    return JUNQ_OK;
}

junq_status junq_descriptor_kem_pk_for(
    const junq_service_descriptor *descriptor, junq_kem_alg alg,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t len = junq_kem_public_size(alg);
    size_t i;
    int nonzero = 0;

    if (descriptor == NULL || out == NULL || out_len == NULL || len == 0u ||
        len > out_cap || len > JUNQ_HYBRID_KEM_PUBLIC_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < len; i++) {
        if (descriptor->kem_pk[i] != 0u) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(out, descriptor->kem_pk, len);
    *out_len = len;
    return JUNQ_OK;
}
