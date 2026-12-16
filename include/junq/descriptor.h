#ifndef JUNQ_DESCRIPTOR_H
#define JUNQ_DESCRIPTOR_H

#include <stddef.h>
#include <stdint.h>

#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/roles.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_DESCRIPTOR_VERSION 3u
#define JUNQ_DESCRIPTOR_HOST_MAX 64u
#define JUNQ_DESCRIPTOR_SIZE \
    (4u + 1u + 2u + JUNQ_NODE_ID_SIZE + 4u + 8u + 8u + 8u + 2u + \
     JUNQ_DESCRIPTOR_HOST_MAX + JUNQ_HYBRID_SIGN_PUBLIC_SIZE + \
     JUNQ_HYBRID_KEM_PUBLIC_SIZE + JUNQ_HYBRID_SIGNATURE_SIZE)

typedef struct junq_service_descriptor {
    uint16_t flags;
    junq_node_id node_id;
    junq_role_flags roles;
    uint64_t issued_ms;
    uint64_t expires_ms;
    uint64_t seq; /* publisher-local monotonic descriptor version */
    uint16_t port;
    char host[JUNQ_DESCRIPTOR_HOST_MAX];
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
} junq_service_descriptor;

/*
 * Builds and signs a service descriptor. node_id is the transport identity;
 * sign_pk/kem_pk are the service identity. The descriptor is self-signed;
 * callers must bind node_id to the transport source when receiving it.
 */
junq_status junq_descriptor_create(
    const junq_identity *identity, const junq_node_id *node_id,
    junq_role_flags roles, uint64_t issued_ms, uint64_t expires_ms,
    uint8_t out[JUNQ_DESCRIPTOR_SIZE]);

/* Descriptor v3 with sequence number and optional advertised endpoint. */
junq_status junq_descriptor_create_ex(
    const junq_identity *identity, const junq_node_id *node_id,
    junq_role_flags roles, uint64_t issued_ms, uint64_t expires_ms,
    uint64_t seq, uint8_t out[JUNQ_DESCRIPTOR_SIZE]);

junq_status junq_descriptor_create_v3(
    const junq_identity *identity, const junq_node_id *node_id,
    junq_role_flags roles, uint64_t issued_ms, uint64_t expires_ms,
    uint64_t seq, const char *host, uint16_t port,
    uint8_t out[JUNQ_DESCRIPTOR_SIZE]);

/*
 * Parses, validates roles/times and verifies the hybrid signature.
 */
junq_status junq_descriptor_verify(
    const uint8_t data[JUNQ_DESCRIPTOR_SIZE], uint64_t now_ms,
    junq_service_descriptor *out);

/* Extracts the onion KEM public key view for a descriptor. */
junq_status junq_descriptor_kem_pk_for(
    const junq_service_descriptor *descriptor, junq_kem_alg alg,
    uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_DESCRIPTOR_H */
