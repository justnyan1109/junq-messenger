#ifndef JUNQ_POLICY_H
#define JUNQ_POLICY_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_POLICY_MAX_HOPS 3u
#define JUNQ_POLICY_MIN_CELL_SIZE 4096u
#define JUNQ_POLICY_MAX_CELL_SIZE 16384u
#define JUNQ_POLICY_MAX_ENVELOPE 12000u

/*
 * Independent crypto/size axes. Named presets, if any, are only convenience:
 * the actual policy is these fields. The wire carries alg ids and the cell
 * length, so a relay can parse what the client chose.
 */
typedef struct junq_policy {
    junq_kem_alg onion_kem;
    junq_kem_alg e2e_kem;
    junq_sig_alg e2e_sig;
    uint32_t cell_size;
    uint32_t plaintext_size; /* padded envelope plaintext, bytes */
    uint8_t hop_count;
} junq_policy;

/* Hybrid PQ everywhere, 16 KiB cell, 6 KiB plaintext. */
void junq_policy_default(junq_policy *policy);

junq_status junq_policy_validate(const junq_policy *policy);

/* Maximum real message bytes for this policy (plaintext_size - 2). */
size_t junq_policy_max_message(const junq_policy *policy);

/* Maximum envelope size that fits the policy's cell/hops. */
size_t junq_policy_max_envelope(const junq_policy *policy);

/* Actual envelope size for this policy (padded plaintext + tag + signature). */
size_t junq_policy_envelope_size(const junq_policy *policy);

/* Sizes derived from the alg ids, exposed for serializers. */
size_t junq_policy_cell_header_size(const junq_policy *policy);
size_t junq_policy_onion_layer_overhead(const junq_policy *policy);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_POLICY_H */
