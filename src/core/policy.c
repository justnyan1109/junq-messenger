#include "junq/policy.h"

#include <string.h>

#include "junq/envelope.h"

#define JUNQ_POLICY_CELL_COMMON 29u
#define JUNQ_POLICY_LAYER_COMMON 52u
#define JUNQ_POLICY_ROUTE_TICKET 64u

void junq_policy_default(junq_policy *policy)
{
    if (policy == NULL) {
        return;
    }
    policy->onion_kem = JUNQ_KEM_X25519_MLKEM768;
    policy->e2e_kem = JUNQ_KEM_X25519_MLKEM768;
    policy->e2e_sig = JUNQ_SIG_ED25519_MLDSA65;
    policy->cell_size = 16384u;
    policy->plaintext_size = 6144u;
    policy->hop_count = 3u;
}

size_t junq_policy_cell_header_size(const junq_policy *policy)
{
    size_t ct_len;

    if (policy == NULL) {
        return 0u;
    }
    ct_len = junq_kem_ciphertext_size(policy->onion_kem);
    if (ct_len == 0u) {
        return 0u;
    }
    return JUNQ_POLICY_CELL_COMMON + ct_len;
}

size_t junq_policy_onion_layer_overhead(const junq_policy *policy)
{
    size_t ct_len;

    if (policy == NULL) {
        return 0u;
    }
    ct_len = junq_kem_ciphertext_size(policy->onion_kem);
    if (ct_len == 0u) {
        return 0u;
    }
    return JUNQ_POLICY_LAYER_COMMON + ct_len;
}

size_t junq_policy_max_envelope(const junq_policy *policy)
{
    size_t header;
    size_t layer;
    size_t cell;
    size_t per_hop;
    size_t overhead;

    if (policy == NULL || policy->hop_count == 0u ||
        policy->hop_count > JUNQ_POLICY_MAX_HOPS) {
        return 0u;
    }
    header = junq_policy_cell_header_size(policy);
    layer = junq_policy_onion_layer_overhead(policy);
    if (header == 0u || layer == 0u) {
        return 0u;
    }
    cell = policy->cell_size;
    per_hop = layer + JUNQ_TAG_SIZE;
    overhead = header + JUNQ_TAG_SIZE + JUNQ_POLICY_ROUTE_TICKET +
               (size_t)policy->hop_count * per_hop;
    if (cell <= overhead) {
        return 0u;
    }
    return cell - overhead;
}

size_t junq_policy_envelope_size(const junq_policy *policy)
{
    size_t ct_len;
    size_t sig_len;

    if (policy == NULL) {
        return 0u;
    }
    ct_len = junq_kem_ciphertext_size(policy->e2e_kem);
    sig_len = junq_signature_size(policy->e2e_sig);
    if (ct_len == 0u || sig_len == 0u || policy->plaintext_size < 2u) {
        return 0u;
    }
    return JUNQ_ENVELOPE_COMMON_SIZE + ct_len +
           JUNQ_ENVELOPE_SENDER_ID_SIZE + policy->plaintext_size +
           JUNQ_TAG_SIZE + sig_len;
}

size_t junq_policy_max_message(const junq_policy *policy)
{
    size_t envelope;
    size_t env_header;
    size_t env_overhead;
    size_t ct_len;
    size_t sig_len;

    if (policy == NULL) {
        return 0u;
    }
    envelope = junq_policy_max_envelope(policy);
    ct_len = junq_kem_ciphertext_size(policy->e2e_kem);
    sig_len = junq_signature_size(policy->e2e_sig);
    if (envelope == 0u || ct_len == 0u || sig_len == 0u) {
        return 0u;
    }
    env_header = JUNQ_ENVELOPE_COMMON_SIZE + ct_len;
    env_overhead = env_header + JUNQ_TAG_SIZE + sig_len;
    if (envelope <= env_overhead || policy->plaintext_size < 2u) {
        return 0u;
    }
    envelope = envelope - env_overhead;
    if (policy->plaintext_size > envelope) {
        return 0u;
    }
    return (size_t)policy->plaintext_size - 2u;
}

junq_status junq_policy_validate(const junq_policy *policy)
{
    size_t max_message;

    if (policy == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_kem_ciphertext_size(policy->onion_kem) == 0u ||
        junq_kem_ciphertext_size(policy->e2e_kem) == 0u ||
        junq_signature_size(policy->e2e_sig) == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    if ((policy->onion_kem == JUNQ_KEM_X25519_MLKEM768 ||
         policy->e2e_kem == JUNQ_KEM_X25519_MLKEM768 ||
         policy->e2e_sig == JUNQ_SIG_ED25519_MLDSA65) &&
        !junq_hybrid_crypto_available()) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    if (policy->cell_size < JUNQ_POLICY_MIN_CELL_SIZE ||
        policy->cell_size > JUNQ_POLICY_MAX_CELL_SIZE ||
        (policy->cell_size % 4096u) != 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (policy->hop_count == 0u ||
        policy->hop_count > JUNQ_POLICY_MAX_HOPS ||
        policy->plaintext_size < 2u ||
        policy->plaintext_size > JUNQ_POLICY_MAX_ENVELOPE) {
        return JUNQ_ERR_INVALID;
    }
    max_message = junq_policy_max_message(policy);
    if (max_message == 0u) {
        return JUNQ_ERR_LIMIT;
    }
    return JUNQ_OK;
}
