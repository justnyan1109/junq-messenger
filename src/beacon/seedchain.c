#include "junq/seedchain.h"

#include <string.h>

static uint32_t junq_seedchain_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static uint64_t junq_seedchain_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static void junq_seedchain_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void junq_seedchain_wr64(uint8_t *out, uint64_t value)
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

junq_status junq_seedchain_entry_hash(
    const uint8_t prev_hash[JUNQ_SEEDCHAIN_HASH_SIZE], uint64_t epoch,
    const uint8_t seed[JUNQ_SEEDCHAIN_HASH_SIZE],
    uint8_t out_hash[JUNQ_SEEDCHAIN_HASH_SIZE])
{
    static const uint8_t domain[] = "junq-seedchain-entry-v1";
    uint8_t input[sizeof(domain) - 1u + JUNQ_SEEDCHAIN_HASH_SIZE + 8u +
                 JUNQ_SEEDCHAIN_HASH_SIZE];
    size_t pos = 0u;

    if (prev_hash == NULL || seed == NULL || out_hash == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, prev_hash, JUNQ_SEEDCHAIN_HASH_SIZE);
    pos += JUNQ_SEEDCHAIN_HASH_SIZE;
    junq_seedchain_wr64(input + pos, epoch);
    pos += 8u;
    memcpy(input + pos, seed, JUNQ_SEEDCHAIN_HASH_SIZE);
    pos += JUNQ_SEEDCHAIN_HASH_SIZE;
    return junq_sha256(input, pos, out_hash);
}

junq_status junq_seedchain_entry_init(
    junq_seedchain_entry *entry, uint64_t epoch,
    const uint8_t seed[JUNQ_SEEDCHAIN_HASH_SIZE],
    const uint8_t prev_hash[JUNQ_SEEDCHAIN_HASH_SIZE])
{
    junq_status status;

    if (entry == NULL || seed == NULL || prev_hash == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(entry, 0, sizeof(*entry));
    entry->epoch = epoch;
    memcpy(entry->seed, seed, JUNQ_SEEDCHAIN_HASH_SIZE);
    memcpy(entry->prev_hash, prev_hash, JUNQ_SEEDCHAIN_HASH_SIZE);
    status = junq_seedchain_entry_hash(prev_hash, epoch, seed, entry->hash);
    if (status != JUNQ_OK) {
        memset(entry, 0, sizeof(*entry));
    }
    return status;
}

junq_status junq_seedchain_entry_verify(
    const uint8_t prev_hash[JUNQ_SEEDCHAIN_HASH_SIZE],
    const junq_seedchain_entry *entry)
{
    uint8_t hash[JUNQ_SEEDCHAIN_HASH_SIZE];
    junq_status status;

    if (prev_hash == NULL || entry == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_seedchain_entry_hash(prev_hash, entry->epoch, entry->seed,
                                       hash);
    if (status != JUNQ_OK) {
        return status;
    }
    if (memcmp(hash, entry->hash, JUNQ_SEEDCHAIN_HASH_SIZE) != 0) {
        return JUNQ_ERR_CRYPTO;
    }
    return JUNQ_OK;
}

junq_status junq_seedchain_checkpoint_digest(
    uint64_t epoch, const uint8_t head_hash[JUNQ_SEEDCHAIN_HASH_SIZE],
    uint8_t out_digest[JUNQ_SEEDCHAIN_HASH_SIZE])
{
    static const uint8_t domain[] = "junq-seedchain-checkpoint-v1";
    uint8_t input[sizeof(domain) - 1u + 4u + 8u +
                 JUNQ_SEEDCHAIN_HASH_SIZE];
    size_t pos = 0u;

    if (head_hash == NULL || out_digest == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    junq_seedchain_wr32(input + pos, JUNQ_SEEDCHAIN_CHECKPOINT_VERSION);
    pos += 4u;
    junq_seedchain_wr64(input + pos, epoch);
    pos += 8u;
    memcpy(input + pos, head_hash, JUNQ_SEEDCHAIN_HASH_SIZE);
    pos += JUNQ_SEEDCHAIN_HASH_SIZE;
    return junq_sha256(input, pos, out_digest);
}

junq_status junq_seedchain_checkpoint_init(
    junq_seedchain_checkpoint *checkpoint, uint64_t epoch,
    const uint8_t head_hash[JUNQ_SEEDCHAIN_HASH_SIZE])
{
    if (checkpoint == NULL || head_hash == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(checkpoint, 0, sizeof(*checkpoint));
    checkpoint->version = JUNQ_SEEDCHAIN_CHECKPOINT_VERSION;
    checkpoint->epoch = epoch;
    memcpy(checkpoint->head_hash, head_hash, JUNQ_SEEDCHAIN_HASH_SIZE);
    checkpoint->signer_count = 0u;
    return JUNQ_OK;
}

static int junq_seedchain_id_equal(const junq_node_id *a,
                                   const junq_node_id *b)
{
    return memcmp(a->bytes, b->bytes, JUNQ_NODE_ID_SIZE) == 0;
}

junq_status junq_seedchain_checkpoint_add_signer(
    junq_seedchain_checkpoint *checkpoint, const junq_node_id *node_id,
    const junq_identity *identity)
{
    junq_seedchain_signer *signer;
    uint8_t digest[JUNQ_SEEDCHAIN_HASH_SIZE];
    size_t i;
    junq_status status;

    if (checkpoint == NULL || node_id == NULL || identity == NULL ||
        junq_node_id_is_zero(node_id)) {
        return JUNQ_ERR_INVALID;
    }
    if (checkpoint->version != JUNQ_SEEDCHAIN_CHECKPOINT_VERSION ||
        checkpoint->signer_count >= JUNQ_SEEDCHAIN_MAX_SIGNERS) {
        return (checkpoint->signer_count >= JUNQ_SEEDCHAIN_MAX_SIGNERS)
                   ? JUNQ_ERR_LIMIT
                   : JUNQ_ERR_STATE;
    }
    if (!junq_identity_is_complete(identity) ||
        identity->sign_pk_len != JUNQ_HYBRID_SIGN_PUBLIC_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < checkpoint->signer_count; i++) {
        if (junq_seedchain_id_equal(&checkpoint->signers[i].node_id,
                                    node_id)) {
            return JUNQ_ERR_STATE;
        }
    }
    status = junq_seedchain_checkpoint_digest(checkpoint->epoch,
                                               checkpoint->head_hash, digest);
    if (status != JUNQ_OK) {
        return status;
    }
    signer = &checkpoint->signers[checkpoint->signer_count];
    memset(signer, 0, sizeof(*signer));
    signer->node_id = *node_id;
    memcpy(signer->sign_pk, identity->sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    status = junq_identity_sign(identity, digest, sizeof(digest),
                                signer->signature);
    if (status == JUNQ_OK) {
        checkpoint->signer_count++;
    } else {
        memset(signer, 0, sizeof(*signer));
    }
    return status;
}

junq_status junq_seedchain_checkpoint_encode(
    const junq_seedchain_checkpoint *checkpoint, uint8_t *out, size_t cap,
    size_t *out_len)
{
    size_t total;
    size_t pos = 0u;
    size_t i;

    if (checkpoint == NULL || out == NULL || out_len == NULL ||
        checkpoint->version != JUNQ_SEEDCHAIN_CHECKPOINT_VERSION ||
        checkpoint->signer_count > JUNQ_SEEDCHAIN_MAX_SIGNERS) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
            (size_t)checkpoint->signer_count *
                JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    out[pos++] = 'J';
    out[pos++] = 'S';
    out[pos++] = 'C';
    out[pos++] = '1';
    junq_seedchain_wr32(out + pos, checkpoint->version);
    pos += 4u;
    junq_seedchain_wr64(out + pos, checkpoint->epoch);
    pos += 8u;
    memcpy(out + pos, checkpoint->head_hash, JUNQ_SEEDCHAIN_HASH_SIZE);
    pos += JUNQ_SEEDCHAIN_HASH_SIZE;
    junq_seedchain_wr32(out + pos, checkpoint->signer_count);
    pos += 4u;
    for (i = 0u; i < checkpoint->signer_count; i++) {
        const junq_seedchain_signer *signer = &checkpoint->signers[i];

        memcpy(out + pos, signer->node_id.bytes, JUNQ_NODE_ID_SIZE);
        pos += JUNQ_NODE_ID_SIZE;
        memcpy(out + pos, signer->sign_pk, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
        pos += JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
        memcpy(out + pos, signer->signature, JUNQ_HYBRID_SIGNATURE_SIZE);
        pos += JUNQ_HYBRID_SIGNATURE_SIZE;
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_seedchain_checkpoint_decode(
    const uint8_t *data, size_t len, junq_seedchain_checkpoint *out)
{
    uint32_t version;
    uint32_t signer_count;
    size_t total;
    size_t pos = 0u;
    size_t i;

    if (data == NULL || out == NULL ||
        len < JUNQ_SEEDCHAIN_CP_HEADER_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (data[0] != 'J' || data[1] != 'S' || data[2] != 'C' ||
        data[3] != '1') {
        return JUNQ_ERR_INVALID;
    }
    version = junq_seedchain_rd32(data + 4u);
    if (version != JUNQ_SEEDCHAIN_CHECKPOINT_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    signer_count = junq_seedchain_rd32(data + 48u);
    if (signer_count > JUNQ_SEEDCHAIN_MAX_SIGNERS) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
            (size_t)signer_count * JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
    if (len != total) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->version = version;
    out->epoch = junq_seedchain_rd64(data + 8u);
    memcpy(out->head_hash, data + 16u, JUNQ_SEEDCHAIN_HASH_SIZE);
    out->signer_count = signer_count;
    pos = JUNQ_SEEDCHAIN_CP_HEADER_SIZE;
    for (i = 0u; i < signer_count; i++) {
        junq_seedchain_signer *signer = &out->signers[i];

        memcpy(signer->node_id.bytes, data + pos, JUNQ_NODE_ID_SIZE);
        pos += JUNQ_NODE_ID_SIZE;
        memcpy(signer->sign_pk, data + pos, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
        pos += JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
        memcpy(signer->signature, data + pos, JUNQ_HYBRID_SIGNATURE_SIZE);
        pos += JUNQ_HYBRID_SIGNATURE_SIZE;
    }
    return JUNQ_OK;
}

static int junq_seedchain_allowed(
    const junq_seedchain_signer *signer,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count)
{
    size_t i;

    if (allowlist == NULL) {
        return 1;
    }
    for (i = 0u; i < allowlist_count; i++) {
        if (junq_seedchain_id_equal(&allowlist[i].node_id,
                                    &signer->node_id) &&
            memcmp(allowlist[i].sign_pk, signer->sign_pk,
                   JUNQ_HYBRID_SIGN_PUBLIC_SIZE) == 0) {
            return 1;
        }
    }
    return 0;
}

junq_status junq_seedchain_checkpoint_verify(
    const junq_seedchain_checkpoint *checkpoint,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count,
    uint32_t threshold)
{
    uint8_t digest[JUNQ_SEEDCHAIN_HASH_SIZE];
    size_t i;
    size_t j;
    junq_status status;

    if (checkpoint == NULL || threshold == 0u ||
        threshold > JUNQ_SEEDCHAIN_MAX_SIGNERS ||
        (allowlist == NULL && allowlist_count != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    if (checkpoint->version != JUNQ_SEEDCHAIN_CHECKPOINT_VERSION ||
        checkpoint->signer_count > JUNQ_SEEDCHAIN_MAX_SIGNERS) {
        return JUNQ_ERR_INVALID;
    }
    if (checkpoint->signer_count < threshold) {
        return JUNQ_ERR_AGAIN;
    }
    status = junq_seedchain_checkpoint_digest(checkpoint->epoch,
                                               checkpoint->head_hash, digest);
    if (status != JUNQ_OK) {
        return status;
    }
    for (i = 0u; i < checkpoint->signer_count; i++) {
        const junq_seedchain_signer *signer = &checkpoint->signers[i];

        if (junq_node_id_is_zero(&signer->node_id)) {
            return JUNQ_ERR_CRYPTO;
        }
        for (j = 0u; j < i; j++) {
            if (junq_seedchain_id_equal(&checkpoint->signers[j].node_id,
                                        &signer->node_id)) {
                return JUNQ_ERR_CRYPTO;
            }
        }
        if (!junq_seedchain_allowed(signer, allowlist, allowlist_count)) {
            return JUNQ_ERR_CRYPTO;
        }
        status = junq_identity_verify(signer->sign_pk, digest,
                                      sizeof(digest), signer->signature);
        if (status != JUNQ_OK) {
            return JUNQ_ERR_CRYPTO;
        }
    }
    return JUNQ_OK;
}

junq_status junq_seedchain_verify_history(
    const junq_seedchain_entry *entries, size_t count, uint64_t anchor_epoch,
    const uint8_t anchor_hash[JUNQ_SEEDCHAIN_HASH_SIZE],
    const junq_seedchain_checkpoint *checkpoint,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count,
    uint32_t threshold)
{
    size_t i;
    const junq_seedchain_entry *last;
    junq_status status;

    if (anchor_hash == NULL || checkpoint == NULL ||
        (count != 0u && entries == NULL)) {
        return JUNQ_ERR_INVALID;
    }
    if (count == 0u) {
        if (checkpoint->epoch != anchor_epoch ||
            memcmp(checkpoint->head_hash, anchor_hash,
                   JUNQ_SEEDCHAIN_HASH_SIZE) != 0) {
            return JUNQ_ERR_CRYPTO;
        }
        return junq_seedchain_checkpoint_verify(checkpoint, allowlist,
                                                allowlist_count, threshold);
    }
    if (entries[0].epoch < anchor_epoch) {
        return JUNQ_ERR_INVALID;
    }
    if (entries[0].epoch == anchor_epoch) {
        if (memcmp(entries[0].hash, anchor_hash,
                   JUNQ_SEEDCHAIN_HASH_SIZE) != 0) {
            return JUNQ_ERR_CRYPTO;
        }
        status = junq_seedchain_entry_verify(entries[0].prev_hash,
                                             &entries[0]);
    } else {
        if (memcmp(entries[0].prev_hash, anchor_hash,
                   JUNQ_SEEDCHAIN_HASH_SIZE) != 0) {
            return JUNQ_ERR_CRYPTO;
        }
        status = junq_seedchain_entry_verify(anchor_hash, &entries[0]);
    }
    if (status != JUNQ_OK) {
        return status;
    }
    for (i = 1u; i < count; i++) {
        if (entries[i].epoch <= entries[i - 1u].epoch) {
            return JUNQ_ERR_INVALID;
        }
        if (memcmp(entries[i].prev_hash, entries[i - 1u].hash,
                   JUNQ_SEEDCHAIN_HASH_SIZE) != 0) {
            return JUNQ_ERR_CRYPTO;
        }
        status = junq_seedchain_entry_verify(entries[i - 1u].hash,
                                             &entries[i]);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    last = &entries[count - 1u];
    if (checkpoint->epoch != last->epoch ||
        memcmp(checkpoint->head_hash, last->hash,
               JUNQ_SEEDCHAIN_HASH_SIZE) != 0) {
        return JUNQ_ERR_CRYPTO;
    }
    return junq_seedchain_checkpoint_verify(checkpoint, allowlist,
                                            allowlist_count, threshold);
}
