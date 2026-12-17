#include "junq/beacon.h"
#include "junq/seedchain.h"

#include <string.h>

#include "junq/identity.h"
#include "test.h"

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC1u;
    id.bytes[31] = tag;
    return id;
}

static void test_epoch_alignment(void)
{
    uint64_t epoch = 0u;

    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(0u, 15000u, &epoch), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 0u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(14999u, 15000u, &epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 0u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(15000u, 15000u, &epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 1u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(30000u, 15000u, &epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 2u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(45000u, 15000u, &epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 3u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(59999u, 15000u, &epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 3u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(60000u, 15000u, &epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(epoch, 4u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(60000u, 0u, &epoch),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_epoch_at(60000u, 15000u, NULL),
                       JUNQ_ERR_INVALID);
}

static void test_beacon_history_chain(void)
{
    /* 1700000025000 is divisible by 15000: epoch starts at 15s boundary. */
    const uint64_t base_ms = 1700000025000ull;
    const uint64_t epoch_ms = 15000u;
    const uint64_t base_epoch = base_ms / epoch_ms;
    junq_node_id id = make_id(1u);
    junq_identity identity;
    junq_beacon_config config;
    junq_beacon *beacon;
    junq_seedchain_entry entries[10];
    junq_seedchain_entry head;
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_allowlist_entry allow[3];
    uint8_t zero_hash[JUNQ_SEEDCHAIN_HASH_SIZE];
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t tampered_seed[JUNQ_SEEDCHAIN_HASH_SIZE];
    size_t i;

    memset(zero_hash, 0, sizeof(zero_hash));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &config), JUNQ_OK);
    config.identity = &identity;
    config.epoch_ms = epoch_ms;
    config.threshold = 1u;
    config.max_participants = 1u;
    beacon = junq_beacon_new(&config, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        junq_identity_clear(&identity);
        return;
    }

    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(beacon), 0u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_chain_head(beacon, &head),
                       JUNQ_ERR_NOT_FOUND);

    for (i = 0u; i < 10u; i++) {
        uint64_t start = base_ms + (uint64_t)i * epoch_ms;

        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, start), JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, start + epoch_ms / 2u),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, start + epoch_ms),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_current_epoch(beacon), base_epoch + 10u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(beacon), 10u);
    for (i = 0u; i < 10u; i++) {
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(beacon, i,
                                                     &entries[i]),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(entries[i].epoch, base_epoch + i);
        if (i == 0u) {
            JUNQ_TEST_CHECK(memcmp(entries[i].prev_hash, zero_hash,
                                   JUNQ_SEEDCHAIN_HASH_SIZE) == 0);
        } else {
            JUNQ_TEST_CHECK(memcmp(entries[i].prev_hash,
                                   entries[i - 1u].hash,
                                   JUNQ_SEEDCHAIN_HASH_SIZE) == 0);
        }
        JUNQ_TEST_CHECK_EQ(junq_seedchain_entry_verify(
                               (i == 0u) ? zero_hash
                                         : entries[i - 1u].hash,
                               &entries[i]),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(beacon, 10u, &head),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_beacon_chain_head(beacon, &head), JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(head.hash, entries[9].hash,
                           JUNQ_SEEDCHAIN_HASH_SIZE) == 0);

    /* Epoch 0 is older than the 8-entry fast ring and is served by history. */
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacon, base_epoch, seed,
                                                  NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(seed, entries[0].seed,
                           JUNQ_BEACON_SEED_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(
                           beacon, base_epoch + 10u, seed, NULL),
                       JUNQ_ERR_NOT_FOUND);

    /* One checkpoint signature verifies the whole linked history. */
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_init(
                           &checkpoint, entries[9].epoch, entries[9].hash),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &id, &identity),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &id, &identity),
                       JUNQ_ERR_STATE);
    memset(allow, 0, sizeof(allow));
    allow[0].node_id = id;
    memcpy(allow[0].sign_pk, identity.sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 10u, 0u, zero_hash, &checkpoint, allow,
                           1u, 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries + 3u, 7u, 0u, entries[2].hash,
                           &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries + 3u, 7u, entries[3].epoch,
                           entries[3].hash, &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);

    /* Tampered entry, broken link, wrong anchor and bad signature fail. */
    entries[4].seed[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 10u, 0u, zero_hash, &checkpoint, allow,
                           1u, 1u),
                       JUNQ_ERR_CRYPTO);
    entries[4].seed[0] ^= 0x01u;
    entries[5].prev_hash[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 10u, 0u, zero_hash, &checkpoint, allow,
                           1u, 1u),
                       JUNQ_ERR_CRYPTO);
    entries[5].prev_hash[0] ^= 0x01u;
    tampered_seed[0] = 0x01u;
    JUNQ_TEST_CHECK(junq_seedchain_verify_history(
                        entries, 10u, 0u, tampered_seed, &checkpoint, allow,
                        1u, 1u) != JUNQ_OK);
    checkpoint.signers[0].signature[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 10u, 0u, zero_hash, &checkpoint, allow,
                           1u, 1u),
                       JUNQ_ERR_CRYPTO);
    checkpoint.signers[0].signature[0] ^= 0x01u;

    /* Decreasing epoch order is rejected. */
    {
        junq_seedchain_entry swapped[2];

        swapped[0] = entries[2];
        swapped[1] = entries[1];
        JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                               swapped, 2u, entries[1].epoch,
                               entries[1].hash, &checkpoint, allow, 1u, 1u),
                           JUNQ_ERR_INVALID);
    }
    /* Anchor as first entry requires the trusted hash to match. */
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 10u, entries[0].epoch, entries[0].hash,
                           &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 0u, entries[9].epoch, entries[9].hash,
                           &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           entries, 0u, entries[9].epoch, entries[8].hash,
                           &checkpoint, allow, 1u, 1u),
                       JUNQ_ERR_CRYPTO);

    junq_beacon_free(beacon);
    junq_identity_clear(&identity);
}

static void test_checkpoint_quorum(void)
{
    junq_node_id ids[3];
    junq_identity identities[3];
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_allowlist_entry allow[3];
    uint8_t head_hash[JUNQ_SEEDCHAIN_HASH_SIZE];
    uint8_t bad_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    size_t i;

    memset(head_hash, 0x5Au, sizeof(head_hash));
    memset(bad_pk, 0, sizeof(bad_pk));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    for (i = 0u; i < 3u; i++) {
        ids[i] = make_id((uint8_t)(10u + i));
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]),
                           JUNQ_OK);
        memset(&allow[i], 0, sizeof(allow[i]));
        allow[i].node_id = ids[i];
        memcpy(allow[i].sign_pk, identities[i].sign_pk,
               JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    }
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_init(
                           &checkpoint, 123u, head_hash),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 3u, 2u),
                       JUNQ_ERR_AGAIN);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &ids[0], &identities[0]),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &ids[1], &identities[1]),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 3u, 2u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 3u, 3u),
                       JUNQ_ERR_AGAIN);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 3u, 0u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, NULL, 0u, 2u),
                       JUNQ_OK);

    /* Signer not in allowlist or with mismatched key is rejected. */
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 1u, 2u),
                       JUNQ_ERR_CRYPTO);
    memcpy(allow[1].sign_pk, bad_pk, sizeof(bad_pk));
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 3u, 2u),
                       JUNQ_ERR_CRYPTO);
    memcpy(allow[1].sign_pk, identities[1].sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);

    /* Duplicate signer entry in a decoded checkpoint is rejected. */
    checkpoint.signers[1] = checkpoint.signers[0];
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, allow, 3u, 2u),
                       JUNQ_ERR_CRYPTO);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_init(
                           &checkpoint, 123u, head_hash),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &ids[0], &identities[0]),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &ids[1], &identities[1]),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &ids[2], &identities[2]),
                       JUNQ_OK);
    memset(&checkpoint.signers[2].node_id, 0,
           sizeof(checkpoint.signers[2].node_id));
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                           &checkpoint, NULL, 0u, 2u),
                       JUNQ_ERR_CRYPTO);

    for (i = 0u; i < 3u; i++) {
        junq_identity_clear(&identities[i]);
    }
}

static void test_invalid(void)
{
    junq_seedchain_entry entry;
    junq_seedchain_checkpoint checkpoint;
    uint8_t hash[JUNQ_HASH_SIZE];
    uint8_t zeros[JUNQ_HASH_SIZE];

    memset(zeros, 0, sizeof(zeros));
    JUNQ_TEST_CHECK_EQ(junq_seedchain_entry_hash(NULL, 1u, zeros, hash),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_entry_hash(zeros, 1u, zeros, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_entry_init(NULL, 1u, zeros, zeros),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_entry_init(&entry, 1u, zeros, zeros),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_entry_verify(NULL, &entry),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_digest(1u, zeros, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_init(NULL, 1u, zeros),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_init(&checkpoint, 1u,
                                                      zeros),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, NULL, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           NULL, 0u, 0u, zeros, NULL, NULL, 0u, 1u),
                       JUNQ_ERR_INVALID);
}

int main(void)
{
    test_epoch_alignment();
    test_beacon_history_chain();
    test_checkpoint_quorum();
    test_invalid();
    return junq_test_finish("test_seedchain");
}
