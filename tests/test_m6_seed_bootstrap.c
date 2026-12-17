#include "junq/beacon.h"
#include "junq/identity.h"
#include "junq/seed_history.h"
#include "junq/seedchain.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

#define BASE_MS 3600000u
#define CREATED_AT_MS (BASE_MS + 16000u)

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC9u;
    id.bytes[31] = tag;
    return id;
}

int main(void)
{
    junq_node_id source_id = make_id(1u);
    junq_node_id fresh_id = make_id(2u);
    junq_node_id wrong_id = make_id(3u);
    junq_identity source_identity;
    junq_identity fresh_identity;
    junq_identity wrong_identity;
    junq_beacon_config bc;
    junq_beacon *source = NULL;
    junq_beacon *fresh = NULL;
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_checkpoint decoded_cp;
    junq_seedchain_entry entries[8];
    junq_seedchain_entry decoded[8];
    junq_seedchain_allowlist_entry allowlist[1];
    junq_seedchain_allowlist_entry wrong_allow[1];
    junq_seedchain_entry head;
    uint8_t response[32768];
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t fresh_seed[JUNQ_HASH_SIZE];
    uint8_t tamper[JUNQ_HASH_SIZE];
    size_t response_len = 0u;
    size_t count = 0u;
    size_t source_count;
    uint32_t i;
    int fallback = -1;

    memset(&source_identity, 0, sizeof(source_identity));
    memset(&fresh_identity, 0, sizeof(fresh_identity));
    memset(&wrong_identity, 0, sizeof(wrong_identity));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&source_identity), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&fresh_identity), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&wrong_identity), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&source_id, &bc), JUNQ_OK);
    bc.identity = &source_identity;
    bc.epoch_ms = 15000u;
    bc.threshold = 1u;
    bc.max_participants = 1u;
    source = junq_beacon_new(&bc, NULL, NULL);
    JUNQ_TEST_CHECK(source != NULL);
    if (source == NULL) {
        goto cleanup;
    }
    {
        static const uint64_t times[5] = {BASE_MS, BASE_MS + 7500u,
                                          BASE_MS + 15000u,
                                          BASE_MS + 22500u,
                                          BASE_MS + 30000u};

        for (i = 0u; i < 5u; i++) {
            JUNQ_TEST_CHECK_EQ(junq_beacon_tick(source, times[i]), JUNQ_OK);
        }
    }
    source_count = junq_beacon_history_count(source);
    JUNQ_TEST_CHECK(source_count >= 2u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(source, 0u, &entries[0]),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(entries[0].epoch, 240u);
    JUNQ_TEST_CHECK_EQ(junq_beacon_chain_head(source, &head), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_init(&checkpoint,
                                                      head.epoch, head.hash),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_add_signer(
                           &checkpoint, &source_id, &source_identity),
                       JUNQ_OK);
    for (i = 0u; i < source_count; i++) {
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(source, i, &entries[i]),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_encode(
                           entries, source_count, &checkpoint, response,
                           sizeof(response), &response_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_decode(
                           response, response_len, decoded, 8u, &count,
                           &decoded_cp),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, source_count);
    memset(allowlist, 0, sizeof(allowlist));
    allowlist[0].node_id = source_id;
    memcpy(allowlist[0].sign_pk, source_identity.sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    memset(wrong_allow, 0, sizeof(wrong_allow));
    wrong_allow[0].node_id = wrong_id;
    memcpy(wrong_allow[0].sign_pk, wrong_identity.sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);

    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&fresh_id, &bc), JUNQ_OK);
    bc.identity = &fresh_identity;
    bc.epoch_ms = 15000u;
    bc.threshold = 1u;
    bc.max_participants = 1u;
    fresh = junq_beacon_new(&bc, NULL, NULL);
    JUNQ_TEST_CHECK(fresh != NULL);
    if (fresh == NULL) {
        goto cleanup;
    }
    /* Rejects: invalid args, wrong allowlist, tampered chain/checkpoint. */
    JUNQ_TEST_CHECK_EQ(junq_beacon_import_history(
                           NULL, decoded, count, &decoded_cp, allowlist, 1u,
                           1u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_import_history(
                           fresh, decoded, count, &decoded_cp, wrong_allow, 1u,
                           1u),
                       JUNQ_ERR_CRYPTO);
    JUNQ_TEST_CHECK_EQ(junq_beacon_import_history(
                           fresh, decoded, count, &decoded_cp, allowlist, 0u,
                           1u),
                       JUNQ_ERR_INVALID);
    memcpy(tamper, decoded[0].hash, sizeof(tamper));
    {
        junq_seedchain_entry saved = decoded[1];

        decoded[1].seed[0] ^= 0x01u;
        JUNQ_TEST_CHECK(junq_beacon_import_history(
                            fresh, decoded, count, &decoded_cp, allowlist, 1u,
                            1u) != JUNQ_OK);
        decoded[1] = saved;

        saved = decoded[0];
        decoded[0].prev_hash[0] = 1u;
        JUNQ_TEST_CHECK(junq_beacon_import_history(
                            fresh, decoded, count, &decoded_cp, allowlist, 1u,
                            1u) != JUNQ_OK);
        decoded[0] = saved;
    }
    (void)tamper;
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(fresh), 0u);

    /* Valid import: history resolves hour seed and chains new epochs. */
    JUNQ_TEST_CHECK_EQ(junq_beacon_import_history(
                           fresh, decoded, count, &decoded_cp, allowlist, 1u,
                           1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(fresh), count);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(source, 240u, seed_hour,
                                                  &fallback),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(fallback, 0);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(fresh, 240u, fresh_seed,
                                                  &fallback),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(seed_hour, fresh_seed, sizeof(seed_hour)) == 0);
    JUNQ_TEST_CHECK_EQ(junq_beacon_chain_head(fresh, &head), JUNQ_OK);
    {
        junq_seedchain_entry src_head;

        JUNQ_TEST_CHECK_EQ(junq_beacon_chain_head(source, &src_head),
                           JUNQ_OK);
        JUNQ_TEST_CHECK(memcmp(head.hash, src_head.hash, JUNQ_HASH_SIZE) == 0);
    }
    /* Import on non-empty beacon is rejected. */
    JUNQ_TEST_CHECK_EQ(junq_beacon_import_history(
                           fresh, decoded, count, &decoded_cp, allowlist, 1u,
                           1u),
                       JUNQ_ERR_STATE);

    /* Fresh beacon continues producing linked entries after import. */
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(fresh, BASE_MS + 30000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(fresh, BASE_MS + 37500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(fresh, BASE_MS + 45000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(fresh), count + 1u);
    {
        junq_seedchain_entry imported_last;
        junq_seedchain_entry next;

        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fresh, count - 1u,
                                                     &imported_last),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fresh, count, &next),
                           JUNQ_OK);
        JUNQ_TEST_CHECK(next.epoch > imported_last.epoch);
        JUNQ_TEST_CHECK(memcmp(next.prev_hash, imported_last.hash,
                               JUNQ_HASH_SIZE) == 0);
    }
    (void)CREATED_AT_MS;

cleanup:
    junq_beacon_free(source);
    junq_beacon_free(fresh);
    junq_identity_clear(&source_identity);
    junq_identity_clear(&fresh_identity);
    junq_identity_clear(&wrong_identity);
    return junq_test_finish("test_m6_seed_bootstrap");
}
