#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "junq/junq.h"
#include "junq/seed_history.h"
#include "junq/seedchain.h"

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_hex32(const char *text, uint8_t out[JUNQ_HASH_SIZE])
{
    size_t i;

    if (text == NULL || strlen(text) != JUNQ_HASH_SIZE * 2u) {
        return 0;
    }
    for (i = 0u; i < JUNQ_HASH_SIZE; i++) {
        int hi = hex_val(text[2u * i]);
        int lo = hex_val(text[2u * i + 1u]);

        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

int main(int argc, char **argv)
{
    const char *out_path = NULL;
    const char *pub_path = NULL;
    const char *seed_hex = NULL;
    uint64_t epoch = 0u;
    int have_epoch = 0;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t zero_hash[JUNQ_HASH_SIZE];
    uint8_t node_id_bytes[JUNQ_NODE_ID_SIZE];
    junq_node_id node_id;
    junq_identity identity;
    junq_seedchain_entry entry;
    junq_seedchain_checkpoint checkpoint;
    uint8_t *response = NULL;
    size_t response_len = 0u;
    size_t cap;
    size_t cp_len;
    FILE *file;
    char hex[JUNQ_NODE_ID_TEXT_SIZE];
    int i;
    int rc = 1;

    memset(&identity, 0, sizeof(identity));
    memset(seed, 0, sizeof(seed));
    memset(zero_hash, 0, sizeof(zero_hash));
    memset(node_id_bytes, 0, sizeof(node_id_bytes));
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--pub") == 0 && i + 1 < argc) {
            pub_path = argv[++i];
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed_hex = argv[++i];
        } else if (strcmp(argv[i], "--epoch") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --epoch\n");
                return 2;
            }
            epoch = (uint64_t)value;
            have_epoch = 1;
        } else if (strcmp(argv[i], "--help") == 0) {
            puts("junq-seed-snapshot --out FILE --pub FILE --epoch N "
                 "[--seed HEX64]");
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (out_path == NULL || pub_path == NULL || !have_epoch || epoch == 0u) {
        fprintf(stderr,
                "usage: junq-seed-snapshot --out FILE --pub FILE --epoch N "
                "[--seed HEX64]\n");
        return 2;
    }
    if (seed_hex != NULL && !parse_hex32(seed_hex, seed)) {
        fprintf(stderr, "bad --seed (want 64 hex chars)\n");
        return 2;
    }
    if (junq_crypto_init() != JUNQ_OK) {
        fprintf(stderr, "crypto init failed\n");
        return 1;
    }
    if (junq_identity_generate(&identity) != JUNQ_OK) {
        fprintf(stderr, "identity generate failed\n");
        goto cleanup;
    }
    do {
        if (junq_random(node_id_bytes, sizeof(node_id_bytes)) != JUNQ_OK) {
            goto cleanup;
        }
    } while (node_id_bytes[0] == 0u);
    memcpy(node_id.bytes, node_id_bytes, sizeof(node_id.bytes));
    if (seed_hex == NULL &&
        junq_random(seed, sizeof(seed)) != JUNQ_OK) {
        goto cleanup;
    }
    if (junq_seedchain_entry_init(&entry, epoch, seed, zero_hash) !=
            JUNQ_OK ||
        junq_seedchain_checkpoint_init(&checkpoint, epoch, entry.hash) !=
            JUNQ_OK ||
        junq_seedchain_checkpoint_add_signer(&checkpoint, &node_id,
                                             &identity) != JUNQ_OK) {
        fprintf(stderr, "seedchain init failed\n");
        goto cleanup;
    }
    cp_len = JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
             (size_t)checkpoint.signer_count *
                 JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
    cap = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE +
          JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE + cp_len;
    response = (uint8_t *)calloc(1u, cap);
    if (response == NULL ||
        junq_seed_history_response_encode(&entry, 1u, &checkpoint, response,
                                          cap, &response_len) != JUNQ_OK) {
        fprintf(stderr, "snapshot encode failed\n");
        goto cleanup;
    }
    file = fopen(out_path, "wb");
    if (file == NULL || fwrite(response, 1u, response_len, file) !=
                            response_len ||
        fflush(file) != 0) {
        if (file != NULL) {
            (void)fclose(file);
        }
        fprintf(stderr, "cannot write %s\n", out_path);
        goto cleanup;
    }
    (void)fclose(file);
    if (junq_identity_public_save(pub_path, &identity) != JUNQ_OK) {
        fprintf(stderr, "cannot write %s\n", pub_path);
        goto cleanup;
    }
    memset(hex, 0, sizeof(hex));
    if (junq_node_id_to_hex(&node_id, hex) == JUNQ_OK) {
        printf("node_id=%s\npub=%s\nout=%s\nbytes=%zu\n", hex, pub_path,
               out_path, response_len);
    }
    rc = 0;

cleanup:
    free(response);
    junq_identity_clear(&identity);
    return rc;
}
