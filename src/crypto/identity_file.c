#include "junq/identity_file.h"

#include <stdio.h>
#include <string.h>

#include "junq/crypto.h"

#define JUNQ_IDENTITY_FILE_MAGIC "JQID1"
#define JUNQ_IDENTITY_FILE_MAGIC_LEN 5u
#define JUNQ_IDENTITY_FILE_VERSION 1u
#define JUNQ_IDENTITY_FILE_HEADER 48u
#define JUNQ_IDENTITY_FILE_MAX 20000u
#define JUNQ_IDENTITY_ARGON_MEM_KIB 65536u
#define JUNQ_IDENTITY_ARGON_ITER 3u
#define JUNQ_IDENTITY_ARGON_LANES 1u

#define JUNQ_IDENTITY_OFF_VERSION 5u
#define JUNQ_IDENTITY_OFF_MEM 6u
#define JUNQ_IDENTITY_OFF_ITER 10u
#define JUNQ_IDENTITY_OFF_LANES 14u
#define JUNQ_IDENTITY_OFF_SALT 18u
#define JUNQ_IDENTITY_OFF_NONCE 34u
#define JUNQ_IDENTITY_OFF_LEN 46u

#define JUNQ_PUBLIC_MAGIC "JQPUB1\n"

static void wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static int hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (in == NULL || out == NULL) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        out[i * 2u] = digits[in[i] >> 4];
        out[i * 2u + 1u] = digits[in[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
    return 1;
}

static int hex_digit(char c)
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

static int hex_decode(const char *in, uint8_t *out, size_t len)
{
    size_t i;

    if (in == NULL || out == NULL || strlen(in) != len * 2u) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        int hi = hex_digit(in[i * 2u]);
        int lo = hex_digit(in[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static junq_status read_file(const char *path, uint8_t *out, size_t cap,
                             size_t *out_len)
{
    FILE *file;
    size_t got;

    if (path == NULL || out == NULL || out_len == NULL) {
        return JUNQ_ERR_INVALID;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    got = fread(out, 1u, cap, file);
    if (ferror(file)) {
        fclose(file);
        return JUNQ_ERR_IO;
    }
    if (!feof(file) || got == 0u) {
        fclose(file);
        return got == 0u ? JUNQ_ERR_INVALID : JUNQ_ERR_LIMIT;
    }
    fclose(file);
    *out_len = got;
    return JUNQ_OK;
}

junq_status junq_identity_save(const char *path,
                               const junq_identity *identity,
                               const char *passphrase)
{
    uint8_t file[JUNQ_IDENTITY_FILE_MAX];
    uint8_t plain[JUNQ_HYBRID_SIGN_PUBLIC_SIZE +
                  JUNQ_HYBRID_SIGN_SECRET_SIZE +
                  JUNQ_HYBRID_KEM_PUBLIC_SIZE +
                  JUNQ_HYBRID_KEM_SECRET_SIZE + 8u];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    uint8_t salt[16];
    size_t plain_len = 0u;
    size_t cipher_len = 0u;
    size_t pos = JUNQ_IDENTITY_FILE_HEADER;
    FILE *out;
    junq_status status;

    if (path == NULL || identity == NULL || passphrase == NULL ||
        passphrase[0] == '\0' || !junq_identity_is_complete(identity)) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(plain + plain_len, identity->sign_pk, identity->sign_pk_len);
    plain_len += identity->sign_pk_len;
    memcpy(plain + plain_len, identity->sign_sk, identity->sign_sk_len);
    plain_len += identity->sign_sk_len;
    memcpy(plain + plain_len, identity->kem_pk, identity->kem_pk_len);
    plain_len += identity->kem_pk_len;
    memcpy(plain + plain_len, identity->kem_sk, identity->kem_sk_len);
    plain_len += identity->kem_sk_len;

    memset(file, 0, JUNQ_IDENTITY_FILE_HEADER);
    memcpy(file, JUNQ_IDENTITY_FILE_MAGIC, JUNQ_IDENTITY_FILE_MAGIC_LEN);
    file[JUNQ_IDENTITY_OFF_VERSION] = JUNQ_IDENTITY_FILE_VERSION;
    wr32(file + JUNQ_IDENTITY_OFF_MEM, JUNQ_IDENTITY_ARGON_MEM_KIB);
    wr32(file + JUNQ_IDENTITY_OFF_ITER, JUNQ_IDENTITY_ARGON_ITER);
    wr32(file + JUNQ_IDENTITY_OFF_LANES, JUNQ_IDENTITY_ARGON_LANES);
    status = junq_random(salt, sizeof(salt));
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    memcpy(file + JUNQ_IDENTITY_OFF_SALT, salt, sizeof(salt));
    status = junq_random(nonce, sizeof(nonce));
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    memcpy(file + JUNQ_IDENTITY_OFF_NONCE, nonce, sizeof(nonce));
    status = junq_argon2id((const uint8_t *)passphrase, strlen(passphrase),
                           salt, sizeof(salt), JUNQ_IDENTITY_ARGON_ITER,
                           JUNQ_IDENTITY_ARGON_MEM_KIB,
                           JUNQ_IDENTITY_ARGON_LANES, key, sizeof(key));
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    cipher_len = plain_len + JUNQ_TAG_SIZE;
    if (cipher_len > 0xFFFFu ||
        JUNQ_IDENTITY_FILE_HEADER + cipher_len > sizeof(file)) {
        status = JUNQ_ERR_LIMIT;
        goto cleanup;
    }
    wr16(file + JUNQ_IDENTITY_OFF_LEN, (uint16_t)cipher_len);
    {
        size_t cap = sizeof(file) - JUNQ_IDENTITY_FILE_HEADER;

        status = junq_aead_seal(
            key, nonce, file, JUNQ_IDENTITY_FILE_HEADER, plain, plain_len,
            file + JUNQ_IDENTITY_FILE_HEADER, &cap);
        if (status == JUNQ_OK && cap != cipher_len) {
            status = JUNQ_ERR_STATE;
        }
        cipher_len = cap;
    }
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    pos = JUNQ_IDENTITY_FILE_HEADER + cipher_len;
    out = fopen(path, "wb");
    if (out == NULL) {
        status = JUNQ_ERR_IO;
        goto cleanup;
    }
    if (fwrite(file, 1u, pos, out) != pos) {
        fclose(out);
        status = JUNQ_ERR_IO;
        goto cleanup;
    }
    if (fclose(out) != 0) {
        status = JUNQ_ERR_IO;
        goto cleanup;
    }
    status = JUNQ_OK;

cleanup:
    junq_secure_zero(plain, sizeof(plain));
    junq_secure_zero(key, sizeof(key));
    return status;
}

junq_status junq_identity_load(const char *path, const char *passphrase,
                               junq_identity *identity)
{
    uint8_t file[JUNQ_IDENTITY_FILE_MAX];
    uint8_t plain[JUNQ_HYBRID_SIGN_PUBLIC_SIZE +
                  JUNQ_HYBRID_SIGN_SECRET_SIZE +
                  JUNQ_HYBRID_KEM_PUBLIC_SIZE +
                  JUNQ_HYBRID_KEM_SECRET_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    size_t file_len = 0u;
    size_t plain_len = sizeof(plain);
    uint32_t mem_kib;
    uint32_t iterations;
    uint32_t lanes;
    uint16_t cipher_len;
    size_t pos = 0u;
    junq_status status;

    if (path == NULL || passphrase == NULL || identity == NULL ||
        passphrase[0] == '\0') {
        return JUNQ_ERR_INVALID;
    }
    memset(identity, 0, sizeof(*identity));
    status = read_file(path, file, sizeof(file), &file_len);
    if (status != JUNQ_OK) {
        return status;
    }
    if (file_len < JUNQ_IDENTITY_FILE_HEADER +
                       JUNQ_HYBRID_SIGN_PUBLIC_SIZE +
                       JUNQ_HYBRID_SIGN_SECRET_SIZE +
                       JUNQ_HYBRID_KEM_PUBLIC_SIZE +
                       JUNQ_HYBRID_KEM_SECRET_SIZE ||
        memcmp(file, JUNQ_IDENTITY_FILE_MAGIC, JUNQ_IDENTITY_FILE_MAGIC_LEN) ||
        file[JUNQ_IDENTITY_OFF_VERSION] != JUNQ_IDENTITY_FILE_VERSION) {
        status = JUNQ_ERR_INVALID;
        goto cleanup;
    }
    mem_kib = rd32(file + JUNQ_IDENTITY_OFF_MEM);
    iterations = rd32(file + JUNQ_IDENTITY_OFF_ITER);
    lanes = rd32(file + JUNQ_IDENTITY_OFF_LANES);
    cipher_len = rd16(file + JUNQ_IDENTITY_OFF_LEN);
    if (mem_kib == 0u || mem_kib > 1048576u || iterations == 0u ||
        iterations > 16u || lanes == 0u || lanes > 4u ||
        JUNQ_IDENTITY_FILE_HEADER + (size_t)cipher_len != file_len) {
        status = JUNQ_ERR_INVALID;
        goto cleanup;
    }
    status = junq_argon2id(
        (const uint8_t *)passphrase, strlen(passphrase),
        file + JUNQ_IDENTITY_OFF_SALT, 16u, iterations, mem_kib, lanes, key,
        sizeof(key));
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_aead_open(key, file + JUNQ_IDENTITY_OFF_NONCE, file,
                            JUNQ_IDENTITY_FILE_HEADER,
                            file + JUNQ_IDENTITY_FILE_HEADER, cipher_len,
                            plain, &plain_len);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    if (plain_len < JUNQ_HYBRID_SIGN_PUBLIC_SIZE +
                        JUNQ_HYBRID_SIGN_SECRET_SIZE +
                        JUNQ_HYBRID_KEM_PUBLIC_SIZE +
                        JUNQ_HYBRID_KEM_SECRET_SIZE) {
        status = JUNQ_ERR_INVALID;
        goto cleanup;
    }
    memcpy(identity->sign_pk, plain + pos, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    identity->sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    pos += JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    memcpy(identity->sign_sk, plain + pos, JUNQ_HYBRID_SIGN_SECRET_SIZE);
    identity->sign_sk_len = JUNQ_HYBRID_SIGN_SECRET_SIZE;
    pos += JUNQ_HYBRID_SIGN_SECRET_SIZE;
    memcpy(identity->kem_pk, plain + pos, JUNQ_HYBRID_KEM_PUBLIC_SIZE);
    identity->kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    pos += JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    memcpy(identity->kem_sk, plain + pos, JUNQ_HYBRID_KEM_SECRET_SIZE);
    identity->kem_sk_len = JUNQ_HYBRID_KEM_SECRET_SIZE;
    if (!junq_identity_is_complete(identity) ||
        plain_len != JUNQ_HYBRID_SIGN_PUBLIC_SIZE +
                        JUNQ_HYBRID_SIGN_SECRET_SIZE +
                        JUNQ_HYBRID_KEM_PUBLIC_SIZE +
                        JUNQ_HYBRID_KEM_SECRET_SIZE) {
        status = JUNQ_ERR_INVALID;
        goto cleanup;
    }
    status = JUNQ_OK;

cleanup:
    junq_secure_zero(plain, sizeof(plain));
    junq_secure_zero(key, sizeof(key));
    if (status != JUNQ_OK) {
        junq_identity_clear(identity);
    }
    return status;
}

junq_status junq_identity_public_save(const char *path,
                                      const junq_identity *identity)
{
    char sign_hex[JUNQ_HYBRID_SIGN_PUBLIC_SIZE * 2u + 1u];
    char kem_hex[JUNQ_HYBRID_KEM_PUBLIC_SIZE * 2u + 1u];
    FILE *file;

    if (path == NULL || !junq_identity_has_public(identity)) {
        return JUNQ_ERR_INVALID;
    }
    if (!hex_encode(identity->sign_pk, JUNQ_HYBRID_SIGN_PUBLIC_SIZE,
                    sign_hex) ||
        !hex_encode(identity->kem_pk, JUNQ_HYBRID_KEM_PUBLIC_SIZE,
                    kem_hex)) {
        return JUNQ_ERR_INVALID;
    }
    file = fopen(path, "wb");
    if (file == NULL) {
        return JUNQ_ERR_IO;
    }
    if (fprintf(file, "%s%s\n%s\n", JUNQ_PUBLIC_MAGIC, sign_hex, kem_hex) < 0) {
        fclose(file);
        return JUNQ_ERR_IO;
    }
    return (fclose(file) == 0) ? JUNQ_OK : JUNQ_ERR_IO;
}

junq_status junq_identity_public_load(const char *path,
                                      junq_identity *identity)
{
    FILE *file;
    char magic[8];
    char sign_hex[JUNQ_HYBRID_SIGN_PUBLIC_SIZE * 2u + 2u];
    char kem_hex[JUNQ_HYBRID_KEM_PUBLIC_SIZE * 2u + 2u];

    if (path == NULL || identity == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(identity, 0, sizeof(*identity));
    file = fopen(path, "rb");
    if (file == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (fgets(magic, sizeof(magic), file) == NULL ||
        strcmp(magic, JUNQ_PUBLIC_MAGIC) != 0 ||
        fgets(sign_hex, sizeof(sign_hex), file) == NULL ||
        fgets(kem_hex, sizeof(kem_hex), file) == NULL) {
        fclose(file);
        return JUNQ_ERR_INVALID;
    }
    fclose(file);
    {
        size_t sign_len = strlen(sign_hex);
        size_t kem_len = strlen(kem_hex);

        if (sign_len != 0u && sign_hex[sign_len - 1u] == '\n') {
            sign_hex[--sign_len] = '\0';
        }
        if (kem_len != 0u && kem_hex[kem_len - 1u] == '\n') {
            kem_hex[--kem_len] = '\0';
        }
    }
    if (!hex_decode(sign_hex, identity->sign_pk,
                    JUNQ_HYBRID_SIGN_PUBLIC_SIZE) ||
        !hex_decode(kem_hex, identity->kem_pk,
                    JUNQ_HYBRID_KEM_PUBLIC_SIZE)) {
        junq_identity_clear(identity);
        return JUNQ_ERR_INVALID;
    }
    identity->sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    identity->kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    return JUNQ_OK;
}
