#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "junq/storage_file.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

static junq_status junq_storage_temp_path(const char *path, char *out,
                                          size_t cap)
{
    size_t len;

    if (path == NULL || out == NULL || path[0] == '\0') {
        return JUNQ_ERR_INVALID;
    }
    len = strlen(path);
    if (len + 5u > cap) {
        return JUNQ_ERR_LIMIT;
    }
    memcpy(out, path, len);
    memcpy(out + len, ".tmp", 5u);
    return JUNQ_OK;
}

junq_status junq_storage_save_file(const junq_storage *storage,
                                   const char *path)
{
    char tmp_path[1024];
    uint8_t *data = NULL;
    size_t size = 0u;
    size_t written = 0u;
    FILE *file = NULL;
    junq_status status;

    if (storage == NULL || path == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_temp_path(path, tmp_path, sizeof(tmp_path));
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_export_size(storage, &size);
    if (status != JUNQ_OK) {
        return status;
    }
    if (size == 0u || size > JUNQ_STORAGE_FILE_MAX_SIZE) {
        return JUNQ_ERR_LIMIT;
    }
    data = (uint8_t *)malloc(size);
    if (data == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    status = junq_storage_export(storage, data, size, &written);
    if (status != JUNQ_OK || written != size) {
        free(data);
        return (status != JUNQ_OK) ? status : JUNQ_ERR_STATE;
    }
    file = fopen(tmp_path, "wb");
    if (file == NULL) {
        free(data);
        return JUNQ_ERR_IO;
    }
    if (fwrite(data, 1u, size, file) != size || fflush(file) != 0) {
        (void)fclose(file);
        (void)remove(tmp_path);
        free(data);
        return JUNQ_ERR_IO;
    }
#if defined(_WIN32)
    if (_commit(_fileno(file)) != 0) {
        (void)fclose(file);
        (void)remove(tmp_path);
        free(data);
        return JUNQ_ERR_IO;
    }
#else
    if (fsync(fileno(file)) != 0) {
        (void)fclose(file);
        (void)remove(tmp_path);
        free(data);
        return JUNQ_ERR_IO;
    }
#endif
    if (fclose(file) != 0) {
        (void)remove(tmp_path);
        free(data);
        return JUNQ_ERR_IO;
    }
#if defined(_WIN32)
    if (!MoveFileExA(tmp_path, path,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        (void)remove(tmp_path);
        free(data);
        return JUNQ_ERR_IO;
    }
#else
    if (rename(tmp_path, path) != 0) {
        (void)remove(tmp_path);
        free(data);
        return JUNQ_ERR_IO;
    }
#endif
    junq_secure_zero(data, size);
    free(data);
    return JUNQ_OK;
}

junq_storage *junq_storage_load_file(const char *path)
{
    FILE *file;
    long file_len;
    size_t size;
    uint8_t *data;
    size_t got;
    junq_storage *storage;

    if (path == NULL || path[0] == '\0') {
        return NULL;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0L, SEEK_END) != 0) {
        (void)fclose(file);
        return NULL;
    }
    file_len = ftell(file);
    if (file_len <= 0 || (unsigned long)file_len > JUNQ_STORAGE_FILE_MAX_SIZE) {
        (void)fclose(file);
        return NULL;
    }
    size = (size_t)file_len;
    if (fseek(file, 0L, SEEK_SET) != 0) {
        (void)fclose(file);
        return NULL;
    }
    data = (uint8_t *)malloc(size);
    if (data == NULL) {
        (void)fclose(file);
        return NULL;
    }
    got = fread(data, 1u, size, file);
    (void)fclose(file);
    if (got != size) {
        junq_secure_zero(data, size);
        free(data);
        return NULL;
    }
    storage = junq_storage_import(data, size);
    junq_secure_zero(data, size);
    free(data);
    return storage;
}
