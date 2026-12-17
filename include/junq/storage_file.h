#ifndef JUNQ_STORAGE_FILE_H
#define JUNQ_STORAGE_FILE_H

#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Disk persistence v0 for blind storage:
 * - save_file exports JQST to a temporary sibling file, flushes/fsyncs it and
 *   atomically replaces path (rename / MoveFileEx REPLACE_EXISTING);
 * - load_file reads the file (bounded to 256 MiB) and imports it via
 *   junq_storage_import; returns NULL on IO/format errors.
 */
#define JUNQ_STORAGE_FILE_MAX_SIZE (256u * 1024u * 1024u)

junq_status junq_storage_save_file(const junq_storage *storage,
                                   const char *path);
junq_storage *junq_storage_load_file(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_STORAGE_FILE_H */
