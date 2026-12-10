#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "cli_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <time.h>
#endif

int junq_cli_sleep_ms(unsigned ms)
{
#ifdef _WIN32
    Sleep((DWORD)ms);
    return 0;
#else
    struct timespec ts;

    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    return nanosleep(&ts, NULL) == 0 ? 0 : -1;
#endif
}

int junq_cli_mkdir(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
#ifdef _WIN32
    return _mkdir(path);
#else
    return mkdir(path, 0700);
#endif
}

const char *junq_cli_passphrase(const char *env_name)
{
    const char *value;

    if (env_name == NULL || env_name[0] == '\0') {
        return NULL;
    }
    value = getenv(env_name);
    return (value != NULL && value[0] != '\0') ? value : NULL;
}

int junq_cli_path_join(char *out, size_t cap, const char *dir,
                       const char *name)
{
    size_t dir_len;
    size_t name_len;

    if (out == NULL || dir == NULL || name == NULL || cap == 0u) {
        return 0;
    }
    dir_len = strlen(dir);
    name_len = strlen(name);
    if (dir_len + name_len + 2u > cap) {
        return 0;
    }
    memcpy(out, dir, dir_len);
    if (dir_len != 0u && out[dir_len - 1u] != '/' &&
        out[dir_len - 1u] != '\\') {
        out[dir_len++] = '/';
    }
    memcpy(out + dir_len, name, name_len + 1u);
    return 1;
}

int junq_cli_hex_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (in == NULL || out == NULL || cap < len * 2u + 1u) {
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

int junq_cli_hex_decode(const char *in, uint8_t *out, size_t len)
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

void junq_cli_print_hex(const char *name, const uint8_t *data, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (name != NULL) {
        fputs(name, stdout);
        fputc('=', stdout);
    }
    if (data != NULL) {
        for (i = 0u; i < len; i++) {
            fputc(digits[data[i] >> 4], stdout);
            fputc(digits[data[i] & 0x0fu], stdout);
        }
    }
    fputc('\n', stdout);
}
