#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "cli_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <conio.h>
#include <direct.h>
#include <io.h>
#include <windows.h>
#else
#include <sys/select.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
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

#ifdef _WIN32
static char line_buf[512];
static size_t line_len;

int junq_cli_poll_line(char *out, size_t cap)
{
    if (out == NULL || cap == 0u) {
        return 0;
    }
    if (!_isatty(_fileno(stdin))) {
        HANDLE in_handle = (HANDLE)_get_osfhandle(_fileno(stdin));
        DWORD available = 0u;

        if (in_handle != INVALID_HANDLE_VALUE &&
            PeekNamedPipe(in_handle, NULL, 0u, NULL, &available, NULL)) {
            if (available == 0u) {
                return 0;
            }
        }
        if (fgets(out, (int)cap, stdin) == NULL) {
            return -1;
        }
        out[strcspn(out, "\r\n")] = '\0';
        return 1;
    }
    while (_kbhit()) {
        int ch = _getch();

        if (ch == '\r' || ch == '\n') {
            fputc('\n', stdout);
            fflush(stdout);
            line_buf[line_len] = '\0';
            if (cap != 0u) {
                size_t n = line_len < cap - 1u ? line_len : cap - 1u;

                memcpy(out, line_buf, n);
                out[n] = '\0';
            }
            line_len = 0u;
            return 1;
        }
        if (ch == 8 || ch == 127) {
            if (line_len != 0u) {
                line_len--;
                fputs("\b \b", stdout);
                fflush(stdout);
            }
            continue;
        }
        if (ch >= 32 && ch < 127 && line_len + 1u < sizeof(line_buf)) {
            line_buf[line_len++] = (char)ch;
            fputc(ch, stdout);
            fflush(stdout);
        }
    }
    return 0;
}
#else
int junq_cli_poll_line(char *out, size_t cap)
{
    fd_set set;
    struct timeval tv;
    int ready;

    if (out == NULL || cap == 0u) {
        return 0;
    }
    FD_ZERO(&set);
    FD_SET(STDIN_FILENO, &set);
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    ready = select(STDIN_FILENO + 1, &set, NULL, NULL, &tv);
    if (ready <= 0) {
        return 0;
    }
    if (fgets(out, (int)cap, stdin) == NULL) {
        return -1;
    }
    out[strcspn(out, "\r\n")] = '\0';
    return 1;
}
#endif
