#ifndef _WIN32
#define _POSIX_C_SOURCE 200112L
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET junq_socket;
#define JUNQ_INVALID_SOCKET INVALID_SOCKET
#define junq_close_socket closesocket
#else
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int junq_socket;
#define JUNQ_INVALID_SOCKET (-1)
#define junq_close_socket close
#endif

#include "junq/junq.h"

#define JUNQCTL_MAX_URL 512u
#define JUNQCTL_MAX_RESPONSE (2u * 1024u * 1024u)

typedef struct junqctl_options {
    const char *base_url;
    const char *token;
    const char *cookie;
    const char *command;
    const char *args[4];
    size_t arg_count;
    int instant;
    int cover;
    int pow_bits;
    int hops;
} junqctl_options;

static void print_help(void)
{
    puts("junqctl — local REST/SSE client for junq web UI\n"
         "\n"
         "Usage: junqctl [options] COMMAND [args]\n"
         "\n"
         "Options:\n"
         "  --url URL       Base URL (default: $JUNQ_API_URL or http://127.0.0.1:8080)\n"
         "  --token TOKEN   Bearer token (default: $JUNQ_API_TOKEN)\n"
         "  --cookie STR    Cookie header (default: $JUNQ_SESSION_COOKIE)\n"
         "  --instant       send: request instant relay mode\n"
         "  --cover         send: enable cover cells\n"
         "  --pow-bits N    send: PoW difficulty 0..4 (default 0)\n"
         "  --hops N        send: desired auto-route hops 1..3 (default 3)\n"
         "  --help          show this help\n"
         "  --version       print version\n"
         "\n"
         "Commands:\n"
         "  status          GET /api/state (or /api/status without auth)\n"
         "  send CHAT TEXT  POST /api/chats/CHAT/messages\n"
         "  events          GET /api/events (SSE stream)\n"
         "  metrics         GET /api/metrics (Prometheus text)\n"
         "  doctor          GET /api/doctor (requires session cookie)\n"
         "\n"
         "Examples:\n"
         "  junqctl --token \"$JUNQ_API_TOKEN\" status\n"
         "  junqctl --token \"$JUNQ_API_TOKEN\" send alexey \"привет\" --instant --pow-bits 1\n"
         "  junqctl --cookie \"junq_session=...\" doctor");
}

static int parse_base_url(const char *url, char *host, size_t host_cap,
                          char *port, size_t port_cap, char *base_path,
                          size_t base_cap)
{
    const char *p;
    const char *host_start;
    const char *host_end;
    size_t host_len;

    if (url == NULL || strncmp(url, "http://", 7u) != 0) {
        return 0;
    }
    p = url + 7u;
    if (*p == '[') {
        host_start = p + 1;
        host_end = strchr(host_start, ']');
        if (host_end == NULL) {
            return 0;
        }
        p = host_end + 1;
    } else {
        host_start = p;
        while (*p != '\0' && *p != ':' && *p != '/') {
            p++;
        }
        host_end = p;
    }
    host_len = (size_t)(host_end - host_start);
    if (host_len == 0u || host_len >= host_cap) {
        return 0;
    }
    memcpy(host, host_start, host_len);
    host[host_len] = '\0';
    if (*p == ':') {
        const char *port_start = ++p;

        while (*p != '\0' && *p != '/') {
            p++;
        }
        if (p == port_start || (size_t)(p - port_start) >= port_cap) {
            return 0;
        }
        memcpy(port, port_start, (size_t)(p - port_start));
        port[p - port_start] = '\0';
    } else {
        snprintf(port, port_cap, "80");
    }
    if (*p == '/') {
        size_t len = strlen(p);

        while (len > 0u && p[len - 1u] == '/') {
            len--;
        }
        if (len >= base_cap) {
            return 0;
        }
        memcpy(base_path, p, len);
        base_path[len] = '\0';
    } else if (*p != '\0') {
        return 0;
    } else {
        base_path[0] = '\0';
    }
    return 1;
}

static junq_socket connect_tcp(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *it;
    junq_socket sock = JUNQ_INVALID_SOCKET;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &result) != 0) {
        return JUNQ_INVALID_SOCKET;
    }
    for (it = result; it != NULL; it = it->ai_next) {
        sock = (junq_socket)socket(it->ai_family, it->ai_socktype,
                                   it->ai_protocol);
        if (sock == JUNQ_INVALID_SOCKET) {
            continue;
        }
        if (connect(sock, it->ai_addr, (int)it->ai_addrlen) == 0) {
            break;
        }
        junq_close_socket(sock);
        sock = JUNQ_INVALID_SOCKET;
    }
    freeaddrinfo(result);
    return sock;
}

static int send_all(junq_socket sock, const char *data, size_t len)
{
    size_t sent = 0u;

    while (sent < len) {
        int chunk = (int)((len - sent > 65536u) ? 65536u : (len - sent));
        int n = send(sock, data + sent, chunk, 0);

        if (n <= 0) {
            return 0;
        }
        sent += (size_t)n;
    }
    return 1;
}

static int read_response_headers(junq_socket sock, char *buf, size_t cap,
                                 size_t *out_header_len, size_t *out_used,
                                 int *out_status)
{
    size_t used = 0u;
    char *end;
    int status = 0;

    while (used + 1u < cap) {
        int n = recv(sock, buf + used, (int)(cap - used - 1u), 0);

        if (n <= 0) {
            return 0;
        }
        used += (size_t)n;
        buf[used] = '\0';
        end = strstr(buf, "\r\n\r\n");
        if (end != NULL) {
            size_t header_len = (size_t)(end - buf) + 4u;
            if (sscanf(buf, "HTTP/%*s %d", &status) != 1) {
                return 0;
            }
            *out_header_len = header_len;
            *out_used = used;
            *out_status = status;
            return 1;
        }
    }
    return 0;
}

static int perform_request(const junqctl_options *opt, const char *method,
                           const char *api_path, const char *body,
                           int stream)
{
    char host[256];
    char port[16];
    char base_path[256];
    char full_path[512];
    char header_buf[8192];
    char *response = NULL;
    char *request = NULL;
    size_t request_len;
    size_t body_len = (body != NULL) ? strlen(body) : 0u;
    size_t header_len = 0u;
    size_t header_used = 0u;
    size_t used = 0u;
    size_t cap = stream ? 8192u : JUNQCTL_MAX_RESPONSE;
    junq_socket sock;
    int status = 0;
    int ok = 0;
    int n;

    if (!parse_base_url(opt->base_url, host, sizeof(host), port,
                        sizeof(port), base_path, sizeof(base_path))) {
        fprintf(stderr, "junqctl: bad URL (want http://host[:port][/base])\n");
        return 2;
    }
    if (snprintf(full_path, sizeof(full_path), "%s%s",
                 base_path, api_path) >= (int)sizeof(full_path)) {
        fprintf(stderr, "junqctl: path too long\n");
        return 2;
    }
    {
        char auth_line[512];
        char cookie_line[2048];
        size_t auth_len = 0u;
        size_t cookie_len = 0u;

        auth_line[0] = '\0';
        cookie_line[0] = '\0';
        if (opt->token != NULL && opt->token[0] != '\0') {
            auth_len = (size_t)snprintf(auth_line, sizeof(auth_line),
                                        "Authorization: Bearer %s\r\n",
                                        opt->token);
            if (auth_len >= sizeof(auth_line)) {
                fprintf(stderr, "junqctl: token too long\n");
                return 2;
            }
        }
        if (opt->cookie != NULL && opt->cookie[0] != '\0') {
            cookie_len = (size_t)snprintf(cookie_line, sizeof(cookie_line),
                                          "Cookie: %s\r\n", opt->cookie);
            if (cookie_len >= sizeof(cookie_line)) {
                fprintf(stderr, "junqctl: cookie too long\n");
                return 2;
            }
        }
        request_len = (size_t)snprintf(
            NULL, 0,
            "%s %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n"
            "Accept: application/json, text/event-stream, text/plain\r\n"
            "%s%s%s%s"
            "Content-Length: %zu\r\n\r\n",
            method, full_path, host, port, auth_line, cookie_line,
            (body_len > 0u) ? "Content-Type: application/json\r\n" : "",
            "", body_len);
        request = (char *)malloc(request_len + body_len + 1u);
        if (request == NULL) {
            fprintf(stderr, "junqctl: out of memory\n");
            return 1;
        }
        (void)snprintf(
            request, request_len + body_len + 1u,
            "%s %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n"
            "Accept: application/json, text/event-stream, text/plain\r\n"
            "%s%s%s"
            "Content-Length: %zu\r\n\r\n",
            method, full_path, host, port, auth_line, cookie_line,
            (body_len > 0u) ? "Content-Type: application/json\r\n" : "",
            body_len);
        if (body_len > 0u) {
            memcpy(request + request_len, body, body_len);
        }
        request_len += body_len;
    }
    sock = connect_tcp(host, port);
    if (sock == JUNQ_INVALID_SOCKET) {
        fprintf(stderr, "junqctl: cannot connect to %s:%s\n", host, port);
        free(request);
        return 1;
    }
    if (!send_all(sock, request, request_len)) {
        fprintf(stderr, "junqctl: send failed\n");
        junq_close_socket(sock);
        free(request);
        return 1;
    }
    free(request);

    if (!read_response_headers(sock, header_buf, sizeof(header_buf),
                               &header_len, &header_used, &status)) {
        fprintf(stderr, "junqctl: bad HTTP response\n");
        junq_close_socket(sock);
        return 1;
    }
    if (!stream) {
        size_t initial = header_used - header_len;

        response = (char *)malloc(cap + 1u);
        if (response == NULL) {
            fprintf(stderr, "junqctl: out of memory\n");
            junq_close_socket(sock);
            return 1;
        }
        used = initial;
        if (initial > 0u) {
            memcpy(response, header_buf + header_len, initial);
        }
        while (used < cap &&
               (n = recv(sock, response + used, (int)(cap - used), 0)) > 0) {
            used += (size_t)n;
        }
        response[used] = '\0';
        ok = (status >= 200 && status < 300);
        if (ok) {
            fwrite(response, 1u, used, stdout);
            if (used == 0u || response[used - 1u] != '\n') {
                fputc('\n', stdout);
            }
        } else {
            fprintf(stderr, "junqctl: HTTP %d: %s\n", status, response);
        }
        free(response);
    } else {
        size_t rest = header_used - header_len;

        ok = (status >= 200 && status < 300);
        if (rest > 0u) {
            fwrite(header_buf + header_len, 1u, rest, stdout);
            fflush(stdout);
        }
        while ((n = recv(sock, header_buf, (int)sizeof(header_buf), 0)) > 0) {
            fwrite(header_buf, 1u, (size_t)n, stdout);
            fflush(stdout);
        }
    }
    junq_close_socket(sock);
    return ok ? 0 : 1;
}

static char *json_escape(const char *text)
{
    size_t len = strlen(text);
    size_t cap = len * 6u + 1u;
    char *out = (char *)malloc(cap);
    size_t pos = 0u;

    if (out == NULL) {
        return NULL;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)text[i];

        switch (c) {
        case '"':
            out[pos++] = '\\';
            out[pos++] = '"';
            break;
        case '\\':
            out[pos++] = '\\';
            out[pos++] = '\\';
            break;
        case '\n':
            out[pos++] = '\\';
            out[pos++] = 'n';
            break;
        case '\r':
            out[pos++] = '\\';
            out[pos++] = 'r';
            break;
        case '\t':
            out[pos++] = '\\';
            out[pos++] = 't';
            break;
        default:
            if (c < 0x20u) {
                out[pos++] = '\\';
                out[pos++] = 'u';
                out[pos++] = '0';
                out[pos++] = '0';
                out[pos++] = "0123456789abcdef"[c >> 4];
                out[pos++] = "0123456789abcdef"[c & 0x0fu];
            } else {
                out[pos++] = (char)c;
            }
            break;
        }
    }
    out[pos] = '\0';
    return out;
}

static int parse_uint_range(const char *text, int min, int max, int *out)
{
    char *end = NULL;
    long value;

    if (text == NULL || *text == '\0') {
        return 0;
    }
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value < min || value > max) {
        return 0;
    }
    *out = (int)value;
    return 1;
}

static int init_sockets(void)
{
#ifdef _WIN32
    WSADATA data;

    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
#else
    return 1;
#endif
}

int main(int argc, char **argv)
{
    junqctl_options opt;
    int i;
    int rc;

    memset(&opt, 0, sizeof(opt));
    opt.base_url = getenv("JUNQ_API_URL");
    if (opt.base_url == NULL || opt.base_url[0] == '\0') {
        opt.base_url = "http://127.0.0.1:8080";
    }
    opt.token = getenv("JUNQ_API_TOKEN");
    opt.cookie = getenv("JUNQ_SESSION_COOKIE");
    opt.pow_bits = 0;
    opt.hops = 3;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 ||
            strcmp(argv[i], "-h") == 0) {
            print_help();
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0) {
#ifdef _WIN32
            printf("junqctl %s (windows)\n", JUNQ_VERSION_STRING);
#else
            printf("junqctl %s\n", JUNQ_VERSION_STRING);
#endif
            return 0;
        }
        if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) {
            opt.base_url = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            opt.token = argv[++i];
        } else if (strcmp(argv[i], "--cookie") == 0 && i + 1 < argc) {
            opt.cookie = argv[++i];
        } else if (strcmp(argv[i], "--instant") == 0) {
            opt.instant = 1;
        } else if (strcmp(argv[i], "--cover") == 0) {
            opt.cover = 1;
        } else if (strcmp(argv[i], "--pow-bits") == 0 && i + 1 < argc) {
            if (!parse_uint_range(argv[++i], 0, JUNQ_POW_MAX_BITS,
                                  &opt.pow_bits)) {
                fprintf(stderr, "junqctl: bad --pow-bits\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--hops") == 0 && i + 1 < argc) {
            if (!parse_uint_range(argv[++i], 1, 3, &opt.hops)) {
                fprintf(stderr, "junqctl: bad --hops\n");
                return 2;
            }
        } else if (opt.command == NULL) {
            opt.command = argv[i];
        } else if (opt.arg_count < sizeof(opt.args) / sizeof(opt.args[0])) {
            opt.args[opt.arg_count++] = argv[i];
        } else {
            fprintf(stderr, "junqctl: too many arguments\n");
            return 2;
        }
    }
    if (opt.command == NULL) {
        print_help();
        return 2;
    }
    if (!init_sockets()) {
        fprintf(stderr, "junqctl: socket init failed\n");
        return 1;
    }
    if (strcmp(opt.command, "status") == 0) {
        const char *path = ((opt.token != NULL && opt.token[0] != '\0') ||
                            (opt.cookie != NULL && opt.cookie[0] != '\0'))
                               ? "/api/state"
                               : "/api/status";
        rc = perform_request(&opt, "GET", path, NULL, 0);
    } else if (strcmp(opt.command, "metrics") == 0) {
        rc = perform_request(&opt, "GET", "/api/metrics", NULL, 0);
    } else if (strcmp(opt.command, "doctor") == 0) {
        rc = perform_request(&opt, "GET", "/api/doctor", NULL, 0);
    } else if (strcmp(opt.command, "events") == 0) {
        rc = perform_request(&opt, "GET", "/api/events", NULL, 1);
    } else if (strcmp(opt.command, "send") == 0) {
        char chat_path[256];
        char *escaped;
        char *body;
        size_t body_cap;
        size_t written;

        if (opt.arg_count < 2u) {
            fprintf(stderr, "junqctl: send needs CHAT and TEXT\n");
            return 2;
        }
        if (strlen(opt.args[0]) > 64u ||
            strspn(opt.args[0],
                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                   "0123456789_-") != strlen(opt.args[0])) {
            fprintf(stderr, "junqctl: bad chat id\n");
            return 2;
        }
        escaped = json_escape(opt.args[1]);
        if (escaped == NULL) {
            fprintf(stderr, "junqctl: out of memory\n");
            return 1;
        }
        body_cap = strlen(escaped) + 256u;
        body = (char *)malloc(body_cap);
        if (body == NULL) {
            free(escaped);
            fprintf(stderr, "junqctl: out of memory\n");
            return 1;
        }
        written = (size_t)snprintf(
            body, body_cap,
            "{\"text\":\"%s\",\"options\":{\"pow_bits\":%d,\"hops\":%d,"
            "\"cover\":%s,\"instant\":%s}}",
            escaped, opt.pow_bits, opt.hops,
            opt.cover ? "true" : "false",
            opt.instant ? "true" : "false");
        free(escaped);
        if (written >= body_cap) {
            free(body);
            fprintf(stderr, "junqctl: message too long\n");
            return 2;
        }
        snprintf(chat_path, sizeof(chat_path),
                 "/api/chats/%s/messages", opt.args[0]);
        rc = perform_request(&opt, "POST", chat_path, body, 0);
        free(body);
    } else {
        fprintf(stderr, "junqctl: unknown command: %s\n", opt.command);
        print_help();
        return 2;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}
