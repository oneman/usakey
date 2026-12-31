/*
 * ping6line - send each line of stdin as the payload of an ICMPv6 echo request
 *
 * build: cc -O2 -Wall -Wextra -o ping6line ping6line.c
 * run:   ./ping6line            (if net.ipv4.ping_group_range allows your group)
 *        sudo ./ping6line       (or: sudo setcap cap_net_raw+ep ./ping6line)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HOST       "america.gov"
#define MAX_LINE   78            /* "less than 79" */
#define TIMEOUT_MS 2000

struct packet {
    struct icmp6_hdr hdr;
    char data[MAX_LINE];
};

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* Explicit ranges rather than isalnum(), which depends on the locale. */
static int line_ok(const char *s, size_t len)
{
    if (len == 0 || len > MAX_LINE)
        return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z')))
            return 0;
    }
    return 1;
}

/* Try an unprivileged ping socket first, then fall back to a raw socket. */
static int open_socket(int *is_raw)
{
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMPV6);
    *is_raw = 0;
    if (fd >= 0)
        return fd;

    fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
    if (fd < 0)
        return -1;
    *is_raw = 1;

    struct icmp6_filter filter;
    ICMP6_FILTER_SETBLOCKALL(&filter);
    ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &filter);
    if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof filter) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Returns the round trip time in ms, or -1 with errno set. */
static double ping(int fd, int is_raw, uint16_t id, uint16_t seq,
                   const char *data, size_t len)
{
    struct packet req = {0}, rep;
    size_t size = sizeof req.hdr + len;

    /* The kernel fills in the checksum, and the id on ping sockets. */
    req.hdr.icmp6_type = ICMP6_ECHO_REQUEST;
    req.hdr.icmp6_id = htons(id);
    req.hdr.icmp6_seq = htons(seq);
    memcpy(req.data, data, len);

    double start = now_ms();
    if (send(fd, &req, size, 0) < 0)
        return -1;

    for (;;) {
        double left = start + TIMEOUT_MS - now_ms();
        if (left <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }

        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int r = poll(&pfd, 1, (int)left + 1);
        if (r < 0 && errno != EINTR)
            return -1;
        if (r <= 0)
            continue;

        /* MSG_TRUNC returns the real length, so oversized packets don't match */
        ssize_t n = recv(fd, &rep, sizeof rep, MSG_DONTWAIT | MSG_TRUNC);
        double end = now_ms();
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return -1;
        }

        if ((size_t)n == size &&
            rep.hdr.icmp6_type == ICMP6_ECHO_REPLY &&
            rep.hdr.icmp6_seq == req.hdr.icmp6_seq &&
            (!is_raw || rep.hdr.icmp6_id == req.hdr.icmp6_id) &&
            memcmp(rep.data, data, len) == 0)
            return end - start;
    }
}

int main(void)
{
    struct addrinfo hints = { .ai_family = AF_INET6, .ai_socktype = SOCK_DGRAM };
    struct addrinfo *ai;
    int err = getaddrinfo(HOST, NULL, &hints, &ai);
    if (err) {
        fprintf(stderr, "%s: no IPv6 address: %s\n", HOST, gai_strerror(err));
        return 1;
    }

    char ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr,
              ip, sizeof ip);

    int is_raw;
    int fd = open_socket(&is_raw);
    if (fd < 0) {
        perror("icmpv6 socket (need root or cap_net_raw?)");
        return 1;
    }
    /* Connected, so we only receive packets from this address. */
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
        perror("connect");
        return 1;
    }
    freeaddrinfo(ai);

    printf("%s (%s)\n", HOST, ip);
    fflush(stdout);

    uint16_t id = (uint16_t)getpid(), seq = 0;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;

    while ((n = getline(&line, &cap, stdin)) >= 0) {
        size_t len = (size_t)n;
        if (len && line[len - 1] == '\n')
            line[--len] = '\0';

        if (!line_ok(line, len)) {
            fprintf(stderr, "skipped: need 1-%d ASCII alphanumeric characters\n",
                    MAX_LINE);
            continue;
        }

        double rtt = ping(fd, is_raw, id, ++seq, line, len);
        if (rtt < 0) {
            fprintf(stderr, "ping failed: %s: %s\n", strerror(errno), line);
            continue;
        }

        char stamp[64];
        time_t t = time(NULL);
        struct tm tm;
        localtime_r(&t, &tm);
        strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S %z", &tm);
        printf("%s %.3f ms %s\n", stamp, rtt, line);
        fflush(stdout);
    }

    free(line);
    close(fd);
    return 0;
}
