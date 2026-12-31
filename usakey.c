/*
 * usakey - type on a keyboard, send each line as an ICMPv6 echo to america.gov
 *
 * This is ping6line with hidkeys folded into it: instead of reading lines from
 * stdin, it reads a keyboard's hidraw directly (the old hidkeys job) and pings
 * each line those keystrokes make up.
 *
 * Letters and digits are collected; any other key, or a switch between letters
 * and digits, ends the line. A finished line of 1-78 ASCII alphanumerics is
 * sent as the payload of an ICMPv6 echo request, and its round trip is printed.
 *
 * It daemonizes at once: after the keyboard and socket are open it detaches
 * from the terminal and runs in the background. Stop it with SIGTERM.
 *
 * build: cc -O2 -Wall -Wextra -o usakey usakey.c
 * run:   ./usakey [/dev/hidrawN]   (finds the keyboard itself if not told)
 *        sudo ./usakey             (or: sudo setcap cap_net_raw+ep ./usakey,
 *                                   and make sure you can read the hidraw node)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/hidraw.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define HOST       "america.gov"
#define MAX_LINE   78            /* "less than 79" */
#define TIMEOUT_MS 2000

struct packet {
    struct icmp6_hdr hdr;
    char data[MAX_LINE];
};

/* ------------------------------------------------------------------ ping6line */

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
    req.hdr.icmp6_id = htons(26);
    if (!(id % 26)) req.hdr.icmp6_id = htons(id);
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

/* ------------------------------------------------------------- the ping target */

/* Set up once in main(), then used by the keyboard line handler below. */
static int ping_fd = -1;
static int ping_is_raw;
static uint16_t ping_id;
static uint16_t ping_seq;

/* One finished line of keystrokes: ping it and print the result. */
static void line_ready(const char *buf, size_t len)
{
    if (len == 0)
        return;

    if (!line_ok(buf, len)) {
        fprintf(stderr, "skipped: need 1-%d ASCII alphanumeric characters\n",
                MAX_LINE);
        return;
    }

    double rtt = ping(ping_fd, ping_is_raw, ping_id, ++ping_seq, buf, len);
    if (rtt < 0) {
        fprintf(stderr, "ping failed: %s: %.*s\n", strerror(errno),
                (int)len, buf);
        return;
    }

    char stamp[64];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S %z", &tm);
    /*printf("%s %.3f ms %.*s\n", stamp, rtt, (int)len, buf);
    fflush(stdout);*/
}

/* --------------------------------------------------------------------- hidkeys */

enum { OTHER, ALPHA, DIGIT };

static volatile sig_atomic_t stop;
static int last = OTHER; // OTHER means we are at the start of a line
static int linechars = 0;
static char linebuf[128];
static size_t linelen = 0;

static void on_signal(int s) { (void)s; stop = 0; }

static void key(int type, int c) {
  if ((last != OTHER && type != last) || (linechars == 78)) {
    line_ready(linebuf, linelen); // hand the finished line to the pinger
    linelen = 0; linechars = 0;
  }
  if (type != OTHER) linebuf[linelen++] = (char)c;
  last = type;
  linechars++;
}

// one newly pressed key, by its HID usage number
static void press(unsigned char u, int shift) {
  if (u >= 0x04 && u <= 0x1d) key(ALPHA, (shift ? 'A' : 'a') + u - 0x04);
  else if (u >= 0x1e && u <= 0x27 && !shift) key(DIGIT, "1234567890"[u - 0x1e]);
  else if (u >= 0x59 && u <= 0x62) key(DIGIT, "1234567890"[u - 0x59]); // keypad
  else key(OTHER, 0);
}

// a report: modifier bits, a spare byte, then up to six keys held down
static void report(const unsigned char *r, unsigned char *old) {
  if (r[2] >= 1 && r[2] <= 3) return; // too many keys held: says nothing useful
  if (r[0] & ~old[0] & ~0x22) key(OTHER, 0); // ctrl, alt or super, but not shift
  for (int i = 2; i < 8; i++)
    if (r[i] && !memchr(old + 2, r[i], 6)) press(r[i], r[0] & 0x22);
  memcpy(old, r, 8);
}

static int find_keyboard(void) {
  static const unsigned char kbd[] = { 0x05, 0x01, 0x09, 0x06 }; // desktop, keyboard
  int denied = 0;
  for (int i = 0; i < 64; i++) {
    char path[32]; struct hidraw_report_descriptor d = { 0 };
    snprintf(path, sizeof path, "/dev/hidraw%d", i);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { denied |= errno == EACCES; continue; }
    if (!ioctl(fd, HIDIOCGRDESCSIZE, &d.size) && !ioctl(fd, HIDIOCGRDESC, &d)
        && d.size >= sizeof kbd && !memcmp(d.value, kbd, sizeof kbd)) {
      /* fprintf(stderr, "reading %s\n", path); */
      return fd;
    }
    close(fd);
  }
  fprintf(stderr, denied ? "usakey: not allowed to read hidraw, try sudo\n" : "usakey: no keyboard found\n");
  return -1;
}

/* ------------------------------------------------------------------- daemonize */

/* Detach from the controlling terminal and run in the background, the usual
   double-fork way: fork so we are not a process group leader, setsid() to start
   a fresh session with no controlling terminal, fork once more so we can never
   acquire one, move off whatever directory we were launched from, and point the
   standard streams at /dev/null. Returns 0 in the surviving grandchild. */

static void daemonize(void)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(EXIT_FAILURE);
    }
    if (pid > 0)
        _exit(EXIT_SUCCESS);

    /* New session: drop the controlling terminal. */
    if (setsid() < 0) {
        perror("setsid");
        exit(EXIT_FAILURE);
    }

    /* The session leader's exit may send SIGHUP; don't die from it. */
    signal(SIGHUP, SIG_IGN);

    /* Fork again so we aren't a session leader and can't regain a terminal. */
    pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(EXIT_FAILURE);
    }
    if (pid > 0)
        _exit(EXIT_SUCCESS);

    umask(0);

    /* Don't keep any mounted filesystem busy. */
    if (chdir("/") < 0) {
        perror("chdir");
        exit(EXIT_FAILURE);
    }

    /* Point stdin, stdout and stderr at /dev/null. */
    int fd = open("/dev/null", O_RDWR);
    if (fd < 0) {
        perror("open /dev/null");
        exit(EXIT_FAILURE);
    }
    if (dup2(fd, STDIN_FILENO) < 0 || dup2(fd, STDOUT_FILENO) < 0 ||
        dup2(fd, STDERR_FILENO) < 0)
        exit(EXIT_FAILURE);
    if (fd > STDERR_FILENO)
        close(fd);
}

/* ------------------------------------------------------------------------ main */

int main(int argc, char **argv)
{
    /* Resolve the ping target and open the ICMPv6 socket (ping6line's job). */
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

    ping_fd = open_socket(&ping_is_raw);
    if (ping_fd < 0) {
        perror("icmpv6 socket (need root or cap_net_raw?)");
        return 1;
    }
    /* Connected, so we only receive packets from this address. */
    if (connect(ping_fd, ai->ai_addr, ai->ai_addrlen) < 0) {
        perror("connect");
        return 1;
    }
    freeaddrinfo(ai);

    /* Open the keyboard and read keystrokes into lines (hidkeys' job). */
    unsigned char r[64], old[8] = { 0 };
    int rc = 0;
    int fd = argc > 1 ? open(argv[1], O_RDONLY | O_CLOEXEC) : find_keyboard();
    if (fd < 0) { if (argc > 1) perror(argv[1]); return 1; }

    /* Everything is open and any startup error has already been reported to the
       terminal, so now slip into the background. */
    daemonize();
    ping_id = (uint16_t)getpid();      // the grandchild's pid, after the forks

    struct sigaction sa = { .sa_handler = on_signal }; // no SA_RESTART: read must return
    sigaction(SIGINT, &sa, NULL); sigaction(SIGTERM, &sa, NULL); sigaction(SIGHUP, &sa, NULL);

    while (!stop) {
        ssize_t n = read(fd, r, sizeof r);
        if (n > 0 && n % 8 == 0) for (ssize_t i = 0; i < n; i += 8) report(r + i, old);
        else if (n > 0) { fprintf(stderr, "usakey: %zd byte report, only plain 8 byte keyboards are known\n", n); rc = 1; break; }
        else if (n == 0) break;
        else if (errno != EINTR) { perror("read"); rc = 1; break; }
    }
    key(OTHER, 0); // finish the line
    close(fd);
    close(ping_fd);
    return rc;
}
