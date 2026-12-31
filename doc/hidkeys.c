// hidkeys: print letters and digits read straight from a keyboard's hidraw.
// Any other key, or a change between letters and digits, ends the line.
// usage: hidkeys [/dev/hidrawN]     (finds the keyboard itself if not told)
#include <errno.h>
#include <fcntl.h>
#include <linux/hidraw.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

enum { OTHER, ALPHA, DIGIT };

static volatile sig_atomic_t stop;
static int last = OTHER; // OTHER means we are at the start of a line
static int linechars = 0;

static void on_signal(int s) { (void)s; stop = 1; }

static void key(int type, int c) {
  if ((last != OTHER && type != last) || (linechars == 79)) {
    linechars = 0; putchar('\n');
  }
  if (type != OTHER) putchar(c);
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
  fprintf(stderr, denied ? "hidkeys: not allowed to read hidraw, try sudo\n" : "hidkeys: no keyboard found\n");
  return -1;
}

int main(int argc, char **argv) {
  unsigned char r[64], old[8] = { 0 };
  struct termios was, quiet;
  int rc = 0, fd = argc > 1 ? open(argv[1], O_RDONLY | O_CLOEXEC) : find_keyboard();
  if (fd < 0) { if (argc > 1) perror(argv[1]); return 1; }

  struct sigaction sa = { .sa_handler = on_signal }; // no SA_RESTART: read must return
  sigaction(SIGINT, &sa, NULL); sigaction(SIGTERM, &sa, NULL); sigaction(SIGHUP, &sa, NULL);

  // the terminal gets the same keys: stop it echoing them over our output
  int tty = !tcgetattr(0, &was);
  if (tty) { quiet = was; quiet.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(0, TCSANOW, &quiet); }
  setvbuf(stdout, NULL, _IONBF, 0);

  while (!stop) {
    ssize_t n = read(fd, r, sizeof r);
    if (n > 0 && n % 8 == 0) for (ssize_t i = 0; i < n; i += 8) report(r + i, old);
    else if (n > 0) { fprintf(stderr, "hidkeys: %zd byte report, only plain 8 byte keyboards are known\n", n); rc = 1; break; }
    else if (n == 0) break;
    else if (errno != EINTR) { perror("read"); rc = 1; break; }
  }
  key(OTHER, 0); // finish the line
  if (tty) tcsetattr(0, TCSAFLUSH, &was); // and drop what was typed meanwhile
  return rc;
}
