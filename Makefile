CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra

usakey: usakey.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f usakey

.PHONY: clean
