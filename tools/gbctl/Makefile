CC ?= gcc
CFLAGS := -O2 -Wall -Wextra

all: gbctl

gbctl: gbctl.c ../../include/glassbone_uapi.h
	$(CC) $(CFLAGS) -o gbctl gbctl.c

clean:
	rm -f gbctl
