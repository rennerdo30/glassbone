CC ?= gcc
CFLAGS := -O2 -Wall -Wextra -I../../include -I../../kernel

all: gbexec

gbexec: gbexec.c ../../kernel/pe_loader.c ../../kernel/pe_loader.h ../../include/glassbone_uapi.h
	$(CC) $(CFLAGS) -o gbexec gbexec.c ../../kernel/pe_loader.c

clean:
	rm -f gbexec
