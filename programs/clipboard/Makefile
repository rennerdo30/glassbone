CROSS_CC ?= x86_64-w64-mingw32-gcc
CFLAGS := -O2 -Wall -Wextra -municode

all: clipboard.exe

clipboard.exe: clipboard.c
	$(CROSS_CC) $(CFLAGS) -mwindows $< -o $@ -lgdiplus -lole32 -lshell32 -luser32

clean:
	rm -f clipboard.exe
