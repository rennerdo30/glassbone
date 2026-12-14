CROSS_CC ?= x86_64-w64-mingw32-gcc
CFLAGS := -O2 -Wall -Wextra

all: seamless_host.exe

seamless_host.exe: seamless_host.c
	$(CROSS_CC) $(CFLAGS) $< -o $@ -luser32 -lgdi32 -ladvapi32

clean:
	rm -f seamless_host.exe
