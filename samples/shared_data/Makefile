# SPDX-License-Identifier: GPL-2.0-only
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool
CC ?= cc

CFLAGS := -O2 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e NtProcessStartup -Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat
HOST_CFLAGS := -O2 -Wall -Wextra -Werror -I../../include

.PHONY: all clean
all: native_shared_data.exe

libntdll_gb.a: ntdll.def
	$(MINGW_DLLTOOL) -d $< -l $@

native_shared_data.exe: native_shared_data.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

shared_data: shared_data.c ../../include/glassbone_uapi.h
	$(CC) $(HOST_CFLAGS) -o $@ $<

clean:
	rm -f native_shared_data.exe libntdll_gb.a shared_data
