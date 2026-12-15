# SPDX-License-Identifier: GPL-2.0-only
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e NtProcessStartup -Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat

TARGETS := native_work.exe native_wait.exe native_timer.exe native_pool.exe native_workers.exe

.PHONY: all clean
all: $(TARGETS)

libntdll_gb.a: ntdll.def
	$(MINGW_DLLTOOL) -d $< -l $@

native_work.exe: native_workers.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DMODE_WORK $(LDFLAGS) -o $@ $^

native_wait.exe: native_workers.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DMODE_WAIT $(LDFLAGS) -o $@ $^

native_timer.exe: native_workers.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DMODE_TIMER $(LDFLAGS) -o $@ $^

native_pool.exe: native_workers.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DMODE_POOL $(LDFLAGS) -o $@ $^

native_workers.exe: native_workers.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DMODE_ALL $(LDFLAGS) -o $@ $^

clean:
	rm -f $(TARGETS) libntdll_gb.a
