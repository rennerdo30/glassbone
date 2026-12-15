# SPDX-License-Identifier: GPL-2.0-only
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e NtProcessStartup -Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat

.PHONY: all clean
all: native_parent.exe native_child.exe native_image.exe native_rundown.exe

libntdll_gb.a: ntdll.def
	$(MINGW_DLLTOOL) -d $< -l $@

native_parent.exe: native_child.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DPARENT $(LDFLAGS) -o $@ $^

native_child.exe: native_child.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

native_image.exe: native_child.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DIMAGE_VM $(LDFLAGS) -o $@ $^

native_rundown.exe: native_child.c libntdll_gb.a
	$(MINGW_CC) $(CFLAGS) -DLEADER_EXIT $(LDFLAGS) -o $@ $^

clean:
	rm -f native_parent.exe native_child.exe native_image.exe native_rundown.exe libntdll_gb.a
