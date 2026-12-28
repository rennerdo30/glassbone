# SPDX-License-Identifier: GPL-2.0-only
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -mno-red-zone -fno-asynchronous-unwind-tables
LDFLAGS := -shared -nostdlib -e DriverEntry -Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat -Wl,--image-base,0x14c000000

echo.sys: echo.c echo.h libntoskrnl.a libnetio.a ../../kernel/nt_abi.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $< libntoskrnl.a libnetio.a

lib%.a: %.def
	$(MINGW_DLLTOOL) -d $< -l $@

clean:
	rm -f echo.sys libntoskrnl.a libnetio.a
