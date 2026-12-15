# SPDX-License-Identifier: GPL-2.0-only
MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -mno-red-zone -fno-asynchronous-unwind-tables
LDFLAGS := -shared -nostdlib -e DriverEntry -Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat -Wl,--image-base,0x148000000

all: driver_io.sys owner_peer.sys

libntoskrnl.a: ntoskrnl.def
	$(MINGW_DLLTOOL) -d $< -l $@

driver_io.sys: driver_io.c libntoskrnl.a ../../kernel/nt_abi.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $< libntoskrnl.a

owner_peer.sys: owner_peer.c libntoskrnl.a ../../kernel/nt_abi.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $< libntoskrnl.a

clean:
	rm -f driver_io.sys owner_peer.sys libntoskrnl.a
