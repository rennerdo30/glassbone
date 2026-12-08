MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -mno-red-zone -fno-asynchronous-unwind-tables
LDFLAGS := -shared -nostdlib -e DriverEntry -Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat -Wl,--image-base,0x140000000

all: hello_drv.sys

libntoskrnl.a: ntoskrnl.def
	$(MINGW_DLLTOOL) -d ntoskrnl.def -l libntoskrnl.a

hello_drv.sys: hello_drv.c libntoskrnl.a ../../kernel/nt_abi.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o hello_drv.sys hello_drv.c libntoskrnl.a

clean:
	rm -f hello_drv.sys libntoskrnl.a
