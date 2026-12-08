MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e mainCRTStartup -Wl,--subsystem,console -Wl,--dynamicbase -Wl,--nxcompat

all: hello_ntdll.exe

libntdll_gb.a: ntdll.def
	$(MINGW_DLLTOOL) -d ntdll.def -l libntdll_gb.a

hello_ntdll.exe: hello_ntdll.c libntdll_gb.a ../../kernel/nt_abi.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o hello_ntdll.exe hello_ntdll.c libntdll_gb.a

clean:
	rm -f hello_ntdll.exe libntdll_gb.a
