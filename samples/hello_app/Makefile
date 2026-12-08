MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e mainCRTStartup -Wl,--subsystem,console -Wl,--dynamicbase -Wl,--nxcompat

all: hello_nt.exe hello_win32.exe

libkernel32_gb.a: kernel32.def
	$(MINGW_DLLTOOL) -d kernel32.def -l libkernel32_gb.a

hello_nt.exe: hello_nt.c ../../kernel/nt_abi.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o hello_nt.exe hello_nt.c

hello_win32.exe: hello_win32.c libkernel32_gb.a
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o hello_win32.exe hello_win32.c libkernel32_gb.a

clean:
	rm -f hello_nt.exe hello_win32.exe libkernel32_gb.a
