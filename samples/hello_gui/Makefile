MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e WinMainCRTStartup -Wl,--subsystem,windows -Wl,--dynamicbase -Wl,--nxcompat

LIBS := libuser32_gb.a libgdi32_gb.a libkernel32_gb.a libws2_32_gb.a

all: hello_gui.exe

libuser32_gb.a: user32.def
	$(MINGW_DLLTOOL) -d user32.def -l libuser32_gb.a

libgdi32_gb.a: gdi32.def
	$(MINGW_DLLTOOL) -d gdi32.def -l libgdi32_gb.a

libkernel32_gb.a: kernel32.def
	$(MINGW_DLLTOOL) -d kernel32.def -l libkernel32_gb.a

libws2_32_gb.a: ws2_32.def
	$(MINGW_DLLTOOL) -d ws2_32.def -l libws2_32_gb.a

hello_gui.exe: hello_gui.c $(LIBS)
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o hello_gui.exe hello_gui.c $(LIBS)

clean:
	rm -f hello_gui.exe $(LIBS)
