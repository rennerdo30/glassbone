MINGW_CC ?= x86_64-w64-mingw32-gcc
MINGW_DLLTOOL ?= x86_64-w64-mingw32-dlltool

CFLAGS := -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -fno-asynchronous-unwind-tables
LDFLAGS := -nostdlib -e WinMainCRTStartup -Wl,--subsystem,windows -Wl,--dynamicbase -Wl,--nxcompat

LIBS := libuser32_gb.a libgdi32_gb.a libkernel32_gb.a libdxgi_gb.a libd3d11_gb.a libvulkan_gb.a

all: hello_dxgi.exe

libuser32_gb.a: user32.def
	$(MINGW_DLLTOOL) -d user32.def -l libuser32_gb.a

libgdi32_gb.a: gdi32.def
	$(MINGW_DLLTOOL) -d gdi32.def -l libgdi32_gb.a

libkernel32_gb.a: kernel32.def
	$(MINGW_DLLTOOL) -d kernel32.def -l libkernel32_gb.a

libdxgi_gb.a: dxgi.def
	$(MINGW_DLLTOOL) -d dxgi.def -l libdxgi_gb.a

libd3d11_gb.a: d3d11.def
	$(MINGW_DLLTOOL) -d d3d11.def -l libd3d11_gb.a

libvulkan_gb.a: vulkan.def
	$(MINGW_DLLTOOL) -d vulkan.def -l libvulkan_gb.a

hello_dxgi.exe: hello_dxgi.c $(LIBS)
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o hello_dxgi.exe hello_dxgi.c $(LIBS)

clean:
	rm -f hello_dxgi.exe $(LIBS)

.PHONY: all clean
