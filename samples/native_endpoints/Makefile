# SPDX-License-Identifier: GPL-2.0-only
MINGW_CC ?= x86_64-w64-mingw32-gcc
CFLAGS := -std=c11 -O2 -Wall -Wextra -fno-stack-protector -ffreestanding -D_WIN32_WINNT=0x0A00
LDFLAGS := -nostdlib -e mainCRTStartup -Wl,--subsystem,console -Wl,--dynamicbase -Wl,--nxcompat

all: winsock_echo.exe wasapi_render.exe

winsock_echo.exe: winsock_echo.c report.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $< -lws2_32 -lkernel32

wasapi_render.exe: wasapi_render.c report.h
	$(MINGW_CC) $(CFLAGS) $(LDFLAGS) -o $@ $< -lole32 -lkernel32

clean:
	rm -f winsock_echo.exe wasapi_render.exe

.PHONY: all clean
