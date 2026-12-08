KDIR ?= /lib/modules/$(shell uname -r)/build
CARGO ?= cargo

.PHONY: all module tools sample test clean

all: module tools sample test

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel modules

tools:
	$(CARGO) build --release --offline

sample:
	$(MAKE) -C samples/hello_drv
	$(MAKE) -C samples/hello_app
	$(MAKE) -C samples/hello_ntdll
	$(MAKE) -C samples/hello_gui
	$(MAKE) -C samples/hello_dxgi

test:
	$(CARGO) test --offline

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel clean 2>/dev/null || true
	$(CARGO) clean 2>/dev/null || true
	$(MAKE) -C samples/hello_drv clean
	$(MAKE) -C samples/hello_app clean
	$(MAKE) -C samples/hello_ntdll clean
	$(MAKE) -C samples/hello_gui
	$(MAKE) -C samples/hello_dxgi clean
