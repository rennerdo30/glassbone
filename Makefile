KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all module tools sample test clean

all: module tools sample test

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel modules

tools:
	$(MAKE) -C tools/gbctl

sample:
	$(MAKE) -C samples/hello_drv

test:
	$(CC) -O2 -Wall -Wextra -Iinclude -Ikernel tests/test_pe_parser.c kernel/pe_loader.c -o tests/test_pe_parser
	./tests/test_pe_parser

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel clean 2>/dev/null || true
	$(MAKE) -C tools/gbctl clean
	$(MAKE) -C samples/hello_drv clean
	rm -f tests/test_pe_parser
