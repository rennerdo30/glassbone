/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host-side unit tests for Glassbone's PE32+ (PE64) loader.
 */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../kernel/pe_loader.h"

static void *mock_resolver(const char *mod, const char *sym, void *ctx)
{
	int *calls = (int *)ctx;

	(*calls)++;
	if (strcmp(mod, "ntoskrnl.exe") == 0 && strcmp(sym, "DbgPrint") == 0)
		return (void *)(uintptr_t)0xDEADBEEFCAFEBABEULL;
	return NULL;
}

static size_t build_synthetic_pe64(uint8_t *raw, size_t cap)
{
	struct pe_dos_header *dos;
	uint32_t sig = PE_NT_SIGNATURE;
	struct pe_file_header *fh;
	struct pe_optional_header64 *opt;
	struct pe_section_header *secs;
	struct pe_base_reloc_block *rblk;
	struct pe_import_descriptor *imp;
	uint64_t val64 = 0x140001050ULL;
	uint64_t ilt_entry = 0x2080ULL;
	uint64_t zero64 = 0;
	uint16_t rel_entry;

	memset(raw, 0, cap);

	dos = (struct pe_dos_header *)raw;
	dos->e_magic = PE_DOS_SIGNATURE;
	dos->e_lfanew = 0x80;

	memcpy(raw + 0x80, &sig, sizeof(sig));

	fh = (struct pe_file_header *)(raw + 0x84);
	fh->Machine = PE_MACHINE_AMD64;
	fh->NumberOfSections = 2;
	fh->SizeOfOptionalHeader = sizeof(struct pe_optional_header64);

	opt = (struct pe_optional_header64 *)(raw + 0x84 + sizeof(*fh));
	opt->Magic = PE_OPT_MAGIC_PE32PLUS;
	opt->AddressOfEntryPoint = 0x1000;
	opt->ImageBase = 0x140000000ULL;
	opt->SectionAlignment = 0x1000;
	opt->FileAlignment = 0x200;
	opt->SizeOfImage = 0x3000;
	opt->SizeOfHeaders = 0x200;
	opt->Subsystem = 1; /* IMAGE_SUBSYSTEM_NATIVE */
	opt->NumberOfRvaAndSizes = 16;

	/* .reloc at RVA 0x2000, size 12 */
	opt->DataDirectory[PE_DIR_BASERELOC].VirtualAddress = 0x2000;
	opt->DataDirectory[PE_DIR_BASERELOC].Size = sizeof(*rblk) + 2 * sizeof(uint16_t);

	/* Import table at RVA 0x2020 */
	opt->DataDirectory[PE_DIR_IMPORT].VirtualAddress = 0x2020;
	opt->DataDirectory[PE_DIR_IMPORT].Size = 2 * sizeof(*imp);

	secs = (struct pe_section_header *)(raw + 0x84 + sizeof(*fh) + sizeof(*opt));

	/* Section 0: .text at RVA 0x1000, raw offset 0x200 */
	memcpy(secs[0].Name, ".text", 5);
	secs[0].VirtualSize = 0x200;
	secs[0].VirtualAddress = 0x1000;
	secs[0].SizeOfRawData = 0x200;
	secs[0].PointerToRawData = 0x200;
	secs[0].Characteristics = PE_SCN_MEM_EXECUTE | PE_SCN_MEM_READ;

	/* Place a 64-bit pointer at RVA 0x1010 (raw 0x210) to test DIR64 relocation */
	memcpy(raw + 0x210, &val64, sizeof(val64));

	/* Section 1: .rdata/.reloc at RVA 0x2000, raw offset 0x400 */
	memcpy(secs[1].Name, ".rdata", 6);
	secs[1].VirtualSize = 0x200;
	secs[1].VirtualAddress = 0x2000;
	secs[1].SizeOfRawData = 0x200;
	secs[1].PointerToRawData = 0x400;
	secs[1].Characteristics = PE_SCN_MEM_READ | PE_SCN_MEM_WRITE;

	/* Relocation block at raw 0x400 (RVA 0x2000) */
	rblk = (struct pe_base_reloc_block *)(raw + 0x400);
	rblk->VirtualAddress = 0x1000;
	rblk->SizeOfBlock = sizeof(*rblk) + 2 * sizeof(uint16_t);
	rel_entry = (uint16_t)((PE_REL_BASED_DIR64 << 12) | 0x010);
	memcpy(raw + 0x400 + sizeof(*rblk), &rel_entry, sizeof(rel_entry));
	rel_entry = 0; /* PE_REL_BASED_ABSOLUTE padding */
	memcpy(raw + 0x400 + sizeof(*rblk) + sizeof(uint16_t), &rel_entry, sizeof(rel_entry));

	/* Import descriptor at raw 0x420 (RVA 0x2020) */
	imp = (struct pe_import_descriptor *)(raw + 0x420);
	imp->OriginalFirstThunk = 0x2060;
	imp->Name = 0x20A0;
	imp->FirstThunk = 0x2070;

	/* ILT at RVA 0x2060 (raw 0x460), IAT at RVA 0x2070 (raw 0x470) */
	memcpy(raw + 0x460, &ilt_entry, sizeof(ilt_entry));
	memcpy(raw + 0x468, &zero64, sizeof(zero64));
	memcpy(raw + 0x470, &ilt_entry, sizeof(ilt_entry));
	memcpy(raw + 0x478, &zero64, sizeof(zero64));

	/* Hint/Name at RVA 0x2080 (raw 0x480): 2-byte hint + "DbgPrint\0" */
	strcpy((char *)(raw + 0x482), "DbgPrint");

	/* Module name at RVA 0x20A0 (raw 0x4A0) */
	strcpy((char *)(raw + 0x4A0), "ntoskrnl.exe");

	return 0x600;
}

int main(void)
{
	uint8_t raw[0x600];
	uint8_t image[0x3000];
	struct gb_pe_image meta;
	uint64_t relocated = 0;
	uint64_t iat_slot = 0;
	char missing[64];
	int calls = 0;
	int rc;

	/* 1. Reject garbage input */
	memset(raw, 0xAA, sizeof(raw));
	assert(gb_pe_validate(raw, sizeof(raw), &meta) == -ENOEXEC);

	/* 2. Build valid PE64 and validate */
	build_synthetic_pe64(raw, sizeof(raw));
	rc = gb_pe_validate(raw, sizeof(raw), &meta);
	assert(rc == 0);
	assert(meta.size_of_image == 0x3000);
	assert(meta.entry_rva == 0x1000);
	assert(meta.preferred_base == 0x140000000ULL);
	assert(meta.num_sections == 2);

	/* 3. Map sections */
	rc = gb_pe_map_sections(raw, sizeof(raw), image, meta.size_of_image);
	assert(rc == 0);

	/* 4. Apply DIR64 relocation from 0x140000000 -> 0xFFFFC90000100000 */
	rc = gb_pe_apply_relocations(image, meta.size_of_image,
				     meta.preferred_base, 0xFFFFC90000100000ULL);
	assert(rc == 0);
	memcpy(&relocated, image + 0x1010, sizeof(relocated));
	assert(relocated == 0xFFFFC90000101050ULL);

	/* 5. Resolve imports */
	rc = gb_pe_resolve_imports(image, meta.size_of_image,
				   mock_resolver, &calls, missing, sizeof(missing));
	assert(rc == 0);
	assert(calls == 1);
	memcpy(&iat_slot, image + 0x2070, sizeof(iat_slot));
	assert(iat_slot == 0xDEADBEEFCAFEBABEULL);

	/* 6. Detect missing import cleanly */
	strcpy((char *)(image + 0x2082), "MissingApi");
	rc = gb_pe_resolve_imports(image, meta.size_of_image,
				   mock_resolver, &calls, missing, sizeof(missing));
	assert(rc == -ENOENT);
	assert(strcmp(missing, "ntoskrnl.exe!MissingApi") == 0);

	printf("test_pe_parser: ALL 6 TESTS PASSED\n");
	return 0;
}
