/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room PE32+ (PE64) structures and loader interface.
 * Usable both inside the Linux kernel module and in host-side unit tests.
 */
#ifndef _GLASSBONE_PE_LOADER_H
#define _GLASSBONE_PE_LOADER_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#endif

#define PE_DOS_SIGNATURE            0x5A4D      /* "MZ" */
#define PE_NT_SIGNATURE             0x00004550U /* "PE\0\0" */
#define PE_MACHINE_AMD64            0x8664
#define PE_OPT_MAGIC_PE32PLUS       0x020B

#define PE_DIR_EXPORT               0
#define PE_DIR_IMPORT               1
#define PE_DIR_EXCEPTION            3
#define PE_DIR_BASERELOC            5
#define PE_DIR_LOAD_CONFIG          10

#define PE_DEFAULT_SECURITY_COOKIE64 0x00002B992DDFA232ULL

#define PE_REL_BASED_ABSOLUTE       0
#define PE_REL_BASED_HIGHLOW        3
#define PE_REL_BASED_DIR64          10

#define PE_SCN_MEM_EXECUTE          0x20000000U
#define PE_SCN_MEM_READ             0x40000000U
#define PE_SCN_MEM_WRITE            0x80000000U

#define PE_ORDINAL_FLAG64           0x8000000000000000ULL

struct pe_dos_header {
	uint16_t e_magic;
	uint8_t  _pad[58];
	uint32_t e_lfanew;
} __attribute__((packed));

struct pe_file_header {
	uint16_t Machine;
	uint16_t NumberOfSections;
	uint32_t TimeDateStamp;
	uint32_t PointerToSymbolTable;
	uint32_t NumberOfSymbols;
	uint16_t SizeOfOptionalHeader;
	uint16_t Characteristics;
} __attribute__((packed));

struct pe_data_directory {
	uint32_t VirtualAddress;
	uint32_t Size;
} __attribute__((packed));

struct pe_optional_header64 {
	uint16_t Magic;
	uint8_t  MajorLinkerVersion;
	uint8_t  MinorLinkerVersion;
	uint32_t SizeOfCode;
	uint32_t SizeOfInitializedData;
	uint32_t SizeOfUninitializedData;
	uint32_t AddressOfEntryPoint;
	uint32_t BaseOfCode;
	uint64_t ImageBase;
	uint32_t SectionAlignment;
	uint32_t FileAlignment;
	uint16_t MajorOperatingSystemVersion;
	uint16_t MinorOperatingSystemVersion;
	uint16_t MajorImageVersion;
	uint16_t MinorImageVersion;
	uint16_t MajorSubsystemVersion;
	uint16_t MinorSubsystemVersion;
	uint32_t Win32VersionValue;
	uint32_t SizeOfImage;
	uint32_t SizeOfHeaders;
	uint32_t CheckSum;
	uint16_t Subsystem;
	uint16_t DllCharacteristics;
	uint64_t SizeOfStackReserve;
	uint64_t SizeOfStackCommit;
	uint64_t SizeOfHeapReserve;
	uint64_t SizeOfHeapCommit;
	uint32_t LoaderFlags;
	uint32_t NumberOfRvaAndSizes;
	struct pe_data_directory DataDirectory[16];
} __attribute__((packed));

struct pe_section_header {
	char     Name[8];
	uint32_t VirtualSize;
	uint32_t VirtualAddress;
	uint32_t SizeOfRawData;
	uint32_t PointerToRawData;
	uint32_t PointerToRelocations;
	uint32_t PointerToLinenumbers;
	uint16_t NumberOfRelocations;
	uint16_t NumberOfLinenumbers;
	uint32_t Characteristics;
} __attribute__((packed));

struct pe_base_reloc_block {
	uint32_t VirtualAddress;
	uint32_t SizeOfBlock;
} __attribute__((packed));

struct pe_import_descriptor {
	uint32_t OriginalFirstThunk;
	uint32_t TimeDateStamp;
	uint32_t ForwarderChain;
	uint32_t Name;
	uint32_t FirstThunk;
} __attribute__((packed));

struct pe_export_directory {
	uint32_t Characteristics;
	uint32_t TimeDateStamp;
	uint16_t MajorVersion;
	uint16_t MinorVersion;
	uint32_t Name;
	uint32_t Base;
	uint32_t NumberOfFunctions;
	uint32_t NumberOfNames;
	uint32_t AddressOfFunctions;
	uint32_t AddressOfNames;
	uint32_t AddressOfNameOrdinals;
} __attribute__((packed));

struct pe_load_config_dir64 {
	uint32_t Size;
	uint32_t TimeDateStamp;
	uint16_t MajorVersion;
	uint16_t MinorVersion;
	uint32_t GlobalFlagsClear;
	uint32_t GlobalFlagsSet;
	uint32_t CriticalSectionDefaultTimeout;
	uint64_t DeCommitFreeBlockThreshold;
	uint64_t DeCommitTotalFreeThreshold;
	uint64_t LockPrefixTable;
	uint64_t MaximumAllocationSize;
	uint64_t VirtualMemoryThreshold;
	uint64_t ProcessAffinityMask;
	uint32_t ProcessHeapFlags;
	uint16_t CSDVersion;
	uint16_t DependentLoadFlags;
	uint64_t EditList;
	uint64_t SecurityCookie; /* offset 0x58 */
} __attribute__((packed));

typedef void *(*gb_import_resolver_fn)(const char *module_name,
				       const char *symbol_name,
				       void *ctx);

struct gb_pe_image {
	void    *base;
	uint32_t size_of_image;
	uint32_t entry_rva;
	uint64_t preferred_base;
	uint16_t subsystem;
	uint16_t num_sections;
	uint32_t exception_rva;
	uint32_t exception_size;
	uint32_t load_config_rva;
	uint32_t load_config_size;
	bool     has_rwx_sections;
};

/*
 * Pure validation and mapping helpers (shared with host unit tests).
 * Returns 0 on success or negative -errno on failure.
 */
int gb_pe_validate(const uint8_t *raw, size_t raw_size,
		   struct gb_pe_image *out_meta);

int gb_pe_map_sections(const uint8_t *raw, size_t raw_size,
		       uint8_t *image_buf, uint32_t image_size);

int gb_pe_apply_relocations(uint8_t *image_buf, uint32_t image_size,
			    uint64_t preferred_base, uint64_t runtime_base);

int gb_pe_init_security_cookie(uint8_t *image_buf, uint32_t image_size,
			       uint64_t runtime_base, uint64_t random_cookie);

int gb_pe_resolve_imports(uint8_t *image_buf, uint32_t image_size,
			  gb_import_resolver_fn resolver, void *ctx,
			  char *missing_sym, size_t missing_sym_len);

void *gb_pe_find_export(const uint8_t *image_buf, uint32_t image_size,
			const char *symbol_name);

/* Called for each unresolved import; return true to keep resolving the rest. */
typedef bool (*gb_missing_import_fn)(const char *module_name, const char *symbol_name,
				     void *ctx);

/*
 * Resolve every import. Returns the number of unresolved imports (0 = all bound;
 * resolution stops early when on_missing is NULL or returns false) or -errno.
 */
int gb_pe_resolve_imports_ex(uint8_t *image_buf, uint32_t image_size,
			     gb_import_resolver_fn resolver, void *ctx,
			     gb_missing_import_fn on_missing, void *missing_ctx);

/*
 * Calls @each with the name of every module that the file @raw imports, until it returns something else than 0; that is
 * the result then. A file that is no image: -errno.
 */
int gb_pe_for_each_import(const uint8_t *raw, size_t raw_size, int (*each)(const char *module, void *ctx), void *ctx);

void *gb_pe_find_export_ordinal(const uint8_t *image_buf, uint32_t image_size,
				uint32_t ordinal);

/* "module.symbol" when the named export is a forwarder, else NULL. */
const char *gb_pe_find_forwarder(const uint8_t *image_buf, uint32_t image_size,
				 const char *symbol_name);

#endif /* _GLASSBONE_PE_LOADER_H */
