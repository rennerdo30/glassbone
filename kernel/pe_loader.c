// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room PE32+ (PE64) validator, section mapper, relocation engine,
 * and Import Address Table (IAT) resolver.
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#include <stdio.h>
#endif

#include "pe_loader.h"

static bool range_ok(size_t offset, size_t len, size_t total)
{
	return offset <= total && len <= total - offset;
}

static const struct pe_optional_header64 *get_opt_hdr(const uint8_t *image_buf,
						      uint32_t image_size,
						      const struct pe_file_header **out_fh,
						      const struct pe_section_header **out_secs)
{
	const struct pe_dos_header *dos;
	const struct pe_file_header *fh;
	const struct pe_optional_header64 *opt;
	uint32_t nt_off;
	uint32_t sig;
	size_t opt_off;
	size_t sec_off;

	if (!range_ok(0, sizeof(*dos), image_size))
		return NULL;

	dos = (const struct pe_dos_header *)image_buf;
	if (dos->e_magic != PE_DOS_SIGNATURE)
		return NULL;

	nt_off = dos->e_lfanew;
	if (!range_ok(nt_off, sizeof(uint32_t) + sizeof(*fh), image_size))
		return NULL;

	memcpy(&sig, image_buf + nt_off, sizeof(sig));
	if (sig != PE_NT_SIGNATURE)
		return NULL;

	fh = (const struct pe_file_header *)(image_buf + nt_off + sizeof(uint32_t));
	if (fh->Machine != PE_MACHINE_AMD64)
		return NULL;

	opt_off = (size_t)nt_off + sizeof(uint32_t) + sizeof(*fh);
	if (fh->SizeOfOptionalHeader < sizeof(*opt) ||
	    !range_ok(opt_off, fh->SizeOfOptionalHeader, image_size))
		return NULL;

	opt = (const struct pe_optional_header64 *)(image_buf + opt_off);
	if (opt->Magic != PE_OPT_MAGIC_PE32PLUS)
		return NULL;

	sec_off = opt_off + fh->SizeOfOptionalHeader;
	if (fh->NumberOfSections == 0 || fh->NumberOfSections > 96)
		return NULL;
	if (!range_ok(sec_off,
		      (size_t)fh->NumberOfSections * sizeof(struct pe_section_header),
		      image_size))
		return NULL;

	if (out_fh)
		*out_fh = fh;
	if (out_secs)
		*out_secs = (const struct pe_section_header *)(image_buf + sec_off);
	return opt;
}

int gb_pe_validate(const uint8_t *raw, size_t raw_size,
		   struct gb_pe_image *out_meta)
{
	const struct pe_file_header *fh = NULL;
	const struct pe_section_header *secs = NULL;
	const struct pe_optional_header64 *opt;
	uint16_t i;

	if (!raw || !out_meta || raw_size < sizeof(struct pe_dos_header) ||
	    raw_size > (16U * 1024U * 1024U))
		return -EINVAL;

	opt = get_opt_hdr(raw, (uint32_t)raw_size, &fh, &secs);
	if (!opt)
		return -ENOEXEC;

	if (opt->SizeOfImage < opt->SizeOfHeaders ||
	    opt->SizeOfImage == 0 ||
	    opt->SizeOfImage > (32U * 1024U * 1024U))
		return -EINVAL;

	if (opt->SizeOfHeaders > raw_size)
		return -EINVAL;

	if (opt->AddressOfEntryPoint == 0 ||
	    opt->AddressOfEntryPoint >= opt->SizeOfImage)
		return -EINVAL;

	bool has_rwx = false;

	for (i = 0; i < fh->NumberOfSections; i++) {
		uint32_t vsize = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;
		uint32_t copy_len = secs[i].SizeOfRawData;

		if (vsize && copy_len > vsize)
			copy_len = vsize;

		if (secs[i].SizeOfRawData > 0 &&
		    !range_ok(secs[i].PointerToRawData, copy_len, raw_size))
			return -EINVAL;

		if (!range_ok(secs[i].VirtualAddress, vsize, opt->SizeOfImage))
			return -EINVAL;

		if (copy_len > 0 &&
		    !range_ok(secs[i].VirtualAddress, copy_len, opt->SizeOfImage))
			return -EINVAL;

		if ((secs[i].Characteristics & (PE_SCN_MEM_EXECUTE | PE_SCN_MEM_WRITE)) ==
		    (PE_SCN_MEM_EXECUTE | PE_SCN_MEM_WRITE))
			has_rwx = true;
	}

	memset(out_meta, 0, sizeof(*out_meta));
	out_meta->size_of_image = opt->SizeOfImage;
	out_meta->entry_rva = opt->AddressOfEntryPoint;
	out_meta->preferred_base = opt->ImageBase;
	out_meta->subsystem = opt->Subsystem;
	out_meta->num_sections = fh->NumberOfSections;
	out_meta->has_rwx_sections = has_rwx;
	if (opt->NumberOfRvaAndSizes > PE_DIR_EXCEPTION) {
		out_meta->exception_rva = opt->DataDirectory[PE_DIR_EXCEPTION].VirtualAddress;
		out_meta->exception_size = opt->DataDirectory[PE_DIR_EXCEPTION].Size;
	}
	if (opt->NumberOfRvaAndSizes > PE_DIR_LOAD_CONFIG) {
		out_meta->load_config_rva = opt->DataDirectory[PE_DIR_LOAD_CONFIG].VirtualAddress;
		out_meta->load_config_size = opt->DataDirectory[PE_DIR_LOAD_CONFIG].Size;
	}
	return 0;
}

int gb_pe_map_sections(const uint8_t *raw, size_t raw_size,
		       uint8_t *image_buf, uint32_t image_size)
{
	const struct pe_file_header *fh = NULL;
	const struct pe_section_header *secs = NULL;
	const struct pe_optional_header64 *opt;
	uint16_t i;

	if (!raw || !image_buf)
		return -EINVAL;

	opt = get_opt_hdr(raw, (uint32_t)raw_size, &fh, &secs);
	if (!opt || image_size < opt->SizeOfImage || opt->SizeOfHeaders > raw_size)
		return -EINVAL;

	memset(image_buf, 0, image_size);
	memcpy(image_buf, raw, opt->SizeOfHeaders);

	for (i = 0; i < fh->NumberOfSections; i++) {
		uint32_t vsize = secs[i].VirtualSize;
		uint32_t copy_len = secs[i].SizeOfRawData;

		if (copy_len == 0)
			continue;
		if (vsize && copy_len > vsize)
			copy_len = vsize;
		if (!range_ok(secs[i].PointerToRawData, copy_len, raw_size) ||
		    !range_ok(secs[i].VirtualAddress, copy_len, image_size))
			return -EINVAL;
		memcpy(image_buf + secs[i].VirtualAddress,
		       raw + secs[i].PointerToRawData,
		       copy_len);
	}

	return 0;
}

int gb_pe_apply_relocations(uint8_t *image_buf, uint32_t image_size,
			    uint64_t preferred_base, uint64_t runtime_base)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	uint64_t delta;
	uint32_t cursor;
	uint32_t end;

	if (!image_buf)
		return -EINVAL;

	delta = runtime_base - preferred_base;
	if (delta == 0)
		return 0;

	opt = get_opt_hdr(image_buf, image_size, NULL, NULL);
	if (!opt)
		return -ENOEXEC;

	if (opt->NumberOfRvaAndSizes <= PE_DIR_BASERELOC)
		return 0;

	dir = opt->DataDirectory[PE_DIR_BASERELOC];
	if (dir.VirtualAddress == 0 || dir.Size == 0)
		return 0;

	if (!range_ok(dir.VirtualAddress, dir.Size, image_size))
		return -EINVAL;

	cursor = dir.VirtualAddress;
	end = dir.VirtualAddress + dir.Size;

	while (cursor + sizeof(struct pe_base_reloc_block) <= end) {
		struct pe_base_reloc_block blk;
		uint32_t count;
		uint32_t i;

		memcpy(&blk, image_buf + cursor, sizeof(blk));
		if (blk.SizeOfBlock == 0)
			break;
		if (blk.SizeOfBlock < sizeof(blk) ||
		    blk.SizeOfBlock > end - cursor)
			return -EINVAL;

		count = (blk.SizeOfBlock - sizeof(blk)) / sizeof(uint16_t);
		for (i = 0; i < count; i++) {
			uint16_t entry;
			uint16_t type;
			uint16_t off;
			uint32_t target_rva;

			memcpy(&entry,
			       image_buf + cursor + sizeof(blk) + i * sizeof(uint16_t),
			       sizeof(entry));
			type = entry >> 12;
			off = entry & 0x0FFF;

			if (type == PE_REL_BASED_ABSOLUTE)
				continue;

			target_rva = blk.VirtualAddress + off;
			if (type == PE_REL_BASED_DIR64) {
				uint64_t val;

				if (!range_ok(target_rva, sizeof(val), image_size))
					return -EINVAL;
				memcpy(&val, image_buf + target_rva, sizeof(val));
				val += delta;
				memcpy(image_buf + target_rva, &val, sizeof(val));
			} else if (type == PE_REL_BASED_HIGHLOW) {
				uint32_t val;

				if (!range_ok(target_rva, sizeof(val), image_size))
					return -EINVAL;
				memcpy(&val, image_buf + target_rva, sizeof(val));
				val += (uint32_t)delta;
				memcpy(image_buf + target_rva, &val, sizeof(val));
			} else {
				return -EOPNOTSUPP;
			}
		}

		cursor += blk.SizeOfBlock;
	}

	return 0;
}

int gb_pe_init_security_cookie(uint8_t *image_buf, uint32_t image_size,
			       uint64_t runtime_base, uint64_t random_cookie)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	struct pe_load_config_dir64 cfg;
	uint64_t cookie_va;
	uint64_t cookie_rva;
	uint64_t existing;
	uint64_t cookie;

	if (!image_buf)
		return -EINVAL;

	opt = get_opt_hdr(image_buf, image_size, NULL, NULL);
	if (!opt)
		return -ENOEXEC;

	if (opt->NumberOfRvaAndSizes <= PE_DIR_LOAD_CONFIG)
		return 0;

	dir = opt->DataDirectory[PE_DIR_LOAD_CONFIG];
	if (dir.VirtualAddress == 0 || dir.Size < sizeof(cfg))
		return 0;
	if (!range_ok(dir.VirtualAddress, sizeof(cfg), image_size))
		return 0;

	memcpy(&cfg, image_buf + dir.VirtualAddress, sizeof(cfg));
	if (cfg.Size < sizeof(cfg) || cfg.SecurityCookie == 0)
		return 0;

	cookie_va = cfg.SecurityCookie;
	if (cookie_va < runtime_base || cookie_va >= runtime_base + (uint64_t)image_size)
		return 0;

	cookie_rva = cookie_va - runtime_base;
	if (!range_ok((size_t)cookie_rva, sizeof(uint64_t), image_size))
		return 0;

	/* Windows x64 /GS cookies use low 48 bits and must never be 0 or default */
	cookie = random_cookie & 0x0000FFFFFFFFFFFFULL;
	if (cookie == 0 || cookie == PE_DEFAULT_SECURITY_COOKIE64)
		cookie = 0x00002B992DDFA233ULL;

	memcpy(&existing, image_buf + cookie_rva, sizeof(existing));
	if (existing == 0 || existing == PE_DEFAULT_SECURITY_COOKIE64) {
		memcpy(image_buf + cookie_rva, &cookie, sizeof(cookie));

		/* Update adjacent __security_cookie_complement if present */
		if (range_ok((size_t)cookie_rva + sizeof(uint64_t), sizeof(uint64_t), image_size)) {
			uint64_t comp;

			memcpy(&comp, image_buf + cookie_rva + sizeof(uint64_t), sizeof(comp));
			if (comp == ~PE_DEFAULT_SECURITY_COOKIE64) {
				comp = ~cookie;
				memcpy(image_buf + cookie_rva + sizeof(uint64_t), &comp, sizeof(comp));
			}
		}
	}

	return 0;
}

static bool cstr_in_bounds(const uint8_t *buf, uint32_t size, uint32_t rva, size_t max_len)
{
	uint32_t pos = rva;
	size_t n = 0;

	if (rva >= size)
		return false;

	while (pos < size && n < max_len) {
		if (buf[pos] == '\0')
			return true;
		pos++;
		n++;
	}
	return false;
}

struct gb_first_missing {
	char  *buf;
	size_t len;
};

/* Record the first unresolved import as "module!symbol" and stop. */
static bool gb_record_first_missing(const char *mod_name, const char *sym_name, void *ctx)
{
	struct gb_first_missing *fm = ctx;
	size_t mlen, slen, pos = 0;

	if (!fm->buf || fm->len == 0)
		return false;
	mlen = strlen(mod_name);
	slen = strlen(sym_name);
	if (mlen + 1 + slen + 1 <= fm->len) {
		memcpy(fm->buf, mod_name, mlen);
		pos += mlen;
		fm->buf[pos++] = '!';
		memcpy(fm->buf + pos, sym_name, slen + 1);
	} else {
		size_t n = slen < fm->len - 1 ? slen : fm->len - 1;

		memcpy(fm->buf, sym_name, n);
		fm->buf[n] = '\0';
	}
	return false;
}

int gb_pe_resolve_imports(uint8_t *image_buf, uint32_t image_size,
			  gb_import_resolver_fn resolver, void *ctx,
			  char *missing_sym, size_t missing_sym_len)
{
	struct gb_first_missing fm = { .buf = missing_sym, .len = missing_sym_len };
	int rc;

	if (missing_sym && missing_sym_len > 0)
		missing_sym[0] = '\0';
	rc = gb_pe_resolve_imports_ex(image_buf, image_size, resolver, ctx,
				      gb_record_first_missing, &fm);
	if (rc > 0)
		return -ENOENT;
	return rc;
}

/* Where something of the mapped image is in the file; 0 if it is not there */
static uint32_t offset_in_file(const struct pe_file_header *fh, const struct pe_section_header *secs, uint32_t rva)
{
	uint16_t i;

	for (i = 0; i < fh->NumberOfSections; i++)
		if (rva >= secs[i].VirtualAddress && rva - secs[i].VirtualAddress < secs[i].SizeOfRawData)
			return secs[i].PointerToRawData + (rva - secs[i].VirtualAddress);
	return 0;
}

int gb_pe_for_each_import(const uint8_t *raw, size_t raw_size, int (*each)(const char *module, void *ctx), void *ctx)
{
	const struct pe_section_header *secs = NULL;
	const struct pe_file_header *fh = NULL;
	const struct pe_optional_header64 *opt;
	struct pe_import_descriptor desc;
	uint32_t rva, at;
	int rc = 0;

	opt = get_opt_hdr(raw, (uint32_t)raw_size, &fh, &secs);
	if (!opt)
		return -ENOEXEC;
	if (opt->NumberOfRvaAndSizes <= PE_DIR_IMPORT)
		return 0;
	for (rva = opt->DataDirectory[PE_DIR_IMPORT].VirtualAddress; rva && !rc; rva += sizeof(desc)) {
		at = offset_in_file(fh, secs, rva);
		if (!at || !range_ok(at, sizeof(desc), raw_size))
			return -EINVAL;
		memcpy(&desc, raw + at, sizeof(desc));
		if (!desc.Name)
			break;
		at = offset_in_file(fh, secs, desc.Name);
		if (!at || !cstr_in_bounds(raw, (uint32_t)raw_size, at, 256))
			return -EINVAL;
		rc = each((const char *)raw + at, ctx);
	}
	return rc;
}

int gb_pe_resolve_imports_ex(uint8_t *image_buf, uint32_t image_size,
			     gb_import_resolver_fn resolver, void *ctx,
			     gb_missing_import_fn on_missing, void *missing_ctx)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	uint32_t desc_rva;
	int missing = 0;

	if (!image_buf || !resolver)
		return -EINVAL;

	opt = get_opt_hdr(image_buf, image_size, NULL, NULL);
	if (!opt)
		return -ENOEXEC;

	if (opt->NumberOfRvaAndSizes <= PE_DIR_IMPORT)
		return 0;

	dir = opt->DataDirectory[PE_DIR_IMPORT];
	if (dir.VirtualAddress == 0 || dir.Size == 0)
		return 0;

	if (!range_ok(dir.VirtualAddress, dir.Size, image_size))
		return -EINVAL;

	for (desc_rva = dir.VirtualAddress;
	     desc_rva + sizeof(struct pe_import_descriptor) <= dir.VirtualAddress + dir.Size;
	     desc_rva += sizeof(struct pe_import_descriptor)) {
		struct pe_import_descriptor desc;
		const char *mod_name;
		uint32_t ilt_rva;
		uint32_t iat_rva;
		uint32_t idx;

		memcpy(&desc, image_buf + desc_rva, sizeof(desc));
		if (desc.OriginalFirstThunk == 0 && desc.Name == 0 && desc.FirstThunk == 0)
			break;

		if (!cstr_in_bounds(image_buf, image_size, desc.Name, 256))
			return -EINVAL;

		mod_name = (const char *)(image_buf + desc.Name);
		ilt_rva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
		iat_rva = desc.FirstThunk;
		if (iat_rva == 0)
			return -EINVAL;

		for (idx = 0; ; idx++) {
			uint32_t ilt_entry_rva = ilt_rva + idx * sizeof(uint64_t);
			uint32_t iat_entry_rva = iat_rva + idx * sizeof(uint64_t);
			uint64_t thunk;
			uint32_t hint_name_rva;
			const char *sym_name;
			void *addr;
			uint64_t addr64;

			if (!range_ok(ilt_entry_rva, sizeof(uint64_t), image_size) ||
			    !range_ok(iat_entry_rva, sizeof(uint64_t), image_size))
				return -EINVAL;

			memcpy(&thunk, image_buf + ilt_entry_rva, sizeof(thunk));
			if (thunk == 0)
				break;

			char ord_buf[24];

			if (thunk & PE_ORDINAL_FLAG64) {
				uint16_t ord = (uint16_t)(thunk & 0xFFFFU);
				char digits[8];
				int nd = 0;
				size_t p = 0;

				ord_buf[p++] = '#';
				if (ord == 0) {
					digits[nd++] = '0';
				} else {
					while (ord > 0 && nd < (int)sizeof(digits)) {
						digits[nd++] = (char)('0' + (ord % 10));
						ord /= 10;
					}
				}
				while (nd > 0 && p + 1 < sizeof(ord_buf))
					ord_buf[p++] = digits[--nd];
				ord_buf[p] = '\0';
				sym_name = ord_buf;
			} else {
				if (thunk > (uint64_t)image_size - 3)
					return -EINVAL;

				hint_name_rva = (uint32_t)thunk;
				/* Skip 2-byte hint field */
				if (!cstr_in_bounds(image_buf, image_size, hint_name_rva + 2, 256))
					return -EINVAL;

				sym_name = (const char *)(image_buf + hint_name_rva + 2);
			}
			addr = resolver(mod_name, sym_name, ctx);
			if (!addr) {
				missing++;
				if (!on_missing || !on_missing(mod_name, sym_name, missing_ctx))
					return missing;
				continue;
			}

			addr64 = (uint64_t)(uintptr_t)addr;
			memcpy(image_buf + iat_entry_rva, &addr64, sizeof(addr64));
		}
	}

	return missing;
}

const char *gb_pe_find_forwarder(const uint8_t *image_buf, uint32_t image_size,
				 const char *symbol_name)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	struct pe_export_directory exp;
	uint32_t i;

	opt = get_opt_hdr(image_buf, image_size, NULL, NULL);
	if (!opt || opt->NumberOfRvaAndSizes <= PE_DIR_EXPORT)
		return NULL;
	dir = opt->DataDirectory[PE_DIR_EXPORT];
	if (dir.VirtualAddress == 0 || dir.Size < sizeof(exp) ||
	    !range_ok(dir.VirtualAddress, sizeof(exp), image_size))
		return NULL;
	memcpy(&exp, image_buf + dir.VirtualAddress, sizeof(exp));
	if (!range_ok(exp.AddressOfNames, (size_t)exp.NumberOfNames * sizeof(uint32_t), image_size) ||
	    !range_ok(exp.AddressOfNameOrdinals, (size_t)exp.NumberOfNames * sizeof(uint16_t),
		      image_size) ||
	    !range_ok(exp.AddressOfFunctions, (size_t)exp.NumberOfFunctions * sizeof(uint32_t),
		      image_size))
		return NULL;
	for (i = 0; i < exp.NumberOfNames; i++) {
		uint32_t name_rva, func_rva;
		uint16_t ord;

		memcpy(&name_rva, image_buf + exp.AddressOfNames + i * sizeof(uint32_t),
		       sizeof(name_rva));
		if (!cstr_in_bounds(image_buf, image_size, name_rva, 256) ||
		    strcmp((const char *)(image_buf + name_rva), symbol_name) != 0)
			continue;
		memcpy(&ord, image_buf + exp.AddressOfNameOrdinals + i * sizeof(uint16_t),
		       sizeof(ord));
		if (ord >= exp.NumberOfFunctions)
			return NULL;
		memcpy(&func_rva, image_buf + exp.AddressOfFunctions + ord * sizeof(uint32_t),
		       sizeof(func_rva));
		if (func_rva < dir.VirtualAddress || func_rva >= dir.VirtualAddress + dir.Size ||
		    !cstr_in_bounds(image_buf, image_size, func_rva, 256))
			return NULL;
		return (const char *)(image_buf + func_rva);
	}
	return NULL;
}

void *gb_pe_find_export_ordinal(const uint8_t *image_buf, uint32_t image_size,
				uint32_t ordinal)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	struct pe_export_directory exp;
	uint32_t index, func_rva;

	opt = get_opt_hdr(image_buf, image_size, NULL, NULL);
	if (!opt || opt->NumberOfRvaAndSizes <= PE_DIR_EXPORT)
		return NULL;
	dir = opt->DataDirectory[PE_DIR_EXPORT];
	if (dir.VirtualAddress == 0 || dir.Size < sizeof(exp) ||
	    !range_ok(dir.VirtualAddress, sizeof(exp), image_size))
		return NULL;
	memcpy(&exp, image_buf + dir.VirtualAddress, sizeof(exp));
	if (ordinal < exp.Base)
		return NULL;
	index = ordinal - exp.Base;
	if (index >= exp.NumberOfFunctions ||
	    !range_ok(exp.AddressOfFunctions, (size_t)exp.NumberOfFunctions * sizeof(uint32_t),
		      image_size))
		return NULL;
	memcpy(&func_rva, image_buf + exp.AddressOfFunctions + index * sizeof(uint32_t),
	       sizeof(func_rva));
	/* Forwarders point into the export directory; not supported here. */
	if (func_rva == 0 || func_rva >= image_size ||
	    (func_rva >= dir.VirtualAddress && func_rva < dir.VirtualAddress + dir.Size))
		return NULL;
	return (void *)(image_buf + func_rva);
}

void *gb_pe_find_export(const uint8_t *image_buf, uint32_t image_size,
			const char *symbol_name)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	struct pe_export_directory exp;
	uint32_t i;

	if (!image_buf || !symbol_name)
		return NULL;

	opt = get_opt_hdr(image_buf, image_size, NULL, NULL);
	if (!opt || opt->NumberOfRvaAndSizes <= PE_DIR_EXPORT)
		return NULL;

	dir = opt->DataDirectory[PE_DIR_EXPORT];
	if (dir.VirtualAddress == 0 || dir.Size < sizeof(exp))
		return NULL;
	if (!range_ok(dir.VirtualAddress, sizeof(exp), image_size))
		return NULL;

	memcpy(&exp, image_buf + dir.VirtualAddress, sizeof(exp));
	if (exp.NumberOfNames == 0 || exp.NumberOfFunctions == 0)
		return NULL;
	if (!range_ok(exp.AddressOfNames, (size_t)exp.NumberOfNames * sizeof(uint32_t), image_size) ||
	    !range_ok(exp.AddressOfNameOrdinals, (size_t)exp.NumberOfNames * sizeof(uint16_t), image_size) ||
	    !range_ok(exp.AddressOfFunctions, (size_t)exp.NumberOfFunctions * sizeof(uint32_t), image_size))
		return NULL;

	for (i = 0; i < exp.NumberOfNames; i++) {
		uint32_t name_rva;
		uint16_t ord;
		uint32_t func_rva;

		memcpy(&name_rva, image_buf + exp.AddressOfNames + i * sizeof(uint32_t), sizeof(name_rva));
		if (!cstr_in_bounds(image_buf, image_size, name_rva, 256))
			continue;
		if (strcmp((const char *)(image_buf + name_rva), symbol_name) != 0)
			continue;

		memcpy(&ord, image_buf + exp.AddressOfNameOrdinals + i * sizeof(uint16_t), sizeof(ord));
		if (ord >= exp.NumberOfFunctions)
			return NULL;

		memcpy(&func_rva, image_buf + exp.AddressOfFunctions + ord * sizeof(uint32_t), sizeof(func_rva));
		/* Skip forwarded exports for now */
		if (func_rva >= dir.VirtualAddress && func_rva < dir.VirtualAddress + dir.Size)
			return NULL;
		if (func_rva >= image_size)
			return NULL;

		return (void *)(image_buf + func_rva);
	}

	return NULL;
}
