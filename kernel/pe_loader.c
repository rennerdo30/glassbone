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

	for (i = 0; i < fh->NumberOfSections; i++) {
		uint32_t vsize = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;

		if (secs[i].SizeOfRawData > 0 &&
		    !range_ok(secs[i].PointerToRawData, secs[i].SizeOfRawData, raw_size))
			return -EINVAL;

		if (!range_ok(secs[i].VirtualAddress, vsize, opt->SizeOfImage))
			return -EINVAL;

		if (secs[i].SizeOfRawData > 0 &&
		    !range_ok(secs[i].VirtualAddress, secs[i].SizeOfRawData, opt->SizeOfImage))
			return -EINVAL;
	}

	memset(out_meta, 0, sizeof(*out_meta));
	out_meta->size_of_image = opt->SizeOfImage;
	out_meta->entry_rva = opt->AddressOfEntryPoint;
	out_meta->preferred_base = opt->ImageBase;
	out_meta->subsystem = opt->Subsystem;
	out_meta->num_sections = fh->NumberOfSections;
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
		if (secs[i].SizeOfRawData == 0)
			continue;
		if (!range_ok(secs[i].PointerToRawData, secs[i].SizeOfRawData, raw_size) ||
		    !range_ok(secs[i].VirtualAddress, secs[i].SizeOfRawData, image_size))
			return -EINVAL;
		memcpy(image_buf + secs[i].VirtualAddress,
		       raw + secs[i].PointerToRawData,
		       secs[i].SizeOfRawData);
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

int gb_pe_resolve_imports(uint8_t *image_buf, uint32_t image_size,
			  gb_import_resolver_fn resolver, void *ctx,
			  char *missing_sym, size_t missing_sym_len)
{
	const struct pe_optional_header64 *opt;
	struct pe_data_directory dir;
	uint32_t desc_rva;

	if (!image_buf || !resolver)
		return -EINVAL;

	if (missing_sym && missing_sym_len > 0)
		missing_sym[0] = '\0';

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

			/* Ordinal imports not yet supported in Milestone 1 */
			if (thunk & PE_ORDINAL_FLAG64)
				return -EOPNOTSUPP;

			if (thunk > (uint64_t)image_size - 3)
				return -EINVAL;

			hint_name_rva = (uint32_t)thunk;
			/* Skip 2-byte hint field */
			if (!cstr_in_bounds(image_buf, image_size, hint_name_rva + 2, 256))
				return -EINVAL;

			sym_name = (const char *)(image_buf + hint_name_rva + 2);
			addr = resolver(mod_name, sym_name, ctx);
			if (!addr) {
				if (missing_sym && missing_sym_len > 0) {
					size_t mlen = strlen(mod_name);
					size_t slen = strlen(sym_name);
					size_t pos = 0;

					if (mlen + 1 + slen + 1 <= missing_sym_len) {
						memcpy(missing_sym, mod_name, mlen);
						pos += mlen;
						missing_sym[pos++] = '!';
						memcpy(missing_sym + pos, sym_name, slen + 1);
					} else {
						size_t n = slen < missing_sym_len - 1 ? slen : missing_sym_len - 1;

						memcpy(missing_sym, sym_name, n);
						missing_sym[n] = '\0';
					}
				}
				return -ENOENT;
			}

			addr64 = (uint64_t)(uintptr_t)addr;
			memcpy(image_buf + iat_entry_rva, &addr64, sizeof(addr64));
		}
	}

	return 0;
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
