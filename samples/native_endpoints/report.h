/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* One fixed, machine-readable line per result. No addresses, endpoint IDs or payloads. */
static void report(const char *stage, DWORD error, DWORD value)
{
	char line[80] = "GBEP ";
	DWORD words[] = {error, value};
	DWORD n = 5, written = 0;

	while (*stage && n < sizeof(line) - 20)
		line[n++] = *stage++;
	for (int i = 0; i < 2; ++i) {
		line[n++] = ' ';
		for (int shift = 28; shift >= 0; shift -= 4)
			line[n++] = "0123456789abcdef"[(words[i] >> shift) & 15];
	}
	line[n++] = '\n';
	if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, n, &written, NULL) || written != n)
		ExitProcess(2);
}
