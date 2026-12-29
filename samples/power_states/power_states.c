/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * States that the power manager tells everybody. Whoever watches one waits until something is said: without the first of them the
 * audio service plays nothing. Windows 11 prints the expected file.
 */
#include "../common/nt_compare.h"

static const struct {
	const char *name;
	uint64_t id;
} states[] = {
	{ "WNF_PO_STANDBY_AUDIO_POLICY", 0x41c6013da3bde075ULL },
	{ "WNF_PO_BRIGHTNESS_ALS_OFFSET", 0x41c6013da3bcd875ULL },
	{ "WNF_PO_CHARGE_ESTIMATE", 0x41c6013da3bc6075ULL },
	{ "WNF_PO_DISCHARGE_ESTIMATE", 0x41c6013da3bc5075ULL },
	{ "WNF_PO_ENERGY_SAVER_SETTING", 0x41c6013da3bc2875ULL },
	{ "WNF_PO_ENERGY_SAVER_STATE", 0x41c6013da3bc2075ULL },
	{ "WNF_PO_OPPORTUNISTIC_CS", 0x41c6013da3bd2875ULL },
	{ "WNF_PO_PRIMARY_DISPLAY_VISIBLE_STATE", 0x41c6013da3bca075ULL },
	{ "WNF_PO_VIDEO_INITIALIALIZED", 0x41c6013da3bce075ULL },
};

/* Settings by name: what a program can watch, and what Windows says it does not have */
static const struct {
	const char *name;
	uint8_t guid[16];
} settings[] = {
	{ "low power epoch", { 0x93, 0x39, 0x23, 0xe1, 0xa4, 0xea, 0x0f, 0x47, 0x9d, 0xe7, 0xa3, 0x51, 0xc1, 0xb6, 0xfb, 0x71 } },
	{ "away mode", { 0x80, 0xf5, 0xa7, 0x98, 0xf7, 0x01, 0xaa, 0x48, 0x9c, 0x0f, 0x44, 0x35, 0x2c, 0x29, 0xe5, 0xc0 } },
};

int main(int argc, char **argv)
{
	uint8_t data[64];
	size_t i;

	if (!begin_test(argc, argv))
		return 1;
	for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
		uint32_t stamp = 0, size = sizeof(data), k, st;
		char text[3 * 16 + 1] = "";

		st = CALL("NtQueryWnfStateData", PTR(&states[i].id), 0, 0, PTR(&stamp), PTR(data), PTR(&size));
		for (k = 0; !st && k < size && k < 16; k++)
			sprintf(text + 3 * k, " %02x", data[k]);
		say("%s: %08x %s %u bytes%s", states[i].name, st, stamp ? "told" : "never told", st ? 0 : size, text);
	}
	for (i = 0; i < sizeof(settings) / sizeof(settings[0]); i++) {
		struct {
			uint8_t guid[16];
			uint32_t session;
		} in = { .session = 0xffffffffU };
		uint64_t name = 0;

		memcpy(in.guid, settings[i].guid, 16);
		say("%s: %08x", settings[i].name, CALL("NtPowerInformation", 58, PTR(&in), sizeof(in), PTR(&name), sizeof(name)));
	}
	return end_test("power_states");
}
