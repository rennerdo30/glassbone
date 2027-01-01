// SPDX-License-Identifier: GPL-2.0-only
/*
 * The rules of kernel/nt_pad_rules.h: gamepads as the drivers of Linux describe them, and the report of an Xbox 360 controller.
 *
 * cc -O2 -Wall -Wextra -o test_pad_rules test_pad_rules.c && ./test_pad_rules test_pad_rules.expected
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef int32_t s32;
typedef uint32_t u32;
typedef int64_t s64;
typedef uint64_t u64;
#include "../kernel/nt_pad_rules.h"

static char out[8192];
static size_t used;

static void add(struct pad *p, u32 axis, s32 min, s32 max)
{
	p->axes[axis] = (struct pad_axis){ true, min, max };
}

static void show(const char *what, const struct pad *p)
{
	const u8 *r = p->report;
	const int16_t *s;
	int16_t sticks[4];

	memcpy(sticks, r + AT_LX, sizeof(sticks));
	s = sticks;
	used += (size_t)snprintf(out + used, sizeof(out) - used, "%s: %02x %02x buttons %04x triggers %u %u left %d %d right %d %d\n", what, r[0],
				 r[1], r[AT_BUTTONS] | r[AT_BUTTONS + 1] << 8, r[AT_LT], r[AT_RT], s[0], s[1], s[2], s[3]);
}

static void xbox(void)
{
	static const u32 keys[] = { PAD_A, PAD_B, PAD_NORTH, PAD_WEST, PAD_LB, PAD_RB, PAD_BACK, PAD_START, PAD_GUIDE, PAD_LEFT_STICK, PAD_RIGHT_STICK };
	struct pad p = { .maker = 0x045e };
	char text[32];
	size_t i;

	for (i = PAD_X_AXIS; i <= PAD_RZ_AXIS; i++)
		add(&p, (u32)i, i == PAD_Z_AXIS || i == PAD_RZ_AXIS ? 0 : -32768, i == PAD_Z_AXIS || i == PAD_RZ_AXIS ? 255 : 32767);
	add(&p, PAD_HAT_X, -1, 1);
	add(&p, PAD_HAT_Y, -1, 1);
	pad_begin(&p);
	show("xbox", &p);
	for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		pad_key(&p, keys[i], true);
		snprintf(text, sizeof(text), "xbox key %x", keys[i]);
		show(text, &p);
		pad_key(&p, keys[i], false);
	}
	pad_move(&p, PAD_HAT_X, -1);
	pad_move(&p, PAD_HAT_Y, 1);
	show("xbox hat left down", &p);
	pad_move(&p, PAD_HAT_X, 1);
	pad_move(&p, PAD_HAT_Y, 0);
	show("xbox hat right", &p);
	pad_move(&p, PAD_HAT_X, 0);
	pad_move(&p, PAD_X_AXIS, -32768);
	pad_move(&p, PAD_Y_AXIS, -32768);
	pad_move(&p, PAD_RX_AXIS, 32767);
	pad_move(&p, PAD_RY_AXIS, 32767);
	pad_move(&p, PAD_Z_AXIS, 255);
	pad_move(&p, PAD_RZ_AXIS, 128);
	show("xbox far", &p);
	pad_move(&p, PAD_X_AXIS, 1234);
	pad_move(&p, PAD_Y_AXIS, 0);
	pad_move(&p, PAD_RX_AXIS, -1);
	pad_move(&p, PAD_RY_AXIS, -1234);
	show("xbox near", &p);
}

static void sony(void)
{
	struct pad p = { .maker = PAD_MAKER_SONY };
	u32 i;

	for (i = PAD_X_AXIS; i <= PAD_RZ_AXIS; i++)
		add(&p, i, 0, 255);
	pad_begin(&p);
	for (i = PAD_X_AXIS; i <= PAD_RZ_AXIS; i++)
		pad_move(&p, i, i == PAD_Z_AXIS || i == PAD_RZ_AXIS ? 0 : 128);
	show("sony", &p);
	pad_key(&p, PAD_NORTH, true); /* the triangle */
	pad_key(&p, PAD_L2, true);    /* as well as its axis */
	pad_move(&p, PAD_Z_AXIS, 40);
	show("sony triangle", &p);
	pad_move(&p, PAD_Y_AXIS, 0);
	pad_move(&p, PAD_X_AXIS, 300); /* more than it says */
	show("sony far", &p);
}

static void others(void)
{
	struct pad nintendo = { .maker = PAD_MAKER_NINTENDO }, android = { .maker = 0x2dc8 }, valve = { .maker = 0x28de },
		   simple = { .maker = 0x0079 };

	add(&nintendo, PAD_X_AXIS, -32767, 32767);
	add(&nintendo, PAD_Y_AXIS, -32767, 32767);
	add(&nintendo, PAD_RX_AXIS, -32767, 32767);
	add(&nintendo, PAD_RY_AXIS, -32767, 32767);
	pad_begin(&nintendo);
	pad_key(&nintendo, PAD_R2, true);
	pad_key(&nintendo, PAD_WEST, true);
	pad_key(&nintendo, PAD_UP, true);
	pad_move(&nintendo, PAD_RX_AXIS, 0);
	pad_move(&nintendo, PAD_RY_AXIS, -32767);
	show("nintendo", &nintendo);

	add(&android, PAD_X_AXIS, 0, 65535);
	add(&android, PAD_Y_AXIS, 0, 65535);
	add(&android, PAD_Z_AXIS, 0, 65535);
	add(&android, PAD_RZ_AXIS, 0, 65535);
	add(&android, PAD_GAS, 0, 1023);
	add(&android, PAD_BRAKE, 0, 1023);
	pad_begin(&android);
	pad_move(&android, PAD_Z_AXIS, 65535);
	pad_move(&android, PAD_RZ_AXIS, 0);
	pad_move(&android, PAD_GAS, 1023);
	pad_move(&android, PAD_BRAKE, 512);
	show("android", &android);

	add(&valve, PAD_RX_AXIS, -32767, 32767);
	add(&valve, PAD_RY_AXIS, -32767, 32767);
	add(&valve, PAD_HAT2_X, 0, 32767);
	add(&valve, PAD_HAT2_Y, 0, 32767);
	pad_begin(&valve);
	pad_move(&valve, PAD_HAT2_Y, 32767);
	show("valve", &valve);

	pad_begin(&simple);
	pad_move(&simple, PAD_Z_AXIS, 5); /* it has none */
	pad_move(&simple, 0x3f, 5);
	pad_key(&simple, 0x135, true);
	show("no axes", &simple);
}

int main(int argc, char **argv)
{
	static char wanted[sizeof(out)];
	FILE *f;
	size_t n;

	xbox();
	sony();
	others();
	if (argc < 2) {
		fwrite(out, 1, used, stdout);
		return 0;
	}
	f = fopen(argv[1], "rb");
	n = f ? fread(wanted, 1, sizeof(wanted), f) : 0;
	if (f)
		fclose(f);
	if (n == used && !memcmp(wanted, out, used)) {
		printf("ok, %zu bytes\n", used);
		return 0;
	}
	printf("differs from %s:\n%s", argv[1], out);
	return 1;
}
