/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * From a gamepad of Linux to the report of an Xbox 360 controller (see nt_gamepad.c). tests/test_pad_rules.c has the cases.
 *
 * Linux names the two upper buttons by their place: north is the top one, west the left one. The drivers of Microsoft's controllers and
 * many others follow an older meaning instead, where the same two numbers are X and Y as printed on the button.
 */
#ifndef GLASSBONE_NT_PAD_RULES_H
#define GLASSBONE_NT_PAD_RULES_H

/* linux/input-event-codes.h */
enum {
	PAD_KEYS = 0x130, PAD_A = 0x130, PAD_B = 0x131, PAD_NORTH = 0x133, PAD_WEST = 0x134, PAD_LB = 0x136, PAD_RB = 0x137, PAD_L2 = 0x138,
	PAD_R2 = 0x139, PAD_BACK = 0x13a, PAD_START = 0x13b, PAD_GUIDE = 0x13c, PAD_LEFT_STICK = 0x13d, PAD_RIGHT_STICK = 0x13e,
	PAD_UP = 0x220, PAD_DOWN = 0x221, PAD_LEFT = 0x222, PAD_RIGHT = 0x223,
};
enum {
	PAD_X_AXIS = 0, PAD_Y_AXIS = 1, PAD_Z_AXIS = 2, PAD_RX_AXIS = 3, PAD_RY_AXIS = 4, PAD_RZ_AXIS = 5, PAD_GAS = 9, PAD_BRAKE = 10,
	PAD_HAT_X = 0x10, PAD_HAT_Y = 0x11, PAD_HAT2_X = 0x14, PAD_HAT2_Y = 0x15, PAD_AXES = 0x18,
};
#define PAD_MAKER_SONY     0x054cU
#define PAD_MAKER_NINTENDO 0x057eU

/* The buttons of the report */
#define XPAD_UP          0x0001U
#define XPAD_DOWN        0x0002U
#define XPAD_LEFT        0x0004U
#define XPAD_RIGHT       0x0008U
#define XPAD_START       0x0010U
#define XPAD_BACK        0x0020U
#define XPAD_LEFT_STICK  0x0040U
#define XPAD_RIGHT_STICK 0x0080U
#define XPAD_LB          0x0100U
#define XPAD_RB          0x0200U
#define XPAD_GUIDE       0x0400U
#define XPAD_A           0x1000U
#define XPAD_B           0x2000U
#define XPAD_X           0x4000U
#define XPAD_Y           0x8000U

#define PAD_REPORT_BYTES 20U
/* Where things are in the report */
#define AT_BUTTONS 2U
#define AT_LT      4U
#define AT_RT      5U
#define AT_LX      6U
#define AT_LY      8U
#define AT_RX      10U
#define AT_RY      12U

struct pad_axis {
	bool there;
	s32 min, max;
};

struct pad {
	u32 maker;
	struct pad_axis axes[PAD_AXES];
	/* pad_begin finds out */
	u8 right_x, right_y, left_trigger, right_trigger; /* axes; 0: there is none */
	u8 report[PAD_REPORT_BYTES];
};

static inline bool pad_has(const struct pad *p, u32 a, u32 b)
{
	return p->axes[a].there && p->axes[b].there;
}

static inline void pad_begin(struct pad *p)
{
	p->right_x = p->right_y = p->left_trigger = p->right_trigger = 0;
	if (pad_has(p, PAD_RX_AXIS, PAD_RY_AXIS)) {
		p->right_x = PAD_RX_AXIS;
		p->right_y = PAD_RY_AXIS;
		if (pad_has(p, PAD_Z_AXIS, PAD_RZ_AXIS)) {
			p->left_trigger = PAD_Z_AXIS;
			p->right_trigger = PAD_RZ_AXIS;
		}
	} else if (pad_has(p, PAD_Z_AXIS, PAD_RZ_AXIS)) {
		p->right_x = PAD_Z_AXIS;
		p->right_y = PAD_RZ_AXIS;
	}
	if (!p->left_trigger && pad_has(p, PAD_BRAKE, PAD_GAS)) {
		p->left_trigger = PAD_BRAKE;
		p->right_trigger = PAD_GAS;
	} else if (!p->left_trigger && pad_has(p, PAD_HAT2_X, PAD_HAT2_Y)) { /* Valve's */
		p->left_trigger = PAD_HAT2_Y;
		p->right_trigger = PAD_HAT2_X;
	}
	memset(p->report, 0, sizeof(p->report));
	p->report[1] = PAD_REPORT_BYTES;
}

/* @steps: the largest result. Rounds to the nearest one */
static inline u32 pad_scale(const struct pad_axis *a, s32 value, u32 steps)
{
	const s64 range = (s64)a->max - a->min;
	const s64 at = value < a->min ? 0 : value > a->max ? range : (s64)value - a->min;

	return range > 0 ? (u32)((u64)(at * steps + range / 2) / (u32)range) : 0;
}

static inline void pad_set_stick(struct pad *p, u32 at, s32 value)
{
	p->report[at] = (u8)value;
	p->report[at + 1] = (u8)((u32)value >> 8);
}

static inline void pad_set_button(struct pad *p, u32 button, bool down)
{
	u32 buttons = p->report[AT_BUTTONS] | (u32)p->report[AT_BUTTONS + 1] << 8;

	buttons = down ? buttons | button : buttons & ~button;
	p->report[AT_BUTTONS] = (u8)buttons;
	p->report[AT_BUTTONS + 1] = (u8)(buttons >> 8);
}

static inline u32 pad_button(const struct pad *p, u32 key)
{
	const bool by_place = p->maker == PAD_MAKER_SONY || p->maker == PAD_MAKER_NINTENDO;

	switch (key) {
	case PAD_A:           return XPAD_A;
	case PAD_B:           return XPAD_B;
	case PAD_NORTH:       return by_place ? XPAD_Y : XPAD_X;
	case PAD_WEST:        return by_place ? XPAD_X : XPAD_Y;
	case PAD_LB:          return XPAD_LB;
	case PAD_RB:          return XPAD_RB;
	case PAD_BACK:        return XPAD_BACK;
	case PAD_START:       return XPAD_START;
	case PAD_GUIDE:       return XPAD_GUIDE;
	case PAD_LEFT_STICK:  return XPAD_LEFT_STICK;
	case PAD_RIGHT_STICK: return XPAD_RIGHT_STICK;
	case PAD_UP:          return XPAD_UP;
	case PAD_DOWN:        return XPAD_DOWN;
	case PAD_LEFT:        return XPAD_LEFT;
	case PAD_RIGHT:       return XPAD_RIGHT;
	default:              return 0;
	}
}

static inline void pad_key(struct pad *p, u32 key, bool down)
{
	if (key == PAD_L2 && !p->left_trigger)
		p->report[AT_LT] = down ? 255 : 0;
	else if (key == PAD_R2 && !p->right_trigger)
		p->report[AT_RT] = down ? 255 : 0;
	else
		pad_set_button(p, pad_button(p, key), down);
}

static inline void pad_move(struct pad *p, u32 axis, s32 value)
{
	const struct pad_axis *a = axis < PAD_AXES ? &p->axes[axis] : NULL;

	if (!a || !a->there)
		return;
	if (axis == PAD_HAT_X || axis == PAD_HAT_Y) {
		pad_set_button(p, axis == PAD_HAT_X ? XPAD_LEFT : XPAD_UP, value < 0);
		pad_set_button(p, axis == PAD_HAT_X ? XPAD_RIGHT : XPAD_DOWN, value > 0);
	} else if (axis == PAD_X_AXIS || (axis && axis == p->right_x)) {
		pad_set_stick(p, axis == PAD_X_AXIS ? AT_LX : AT_RX, (s32)pad_scale(a, value, 65535) - 32768);
	} else if (axis == PAD_Y_AXIS || axis == p->right_y) {
		/* Up is less on Linux and more on Windows. */
		pad_set_stick(p, axis == PAD_Y_AXIS ? AT_LY : AT_RY, 32767 - (s32)pad_scale(a, value, 65535));
	} else if (axis == p->left_trigger) {
		p->report[AT_LT] = (u8)pad_scale(a, value, 255);
	} else if (axis == p->right_trigger) {
		p->report[AT_RT] = (u8)pad_scale(a, value, 255);
	}
}

#endif
