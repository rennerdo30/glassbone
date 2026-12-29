/* SPDX-License-Identifier: GPL-2.0-only */
/* What keeper.sys and device_requests.c agree on */
#ifndef KEEPER_H
#define KEEPER_H

#include <stdint.h>

#define KEEPER_KEEP        0x00222000U /* the driver keeps the request */
#define KEEPER_ANSWER      0x00222004U /* ends the oldest one it keeps; returns the number of the program that made it */
#define KEEPER_INVERT      0x0022200AU /* METHOD_OUT_DIRECT: inverts the bits of the output buffer in place */
#define KEEPER_COUNT       0x0022200CU /* how many it keeps */
#define KEEPER_PENDING_NOW 0x00222010U /* STATUS_PENDING for a request that is over already */

#define KEEPER_ANNOUNCE    0x00222014U /* tells everybody who listens to an event about it */

#define KEEPER_EXTRAS      0x00222018U /* what came with the last open */

#define KEEPER_LISTENERS   0x0022201CU /* how often the first listener to its event has come (low half) and the last has gone */

#define KEEPER_NOW_VALUE   0x600D600DU

struct keeper_answer {
	uint32_t status, value;
};
struct keeper_extras {
	uint32_t length; /* of all of it */
	uint8_t bytes[32];
};
struct keeper_event {
	uint8_t guid[16];
	uint32_t value;
};

#endif
