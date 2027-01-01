/* SPDX-License-Identifier: GPL-2.0-only */
/* Gamepads of Linux as controllers on a USB bus (nt_gamepad.c) */
#ifndef _GLASSBONE_NT_GAMEPAD_H
#define _GLASSBONE_NT_GAMEPAD_H

/* When Windows' registry is there */
void gb_gamepads_start(void);
/* Pulls all of them out */
void gb_gamepads_stop(void);

#endif
