/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room Ring-0 Kernel Streaming (KS) WaveRT + Topology Audio Driver
 * (\Driver\gbaudio, \Device\GbAudio) for Glassbone.
 *
 * Exposes authentic PnP KSCATEGORY_AUDIO / KSCATEGORY_RENDER / KSCATEGORY_CAPTURE /
 * KSCATEGORY_REALTIME / KSCATEGORY_TOPOLOGY device interfaces and handles
 * IOCTL_KS_PROPERTY for Pin, Topology, Jack, Connection, Audio, and RtAudio
 * (WaveRT cyclic shmem buffer + hrtimer notification events) so unmodified
 * Windows 11 AudioEndpointBuilder, AudioSrv, audiodg.exe, MMDevApi.dll, and
 * AudioSes.dll discover a native Speakers endpoint and a native Microphone
 * endpoint and stream to and from them.
 */
#ifndef _GLASSBONE_NT_AUDIO_H
#define _GLASSBONE_NT_AUDIO_H

#include <linux/types.h>
#include "nt_abi.h"

struct gb_audio_handle;

/* Initialize/teardown \Driver\gbaudio, \Device\GbAudio, and PnP KS interfaces. */
int  gb_audio_init(void);
void gb_audio_exit(void);

/* Seed HKLM\SYSTEM\CurrentControlSet\{Enum,Control\Class,Control\DeviceClasses}
 * registry keys for ROOT\GBAUDIO\0001 once the registry hives are booted. Safe to
 * call repeatedly (no-op before boot or after first successful seed). */
void gb_audio_seed_registry(void);

/* What the volume control of Windows says for the loudspeakers or the microphone, left and right: 1/65536 dB, a bit for each that is muted */
void gb_audio_levels(bool mic, s32 volume[2], u32 *muted);

/* Returns true if dev is the Ring-0 KS audio PDO (\Device\GbAudio). */
bool gb_audio_is_device(PDEVICE_OBJECT dev);

/* Match an NT path targeting \Device\GbAudio or one of its KS filter symlinks.
 * When matched, writes the handle kind (1=WaveRT filter, 2=Topology filter). */
bool gb_audio_match_path(const char *nt_path, u8 *out_kind);

/* Returns true when `nt_name` is a KS pin-creation subpath under an open filter
 * (begins with KSSTRING_Pin "{146F1A80-4791-11D0-A5D6-28DB04C10000}\"). */
bool gb_audio_is_pin_subpath(const char *nt_name);

/* Open a KS filter handle (parent == NULL) or KS WaveRT pin handle (parent != NULL).
 * For pin opens, `raw_name_bytes`/`raw_name_len` carry the exact UTF-16LE ObjectName
 * bytes containing the binary KSPIN_CONNECT + KSDATAFORMAT payload after KSSTRING_Pin. */
NTSTATUS gb_audio_open(struct gb_audio_handle **out,
		       struct gb_audio_handle *parent,
		       const char *nt_path,
		       const u8 *raw_name_bytes,
		       size_t raw_name_len);

/* Close and release a KS filter or pin handle (cancels hrtimer & unrefs events/shmem). */
void gb_audio_close(struct gb_audio_handle *h);

/* Dispatch NtDeviceIoControlFile (IOCTL_KS_PROPERTY / IOCTL_KS_*_EVENT) on a KS handle. */
NTSTATUS gb_audio_ioctl(struct gb_audio_handle *h,
			ACCESS_MASK grant,
			const u64 *a,
			u64 *info);

#endif /* _GLASSBONE_NT_AUDIO_H */
