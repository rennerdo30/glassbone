// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room Ring-0 Kernel Streaming (KS) WaveRT + Topology Audio Driver
 * (\Driver\gbaudio, \Device\GbAudio).
 *
 * Implements standard WDK Kernel Streaming filter/pin/topology/WaveRT
 * property sets behind real PnP KSCATEGORY_* device interfaces so unmodified
 * Windows 11 AudioEndpointBuilder creates the MMDevices Speakers render
 * endpoint and unmodified AudioSrv + audiodg.exe + AudioSes.dll open shared
 * or exclusive WASAPI render streams backed by a cyclic Linux shmem buffer.
 * nt_sound.c takes what has been played to Linux.
 *
 * The microphone is a second pair of filters on the same device. On every filter pin 0 takes sound in and pin 1 gives it out. So Windows
 * plays into pin 0 of the one wave filter and records from pin 1 of the other one.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/file.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/shmem_fs.h>
#include <linux/vmalloc.h>
#include <linux/version.h>

#include "nt_audio.h"
#include "nt_cm.h"
#include "nt_sound.h"
#include "nt_devnode.h"
#include "nt_exports.h"
#include "nt_input.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_section.h"
#include "nt_wow64.h"
#include "driver_host.h"

#ifndef STATUS_NO_MATCH
#define STATUS_NO_MATCH                 ((NTSTATUS)0xC0000272L)
#endif
#ifndef STATUS_PROPSET_NOT_FOUND
#define STATUS_PROPSET_NOT_FOUND        ((NTSTATUS)0xC0000230L)
#endif

/* ---------------- Standard WDK KS Constants & IOCTLs (ks.h / ksmedia.h) ---------------- */

#define FILE_DEVICE_KS                  0x0000002FU
#define IOCTL_KS_PROPERTY               0x002F0003U /* METHOD_NEITHER */
#define IOCTL_KS_ENABLE_EVENT           0x002F0007U
#define IOCTL_KS_DISABLE_EVENT          0x002F000BU
#define IOCTL_KS_METHOD                 0x002F000FU
#define IOCTL_KS_RESET_STATE            0x002F001BU

#define KSPROPERTY_TYPE_GET             0x00000001U
#define KSPROPERTY_TYPE_SET             0x00000002U
#define KSPROPERTY_TYPE_SETSUPPORT      0x00000100U
#define KSPROPERTY_TYPE_BASICSUPPORT    0x00000200U
#define KSPROPERTY_TYPE_TOPOLOGY        0x10000000U

#define KSDATAFORMAT_ATTRIBUTES         0x00000002U

#define KSPROPERTY_SUPPORT_GET          0x00000001U
#define KSPROPERTY_SUPPORT_SET          0x00000002U

#define KSFILTER_NODE                   0xFFFFFFFFU

#define KSPIN_DATAFLOW_IN               1U
#define KSPIN_DATAFLOW_OUT              2U

#define KSPIN_COMMUNICATION_NONE        0U
#define KSPIN_COMMUNICATION_SINK        1U
#define KSPIN_COMMUNICATION_SOURCE      2U

#define KSSTATE_STOP                    0U
#define KSSTATE_ACQUIRE                 1U
#define KSSTATE_PAUSE                   2U
#define KSSTATE_RUN                     3U

#define WAVE_FORMAT_PCM                 0x0001U
#define WAVE_FORMAT_IEEE_FLOAT          0x0003U
#define WAVE_FORMAT_EXTENSIBLE          0xFFFEU

#define GB_AUDIO_MAX_NOTIF_EVENTS       8U
#define GB_AUDIO_MIN_BUF_BYTES          4096U
#define GB_AUDIO_MAX_BUF_BYTES          (1024U * 1024U)
#define GB_AUDIO_DEFAULT_RATE           48000U
#define GB_AUDIO_DEFAULT_CHANNELS       2U
#define GB_AUDIO_DEFAULT_BITS           16U

#define GB_AUDIO_KIND_WAVE              1U
#define GB_AUDIO_KIND_TOPO              2U
#define GB_AUDIO_KIND_PIN               3U

/* KSSTRING_Pin = "{146F1A80-4791-11D0-A5D6-28DB04C10000}" (38 ASCII chars) */
#define GB_KSSTRING_PIN                 "{146F1A80-4791-11D0-A5D6-28DB04C10000}"
#define GB_KSSTRING_PIN_CHARS           38U

/* The name of the card. Windows shows "Speakers (Glassbone Audio)". */
#define GB_AUDIO_NAME                   "Glassbone Audio"

/* What the names of the filters end with: the device interfaces and the paths that programs open */
#define GB_AUDIO_WAVE_SPEAKER           "WaveSpeaker"
#define GB_AUDIO_TOPO_SPEAKER           "TopologySpeaker"
#define GB_AUDIO_WAVE_MIC               "WaveMicrophone"
#define GB_AUDIO_TOPO_MIC               "TopologyMicrophone"
#define GB_AUDIO_LINK(category, filter) "\\??\\ROOT#GBAUDIO#0001#" category "\\" filter
#define GB_KSCAT_AUDIO                  "{6994ad04-93ef-11d0-a3cc-00a0c9223196}"
#define GB_KSCAT_RENDER                 "{65e8773e-8f56-11d0-a3b9-00a0c9223196}"
#define GB_KSCAT_CAPTURE                "{65e8773d-8f56-11d0-a3b9-00a0c9223196}"
#define GB_KSCAT_REALTIME               "{eb115ffc-10c8-4964-831d-6dcb02e6f23f}"
#define GB_KSCAT_AUDIO_DEVICE           "{fbf6f530-07b9-11d2-a71e-0000f8004788}"
#define GB_KSCAT_TOPOLOGY               "{dda54a40-1e4c-11d1-a050-405705c10000}"

/* ---------------- Standard WDK KS GUIDs (ks.h / ksmedia.h) ---------------- */

static const GUID kscat_audio = {
	0x6994ad04U, 0x93efU, 0x11d0U,
	{ 0xa3, 0xcc, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 }
};
static const GUID kscat_render = {
	0x65e8773eU, 0x8f56U, 0x11d0U,
	{ 0xa3, 0xb9, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 }
};
static const GUID kscat_capture = {
	0x65e8773dU, 0x8f56U, 0x11d0U,
	{ 0xa3, 0xb9, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 }
};
static const GUID kscat_realtime = {
	0xeb115ffcU, 0x10c8U, 0x4964U,
	{ 0x83, 0x1d, 0x6d, 0xcb, 0x02, 0xe6, 0xf2, 0x3f }
};
/* KSCATEGORY_TOPOLOGY {DDA54A40-1E4C-11D1-A050-405705C10000} (ksmedia.h) */
static const GUID kscat_topology = {
	0xdda54a40U, 0x1e4cU, 0x11d1U,
	{ 0xa0, 0x50, 0x40, 0x57, 0x05, 0xc1, 0x00, 0x00 }
};
static const GUID kscat_audio_device = {
	0xfbf6f530U, 0x07b9U, 0x11d2U,
	{ 0xa7, 0x1e, 0x00, 0x00, 0xf8, 0x00, 0x47, 0x88 }
};

/* Property set GUIDs */
static const GUID kspropset_general = {
	0x1464eda5U, 0x6a8fU, 0x11d1U,
	{ 0x9a, 0xa7, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 }
};
static const GUID ksproptypeset_general = {
	0x97e99ba0U, 0xbdeaU, 0x11cfU,
	{ 0xa5, 0xd6, 0x28, 0xdb, 0x04, 0xc1, 0x00, 0x00 }
};
static const GUID kspropset_pin = {
	0x8c134960U, 0x51adU, 0x11cfU,
	{ 0x87, 0x8a, 0x94, 0xf8, 0x01, 0xc1, 0x00, 0x00 }
};
static const GUID kspropset_topology = {
	0x720d4ac0U, 0x7533U, 0x11d0U,
	{ 0xa5, 0xd6, 0x28, 0xdb, 0x04, 0xc1, 0x00, 0x00 }
};
static const GUID kspropset_connection = {
	0x1d58c920U, 0xac9bU, 0x11cfU,
	{ 0xa5, 0xd6, 0x28, 0xdb, 0x04, 0xc1, 0x00, 0x00 }
};
static const GUID kspropset_audio = {
	0x45ffaaa0U, 0x6e1bU, 0x11d0U,
	{ 0xbc, 0xf2, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 }
};
static const GUID kspropset_rtaudio = {
	0xa855a48cU, 0x2f78U, 0x4729U,
	{ 0x90, 0x51, 0x19, 0x68, 0x74, 0x6b, 0x9e, 0xef }
};
static const GUID kspropset_jack = {
	0x4509f757U, 0x2d46U, 0x4637U,
	{ 0x8e, 0x62, 0xce, 0x7d, 0xb9, 0x44, 0xf5, 0x7b }
};
static const GUID kspropset_sigproc = {
	0x4f67b528U, 0x30c9U, 0x40deU,
	{ 0xb2, 0xfb, 0x85, 0x9d, 0xdd, 0x1f, 0x34, 0x70 }
};

/* Audio signal processing mode GUIDs (ksmedia.h) */
static const GUID ksattr_sigproc_mode = {
	0xe1f89eb5U, 0x5f46U, 0x419bU,
	{ 0x96, 0x7b, 0xff, 0x67, 0x70, 0xb9, 0x84, 0x01 }
};
static const GUID audio_mode_default = {
	0xc18e2f7eU, 0x933dU, 0x4965U,
	{ 0xb7, 0xd1, 0x1e, 0xef, 0x22, 0x8d, 0x2a, 0xf3 }
};
static const GUID audio_mode_raw = {
	0x9e90ea20U, 0xb493U, 0x4fd1U,
	{ 0xa1, 0xa8, 0x7e, 0x13, 0x61, 0xa9, 0x56, 0xcf }
};
static const GUID gb_guid_null = { 0 };

/* Base ContainerId GUID {00000000-0000-0000-ffff-ffffffffffff} */
static const GUID gb_audio_container_id = {
	0x00000000U, 0x0000U, 0x0000U,
	{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
};

/* Node type & format GUIDs */
static const GUID ksnode_speaker = {
	0xdff21ce1U, 0xf70fU, 0x11d0U,
	{ 0xb9, 0x17, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 }
};
static const GUID ksnode_microphone = {
	0xdff21be1U, 0xf70fU, 0x11d0U,
	{ 0xb9, 0x17, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 }
};
static const GUID ksnode_adc = {
	0x4d837fe0U, 0xc555U, 0x11d0U,
	{ 0x8a, 0x2b, 0x00, 0xa0, 0xc9, 0x25, 0x5a, 0xc1 }
};
static const GUID ksnode_dac = {
	0x507ae360U, 0xc554U, 0x11d0U,
	{ 0x8a, 0x2b, 0x00, 0xa0, 0xc9, 0x25, 0x5a, 0xc1 }
};
static const GUID ksnode_volume = {
	0x3a5acc00U, 0xc557U, 0x11d0U,
	{ 0x8a, 0x2b, 0x00, 0xa0, 0xc9, 0x25, 0x5a, 0xc1 }
};
static const GUID ksnode_mute = {
	0x02b223c0U, 0xc557U, 0x11d0U,
	{ 0x8a, 0x2b, 0x00, 0xa0, 0xc9, 0x25, 0x5a, 0xc1 }
};

static const GUID ksiface_standard = {
	0x1a8766a0U, 0x62ceU, 0x11cfU,
	{ 0xa5, 0xd6, 0x28, 0xdb, 0x04, 0xc1, 0x00, 0x00 }
};
static const GUID ksmedium_standard = {
	0x4747b320U, 0x62ceU, 0x11cfU,
	{ 0xa5, 0xd6, 0x28, 0xdb, 0x04, 0xc1, 0x00, 0x00 }
};
static const GUID ksfmt_type_audio = {
	0x73647561U, 0x0000U, 0x0010U,
	{ 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 }
};
static const GUID ksfmt_sub_pcm = {
	0x00000001U, 0x0000U, 0x0010U,
	{ 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 }
};
static const GUID ksfmt_sub_ieee_float = {
	0x00000003U, 0x0000U, 0x0010U,
	{ 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 }
};
static const GUID ksfmt_spec_waveformatex = {
	0x05589f81U, 0xc356U, 0x11ceU,
	{ 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a }
};
static const GUID ksfmt_sub_wildcard = {
	0x00000000U, 0x0000U, 0x0000U,
	{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }
};

/* ---------------- Exact Windows x64 KS ABI Structures ---------------- */

struct gb_ks_identifier {
	GUID  Set;
	ULONG Id;
	ULONG Flags;
};

struct gb_ksp_pin {
	struct gb_ks_identifier Property;
	ULONG PinId;
	ULONG Reserved;
};

struct gb_ksp_node {
	struct gb_ks_identifier Property;
	ULONG NodeId;
	ULONG Reserved;
};

struct gb_ks_multiple_item {
	ULONG Size;
	ULONG Count;
};

struct gb_ks_pin_cinstances {
	ULONG PossibleCount;
	ULONG CurrentCount;
};

struct gb_ks_topology_conn {
	ULONG FromNode;
	ULONG FromNodePin;
	ULONG ToNode;
	ULONG ToNodePin;
};

struct gb_ks_dataformat {
	ULONG FormatSize;
	ULONG Flags;
	ULONG SampleSize;
	ULONG Reserved;
	GUID  MajorFormat;
	GUID  SubFormat;
	GUID  Specifier;
};

struct gb_ks_datarange_audio {
	struct gb_ks_dataformat DataRange;
	ULONG MaximumChannels;
	ULONG MinimumBitsPerSample;
	ULONG MaximumBitsPerSample;
	ULONG MinimumSampleFrequency;
	ULONG MaximumSampleFrequency;
	ULONG Pad; /* WDK KSDATARANGE is 8-byte aligned (LONGLONG Alignment), total 88 bytes */
};

struct gb_waveformatex {
	USHORT wFormatTag;
	USHORT nChannels;
	ULONG  nSamplesPerSec;
	ULONG  nAvgBytesPerSec;
	USHORT nBlockAlign;
	USHORT wBitsPerSample;
	USHORT cbSize;
} __packed;

struct gb_waveformatextensible {
	struct gb_waveformatex Format;
	USHORT wValidBitsPerSample;
	ULONG  dwChannelMask;
	GUID   SubFormat;
} __packed;

struct gb_ks_dataformat_wfext {
	struct gb_ks_dataformat DataFormat;
	struct gb_waveformatextensible WaveFormatExt;
} __packed;

struct gb_ks_pin_connect {
	struct gb_ks_identifier Interface;
	struct gb_ks_identifier Medium;
	ULONG  PinId;
	ULONG  Pad;
	HANDLE PinToHandle;
	ULONG  PriorityClass;
	ULONG  PrioritySubClass;
};

struct gb_ks_jack_desc {
	ULONG ChannelMapping;
	ULONG Color;
	ULONG ConnectionType;
	ULONG GeoLocation;
	ULONG GenLocation;
	ULONG PortConnection;
	ULONG IsConnected;
};

struct gb_ks_jack_desc2 {
	ULONG DeviceStateInfo;
	ULONG JackCapabilities;
};

struct gb_ksrt_buf_prop {
	struct gb_ks_identifier Property;
	PVOID BaseAddress;
	ULONG RequestedBufferSize;
	ULONG NotificationCount;
};

struct gb_ksrt_buffer {
	PVOID BufferAddress;
	ULONG ActualBufferSize;
	ULONG CallMemoryBarrier;
};

struct gb_ksrt_hwlatency {
	ULONG FifoSize;
	ULONG ChipsetDelay;
	ULONG CodecDelay;
};

struct gb_ksrt_notif_event_prop {
	struct gb_ks_identifier Property;
	HANDLE notify_event;
};

struct gb_ks_audio_position {
	u64 PlayOffset;
	u64 WriteOffset;
};

struct gb_ks_audio_positionex {
	s64 TimerFrequency;
	s64 TimeStamp1;
	struct gb_ks_audio_position Position;
	s64 TimeStamp2;
};

struct gb_ks_time {
	s64   Time;
	ULONG Numerator;
	ULONG Denominator;
};

struct gb_ks_prop_desc {
	ULONG AccessFlags;
	ULONG DescriptionSize;
	struct gb_ks_identifier PropTypeSet;
	ULONG MembersListCount;
	ULONG Reserved;
};

struct gb_ks_members_hdr {
	ULONG MembersFlags;
	ULONG MembersSize;
	ULONG MembersCount;
	ULONG Flags;
};

struct gb_ks_stepping_long {
	ULONG SteppingDelta;
	ULONG Reserved;
	s32   SignedMinimum;
	s32   SignedMaximum;
};

struct gb_ks_vol_desc {
	struct gb_ks_prop_desc desc;
	struct gb_ks_members_hdr hdr;
	struct gb_ks_stepping_long step;
};

struct gb_ks_audio_presentation_pos {
	u64 u64PositionInBlocks;
	u64 u64QPCPosition;
};

struct gb_ksrt_setwritepacket_info {
	ULONG PacketNumber;
	ULONG Flags;
	ULONG EosPacketLength;
};

struct gb_ks_componentid {
	GUID  Manufacturer;
	GUID  Product;
	GUID  Component;
	GUID  Name;
	ULONG Version;
	ULONG Revision;
};

/* Every interface of the device: the audio service looks for the filters by them */
static const struct gb_audio_interface {
	const GUID *category;
	const char *category_text;
	const char *link;
	const char *filter;
	const char *mixer;  /* only a topology filter: its name */
	u32 form;           /* EndpointFormFactor */
} gb_audio_interfaces[] = {
#define WAVE(guid, text, filter) { guid, text, GB_AUDIO_LINK(text, filter), filter, NULL, 0 }
#define TOPO(guid, text, filter, name, form) { guid, text, GB_AUDIO_LINK(text, filter), filter, "Glassbone " name " Mixer", form }
	WAVE(&kscat_audio, GB_KSCAT_AUDIO, GB_AUDIO_WAVE_SPEAKER),
	WAVE(&kscat_render, GB_KSCAT_RENDER, GB_AUDIO_WAVE_SPEAKER),
	WAVE(&kscat_realtime, GB_KSCAT_REALTIME, GB_AUDIO_WAVE_SPEAKER),
	WAVE(&kscat_audio_device, GB_KSCAT_AUDIO_DEVICE, GB_AUDIO_WAVE_SPEAKER),
	TOPO(&kscat_audio, GB_KSCAT_AUDIO, GB_AUDIO_TOPO_SPEAKER, "Speakers", 1),
	TOPO(&kscat_topology, GB_KSCAT_TOPOLOGY, GB_AUDIO_TOPO_SPEAKER, "Speakers", 1),
	WAVE(&kscat_audio, GB_KSCAT_AUDIO, GB_AUDIO_WAVE_MIC),
	WAVE(&kscat_capture, GB_KSCAT_CAPTURE, GB_AUDIO_WAVE_MIC),
	WAVE(&kscat_realtime, GB_KSCAT_REALTIME, GB_AUDIO_WAVE_MIC),
	WAVE(&kscat_audio_device, GB_KSCAT_AUDIO_DEVICE, GB_AUDIO_WAVE_MIC),
	TOPO(&kscat_audio, GB_KSCAT_AUDIO, GB_AUDIO_TOPO_MIC, "Microphone", 4),
	TOPO(&kscat_topology, GB_KSCAT_TOPOLOGY, GB_AUDIO_TOPO_MIC, "Microphone", 4),
#undef WAVE
#undef TOPO
};

/* KSRTAUDIO_GETREADPACKET_INFO */
struct gb_ksrt_getreadpacket_info {
	ULONG packet;
	ULONG flags;
	u64   counter;
	ULONG more;
	ULONG pad;
};

/* ---------------- Ring-0 State & Per-Handle Objects ---------------- */

struct gb_audio_handle {
	struct list_head link;
	u8 kind; /* GB_AUDIO_KIND_WAVE / TOPO / PIN */
	bool mic; /* else the loudspeakers */

	/* Active format & state for WaveRT pin instances */
	struct mutex lock;
	u32 state; /* KSSTATE_* */
	u32 sample_rate;
	u16 channels;
	u16 bits_per_sample;
	u16 block_align;
	bool is_float;

	/* Cyclic WaveRT buffer backed by Linux shmem */
	struct file *shmem_file;
	struct mm_struct *mapped_mm;
	u32 buffer_bytes;
	u32 notif_count;
	u64 mapped_uva;

	/* The clock, under ev_lock: @base_play_bytes had been played at @run_start_ns */
	u64 base_play_bytes;
	u64 run_start_ns;
	s32 pace;         /* gb_sound_pace() since then */
	u64 heard;        /* bytes handed on to Linux */
	u64 period_bytes; /* the program wants to be told after each */
	u64 period;       /* the one that plays */
	u64 told_ns;      /* when the program was told that the one before was over */
	bool numbers;     /* the program says which pieces it has written: last_write_packet; or asks for those to read: next_read */
	u64 next_read;    /* microphone: the first piece that the program has not asked for */
	void *ring;       /* the buffer for the kernel */
	struct page **ring_pages;
	u64 write_pos_bytes;
	u32 last_write_packet;

	/* Periodic notification timer & registered KEVENTs */
	spinlock_t ev_lock;
	PVOID notif_events[GB_AUDIO_MAX_NOTIF_EVENTS];
	u32 notif_event_cnt;
	struct hrtimer timer;
	bool timer_armed;
};

static DEFINE_MUTEX(gb_audio_global_lock);
static DEFINE_MUTEX(gb_audio_seed_lock);
static LIST_HEAD(gb_audio_handles);
static DRIVER_OBJECT *gb_audio_drv;
static DEVICE_OBJECT *gb_audio_dev;
static bool gb_audio_ready;
static atomic_t gb_audio_pin_instances[2]; /* of the loudspeakers and of the microphone */
static atomic_t gb_audio_reg_seeded = ATOMIC_INIT(0);
static atomic_t gb_audio_trace_count = ATOMIC_INIT(0);
static atomic_t gb_audio_trace_pin_count = ATOMIC_INIT(0);
/* Reserved for audio diagnostics */
/* Of the loudspeakers and of the microphone */
static s32 gb_audio_volume_db[2][2]; /* L/R in fixed-point 1/65536 dB (0 dB default) */
static u32 gb_audio_muted[2][2];     /* L/R mute state */

/* ---------------- Helper Functions ---------------- */

static inline bool gb_guid_eq(const GUID *a, const GUID *b)
{
	return memcmp(a, b, sizeof(GUID)) == 0;
}

bool gb_audio_is_device(PDEVICE_OBJECT dev)
{
	return READ_ONCE(gb_audio_ready) && dev && dev == gb_audio_dev;
}

static bool gb_audio_contains_ci(const char *hay, const char *needle)
{
	size_t hl, nl, i;

	if (!hay || !needle)
		return false;
	hl = strlen(hay);
	nl = strlen(needle);
	if (nl == 0 || hl < nl)
		return false;
	for (i = 0; i + nl <= hl; i++) {
		if (strncasecmp(hay + i, needle, nl) == 0)
			return true;
	}
	return false;
}

/* Locate binary KSPIN_CONNECT payload immediately following
 * "{146F1A80-4791-11D0-A5D6-28DB04C10000}\\" inside UTF-16LE ObjectName bytes
 * (supports both relative KsCreatePin opens and full-path pin opens). */
static bool gb_audio_find_pin_payload(const u8 *raw, size_t raw_len, size_t *out_off)
{
	size_t hdr_chars = GB_KSSTRING_PIN_CHARS + 1U; /* GUID + '\\' */
	size_t hdr_bytes = hdr_chars * sizeof(WCHAR);
	size_t off;

	if (!raw || raw_len < hdr_bytes)
		return false;
	for (off = 0; off + hdr_bytes <= raw_len; off += sizeof(WCHAR)) {
		size_t j;
		bool match = true;

		for (j = 0; j < GB_KSSTRING_PIN_CHARS; j++) {
			u16 wc = *(const u16 *)(raw + off + j * sizeof(WCHAR));
			u8 c = (wc < 0x80U) ? (u8)wc : 0U;
			u8 want = (u8)GB_KSSTRING_PIN[j];

			if (c >= 'a' && c <= 'z')
				c -= ('a' - 'A');
			if (want >= 'a' && want <= 'z')
				want -= ('a' - 'A');
			if (c != want) {
				match = false;
				break;
			}
		}
		if (match && *(const u16 *)(raw + off + GB_KSSTRING_PIN_CHARS * sizeof(WCHAR)) == (u16)'\\') {
			*out_off = off + hdr_bytes;
			return true;
		}
	}
	return false;
}

static u8 gb_audio_kind_of(const char *path)
{
	if (gb_audio_contains_ci(path, GB_KSSTRING_PIN))
		return GB_AUDIO_KIND_PIN;
	return gb_audio_contains_ci(path, "\\Topology") ? GB_AUDIO_KIND_TOPO : GB_AUDIO_KIND_WAVE;
}

/* The pin of a wave filter that programs stream through, and the pin of a topology filter that is the jack */
static bool gb_audio_is_stream_pin(const struct gb_audio_handle *h, u32 pin)
{
	return h->kind == GB_AUDIO_KIND_WAVE && pin == (h->mic ? 1U : 0U);
}

static bool gb_audio_is_jack_pin(const struct gb_audio_handle *h, u32 pin)
{
	return h->kind == GB_AUDIO_KIND_TOPO && pin == (h->mic ? 0U : 1U);
}

bool gb_audio_match_path(const char *nt_path, u8 *out_kind)
{
	if (!READ_ONCE(gb_audio_ready) || !nt_path)
		return false;
	if (strncasecmp(nt_path, "\\Device\\GbAudio", 15) == 0) {
		if (out_kind)
			*out_kind = gb_audio_kind_of(nt_path);
		return true;
	}
	if (strncasecmp(nt_path, "\\??\\ROOT#GBAUDIO#0001#", 22) == 0 ||
	    strncasecmp(nt_path, "\\\\?\\ROOT#GBAUDIO#0001#", 22) == 0 ||
	    strncasecmp(nt_path, "\\GLOBAL??\\ROOT#GBAUDIO#0001#", 28) == 0 ||
	    strncasecmp(nt_path, "\\DosDevices\\ROOT#GBAUDIO#0001#", 30) == 0) {
		if (out_kind)
			*out_kind = gb_audio_kind_of(nt_path);
		return true;
	}
	return false;
}

bool gb_audio_is_pin_subpath(const char *nt_name)
{
	if (!nt_name)
		return false;
	if (nt_name[0] == '\\')
		nt_name++;
	return strncasecmp(nt_name, GB_KSSTRING_PIN, GB_KSSTRING_PIN_CHARS) == 0;
}

#define GB_AUDIO_STEP_NS     (20U * NSEC_PER_MSEC) /* what has played is handed on at least this often */
#define GB_AUDIO_PATIENCE_NS (200U * NSEC_PER_MSEC) /* for a program that does not write */

static u64 gb_audio_bytes_per_second(const struct gb_audio_handle *h)
{
	return (u64)h->sample_rate * h->block_align;
}

/* What a card that never waits would have played by now. Under ev_lock */
static u64 gb_audio_clock(const struct gb_audio_handle *h, u64 now)
{
	s64 ns = now - h->run_start_ns;

	if (h->state != KSSTATE_RUN)
		return h->base_play_bytes;
	ns += div_s64(ns * h->pace, 1000000);
	return h->base_play_bytes + mul_u64_u64_div_u64(ns, gb_audio_bytes_per_second(h), NSEC_PER_SEC);
}

/*
 * What has been played. This card is patient: a piece is only over when the program has been told so, and the next one only begins
 * when it has been written. When the timer or the program comes late, on a busy computer or in a virtual machine, a real card
 * would play old samples again. Here the pieces follow each other faster until the clock is right again, and the queue in front
 * of the real card covers the time. Of a microphone the pieces count that are complete. Under ev_lock
 */
static u64 gb_audio_played(const struct gb_audio_handle *h, u64 now)
{
	const u64 clock = gb_audio_clock(h, now);

	if (h->state != KSSTATE_RUN)
		return clock;
	return h->mic ? h->period * h->period_bytes : min(clock, (h->period + 1) * h->period_bytes);
}

static u64 gb_audio_current_play_bytes_locked(struct gb_audio_handle *h)
{
	unsigned long flags;
	u64 played;

	spin_lock_irqsave(&h->ev_lock, flags);
	played = gb_audio_played(h, ktime_get_ns());
	spin_unlock_irqrestore(&h->ev_lock, flags);
	return played;
}

/* When gb_audio_played() was right */
static u64 gb_audio_played_at(const struct gb_audio_handle *h)
{
	return h->mic && h->state == KSSTATE_RUN ? READ_ONCE(h->told_ns) : ktime_get_ns();
}

/* Gives Linux what is in the buffer up to a place, and has not been given yet. Under ev_lock */
static void gb_audio_hand_on(struct gb_audio_handle *h, u64 played)
{
	u64 rest;

	div64_u64_rem(played, h->block_align, &rest);
	played -= rest;
	if (!h->ring || !h->buffer_bytes)
		return;
	if (played > h->heard + h->buffer_bytes) /* the older part has been written over */
		h->heard = played - h->buffer_bytes;
	while (h->heard < played) {
		u32 bytes;
		u64 at;

		div64_u64_rem(h->heard, h->buffer_bytes, &at);
		bytes = min_t(u64, played - h->heard, h->buffer_bytes - at);
		gb_sound_played(h, h->ring + at, bytes);
		h->heard += bytes;
	}
}

/* The next piece of the recording is there: from Linux, or silence. Under ev_lock */
static void gb_audio_record(struct gb_audio_handle *h, u64 now)
{
	u32 first, i;
	u64 at;

	div64_u64_rem(h->period * h->period_bytes, h->buffer_bytes, &at);
	first = min_t(u64, h->period_bytes, h->buffer_bytes - at);
	gb_mic_take(h, h->ring + at, first);
	if (first < h->period_bytes)
		gb_mic_take(h, h->ring, h->period_bytes - first);
	h->period++;
	h->told_ns = now;
	for (i = 0; i < h->notif_event_cnt; i++)
		if (h->notif_events[i])
			gb_ke_set_event((PKEVENT)h->notif_events[i]);
}

/*
 * The microphone is as patient as the loudspeakers: a piece is complete when its time has come and its samples have. When they come late
 * the next pieces follow each other faster. Only when Linux gives nothing at all, there is silence in time.
 */
#define GB_AUDIO_MIC_LATE_NS (60U * NSEC_PER_MSEC)

static enum hrtimer_restart gb_audio_mic_timer(struct gb_audio_handle *h)
{
	u64 now, clock, end, wait, piece;
	bool gives, busy;
	unsigned long flags;
	u32 ready;
	s32 pace;

	spin_lock_irqsave(&h->ev_lock, flags);
	if (!h->timer_armed || !h->ring) {
		spin_unlock_irqrestore(&h->ev_lock, flags);
		return HRTIMER_NORESTART;
	}
	now = ktime_get_ns();
	clock = gb_audio_clock(h, now);
	end = (h->period + 1) * h->period_bytes;
	piece = mul_u64_u64_div_u64(h->period_bytes, NSEC_PER_SEC, gb_audio_bytes_per_second(h));
	if (clock >= end) {
		ready = gb_mic_ready(h, &gives);
		/* A program that asks for each piece has not read the last ones yet: they stay a moment longer. */
		busy = h->numbers && h->period - h->next_read >= max(h->notif_count, 2U) - 1 && now - h->told_ns < GB_AUDIO_PATIENCE_NS;
		if (!busy && (ready >= h->period_bytes || !gives || now - h->told_ns > piece + GB_AUDIO_MIC_LATE_NS)) {
			gb_audio_record(h, now);
			if (gives && ready < h->period_bytes) { /* it was too late: from here on in time again */
				h->base_play_bytes = end;
				h->run_start_ns = now;
			}
			pace = gb_mic_pace();
			if (pace != h->pace) {
				h->base_play_bytes = gb_audio_clock(h, now);
				h->run_start_ns = now;
				h->pace = pace;
			}
			clock = gb_audio_clock(h, now);
			end += h->period_bytes;
			wait = piece / 4;
		} else {
			wait = NSEC_PER_MSEC;
		}
	}
	if (clock < end)
		wait = mul_u64_u64_div_u64(end - clock, NSEC_PER_SEC, gb_audio_bytes_per_second(h)) + 1;
	spin_unlock_irqrestore(&h->ev_lock, flags);

	hrtimer_set_expires(&h->timer, ns_to_ktime(now + clamp_t(u64, wait, 50U * NSEC_PER_USEC, GB_AUDIO_STEP_NS)));
	return HRTIMER_RESTART;
}

static enum hrtimer_restart gb_audio_timer_cb(struct hrtimer *t)
{
	struct gb_audio_handle *h = container_of(t, struct gb_audio_handle, timer);
	const s32 pace = gb_sound_pace();
	u64 now, clock, played, wait, piece;
	unsigned long flags;
	bool wait_for_next;
	u32 i;

	if (h->mic)
		return gb_audio_mic_timer(h);
	spin_lock_irqsave(&h->ev_lock, flags);
	if (!h->timer_armed) {
		spin_unlock_irqrestore(&h->ev_lock, flags);
		return HRTIMER_NORESTART;
	}
	now = ktime_get_ns();
	clock = gb_audio_clock(h, now);
	played = gb_audio_played(h, now);
	if (pace != h->pace) {
		h->base_play_bytes = clock;
		h->run_start_ns = now;
		h->pace = pace;
	}
	if (!h->numbers) /* else KSPROPERTY_RTAUDIO_SETWRITEPACKET does it */
		gb_audio_hand_on(h, played); /* before the program writes there again */
	wait_for_next = h->numbers && (s32)(h->last_write_packet - (u32)(h->period + 1)) < 0 && now - h->told_ns < GB_AUDIO_PATIENCE_NS;
	if (played == (h->period + 1) * h->period_bytes && !wait_for_next) {
		h->period++;
		h->told_ns = now;
		for (i = 0; i < h->notif_event_cnt; i++)
			if (h->notif_events[i])
				gb_ke_set_event((PKEVENT)h->notif_events[i]);
	}
	piece = mul_u64_u64_div_u64(h->period_bytes, NSEC_PER_SEC, gb_audio_bytes_per_second(h));
	if (clock < (h->period + 1) * h->period_bytes)
		wait = mul_u64_u64_div_u64((h->period + 1) * h->period_bytes - clock, NSEC_PER_SEC, gb_audio_bytes_per_second(h)) + 1;
	else if (wait_for_next)
		wait = NSEC_PER_MSEC;
	else
		wait = piece / 4; /* late: the program needs a moment for the next piece */
	spin_unlock_irqrestore(&h->ev_lock, flags);

	hrtimer_set_expires(t, ns_to_ktime(now + clamp_t(u64, wait, 50U * NSEC_PER_USEC, GB_AUDIO_STEP_NS)));
	return HRTIMER_RESTART;
}

static void gb_audio_stop_timer(struct gb_audio_handle *h)
{
	unsigned long flags;

	spin_lock_irqsave(&h->ev_lock, flags);
	h->timer_armed = false;
	spin_unlock_irqrestore(&h->ev_lock, flags);
	hrtimer_cancel(&h->timer);
}

/* The stream runs from here on. */
static void gb_audio_start_timer_locked(struct gb_audio_handle *h)
{
	const struct gb_sound_format format = {
		.rate = h->sample_rate, .channels = h->channels, .bits = h->bits_per_sample, .is_float = h->is_float,
	};
	const u64 second = gb_audio_bytes_per_second(h);
	unsigned long flags;

	if (!second)
		return;
	if (h->mic)
		gb_mic_begin(h, &format);
	else
		gb_sound_begin(h, &format);
	spin_lock_irqsave(&h->ev_lock, flags);
	h->period_bytes = h->buffer_bytes ? h->buffer_bytes / max(h->notif_count, 1U) : div_u64(second, 100U);
	if (h->mic && h->notif_count < 2) /* a program that looks at the position by itself */
		h->period_bytes = h->sample_rate / 100U * h->block_align;
	h->period = div64_u64(h->base_play_bytes, h->period_bytes);
	h->heard = max(h->heard, h->base_play_bytes);
	h->run_start_ns = ktime_get_ns();
	h->pace = h->mic ? 0 : gb_sound_pace();
	h->numbers = false;
	h->next_read = h->period;
	h->told_ns = h->run_start_ns;
	h->state = KSSTATE_RUN;
	h->timer_armed = true;
	spin_unlock_irqrestore(&h->ev_lock, flags);
	hrtimer_start(&h->timer, ns_to_ktime(NSEC_PER_MSEC), HRTIMER_MODE_REL);
}

/* The stream stands still where it is, or at its beginning. */
static void gb_audio_halt_locked(struct gb_audio_handle *h, u32 state)
{
	unsigned long flags;

	gb_audio_stop_timer(h);
	spin_lock_irqsave(&h->ev_lock, flags);
	h->base_play_bytes = gb_audio_played(h, ktime_get_ns());
	if (h->state == KSSTATE_RUN && !h->numbers && !h->mic)
		gb_audio_hand_on(h, h->base_play_bytes);
	h->state = state;
	if (state == KSSTATE_STOP) {
		h->base_play_bytes = 0;
		h->heard = 0;
		h->write_pos_bytes = 0;
		h->last_write_packet = 0;
	}
	spin_unlock_irqrestore(&h->ev_lock, flags);
	gb_sound_end(h);
	gb_mic_end(h);
}

static void gb_audio_unmap_ring(struct gb_audio_handle *h)
{
	const u32 pages = h->buffer_bytes >> PAGE_SHIFT;
	u32 i;

	if (h->ring)
		vunmap(h->ring);
	h->ring = NULL;
	for (i = 0; h->ring_pages && i < pages; i++)
		if (h->ring_pages[i])
			put_page(h->ring_pages[i]);
	kvfree(h->ring_pages);
	h->ring_pages = NULL;
}

/* An interrupt reads the buffer, so its pages have to be there all the time. */
static bool gb_audio_map_ring(struct gb_audio_handle *h)
{
	const u32 pages = h->buffer_bytes >> PAGE_SHIFT;
	u32 i;

	h->ring_pages = kvcalloc(pages, sizeof(*h->ring_pages), GFP_KERNEL);
	for (i = 0; h->ring_pages && i < pages; i++) {
		struct page *page = shmem_read_mapping_page(h->shmem_file->f_mapping, i);

		if (IS_ERR(page))
			break;
		h->ring_pages[i] = page;
	}
	if (h->ring_pages && i == pages)
		h->ring = vmap(h->ring_pages, pages, VM_MAP, PAGE_KERNEL);
	if (!h->ring)
		gb_audio_unmap_ring(h);
	return h->ring;
}

void gb_audio_levels(bool mic, s32 volume[2], u32 *muted)
{
	volume[0] = READ_ONCE(gb_audio_volume_db[mic][0]);
	volume[1] = READ_ONCE(gb_audio_volume_db[mic][1]);
	*muted = (READ_ONCE(gb_audio_muted[mic][0]) ? 1U : 0U) | (READ_ONCE(gb_audio_muted[mic][1]) ? 2U : 0U);
}

static void gb_audio_fill_wfext(struct gb_ks_dataformat_wfext *out,
				u32 rate, u16 channels, u16 bits, bool is_float)
{
	u16 align = (u16)(channels * (bits / 8U));

	memset(out, 0, sizeof(*out));
	out->DataFormat.FormatSize = sizeof(*out);
	out->DataFormat.SampleSize = align;
	out->DataFormat.MajorFormat = ksfmt_type_audio;
	out->DataFormat.SubFormat = is_float ? ksfmt_sub_ieee_float : ksfmt_sub_pcm;
	out->DataFormat.Specifier = ksfmt_spec_waveformatex;

	out->WaveFormatExt.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
	out->WaveFormatExt.Format.nChannels = channels;
	out->WaveFormatExt.Format.nSamplesPerSec = rate;
	out->WaveFormatExt.Format.nAvgBytesPerSec = rate * (u32)align;
	out->WaveFormatExt.Format.nBlockAlign = align;
	out->WaveFormatExt.Format.wBitsPerSample = bits;
	out->WaveFormatExt.Format.cbSize = 22U;
	out->WaveFormatExt.wValidBitsPerSample = bits;
	out->WaveFormatExt.dwChannelMask = (channels == 1U) ? 0x00000004U : 0x00000003U;
	out->WaveFormatExt.SubFormat = is_float ? ksfmt_sub_ieee_float : ksfmt_sub_pcm;
}

static NTSTATUS gb_audio_copy_out(u64 out_ptr, u32 out_len, const void *src,
				  size_t need, u64 *info)
{
	*info = (u64)need;
	if (!out_len)
		return STATUS_BUFFER_OVERFLOW;
	if (!out_ptr || out_len < need)
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_to_user(u64_to_user_ptr(out_ptr), src, need))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* ---------------- Registry Seeding (Enum / Class / DeviceClasses) ---------------- */

static NTSTATUS gb_audio_reg_ensure_key(const char *path, PHANDLE out_h)
{
	WCHAR *wide;
	char *prefix;
	const char *p;
	ULONG disp = 0;
	NTSTATUS st;
	int n;

	if (!path || !path[0] || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	wide = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
	prefix = kmalloc(512, GFP_KERNEL);
	if (!wide || !prefix) {
		kfree(wide);
		kfree(prefix);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	n = gb_ascii_to_utf16(path, wide, 511);
	if (n <= 0) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	st = gb_cm_open_key(NULL, wide, (size_t)n, 0x00000240U, out_h);
	if (NT_SUCCESS(st))
		goto out;

	for (p = path + 1; *p; p++) {
		size_t plen;
		HANDLE tmp = NULL;

		if (*p != '\\')
			continue;
		plen = (size_t)(p - path);
		if (plen >= 512 || plen <= 17)
			continue;
		memcpy(prefix, path, plen);
		prefix[plen] = '\0';
		n = gb_ascii_to_utf16(prefix, wide, 511);
		if (n > 0 && NT_SUCCESS(gb_cm_create_key(NULL, wide, (size_t)n, 0x00000240U,
							 NULL, 0, 1 /* REG_OPTION_VOLATILE */,
							 &tmp, &disp)))
			gb_ob_close_handle(tmp);
	}

	n = gb_ascii_to_utf16(path, wide, 511);
	st = gb_cm_create_key(NULL, wide, (size_t)n, 0x00000240U,
			      NULL, 0, 1 /* REG_OPTION_VOLATILE */, out_h, &disp);
out:
	kfree(wide);
	kfree(prefix);
	return st;
}

static void gb_audio_reg_set_sz(HANDLE h, const char *name, const char *val, bool multi_sz)
{
	WCHAR wname[80];
	WCHAR wval[128];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);
	int vlen = gb_ascii_to_utf16(val, wval, ARRAY_SIZE(wval) - 2);

	if (nlen <= 0 || vlen < 0)
		return;
	wval[vlen] = 0;
	if (multi_sz) {
		wval[vlen + 1] = 0;
		gb_cm_set_value(h, wname, (size_t)nlen, 7U /* REG_MULTI_SZ */,
				(const u8 *)wval, (ULONG)((vlen + 2) * sizeof(WCHAR)));
	} else {
		gb_cm_set_value(h, wname, (size_t)nlen, 1U /* REG_SZ */,
				(const u8 *)wval, (ULONG)((vlen + 1) * sizeof(WCHAR)));
	}
}

static void gb_audio_reg_set_dword(HANDLE h, const char *name, u32 val)
{
	WCHAR wname[80];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);

	if (nlen > 0)
		gb_cm_set_value(h, wname, (size_t)nlen, 4U /* REG_DWORD */,
				(const u8 *)&val, sizeof(val));
}

static void gb_audio_reg_set_bin(HANDLE h, const char *name, const void *data, u32 len)
{
	WCHAR wname[80];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);

	if (nlen > 0 && data && len > 0)
		gb_cm_set_value(h, wname, (size_t)nlen, 3U /* REG_BINARY */,
				(const u8 *)data, len);
}

static void gb_audio_reg_set_multi2(HANDLE h, const char *name, const char *s1, const char *s2)
{
	WCHAR wname[80];
	WCHAR wval[128];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);
	int l1, l2, pos = 0;

	if (nlen <= 0)
		return;
	l1 = gb_ascii_to_utf16(s1, wval, ARRAY_SIZE(wval) - 3);
	if (l1 <= 0)
		return;
	pos = l1;
	wval[pos++] = 0;
	l2 = gb_ascii_to_utf16(s2, wval + pos, ARRAY_SIZE(wval) - pos - 2);
	if (l2 <= 0)
		return;
	pos += l2;
	wval[pos++] = 0;
	wval[pos++] = 0;
	gb_cm_set_value(h, wname, (size_t)nlen, 7U /* REG_MULTI_SZ */,
			(const u8 *)wval, (ULONG)(pos * sizeof(WCHAR)));
}

static void gb_audio_seed_iface_class(const struct gb_audio_interface *of)
{
	const char *cls_guid = of->category_text, *ref_name = of->filter;
	const char *friendly = of->mixer ?: GB_AUDIO_NAME;
	char *path;
	HANDLE kh = NULL;

	path = kmalloc(384, GFP_KERNEL);
	if (!path)
		return;

	snprintf(path, 384,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%s\\##?#ROOT#GBAUDIO#0001#%s",
		 cls_guid, cls_guid);
	if (NT_SUCCESS(gb_audio_reg_ensure_key(path, &kh))) {
		gb_audio_reg_set_sz(kh, "DeviceInstance", "ROOT\\GBAUDIO\\0001", false);
		gb_ob_close_handle(kh);
	}

	snprintf(path, 384,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%s\\##?#ROOT#GBAUDIO#0001#%s\\#%s\\Properties",
		 cls_guid, cls_guid, ref_name);
	if (NT_SUCCESS(gb_audio_reg_ensure_key(path, &kh)))
		gb_ob_close_handle(kh);

	snprintf(path, 384,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%s\\##?#ROOT#GBAUDIO#0001#%s\\#%s\\Control",
		 cls_guid, cls_guid, ref_name);
	if (NT_SUCCESS(gb_audio_reg_ensure_key(path, &kh))) {
		gb_audio_reg_set_dword(kh, "Linked", 1U);
		gb_ob_close_handle(kh);
	}

	snprintf(path, 384,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%s\\##?#ROOT#GBAUDIO#0001#%s\\#%s\\Device Parameters",
		 cls_guid, cls_guid, ref_name);
	if (NT_SUCCESS(gb_audio_reg_ensure_key(path, &kh))) {
		/* CLSID_Proxy (ksproxy.ax) + FriendlyName (standard WDK audio INF keys) */
		gb_audio_reg_set_sz(kh, "CLSID", "{17CCA71B-ECD7-11D0-B908-00A0C9223196}", false);
		gb_audio_reg_set_sz(kh, "FriendlyName", friendly, false);
		gb_ob_close_handle(kh);
	}

	if (of->mixer) {
		snprintf(path, 384,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%s\\##?#ROOT#GBAUDIO#0001#%s\\#%s\\Device Parameters\\EP\\0",
			 cls_guid, cls_guid, ref_name);
		if (NT_SUCCESS(gb_audio_reg_ensure_key(path, &kh))) {
			/* Serialized VT_BLOB (0x41) + cbSize(40) + 48kHz/2ch/16-bit WAVEFORMATEXTENSIBLE
			 * for PKEY_AudioEngine_DeviceFormat ({E4870E26-3CC5-4CD2-BA46-CA0A9A70ED04},3). */
			struct {
				u32 vt;
				u32 cb;
				struct gb_waveformatextensible wf;
			} __packed dev_fmt;

			BUILD_BUG_ON(sizeof(dev_fmt) != 48);
			memset(&dev_fmt, 0, sizeof(dev_fmt));
			dev_fmt.vt = 65U; /* VT_BLOB */
			dev_fmt.cb = sizeof(dev_fmt.wf);
			dev_fmt.wf.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
			dev_fmt.wf.Format.nChannels = GB_AUDIO_DEFAULT_CHANNELS;
			dev_fmt.wf.Format.nSamplesPerSec = GB_AUDIO_DEFAULT_RATE;
			dev_fmt.wf.Format.nBlockAlign =
				(u16)(GB_AUDIO_DEFAULT_CHANNELS * (GB_AUDIO_DEFAULT_BITS / 8U));
			dev_fmt.wf.Format.nAvgBytesPerSec =
				GB_AUDIO_DEFAULT_RATE * (u32)dev_fmt.wf.Format.nBlockAlign;
			dev_fmt.wf.Format.wBitsPerSample = GB_AUDIO_DEFAULT_BITS;
			dev_fmt.wf.Format.cbSize = 22U;
			dev_fmt.wf.wValidBitsPerSample = GB_AUDIO_DEFAULT_BITS;
			dev_fmt.wf.dwChannelMask = 0x00000003U; /* SPEAKER_FRONT_LEFT | RIGHT */
			dev_fmt.wf.SubFormat = ksfmt_sub_pcm;

			/* PKEY_AudioEndpoint_FormFactor,
			 * PKEY_AudioEndpoint_Association (GUID_NULL = all pins),
			 * PKEY_AudioEngine_DeviceFormat, and
			 * PKEY_AudioEndpoint_Supports_EventDriven_Mode = 1 */
			gb_audio_reg_set_dword(kh, "{1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E},0", of->form);
			gb_audio_reg_set_sz(kh, "{1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E},2",
					    "{00000000-0000-0000-0000-000000000000}", false);
			gb_audio_reg_set_bin(kh, "{E4870E26-3CC5-4CD2-BA46-CA0A9A70ED04},3",
					     &dev_fmt, sizeof(dev_fmt));
			gb_audio_reg_set_dword(kh, "{1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E},7", 1U);
			gb_ob_close_handle(kh);
		}
	}

	kfree(path);
}

void gb_audio_seed_registry(void)
{
	static const WCHAR probe_key[] =
		u"\\Registry\\Machine\\System\\CurrentControlSet\\Control";
	HANDLE kh = NULL;
	u32 i;

	if (atomic_read(&gb_audio_reg_seeded))
		return;
	mutex_lock(&gb_audio_seed_lock);
	if (atomic_read(&gb_audio_reg_seeded)) {
		mutex_unlock(&gb_audio_seed_lock);
		return;
	}
	/* Only seed after gb_cm_boot has mounted the SYSTEM hive. */
	if (!NT_SUCCESS(gb_cm_open_key(NULL, probe_key, ARRAY_SIZE(probe_key) - 1,
				       0x00000240U, &kh))) {
		mutex_unlock(&gb_audio_seed_lock);
		return;
	}
	gb_ob_close_handle(kh);

	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GBAUDIO\\0001",
			&kh))) {
		gb_audio_reg_set_sz(kh, "DeviceDesc", "Glassbone Audio Device", false);
		gb_audio_reg_set_sz(kh, "FriendlyName", GB_AUDIO_NAME, false);
		gb_audio_reg_set_sz(kh, "Mfg", "Glassbone", false);
		gb_audio_reg_set_sz(kh, "Service", "gbaudio", false);
		gb_audio_reg_set_sz(kh, "Class", "MEDIA", false);
		gb_audio_reg_set_sz(kh, "ClassGUID", "{4d36e96c-e325-11ce-bfc1-08002be10318}", false);
		gb_audio_reg_set_sz(kh, "Driver", "{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000", false);
		gb_audio_reg_set_sz(kh, "HardwareID", "ROOT\\GBAUDIO", true);
		gb_audio_reg_set_sz(kh, "ContainerID", "{00000000-0000-0000-ffff-ffffffffffff}", false);
		gb_audio_reg_set_dword(kh, "ConfigFlags", 0U);
		gb_audio_reg_set_dword(kh, "Capabilities", 0U);
		gb_ob_close_handle(kh);
	}
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GBAUDIO\\0001\\Device Parameters",
			&kh)))
		gb_ob_close_handle(kh);

	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000",
			&kh))) {
		static const u8 drv_date_data[8] = {
			0x00, 0x00, 0xd2, 0x0f, 0x01, 0x7b, 0xdc, 0x01
		};
		static const u8 disable_chg_state[4] = { 0, 0, 0, 0 };

		gb_audio_reg_set_sz(kh, "DriverDesc", "Glassbone Audio Device", false);
		gb_audio_reg_set_sz(kh, "ProviderName", "Glassbone", false);
		gb_audio_reg_set_sz(kh, "DriverDate", "01-01-2026", false);
		gb_audio_reg_set_bin(kh, "DriverDateData", drv_date_data, sizeof(drv_date_data));
		gb_audio_reg_set_sz(kh, "DriverVersion", "10.0.22621.1", false);
		gb_audio_reg_set_sz(kh, "InfPath", "gbaudio.inf", false);
		gb_audio_reg_set_sz(kh, "InfSection", "GbAudio.NT", false);
		gb_audio_reg_set_multi2(kh, "IncludedInfs", "ks.inf", "wdmaudio.inf");
		gb_audio_reg_set_sz(kh, "MatchingDeviceId", "ROOT\\GBAUDIO", false);
		gb_audio_reg_set_sz(kh, "AssociatedFilters", "wdmaud,swmidi,redbook", false);
		gb_audio_reg_set_sz(kh, "Driver", "gbaudio.sys", false);
		gb_audio_reg_set_sz(kh, "KS", "1", false);
		gb_audio_reg_set_bin(kh, "DisableSetupDiChangeState",
				     disable_chg_state, sizeof(disable_chg_state));
		gb_ob_close_handle(kh);
	}
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000\\Drivers",
			&kh))) {
		gb_audio_reg_set_sz(kh, "SubClasses", "wave,midi,mixer,aux", false);
		gb_ob_close_handle(kh);
	}
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000\\Drivers\\wave\\wdmaud.drv",
			&kh))) {
		gb_audio_reg_set_sz(kh, "Driver", "wdmaud.drv", false);
		gb_audio_reg_set_sz(kh, "Description", "Glassbone Audio Device", false);
		gb_audio_reg_set_sz(kh, "Alias", "wave1", false);
		gb_ob_close_handle(kh);
	}
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000\\Drivers\\mixer\\wdmaud.drv",
			&kh))) {
		gb_audio_reg_set_sz(kh, "Driver", "wdmaud.drv", false);
		gb_audio_reg_set_sz(kh, "Description", "Glassbone Audio Device", false);
		gb_audio_reg_set_sz(kh, "Alias", "mixer1", false);
		gb_ob_close_handle(kh);
	}
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000\\Drivers\\midi\\wdmaud.drv",
			&kh))) {
		gb_audio_reg_set_sz(kh, "Driver", "wdmaud.drv", false);
		gb_audio_reg_set_sz(kh, "Description", "Glassbone Audio Device", false);
		gb_ob_close_handle(kh);
	}
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000\\Drivers\\aux\\wdmaud.drv",
			&kh))) {
		gb_audio_reg_set_sz(kh, "Driver", "wdmaud.drv", false);
		gb_audio_reg_set_sz(kh, "Description", "Glassbone Audio Device", false);
		gb_audio_reg_set_sz(kh, "Alias", "aux1", false);
		gb_ob_close_handle(kh);
	}

	/* Ensure Drivers32 aliases match 0000\Drivers\{wave,mixer,aux}\wdmaud.drv Alias values. */
	if (NT_SUCCESS(gb_audio_reg_ensure_key(
			"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Drivers32",
			&kh))) {
		gb_audio_reg_set_sz(kh, "wave1", "wdmaud.drv", false);
		gb_audio_reg_set_sz(kh, "mixer1", "wdmaud.drv", false);
		gb_audio_reg_set_sz(kh, "aux1", "wdmaud.drv", false);
		gb_ob_close_handle(kh);
	}

	for (i = 0; i < ARRAY_SIZE(gb_audio_interfaces); i++)
		gb_audio_seed_iface_class(&gb_audio_interfaces[i]);

	atomic_set(&gb_audio_reg_seeded, 1);
	mutex_unlock(&gb_audio_seed_lock);

	if (unlikely(gb_trace_session))
		pr_info("glassbone[audio]: seeded Enum/Class/DeviceClasses registry keys for ROOT\\GBAUDIO\\0001\n");
}

/* ---------------- Open / Close ---------------- */

NTSTATUS gb_audio_open(struct gb_audio_handle **out,
		       struct gb_audio_handle *parent,
		       const char *nt_path,
		       const u8 *raw_name_bytes,
		       size_t raw_name_len)
{
	struct gb_audio_handle *h;
	u8 kind = GB_AUDIO_KIND_WAVE;

	if (!out || !READ_ONCE(gb_audio_ready))
		return STATUS_NO_SUCH_DEVICE;
	*out = NULL;

	if (parent) {
		if (parent->kind != GB_AUDIO_KIND_WAVE)
			return STATUS_INVALID_DEVICE_REQUEST;
		kind = GB_AUDIO_KIND_PIN;
	} else if (!gb_audio_match_path(nt_path, &kind)) {
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	/* Ensure Enum/Class/DeviceClasses registry keys exist once hives are booted. */
	gb_audio_seed_registry();

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return STATUS_INSUFFICIENT_RESOURCES;

	mutex_init(&h->lock);
	spin_lock_init(&h->ev_lock);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	hrtimer_setup(&h->timer, gb_audio_timer_cb, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
#else
	hrtimer_init(&h->timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	h->timer.function = gb_audio_timer_cb;
#endif
	h->kind = kind;
	h->mic = parent ? parent->mic : gb_audio_contains_ci(nt_path, GB_AUDIO_WAVE_MIC) || gb_audio_contains_ci(nt_path, GB_AUDIO_TOPO_MIC);
	h->state = KSSTATE_STOP;
	h->sample_rate = GB_AUDIO_DEFAULT_RATE;
	h->channels = GB_AUDIO_DEFAULT_CHANNELS;
	h->bits_per_sample = GB_AUDIO_DEFAULT_BITS;
	h->block_align = (u16)(h->channels * (h->bits_per_sample / 8U));
	h->is_float = false;

	if (kind == GB_AUDIO_KIND_PIN) {
		/* Parse binary KSPIN_CONNECT + KSDATAFORMAT appended after
		 * "{146F1A80-4791-11D0-A5D6-28DB04C10000}\\" in UTF-16LE ObjectName
		 * (works for both relative RootDirectory and full-path pin opens). */
		size_t payload_off = 0;

		if (gb_audio_find_pin_payload(raw_name_bytes, raw_name_len, &payload_off) &&
		    raw_name_len >= payload_off + sizeof(struct gb_ks_pin_connect)) {
			const u8 *p = raw_name_bytes + payload_off;
			size_t rem = raw_name_len - payload_off;
			const struct gb_ks_pin_connect *conn = (const struct gb_ks_pin_connect *)p;

			if (conn->PinId != (h->mic ? 1U : 0U)) {
				kfree(h);
				return STATUS_INVALID_PARAMETER;
			}
			if (rem >= sizeof(*conn) + sizeof(struct gb_ks_dataformat) + sizeof(struct gb_waveformatex)) {
				const struct gb_waveformatex *wf =
					(const struct gb_waveformatex *)(p + sizeof(*conn) + sizeof(struct gb_ks_dataformat));
				if (wf->nSamplesPerSec >= 8000U && wf->nSamplesPerSec <= 192000U &&
				    wf->nChannels >= 1U && wf->nChannels <= 2U &&
				    (wf->wBitsPerSample == 16U || wf->wBitsPerSample == 24U ||
				     wf->wBitsPerSample == 32U)) {
					h->sample_rate = wf->nSamplesPerSec;
					h->channels = wf->nChannels;
					h->bits_per_sample = wf->wBitsPerSample;
					h->block_align = wf->nBlockAlign ? wf->nBlockAlign :
						(u16)(wf->nChannels * (wf->wBitsPerSample / 8U));
					h->is_float = (wf->wFormatTag == WAVE_FORMAT_IEEE_FLOAT);
					if (wf->wFormatTag == WAVE_FORMAT_EXTENSIBLE &&
					    rem >= sizeof(*conn) + sizeof(struct gb_ks_dataformat_wfext)) {
						const struct gb_waveformatextensible *wfe =
							(const struct gb_waveformatextensible *)wf;
						h->is_float = gb_guid_eq(&wfe->SubFormat, &ksfmt_sub_ieee_float);
					}
				}
			}
		}
		atomic_inc(&gb_audio_pin_instances[h->mic]);
	}

	mutex_lock(&gb_audio_global_lock);
	list_add_tail(&h->link, &gb_audio_handles);
	mutex_unlock(&gb_audio_global_lock);

	if (unlikely(gb_trace_session))
		pr_info("glassbone[audio]: open kind=%u path='%s' raw_len=%zu rate=%u ch=%u bits=%u flt=%u\n",
			h->kind, nt_path ? nt_path : "", raw_name_len,
			h->sample_rate, h->channels, h->bits_per_sample, h->is_float);

	*out = h;
	return STATUS_SUCCESS;
}

void gb_audio_close(struct gb_audio_handle *h)
{
	unsigned long flags;
	PVOID evs[GB_AUDIO_MAX_NOTIF_EVENTS];
	u32 cnt, i;

	if (!h)
		return;

	gb_audio_stop_timer(h);
	gb_sound_end(h);
	gb_mic_end(h);

	mutex_lock(&gb_audio_global_lock);
	list_del_init(&h->link);
	mutex_unlock(&gb_audio_global_lock);

	if (h->kind == GB_AUDIO_KIND_PIN)
		atomic_dec(&gb_audio_pin_instances[h->mic]);

	spin_lock_irqsave(&h->ev_lock, flags);
	cnt = h->notif_event_cnt;
	for (i = 0; i < cnt; i++) {
		evs[i] = h->notif_events[i];
		h->notif_events[i] = NULL;
	}
	h->notif_event_cnt = 0;
	spin_unlock_irqrestore(&h->ev_lock, flags);

	for (i = 0; i < cnt; i++) {
		if (evs[i])
			gb_ob_dereference(evs[i]);
	}
	if (h->mapped_uva && h->buffer_bytes &&
	    !(current->flags & PF_EXITING) &&
	    current->mm && current->mm == h->mapped_mm) {
		vm_munmap((unsigned long)h->mapped_uva, h->buffer_bytes);
		h->mapped_uva = 0;
		h->mapped_mm = NULL;
	}
	gb_audio_unmap_ring(h);
	if (h->shmem_file) {
		fput(h->shmem_file);
		h->shmem_file = NULL;
	}
	kfree(h);
}

/* ---------------- KS Property Handlers ---------------- */

static NTSTATUS gb_audio_basic_support(u32 access, u64 out_ptr, u32 out_len, u64 *info)
{
	struct gb_ks_prop_desc desc;
	u32 flags = access | KSPROPERTY_TYPE_BASICSUPPORT;

	if (out_len == sizeof(u32))
		return gb_audio_copy_out(out_ptr, out_len, &flags, sizeof(flags), info);
	memset(&desc, 0, sizeof(desc));
	desc.AccessFlags = flags;
	desc.DescriptionSize = sizeof(desc);
	return gb_audio_copy_out(out_ptr, out_len, &desc, sizeof(desc), info);
}

static bool gb_audio_validate_proposed_fmt(const u8 *buf, u32 len)
{
	const struct gb_ks_dataformat *df;
	const struct gb_waveformatex *wf;
	bool is_float = false;

	if (!buf || len < sizeof(*df) + sizeof(*wf))
		return false;
	df = (const struct gb_ks_dataformat *)buf;
	if (!gb_guid_eq(&df->MajorFormat, &ksfmt_type_audio))
		return false;
	if (!gb_guid_eq(&df->SubFormat, &ksfmt_sub_pcm) &&
	    !gb_guid_eq(&df->SubFormat, &ksfmt_sub_ieee_float) &&
	    !gb_guid_eq(&df->SubFormat, &ksfmt_sub_wildcard))
		return false;
	wf = (const struct gb_waveformatex *)(buf + sizeof(*df));
	if (wf->nChannels < 1U || wf->nChannels > 2U ||
	    (wf->nSamplesPerSec != 44100U && wf->nSamplesPerSec != 48000U))
		return false;
	if (wf->wFormatTag == WAVE_FORMAT_IEEE_FLOAT) {
		is_float = true;
	} else if (wf->wFormatTag == WAVE_FORMAT_EXTENSIBLE &&
		   len >= sizeof(struct gb_ks_dataformat_wfext)) {
		const struct gb_waveformatextensible *wfe =
			(const struct gb_waveformatextensible *)wf;
		if (gb_guid_eq(&wfe->SubFormat, &ksfmt_sub_ieee_float))
			is_float = true;
		else if (!gb_guid_eq(&wfe->SubFormat, &ksfmt_sub_pcm))
			return false;
	} else if (wf->wFormatTag != WAVE_FORMAT_PCM) {
		return false;
	}
	if (is_float)
		return wf->wBitsPerSample == 32U;
	return wf->wBitsPerSample == 16U || wf->wBitsPerSample == 24U ||
	       wf->wBitsPerSample == 32U;
}

static NTSTATUS gb_audio_intersect_ranges(const u8 *in_buf, u32 in_len,
					  struct gb_ks_dataformat_wfext *out_fmt)
{
	u32 rate = GB_AUDIO_DEFAULT_RATE;
	u16 ch = GB_AUDIO_DEFAULT_CHANNELS;
	u16 bits = GB_AUDIO_DEFAULT_BITS;
	bool is_float = false;

	if (in_len >= sizeof(struct gb_ksp_pin) + sizeof(struct gb_ks_multiple_item)) {
		const struct gb_ks_multiple_item *mi =
			(const struct gb_ks_multiple_item *)(in_buf + sizeof(struct gb_ksp_pin));
		size_t off = sizeof(struct gb_ksp_pin) + sizeof(*mi);
		u32 idx;
		bool matched = false;

		for (idx = 0; idx < mi->Count && off + sizeof(struct gb_ks_dataformat) <= in_len; idx++) {
			const struct gb_ks_dataformat *dr =
				(const struct gb_ks_dataformat *)(in_buf + off);
			u32 step = ALIGN(max_t(u32, dr->FormatSize,
					       (u32)sizeof(struct gb_ks_dataformat)), 8U);
			bool maj_ok = gb_guid_eq(&dr->MajorFormat, &ksfmt_sub_wildcard) ||
				      gb_guid_eq(&dr->MajorFormat, &ksfmt_type_audio);
			bool sub_wild = gb_guid_eq(&dr->SubFormat, &ksfmt_sub_wildcard);
			bool sub_pcm = gb_guid_eq(&dr->SubFormat, &ksfmt_sub_pcm);
			bool sub_flt = gb_guid_eq(&dr->SubFormat, &ksfmt_sub_ieee_float);
			bool spec_ok = gb_guid_eq(&dr->Specifier, &ksfmt_sub_wildcard) ||
				       gb_guid_eq(&dr->Specifier, &ksfmt_spec_waveformatex);

			if (maj_ok && spec_ok && (sub_wild || sub_pcm || sub_flt)) {
				if (dr->FormatSize >= sizeof(struct gb_ks_datarange_audio) &&
				    off + sizeof(struct gb_ks_datarange_audio) <= in_len) {
					const struct gb_ks_datarange_audio *ar =
						(const struct gb_ks_datarange_audio *)dr;
					u32 max_ch = ar->MaximumChannels ? min_t(u32, ar->MaximumChannels, 2U) : 2U;
					u32 req_max_hz = ar->MaximumSampleFrequency ? ar->MaximumSampleFrequency : 48000U;
					u32 min_hz = max_t(u32, ar->MinimumSampleFrequency, 44100U);
					u32 max_hz = min_t(u32, req_max_hz, 48000U);
					u32 min_b = ar->MinimumBitsPerSample;
					u32 max_b = ar->MaximumBitsPerSample ? ar->MaximumBitsPerSample : 32U;

					if (min_hz <= max_hz && max_ch >= 1U) {
						if (sub_flt) {
							if (min_b <= 32U && max_b >= 32U) {
								is_float = true;
								bits = 32U;
								matched = true;
							}
						} else if (min_b <= 32U && max_b >= 16U) {
							is_float = false;
							if (min_b <= 16U && max_b >= 16U)
								bits = 16U;
							else if (min_b <= 24U && max_b >= 24U)
								bits = 24U;
							else
								bits = 32U;
							matched = true;
						}
						if (matched) {
							ch = (u16)max_ch;
							rate = (max_hz >= 48000U && min_hz <= 48000U)
							       ? 48000U : max_hz;
							break;
						}
					}
				} else {
					is_float = sub_flt;
					bits = sub_flt ? 32U : GB_AUDIO_DEFAULT_BITS;
					matched = true;
					break;
				}
			}
			if (!step || off + step <= off)
				break;
			off += step;
		}
		if (mi->Count > 0U && !matched)
			return STATUS_NO_MATCH;
	}

	gb_audio_fill_wfext(out_fmt, rate, ch, bits, is_float);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_audio_prop_general(struct gb_audio_handle *h,
				      const struct gb_ks_identifier *prop,
				      u64 out_ptr, u32 out_len, u64 *info)
{
	struct gb_ks_componentid cid;

	if (prop->Id != 0U /* KSPROPERTY_GENERAL_COMPONENTID */)
		return STATUS_NOT_FOUND;
	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT)
		return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET, out_ptr, out_len, info);
	memset(&cid, 0, sizeof(cid));
	cid.Component = kscat_audio;
	cid.Name = h->mic ? ksnode_microphone : ksnode_speaker;
	cid.Version = 1U;
	cid.Revision = 0U;
	return gb_audio_copy_out(out_ptr, out_len, &cid, sizeof(cid), info);
}

static NTSTATUS gb_audio_prop_sigproc(struct gb_audio_handle *h,
				      const u8 *in_buf, u32 in_len,
				      u64 out_ptr, u32 out_len, u64 *info)
{
	const struct gb_ks_identifier *prop = (const struct gb_ks_identifier *)in_buf;
	struct {
		struct gb_ks_multiple_item hdr;
		GUID modes[2];
	} m = {
		.hdr = { sizeof(m), 2U },
		.modes = { audio_mode_default, audio_mode_raw },
	};

	if (prop->Id != 0U /* KSPROPERTY_AUDIOSIGNALPROCESSING_MODES */)
		return STATUS_NOT_FOUND;
	if (h->kind != GB_AUDIO_KIND_WAVE && h->kind != GB_AUDIO_KIND_PIN)
		return STATUS_PROPSET_NOT_FOUND;
	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT)
		return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET, out_ptr, out_len, info);
	if (in_len >= sizeof(struct gb_ksp_pin)) {
		const struct gb_ksp_pin *ksp = (const struct gb_ksp_pin *)in_buf;

		if (ksp->PinId != (h->mic ? 1U : 0U))
			return STATUS_NOT_SUPPORTED;
	}
	return gb_audio_copy_out(out_ptr, out_len, &m, sizeof(m), info);
}

/* Exact WDK ks.h KSPROPERTY_PIN enum values (0..16). */
static NTSTATUS gb_audio_prop_pin(struct gb_audio_handle *h,
				  const u8 *in_buf, u32 in_len,
				  u64 out_ptr, u32 out_len, u64 *info)
{
	const struct gb_ks_identifier *prop = (const struct gb_ks_identifier *)in_buf;
	const struct gb_ksp_pin *ksp = (const struct gb_ksp_pin *)in_buf;
	const bool is_wave = h->kind == GB_AUDIO_KIND_WAVE;
	bool streams, is_jack;
	u32 pin_id = 0;

	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT) {
		u32 acc;

		if ((prop->Id == 14U || prop->Id == 15U) &&
		    (!is_wave || (in_len >= sizeof(*ksp) && !gb_audio_is_stream_pin(h, ksp->PinId))))
			return STATUS_NOT_SUPPORTED;
		if (prop->Id > 15U)
			return STATUS_NOT_FOUND;
		acc = (prop->Id == 14U)
		      ? (KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET)
		      : KSPROPERTY_SUPPORT_GET;
		return gb_audio_basic_support(acc, out_ptr, out_len, info);
	}

	if (prop->Id == 1U /* KSPROPERTY_PIN_CTYPES */) {
		u32 count = 2U;

		return gb_audio_copy_out(out_ptr, out_len, &count, sizeof(count), info);
	}
	if (in_len < sizeof(*ksp))
		return STATUS_INVALID_PARAMETER;
	pin_id = ksp->PinId;
	if (pin_id >= 2U)
		return STATUS_INVALID_PARAMETER;
	streams = gb_audio_is_stream_pin(h, pin_id);
	is_jack = gb_audio_is_jack_pin(h, pin_id);

	switch (prop->Id) {
	case 0U: /* KSPROPERTY_PIN_CINSTANCES */
	case 8U: /* KSPROPERTY_PIN_GLOBALCINSTANCES */ {
		struct gb_ks_pin_cinstances ci = {
			.PossibleCount = streams ? 4U : 0U,
			.CurrentCount = streams ? (u32)max(0, atomic_read(&gb_audio_pin_instances[h->mic])) : 0U,
		};

		return gb_audio_copy_out(out_ptr, out_len, &ci, sizeof(ci), info);
	}
	case 2U: /* KSPROPERTY_PIN_DATAFLOW */ {
		u32 flow = (pin_id == 0U) ? KSPIN_DATAFLOW_IN : KSPIN_DATAFLOW_OUT;

		return gb_audio_copy_out(out_ptr, out_len, &flow, sizeof(flow), info);
	}
	case 3U:  /* KSPROPERTY_PIN_DATARANGES */
	case 13U: /* KSPROPERTY_PIN_CONSTRAINEDDATARANGES */ {
		struct {
			struct gb_ks_multiple_item hdr;
			struct gb_ks_datarange_audio r[2];
		} ranges;

		memset(&ranges, 0, sizeof(ranges));
		if (streams) {
			ranges.hdr.Size = sizeof(ranges);
			ranges.hdr.Count = 2U;

			/* Range 0: PCM 16/24/32-bit, 1-2 ch, 44.1-48 kHz (standard PortCls WaveRT pin) */
			ranges.r[0].DataRange.FormatSize = sizeof(ranges.r[0]);
			ranges.r[0].DataRange.MajorFormat = ksfmt_type_audio;
			ranges.r[0].DataRange.SubFormat = ksfmt_sub_pcm;
			ranges.r[0].DataRange.Specifier = ksfmt_spec_waveformatex;
			ranges.r[0].MaximumChannels = 2U;
			ranges.r[0].MinimumBitsPerSample = 16U;
			ranges.r[0].MaximumBitsPerSample = 32U;
			ranges.r[0].MinimumSampleFrequency = 44100U;
			ranges.r[0].MaximumSampleFrequency = 48000U;

			/* Range 1: IEEE Float 32-bit, 1-2 ch, 44.1-48 kHz */
			ranges.r[1].DataRange.FormatSize = sizeof(ranges.r[1]);
			ranges.r[1].DataRange.MajorFormat = ksfmt_type_audio;
			ranges.r[1].DataRange.SubFormat = ksfmt_sub_ieee_float;
			ranges.r[1].DataRange.Specifier = ksfmt_spec_waveformatex;
			ranges.r[1].MaximumChannels = 2U;
			ranges.r[1].MinimumBitsPerSample = 32U;
			ranges.r[1].MaximumBitsPerSample = 32U;
			ranges.r[1].MinimumSampleFrequency = 44100U;
			ranges.r[1].MaximumSampleFrequency = 48000U;

			return gb_audio_copy_out(out_ptr, out_len, &ranges, sizeof(ranges), info);
		} else {
			/* Bridge pin: analog audio wildcard range */
			struct {
				struct gb_ks_multiple_item hdr;
				struct gb_ks_dataformat fmt;
			} bridge;

			memset(&bridge, 0, sizeof(bridge));
			bridge.hdr.Size = sizeof(bridge);
			bridge.hdr.Count = 1U;
			bridge.fmt.FormatSize = sizeof(bridge.fmt);
			bridge.fmt.MajorFormat = ksfmt_type_audio;
			bridge.fmt.SubFormat = ksfmt_sub_wildcard;
			bridge.fmt.Specifier = ksfmt_sub_wildcard;
			return gb_audio_copy_out(out_ptr, out_len, &bridge, sizeof(bridge), info);
		}
	}
	case 4U: /* KSPROPERTY_PIN_DATAINTERSECTION */ {
		struct gb_ks_dataformat_wfext fmt;
		NTSTATUS st;

		if (!streams)
			return STATUS_NO_MATCH;
		st = gb_audio_intersect_ranges(in_buf, in_len, &fmt);
		if (!NT_SUCCESS(st)) {
			if (unlikely(gb_trace_session)) {
				u32 cnt = 0, fsz = 0, sub = 0, spec = 0;

				if (in_len >= sizeof(struct gb_ksp_pin) + sizeof(struct gb_ks_multiple_item)) {
					const struct gb_ks_multiple_item *mi =
						(const struct gb_ks_multiple_item *)(in_buf + sizeof(struct gb_ksp_pin));
					cnt = mi->Count;
					if (in_len >= sizeof(struct gb_ksp_pin) + sizeof(*mi) + sizeof(struct gb_ks_dataformat)) {
						const struct gb_ks_dataformat *dr =
							(const struct gb_ks_dataformat *)(in_buf + sizeof(struct gb_ksp_pin) + sizeof(*mi));
						fsz = dr->FormatSize;
						sub = dr->SubFormat.Data1;
						spec = dr->Specifier.Data1;
					}
				}
				pr_info_ratelimited("glassbone[audio]: DATAINTERSECTION fail st=0x%08x in=%u out=%u cnt=%u fsz=%u sub=%08x spec=%08x\n",
						    (u32)st, in_len, out_len, cnt, fsz, sub, spec);
			}
			return st;
		}
		return gb_audio_copy_out(out_ptr, out_len, &fmt, sizeof(fmt), info);
	}
	case 5U: /* KSPROPERTY_PIN_INTERFACES */ {
		if (streams) {
			struct {
				struct gb_ks_multiple_item hdr;
				struct gb_ks_identifier ifaces[2];
			} ifs;

			memset(&ifs, 0, sizeof(ifs));
			ifs.hdr.Size = sizeof(ifs);
			ifs.hdr.Count = 2U;
			ifs.ifaces[0].Set = ksiface_standard;
			ifs.ifaces[0].Id = 1U; /* KSINTERFACE_STANDARD_LOOPED_STREAMING (WaveRT) */
			ifs.ifaces[1].Set = ksiface_standard;
			ifs.ifaces[1].Id = 0U; /* KSINTERFACE_STANDARD_STREAMING */
			return gb_audio_copy_out(out_ptr, out_len, &ifs, sizeof(ifs), info);
		} else {
			/* Bridge pins expose KSINTERFACE_STANDARD_STREAMING only (matches Win11 PortCls). */
			struct {
				struct gb_ks_multiple_item hdr;
				struct gb_ks_identifier iface;
			} ifs;

			memset(&ifs, 0, sizeof(ifs));
			ifs.hdr.Size = sizeof(ifs);
			ifs.hdr.Count = 1U;
			ifs.iface.Set = ksiface_standard;
			ifs.iface.Id = 0U; /* KSINTERFACE_STANDARD_STREAMING */
			return gb_audio_copy_out(out_ptr, out_len, &ifs, sizeof(ifs), info);
		}
	}
	case 6U: /* KSPROPERTY_PIN_MEDIUMS */ {
		struct {
			struct gb_ks_multiple_item hdr;
			struct gb_ks_identifier med;
		} m;

		memset(&m, 0, sizeof(m));
		m.hdr.Size = sizeof(m);
		m.hdr.Count = 1U;
		m.med.Set = ksmedium_standard;
		m.med.Id = 0U; /* KSMEDIUM_TYPE_ANYINSTANCE */
		return gb_audio_copy_out(out_ptr, out_len, &m, sizeof(m), info);
	}
	case 7U: /* KSPROPERTY_PIN_COMMUNICATION */ {
		u32 comm = streams ? KSPIN_COMMUNICATION_SINK : KSPIN_COMMUNICATION_NONE;

		return gb_audio_copy_out(out_ptr, out_len, &comm, sizeof(comm), info);
	}
	case 9U: /* KSPROPERTY_PIN_NECESSARYINSTANCES */ {
		u32 req = 0U;

		return gb_audio_copy_out(out_ptr, out_len, &req, sizeof(req), info);
	}
	case 10U: /* KSPROPERTY_PIN_PHYSICALCONNECTION */ {
		const char *peer = NULL;
		u32 peer_pin = 0U;
		struct {
			ULONG Size;
			ULONG Pin;
			WCHAR SymbolicLinkName[128];
		} pc;
		int n;
		size_t need;

		/* Match live Win11 portcls/hdaudio: NT \??\ prefix + KSCATEGORY_AUDIO GUID on both sides. */
		if (!streams && !is_jack) {
			if (is_wave)
				peer = h->mic ? GB_AUDIO_LINK(GB_KSCAT_AUDIO, GB_AUDIO_TOPO_MIC) : GB_AUDIO_LINK(GB_KSCAT_AUDIO, GB_AUDIO_TOPO_SPEAKER);
			else
				peer = h->mic ? GB_AUDIO_LINK(GB_KSCAT_AUDIO, GB_AUDIO_WAVE_MIC) : GB_AUDIO_LINK(GB_KSCAT_AUDIO, GB_AUDIO_WAVE_SPEAKER);
			peer_pin = pin_id ? 0U : 1U; /* what one gives the other takes */
		} else {
			return STATUS_NOT_FOUND;
		}
		memset(&pc, 0, sizeof(pc));
		n = gb_ascii_to_utf16(peer, pc.SymbolicLinkName, ARRAY_SIZE(pc.SymbolicLinkName) - 1);
		if (n <= 0)
			return STATUS_INSUFFICIENT_RESOURCES;
		pc.SymbolicLinkName[n] = 0;
		need = 8U + (size_t)(n + 1) * sizeof(WCHAR);
		pc.Size = (ULONG)need;
		pc.Pin = peer_pin;
		return gb_audio_copy_out(out_ptr, out_len, &pc, need, info);
	}
	case 11U: /* KSPROPERTY_PIN_CATEGORY */ {
		const GUID *cat = !is_jack ? &kscat_audio : h->mic ? &ksnode_microphone : &ksnode_speaker;

		return gb_audio_copy_out(out_ptr, out_len, cat, sizeof(*cat), info);
	}
	case 12U: /* KSPROPERTY_PIN_NAME */ {
		WCHAR name[32];
		const char *ascii;
		int n;

		/* Internal bridge pins have no custom pin name on live Win11 PortCls filters. */
		if (!streams && !is_jack)
			return STATUS_NOT_FOUND;
		if (h->mic)
			ascii = is_jack ? "Microphone" : "WaveCapture";
		else
			ascii = is_jack ? "Speakers" : "WaveRender";
		n = gb_ascii_to_utf16(ascii, name, ARRAY_SIZE(name) - 1);
		if (n < 0)
			n = 0;
		name[n] = 0;
		return gb_audio_copy_out(out_ptr, out_len, name, (size_t)(n + 1) * sizeof(WCHAR), info);
	}
	case 14U: /* KSPROPERTY_PIN_PROPOSEDATAFORMAT */ {
		if (!streams)
			return STATUS_NO_MATCH;
		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			u8 fbuf[128];

			if (!out_ptr || out_len < sizeof(struct gb_ks_dataformat))
				return STATUS_INVALID_PARAMETER;
			if (out_len < sizeof(struct gb_ks_dataformat) + sizeof(struct gb_waveformatex)) {
				struct gb_ks_dataformat df64;

				if (copy_from_user(&df64, u64_to_user_ptr(out_ptr), sizeof(df64)))
					return STATUS_ACCESS_VIOLATION;
				if (gb_guid_eq(&df64.MajorFormat, &ksfmt_type_audio) &&
				    (gb_guid_eq(&df64.SubFormat, &ksfmt_sub_pcm) ||
				     gb_guid_eq(&df64.SubFormat, &ksfmt_sub_ieee_float) ||
				     gb_guid_eq(&df64.SubFormat, &ksfmt_sub_wildcard))) {
					*info = out_len;
					return STATUS_SUCCESS;
				}
				if (unlikely(gb_trace_session))
					pr_info_ratelimited("glassbone[audio]: PROPOSE64 reject len=%u maj=%08x sub=%08x spec=%08x\n",
							    out_len, df64.MajorFormat.Data1,
							    df64.SubFormat.Data1, df64.Specifier.Data1);
				return STATUS_NO_MATCH;
			}
			if (copy_from_user(fbuf, u64_to_user_ptr(out_ptr),
					   min_t(u32, out_len, (u32)sizeof(fbuf))))
				return STATUS_ACCESS_VIOLATION;
			if (!gb_audio_validate_proposed_fmt(fbuf, min_t(u32, out_len, (u32)sizeof(fbuf)))) {
				if (unlikely(gb_trace_session)) {
					const struct gb_ks_dataformat *df =
						(const struct gb_ks_dataformat *)fbuf;
					const struct gb_waveformatex *wf =
						(const struct gb_waveformatex *)(fbuf + sizeof(*df));
					pr_info_ratelimited("glassbone[audio]: PROPOSE reject len=%u maj=%08x sub=%08x spec=%08x tag=0x%x ch=%u hz=%u bits=%u cb=%u\n",
							    out_len, df->MajorFormat.Data1,
							    df->SubFormat.Data1, df->Specifier.Data1,
							    wf->wFormatTag, wf->nChannels,
							    wf->nSamplesPerSec, wf->wBitsPerSample,
							    wf->cbSize);
				}
				return STATUS_NO_MATCH;
			}
			*info = out_len;
			return STATUS_SUCCESS;
		}
		{
			struct gb_ks_dataformat_wfext fmt;

			gb_audio_fill_wfext(&fmt, GB_AUDIO_DEFAULT_RATE, GB_AUDIO_DEFAULT_CHANNELS,
					    GB_AUDIO_DEFAULT_BITS, false);
			return gb_audio_copy_out(out_ptr, out_len, &fmt, sizeof(fmt), info);
		}
	}
	case 15U: /* KSPROPERTY_PIN_PROPOSEDATAFORMAT2 */ {
		/* WDK ks.h: GET-only; input is KSP_PIN + optional KSMULTIPLE_ITEM of
		 * KSATTRIBUTE_AUDIOSIGNALPROCESSING_MODE; output is the pin's preferred
		 * KSDATAFORMAT_WAVEFORMATEXTENSIBLE (plus echoed mode attribute when
		 * requested, matching live Win11 PortCls WaveRT 152B output). */
		struct {
			struct gb_ks_dataformat_wfext fmt;
			struct gb_ks_multiple_item mi;
			ULONG attr_size;
			ULONG attr_flags;
			GUID attr_id;
			GUID mode_id;
		} out;
		const GUID *req_mode = NULL;

		BUILD_BUG_ON(sizeof(out) != 152);
		if (!streams)
			return STATUS_NOT_SUPPORTED;
		if (prop->Flags & KSPROPERTY_TYPE_SET)
			return STATUS_NOT_SUPPORTED;
		if (in_len >= sizeof(struct gb_ksp_pin) + sizeof(struct gb_ks_multiple_item) + 40U) {
			const u8 *attr = in_buf + sizeof(struct gb_ksp_pin) +
					 sizeof(struct gb_ks_multiple_item);
			const GUID *aid = (const GUID *)(attr + 8);
			const GUID *mid = (const GUID *)(attr + 24);

			if (gb_guid_eq(aid, &ksattr_sigproc_mode)) {
				if (!gb_guid_eq(mid, &audio_mode_default) &&
				    !gb_guid_eq(mid, &audio_mode_raw))
					return STATUS_NOT_SUPPORTED;
				req_mode = mid;
			}
		}
		memset(&out, 0, sizeof(out));
		gb_audio_fill_wfext(&out.fmt, GB_AUDIO_DEFAULT_RATE, GB_AUDIO_DEFAULT_CHANNELS,
				    GB_AUDIO_DEFAULT_BITS, false);
		if (req_mode) {
			out.fmt.DataFormat.Flags = KSDATAFORMAT_ATTRIBUTES;
			out.mi.Size = sizeof(out.mi) + 40U;
			out.mi.Count = 1U;
			out.attr_size = 40U;
			out.attr_flags = 0U;
			out.attr_id = ksattr_sigproc_mode;
			out.mode_id = *req_mode;
			return gb_audio_copy_out(out_ptr, out_len, &out, sizeof(out), info);
		}
		return gb_audio_copy_out(out_ptr, out_len, &out.fmt, sizeof(out.fmt), info);
	}
	case 16U: /* KSPROPERTY_PIN_MODEDATAFORMATS */
		/* Standard WaveRT drivers without per-mode format restrictions return
		 * STATUS_NOT_FOUND here (matching live Windows 11 PortCls/USB audio
		 * drivers), letting AudioSrv negotiate via DATARANGES/PROPOSEDATAFORMAT. */
		return STATUS_NOT_FOUND;
	default:
		return STATUS_NOT_FOUND;
	}
}

static NTSTATUS gb_audio_prop_topology(struct gb_audio_handle *h,
				       const u8 *in_buf, u32 in_len,
				       u64 out_ptr, u32 out_len, u64 *info)
{
	const struct gb_ks_identifier *prop = (const struct gb_ks_identifier *)in_buf;
	bool is_wave = (h->kind == GB_AUDIO_KIND_WAVE);

	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT) {
		if (prop->Id > 3U)
			return STATUS_NOT_FOUND;
		return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET, out_ptr, out_len, info);
	}

	switch (prop->Id) {
	case 0U: /* KSPROPERTY_TOPOLOGY_CATEGORIES */ {
		if (is_wave) {
			struct {
				struct gb_ks_multiple_item hdr;
				GUID cats[3];
			} c = {
				.hdr = { sizeof(c), 3U },
				.cats = { kscat_audio, h->mic ? kscat_capture : kscat_render, kscat_realtime },
			};
			return gb_audio_copy_out(out_ptr, out_len, &c, sizeof(c), info);
		} else {
			struct {
				struct gb_ks_multiple_item hdr;
				GUID cats[2];
			} c = {
				.hdr = { sizeof(c), 2U },
				.cats = { kscat_audio, kscat_topology },
			};
			return gb_audio_copy_out(out_ptr, out_len, &c, sizeof(c), info);
		}
	}
	case 1U: /* KSPROPERTY_TOPOLOGY_NODES */ {
		if (is_wave) {
			struct {
				struct gb_ks_multiple_item hdr;
				GUID nodes[1];
			} n = {
				.hdr = { sizeof(n), 1U },
				.nodes = { h->mic ? ksnode_adc : ksnode_dac },
			};
			return gb_audio_copy_out(out_ptr, out_len, &n, sizeof(n), info);
		} else {
			struct {
				struct gb_ks_multiple_item hdr;
				GUID nodes[2];
			} n = {
				.hdr = { sizeof(n), 2U },
				.nodes = { ksnode_volume, ksnode_mute },
			};
			return gb_audio_copy_out(out_ptr, out_len, &n, sizeof(n), info);
		}
	}
	case 2U: /* KSPROPERTY_TOPOLOGY_CONNECTIONS */ {
		if (is_wave) {
			struct {
				struct gb_ks_multiple_item hdr;
				struct gb_ks_topology_conn conns[2];
			} cn = {
				.hdr = { sizeof(cn), 2U },
				.conns = {
					{ KSFILTER_NODE, 0U, 0U, 1U },
					{ 0U, 0U, KSFILTER_NODE, 1U },
				},
			};
			return gb_audio_copy_out(out_ptr, out_len, &cn, sizeof(cn), info);
		} else {
			struct {
				struct gb_ks_multiple_item hdr;
				struct gb_ks_topology_conn conns[3];
			} cn = {
				.hdr = { sizeof(cn), 3U },
				.conns = {
					{ KSFILTER_NODE, 0U, 0U, 1U },
					{ 0U, 0U, 1U, 1U },
					{ 1U, 0U, KSFILTER_NODE, 1U },
				},
			};
			return gb_audio_copy_out(out_ptr, out_len, &cn, sizeof(cn), info);
		}
	}
	case 3U: /* KSPROPERTY_TOPOLOGY_NAME */ {
		WCHAR name[32];
		const char *label = !is_wave ? "MasterVolume" : h->mic ? "ADC" : "DAC";
		int n;

		if (!is_wave && in_len >= sizeof(struct gb_ksp_node)) {
			const struct gb_ksp_node *kn = (const struct gb_ksp_node *)in_buf;

			label = (kn->NodeId == 1U) ? "MasterMute" : "MasterVolume";
		}
		n = gb_ascii_to_utf16(label, name, ARRAY_SIZE(name) - 1);
		if (n < 0)
			n = 0;
		name[n] = 0;
		return gb_audio_copy_out(out_ptr, out_len, name, (size_t)(n + 1) * sizeof(WCHAR), info);
	}
	default:
		return STATUS_NOT_FOUND;
	}
}

static NTSTATUS gb_audio_prop_jack(struct gb_audio_handle *h,
				   const u8 *in_buf, u32 in_len,
				   u64 out_ptr, u32 out_len, u64 *info)
{
	const struct gb_ks_identifier *prop = (const struct gb_ks_identifier *)in_buf;

	if (h->kind != GB_AUDIO_KIND_TOPO)
		return STATUS_PROPSET_NOT_FOUND;
	if (in_len >= sizeof(struct gb_ksp_pin)) {
		const struct gb_ksp_pin *ksp = (const struct gb_ksp_pin *)in_buf;

		if (!gb_audio_is_jack_pin(h, ksp->PinId))
			return STATUS_NOT_FOUND;
	}
	if (prop->Id != 1U && prop->Id != 2U && prop->Id != 4U && prop->Id != 5U)
		return STATUS_NOT_FOUND;
	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT)
		return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET, out_ptr, out_len, info);
	if (prop->Id == 1U /* KSPROPERTY_JACK_DESCRIPTION */) {
		struct {
			struct gb_ks_multiple_item hdr;
			struct gb_ks_jack_desc desc;
		} jd = {
			.hdr = { sizeof(jd), 1U },
			.desc = {
				.ChannelMapping = 0x00000003U, /* SPEAKER_FRONT_LEFT | RIGHT */
				.Color = h->mic ? 0x00FF80C0U : 0x0000FF00U, /* pink and green, as on every card */
				.ConnectionType = 1U,          /* eConnType3Point5mm */
				.GeoLocation = 1U,             /* eGeoLocRear */
				.GenLocation = 0U,             /* eGenLocPrimaryBox */
				.PortConnection = 0U,          /* ePortConnJack */
				.IsConnected = 1U,
			},
		};
		return gb_audio_copy_out(out_ptr, out_len, &jd, sizeof(jd), info);
	}
	if (prop->Id == 2U /* KSPROPERTY_JACK_DESCRIPTION2 */) {
		struct {
			struct gb_ks_multiple_item hdr;
			struct gb_ks_jack_desc2 desc2;
		} jd2 = {
			.hdr = { sizeof(jd2), 1U },
			/* JACKDESC2_PRESENCE_DETECT_CAPABILITY (0x1), matching live Win11 jacks */
			.desc2 = { .DeviceStateInfo = 0U, .JackCapabilities = 1U },
		};
		return gb_audio_copy_out(out_ptr, out_len, &jd2, sizeof(jd2), info);
	}
	if (prop->Id == 4U /* KSPROPERTY_JACK_CONTAINERID */)
		return gb_audio_copy_out(out_ptr, out_len, &gb_audio_container_id,
					 sizeof(gb_audio_container_id), info);
	if (prop->Id == 5U /* KSPROPERTY_JACK_DESCRIPTION3 */) {
		/* WDK ksmedia.h: KSMULTIPLE_ITEM + KSJACK_DESCRIPTION3 { ULONG ConfigId; } (12B) */
		struct {
			struct gb_ks_multiple_item hdr;
			ULONG ConfigId;
		} jd3 = {
			.hdr = { sizeof(jd3), 1U },
			.ConfigId = 1U,
		};
		BUILD_BUG_ON(sizeof(jd3) != 12);
		return gb_audio_copy_out(out_ptr, out_len, &jd3, sizeof(jd3), info);
	}
	return STATUS_NOT_FOUND;
}

static NTSTATUS gb_audio_prop_connection(struct gb_audio_handle *h,
					 const struct gb_ks_identifier *prop,
					 u64 out_ptr, u32 out_len, u64 *info)
{
	NTSTATUS st = STATUS_SUCCESS;

	if (h->kind != GB_AUDIO_KIND_PIN)
		return STATUS_NOT_SUPPORTED;
	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT) {
		switch (prop->Id) {
		case 0U: /* KSPROPERTY_CONNECTION_STATE */
		case 1U: /* KSPROPERTY_CONNECTION_PRIORITY */
		case 2U: /* KSPROPERTY_CONNECTION_DATAFORMAT */
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET,
						      out_ptr, out_len, info);
		case 3U: /* KSPROPERTY_CONNECTION_ALLOCATORFRAMING */
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET,
						      out_ptr, out_len, info);
		case 4U: /* KSPROPERTY_CONNECTION_PROPOSEDATAFORMAT */
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_SET,
						      out_ptr, out_len, info);
		default:
			return STATUS_NOT_FOUND;
		}
	}

	if (prop->Id == 3U /* KSPROPERTY_CONNECTION_ALLOCATORFRAMING */) {
		struct {
			ULONG OptionsFlags;
			ULONG PoolType;
			ULONG Frames;
			ULONG FrameSize;
			ULONG FileAlignment;
			ULONG Reserved;
		} framing;

		BUILD_BUG_ON(sizeof(framing) != 24);
		memset(&framing, 0, sizeof(framing));
		framing.OptionsFlags = 0x00000003U; /* KSALLOCATOR_REQUIREMENTF_INPLACE_MODIFIER | SYSTEM_MEMORY */
		framing.PoolType = 1U;              /* PagedPool */
		framing.Frames = 2U;
		mutex_lock(&h->lock);
		framing.FrameSize = h->buffer_bytes ? h->buffer_bytes : GB_AUDIO_MIN_BUF_BYTES;
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &framing, sizeof(framing), info);
	}

	if (prop->Id == 1U /* KSPROPERTY_CONNECTION_PRIORITY */) {
		struct {
			ULONG PriorityClass;
			ULONG PrioritySubClass;
		} prio = { 0x80000000U, 0x80000000U }; /* KSPRIORITY_NORMAL */

		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			if (!out_ptr || out_len < sizeof(prio))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&prio, u64_to_user_ptr(out_ptr), sizeof(prio)))
				return STATUS_ACCESS_VIOLATION;
			*info = sizeof(prio);
			return STATUS_SUCCESS;
		}
		return gb_audio_copy_out(out_ptr, out_len, &prio, sizeof(prio), info);
	}
	if (prop->Id == 4U /* KSPROPERTY_CONNECTION_PROPOSEDATAFORMAT */) {
		u8 fbuf[128];
		u32 flen = min_t(u32, out_len, (u32)sizeof(fbuf));

		if (!out_ptr || out_len < sizeof(struct gb_ks_dataformat) + sizeof(struct gb_waveformatex))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(fbuf, u64_to_user_ptr(out_ptr), flen))
			return STATUS_ACCESS_VIOLATION;
		return gb_audio_validate_proposed_fmt(fbuf, flen)
		       ? STATUS_SUCCESS : STATUS_NO_MATCH;
	}

	if (prop->Id == 0U /* KSPROPERTY_CONNECTION_STATE */) {
		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			u32 new_state = 0;

			if (!out_ptr || out_len < sizeof(u32))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&new_state, u64_to_user_ptr(out_ptr), sizeof(u32)))
				return STATUS_ACCESS_VIOLATION;
			if (new_state > KSSTATE_RUN)
				return STATUS_INVALID_PARAMETER;
			mutex_lock(&h->lock);
			if (new_state != KSSTATE_RUN)
				gb_audio_halt_locked(h, new_state);
			else if (h->state != KSSTATE_RUN)
				gb_audio_start_timer_locked(h);
			mutex_unlock(&h->lock);
			*info = sizeof(u32);
			return STATUS_SUCCESS;
		}
		mutex_lock(&h->lock);
		st = gb_audio_copy_out(out_ptr, out_len, &h->state, sizeof(h->state), info);
		mutex_unlock(&h->lock);
		return st;
	}
	if (prop->Id == 2U /* KSPROPERTY_CONNECTION_DATAFORMAT */) {
		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			u8 fbuf[128];
			u32 flen = min_t(u32, out_len, (u32)sizeof(fbuf));
			const struct gb_waveformatex *wf;
			bool is_flt = false;

			if (!out_ptr || out_len < sizeof(struct gb_ks_dataformat) + sizeof(*wf))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(fbuf, u64_to_user_ptr(out_ptr), flen))
				return STATUS_ACCESS_VIOLATION;
			if (!gb_audio_validate_proposed_fmt(fbuf, flen))
				return STATUS_NO_MATCH;
			wf = (const struct gb_waveformatex *)(fbuf + sizeof(struct gb_ks_dataformat));
			is_flt = (wf->wFormatTag == WAVE_FORMAT_IEEE_FLOAT);
			if (wf->wFormatTag == WAVE_FORMAT_EXTENSIBLE &&
			    flen >= sizeof(struct gb_ks_dataformat_wfext)) {
				const struct gb_waveformatextensible *wfe =
					(const struct gb_waveformatextensible *)wf;
				is_flt = gb_guid_eq(&wfe->SubFormat, &ksfmt_sub_ieee_float);
			}
			mutex_lock(&h->lock);
			h->sample_rate = wf->nSamplesPerSec;
			h->channels = wf->nChannels;
			h->bits_per_sample = wf->wBitsPerSample;
			h->block_align = wf->nBlockAlign ? wf->nBlockAlign :
				(u16)(wf->nChannels * (wf->wBitsPerSample / 8U));
			h->is_float = is_flt;
			mutex_unlock(&h->lock);
			*info = out_len;
			return STATUS_SUCCESS;
		}
		{
			struct gb_ks_dataformat_wfext fmt;

			mutex_lock(&h->lock);
			gb_audio_fill_wfext(&fmt, h->sample_rate, h->channels,
					    h->bits_per_sample, h->is_float);
			mutex_unlock(&h->lock);
			return gb_audio_copy_out(out_ptr, out_len, &fmt, sizeof(fmt), info);
		}
	}
	return STATUS_NOT_FOUND;
}

/* Exact WDK ksmedia.h KSPROPERTY_RTAUDIO enum values (0..13). */
static NTSTATUS gb_audio_prop_rtaudio(struct gb_audio_handle *h,
				      const u8 *in_buf, u32 in_len,
				      u64 out_ptr, u32 out_len, u64 *info)
{
	const struct gb_ks_identifier *prop = (const struct gb_ks_identifier *)in_buf;

	if (h->kind != GB_AUDIO_KIND_PIN)
		return STATUS_NOT_SUPPORTED;
	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT) {
		switch (prop->Id) {
		case 1U: case 2U: case 5U: case 8U: case 9U: case 10U:
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET, out_ptr, out_len, info);
		case 6U: case 7U:
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET,
						      out_ptr, out_len, info);
		case 11U:
			return h->mic ? gb_audio_basic_support(KSPROPERTY_SUPPORT_GET, out_ptr, out_len, info) : STATUS_NOT_SUPPORTED;
		case 12U:
			return h->mic ? STATUS_NOT_SUPPORTED : gb_audio_basic_support(KSPROPERTY_SUPPORT_SET, out_ptr, out_len, info);
		default:
			return STATUS_NOT_SUPPORTED;
		}
	}

	switch (prop->Id) {
	case 1U: /* KSPROPERTY_RTAUDIO_BUFFER */
	case 5U: /* KSPROPERTY_RTAUDIO_BUFFER_WITH_NOTIFICATION */ {
		u32 req_sz = 19200U;
		u32 notif_cnt = (prop->Id == 5U) ? 2U : 1U;
		u32 aligned_sz;
		unsigned long uva;
		struct file *shmem_f;
		struct gb_ksrt_buffer out;

		if (!out_len) {
			*info = sizeof(out);
			return STATUS_BUFFER_OVERFLOW;
		}
		if (!out_ptr || out_len < sizeof(out)) {
			*info = sizeof(out);
			return STATUS_BUFFER_TOO_SMALL;
		}
		if (in_len >= 36U) {
			const struct gb_ksrt_buf_prop *bp = (const struct gb_ksrt_buf_prop *)in_buf;

			if (bp->RequestedBufferSize)
				req_sz = bp->RequestedBufferSize;
			if (prop->Id == 5U && in_len >= sizeof(*bp) && bp->NotificationCount)
				notif_cnt = clamp_t(u32, bp->NotificationCount, 1U, 16U);
		}
		if (!current->mm)
			return STATUS_ACCESS_DENIED;
		if (req_sz < GB_AUDIO_MIN_BUF_BYTES)
			req_sz = GB_AUDIO_MIN_BUF_BYTES;
		if (req_sz > GB_AUDIO_MAX_BUF_BYTES)
			req_sz = GB_AUDIO_MAX_BUF_BYTES;
		aligned_sz = (u32)PAGE_ALIGN(req_sz);

		mutex_lock(&h->lock);
		/* Ensure cyclic buffer size is an integer multiple of block_align * notif_cnt
		 * so each WaveRT notification period contains an exact integer number of frames. */
		{
			u32 unit = (u32)h->block_align * max_t(u32, notif_cnt, 1U);

			if (unit > 0U && (aligned_sz % unit) != 0U) {
				u32 cand = aligned_sz;

				while ((cand % unit) != 0U &&
				       cand + PAGE_SIZE <= GB_AUDIO_MAX_BUF_BYTES)
					cand += PAGE_SIZE;
				if ((cand % unit) == 0U)
					aligned_sz = cand;
			}
			if (h->block_align > 0U && (aligned_sz % h->block_align) != 0U) {
				while ((aligned_sz % h->block_align) != 0U &&
				       aligned_sz + PAGE_SIZE <= GB_AUDIO_MAX_BUF_BYTES)
					aligned_sz += PAGE_SIZE;
			}
		}
		if (!h->shmem_file) {
			shmem_f = gb_sec_shmem_setup("gb_wavert", (loff_t)aligned_sz);
			if (IS_ERR(shmem_f)) {
				mutex_unlock(&h->lock);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			h->shmem_file = shmem_f;
			h->buffer_bytes = aligned_sz;
			uva = gb_audio_map_ring(h) ? vm_mmap(shmem_f, 0, aligned_sz, PROT_READ | PROT_WRITE,
							     MAP_SHARED | gb_wow64_map_flag(), 0) : (unsigned long)-ENOMEM;
			if (IS_ERR_VALUE(uva)) {
				gb_audio_unmap_ring(h);
				h->shmem_file = NULL;
				h->buffer_bytes = 0;
				fput(shmem_f);
				mutex_unlock(&h->lock);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			h->mapped_mm = current->mm;
			h->notif_count = notif_cnt;
			h->mapped_uva = uva;
			if (unlikely(gb_trace_session))
				pr_info("glassbone[audio]: WaveRT buffer mapped id=%u uva=0x%llx req=%u actual=%u notif=%u rate=%u align=%u\n",
					prop->Id, (unsigned long long)uva, req_sz, aligned_sz,
					notif_cnt, h->sample_rate, h->block_align);
		}
		out.BufferAddress = (PVOID)(uintptr_t)h->mapped_uva;
		out.ActualBufferSize = h->buffer_bytes;
		out.CallMemoryBarrier = 0U;
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &out, sizeof(out), info);
	}
	case 2U: /* KSPROPERTY_RTAUDIO_HWLATENCY */ {
		/* The queue of "gbctl display" is not told: the audio engine takes no card with a delay of 50 ms (AUDCLNT_E_BUFFER_SIZE_ERROR). */
		struct gb_ksrt_hwlatency lat = { 0, 0, 0 };

		return gb_audio_copy_out(out_ptr, out_len, &lat, sizeof(lat), info);
	}
	case 3U:  /* KSPROPERTY_RTAUDIO_POSITIONREGISTER */
	case 4U:  /* KSPROPERTY_RTAUDIO_CLOCKREGISTER */
	case 13U: /* KSPROPERTY_RTAUDIO_PACKETVREGISTER */
		/* Standard WaveRT fallback: audiodg.exe uses KSPROPERTY_AUDIO_POSITION + QPC. */
		return STATUS_NOT_SUPPORTED;
	case 6U: /* KSPROPERTY_RTAUDIO_REGISTER_NOTIFICATION_EVENT */
	case 7U: /* KSPROPERTY_RTAUDIO_UNREGISTER_NOTIFICATION_EVENT */ {
		HANDLE notif_h = NULL;
		PVOID ev_obj = NULL;
		ACCESS_MASK ev_grant = 0;
		NTSTATUS st;
		unsigned long flags;
		u32 i;

		if (in_len >= sizeof(struct gb_ksrt_notif_event_prop)) {
			const struct gb_ksrt_notif_event_prop *ep =
				(const struct gb_ksrt_notif_event_prop *)in_buf;
			notif_h = ep->notify_event;
		} else if (out_ptr && out_len >= sizeof(HANDLE)) {
			if (copy_from_user(&notif_h, u64_to_user_ptr(out_ptr), sizeof(notif_h)))
				return STATUS_ACCESS_VIOLATION;
		}
		if (!notif_h)
			return STATUS_INVALID_PARAMETER;
		if (gb_ob_is_kernel_handle(notif_h))
			return STATUS_INVALID_HANDLE;
		st = gb_ob_reference_by_handle(notif_h, gb_ke_event_type,
					       &ev_obj, &ev_grant);
		if (!NT_SUCCESS(st))
			return st;
		if (!(ev_grant & 2U)) { /* EVENT_MODIFY_STATE */
			gb_ob_dereference(ev_obj);
			return STATUS_ACCESS_DENIED;
		}
		spin_lock_irqsave(&h->ev_lock, flags);
		if (prop->Id == 6U) {
			bool exists = false;

			for (i = 0; i < h->notif_event_cnt; i++) {
				if (h->notif_events[i] == ev_obj) {
					exists = true;
					break;
				}
			}
			if (!exists && h->notif_event_cnt < GB_AUDIO_MAX_NOTIF_EVENTS) {
				h->notif_events[h->notif_event_cnt++] = ev_obj;
				ev_obj = NULL; /* transferred ownership */
			} else if (!exists) {
				st = STATUS_INSUFFICIENT_RESOURCES;
			}
		} else {
			for (i = 0; i < h->notif_event_cnt; i++) {
				if (h->notif_events[i] == ev_obj) {
					PVOID removed = h->notif_events[i];

					h->notif_events[i] = h->notif_events[--h->notif_event_cnt];
					h->notif_events[h->notif_event_cnt] = NULL;
					spin_unlock_irqrestore(&h->ev_lock, flags);
					gb_ob_dereference(removed);
					gb_ob_dereference(ev_obj);
					*info = 0;
					return STATUS_SUCCESS;
				}
			}
		}
		spin_unlock_irqrestore(&h->ev_lock, flags);
		if (ev_obj)
			gb_ob_dereference(ev_obj);
		*info = 0;
		return st;
	}
	case 8U: /* KSPROPERTY_RTAUDIO_QUERY_NOTIFICATION_SUPPORT */ {
		u32 supported = 1U;

		return gb_audio_copy_out(out_ptr, out_len, &supported, sizeof(supported), info);
	}
	case 9U: /* KSPROPERTY_RTAUDIO_PACKETCOUNT */ {
		u32 pkts = 0; /* a ULONG */
		mutex_lock(&h->lock);
		if (h->buffer_bytes) {
			u64 pkt_bytes = div_u64(h->buffer_bytes, max_t(u32, h->notif_count, 1U));

			if (pkt_bytes)
				pkts = (u32)div64_u64(gb_audio_current_play_bytes_locked(h), pkt_bytes);
		}
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &pkts, sizeof(pkts), info);
	}
	case 10U: /* KSPROPERTY_RTAUDIO_PRESENTATION_POSITION */ {
		struct gb_ks_audio_presentation_pos pp;
		u64 play_bytes;

		mutex_lock(&h->lock);
		play_bytes = gb_audio_current_play_bytes_locked(h);
		pp.u64PositionInBlocks = h->block_align ? div_u64(play_bytes, h->block_align) : 0;
		pp.u64QPCPosition = div_u64(gb_audio_played_at(h), 100U); /* 10 MHz QPC ticks */
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &pp, sizeof(pp), info);
	}
	case 11U: /* KSPROPERTY_RTAUDIO_GETREADPACKET */ {
		struct gb_ksrt_getreadpacket_info rp = { };
		unsigned long flags;
		u64 oldest, piece;
		bool ready;

		BUILD_BUG_ON(sizeof(rp) != 24);
		if (!h->mic)
			return STATUS_NOT_SUPPORTED;
		mutex_lock(&h->lock);
		spin_lock_irqsave(&h->ev_lock, flags);
		h->numbers = true;
		oldest = h->period - min_t(u64, h->period, max(h->notif_count, 2U) - 1);
		h->next_read = max(h->next_read, oldest); /* the ones before have been written over */
		ready = h->state >= KSSTATE_PAUSE && h->next_read < h->period;
		if (ready) {
			piece = mul_u64_u64_div_u64(h->period_bytes, NSEC_PER_SEC, gb_audio_bytes_per_second(h));
			rp.packet = (u32)h->next_read;
			rp.counter = div_u64(h->told_ns - (h->period - h->next_read) * piece, 100U); /* of its first sample */
			h->next_read++;
			rp.more = h->next_read < h->period;
		}
		spin_unlock_irqrestore(&h->ev_lock, flags);
		mutex_unlock(&h->lock);
		return ready ? gb_audio_copy_out(out_ptr, out_len, &rp, sizeof(rp), info) : STATUS_DEVICE_NOT_READY;
	}
	case 12U: /* KSPROPERTY_RTAUDIO_SETWRITEPACKET */ {
		struct gb_ksrt_setwritepacket_info wp;
		unsigned long flags;

		if (h->mic)
			return STATUS_NOT_SUPPORTED;
		if (!out_ptr || out_len < sizeof(wp))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&wp, u64_to_user_ptr(out_ptr), sizeof(wp)))
			return STATUS_ACCESS_VIOLATION;
		mutex_lock(&h->lock);
		spin_lock_irqsave(&h->ev_lock, flags);
		h->last_write_packet = wp.PacketNumber;
		h->numbers = true;
		/* Now, because a program that catches up writes over this piece before its time has come. */
		if (h->state == KSSTATE_RUN && h->period_bytes)
			gb_audio_hand_on(h, (wp.PacketNumber + 1ULL) * h->period_bytes);
		spin_unlock_irqrestore(&h->ev_lock, flags);
		if (h->buffer_bytes) {
			u64 pkt_bytes = div_u64(h->buffer_bytes, max_t(u32, h->notif_count, 1U));

			h->write_pos_bytes = (u64)(wp.PacketNumber + 1U) * pkt_bytes;
		}
		mutex_unlock(&h->lock);
		*info = sizeof(wp);
		return STATUS_SUCCESS;
	}
	default:
		return STATUS_NOT_SUPPORTED;
	}
}

/* Exact WDK ksmedia.h KSPROPERTY_AUDIO enum values. */
static NTSTATUS gb_audio_prop_audio(struct gb_audio_handle *h,
				    const u8 *in_buf, u32 in_len,
				    u64 out_ptr, u32 out_len, u64 *info)
{
	const struct gb_ks_identifier *prop = (const struct gb_ks_identifier *)in_buf;

	/* Validate KSP_NODE NodeId when KSPROPERTY_TYPE_TOPOLOGY is set so each
	 * topology node only advertises the properties belonging to its node type. */
	if (prop->Flags & KSPROPERTY_TYPE_TOPOLOGY) {
		u32 node_id;

		if (in_len < sizeof(struct gb_ksp_node))
			return STATUS_INVALID_PARAMETER;
		node_id = ((const struct gb_ksp_node *)in_buf)->NodeId;
		if (h->kind == GB_AUDIO_KIND_TOPO) {
			/* Node 0 = KSNODETYPE_VOLUME, Node 1 = KSNODETYPE_MUTE */
			if (node_id >= 2U)
				return STATUS_INVALID_PARAMETER;
			if (node_id == 0U && prop->Id != 4U && prop->Id != 33U)
				return STATUS_NOT_FOUND;
			if (node_id == 1U && prop->Id != 13U && prop->Id != 33U)
				return STATUS_NOT_FOUND;
		} else if (h->kind == GB_AUDIO_KIND_WAVE) {
			/* Node 0 = KSNODETYPE_DAC */
			if (node_id >= 1U)
				return STATUS_INVALID_PARAMETER;
			if (prop->Id != 3U && prop->Id != 8U && prop->Id != 9U && prop->Id != 33U)
				return STATUS_NOT_FOUND;
		}
	}

	if (prop->Flags & KSPROPERTY_TYPE_BASICSUPPORT) {
		switch (prop->Id) {
		case 4U: /* KSPROPERTY_AUDIO_VOLUMELEVEL */ {
			struct gb_ks_vol_desc vd;

			if (out_len == sizeof(u32)) {
				u32 acc = KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET |
					  KSPROPERTY_TYPE_BASICSUPPORT;

				return gb_audio_copy_out(out_ptr, out_len, &acc, sizeof(acc), info);
			}
			memset(&vd, 0, sizeof(vd));
			vd.desc.AccessFlags = KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET |
					      KSPROPERTY_TYPE_BASICSUPPORT;
			vd.desc.DescriptionSize = sizeof(vd);
			vd.desc.PropTypeSet.Set = ksproptypeset_general;
			vd.desc.PropTypeSet.Id = 3U; /* VT_I4 */
			vd.desc.MembersListCount = 1U;
			vd.hdr.MembersFlags = 2U; /* KSPROPERTY_MEMBER_STEPPEDRANGES */
			vd.hdr.MembersSize = sizeof(vd.step);
			vd.hdr.MembersCount = 1U;
			vd.hdr.Flags = 0x06U; /* MULTICHANNEL | UNIFORM */
			vd.step.SteppingDelta = 32768U;         /* 0.5 dB */
			vd.step.SignedMinimum = -96 * 65536;    /* -96 dB */
			vd.step.SignedMaximum = 0;              /*   0 dB */
			/* Match Microsoft inbox KS audio drivers (usbaudio2/bthhfaudio/portcls):
			 * when out_len == sizeof(KSPROPERTY_DESCRIPTION) (40B), return STATUS_SUCCESS
			 * with the 40B header carrying DescriptionSize = 72 so caller retries with 72B. */
			if (out_len >= sizeof(vd.desc) && out_len < sizeof(vd))
				return gb_audio_copy_out(out_ptr, out_len, &vd.desc,
							 sizeof(vd.desc), info);
			return gb_audio_copy_out(out_ptr, out_len, &vd, sizeof(vd), info);
		}
		case 13U: /* KSPROPERTY_AUDIO_MUTE */ {
			struct gb_ks_prop_desc desc;

			if (out_len == sizeof(u32)) {
				u32 acc = KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET |
					  KSPROPERTY_TYPE_BASICSUPPORT;

				return gb_audio_copy_out(out_ptr, out_len, &acc, sizeof(acc), info);
			}
			memset(&desc, 0, sizeof(desc));
			desc.AccessFlags = KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET |
					   KSPROPERTY_TYPE_BASICSUPPORT;
			desc.DescriptionSize = sizeof(desc);
			desc.PropTypeSet.Set = ksproptypeset_general;
			desc.PropTypeSet.Id = 11U; /* VT_BOOL */
			return gb_audio_copy_out(out_ptr, out_len, &desc, sizeof(desc), info);
		}
		case 3U:  /* KSPROPERTY_AUDIO_CHANNEL_CONFIG */
		case 8U:  /* KSPROPERTY_AUDIO_SAMPLING_RATE */
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET | KSPROPERTY_SUPPORT_SET,
						      out_ptr, out_len, info);
		case 1U:  /* KSPROPERTY_AUDIO_LATENCY */
		case 5U:  /* KSPROPERTY_AUDIO_POSITION */
		case 9U:  /* KSPROPERTY_AUDIO_DYNAMIC_SAMPLING_RATE */
		case 33U: /* KSPROPERTY_AUDIO_CPU_RESOURCES */
		case 50U: /* KSPROPERTY_AUDIO_POSITIONEX */
		case 52U: /* KSPROPERTY_AUDIO_PRESENTATION_POSITION */
		case 54U: /* KSPROPERTY_AUDIO_LINEAR_BUFFER_POSITION */
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_GET,
						      out_ptr, out_len, info);
		case 53U: /* KSPROPERTY_AUDIO_WAVERT_CURRENT_WRITE_POSITION */
		case 56U: /* KSPROPERTY_AUDIO_WAVERT_CURRENT_WRITE_LASTBUFFER_POSITION */
			return gb_audio_basic_support(KSPROPERTY_SUPPORT_SET,
						      out_ptr, out_len, info);
		default:
			return STATUS_NOT_FOUND;
		}
	}

	switch (prop->Id) {
	case 1U: /* KSPROPERTY_AUDIO_LATENCY */ {
		struct gb_ks_time lat = { .Time = 100000LL, .Numerator = 1U, .Denominator = 1U };

		return gb_audio_copy_out(out_ptr, out_len, &lat, sizeof(lat), info);
	}
	case 3U: /* KSPROPERTY_AUDIO_CHANNEL_CONFIG */ {
		u32 mask = 0x00000003U; /* KSAUDIO_SPEAKER_STEREO */

		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			if (!out_ptr || out_len < sizeof(mask))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&mask, u64_to_user_ptr(out_ptr), sizeof(mask)))
				return STATUS_ACCESS_VIOLATION;
			*info = sizeof(mask);
			return STATUS_SUCCESS;
		}
		return gb_audio_copy_out(out_ptr, out_len, &mask, sizeof(mask), info);
	}
	case 4U: /* KSPROPERTY_AUDIO_VOLUMELEVEL */ {
		s32 ch = (in_len >= sizeof(struct gb_ksp_node) + sizeof(s32))
			 ? *(const s32 *)(in_buf + sizeof(struct gb_ksp_node)) : -1;

		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			s32 v = 0;

			if (!out_ptr || out_len < sizeof(v))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&v, u64_to_user_ptr(out_ptr), sizeof(v)))
				return STATUS_ACCESS_VIOLATION;
			if (ch == 0 || ch == 1) {
				WRITE_ONCE(gb_audio_volume_db[h->mic][ch], v);
			} else {
				WRITE_ONCE(gb_audio_volume_db[h->mic][0], v);
				WRITE_ONCE(gb_audio_volume_db[h->mic][1], v);
			}
			*info = sizeof(v);
			return STATUS_SUCCESS;
		}
		{
			s32 v = READ_ONCE(gb_audio_volume_db[h->mic][(ch == 1) ? 1 : 0]);

			return gb_audio_copy_out(out_ptr, out_len, &v, sizeof(v), info);
		}
	}
	case 5U: /* KSPROPERTY_AUDIO_POSITION */ {
		struct gb_ks_audio_position pos;
		u64 play;

		mutex_lock(&h->lock);
		play = gb_audio_current_play_bytes_locked(h);
		if (h->block_align) {
			u64 rem = 0;

			div64_u64_rem(play, h->block_align, &rem);
			play -= rem;
		}
		if (h->buffer_bytes) {
			u64 rem = 0;

			div64_u64_rem(play, h->buffer_bytes, &rem);
			play = rem;
		}
		pos.PlayOffset = play;
		pos.WriteOffset = play;
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &pos, sizeof(pos), info);
	}
	case 8U: /* KSPROPERTY_AUDIO_SAMPLING_RATE */ {
		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			u32 rate = 0;

			if (!out_ptr || out_len < sizeof(rate))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&rate, u64_to_user_ptr(out_ptr), sizeof(rate)))
				return STATUS_ACCESS_VIOLATION;
			if (rate < 8000U || rate > 192000U)
				return STATUS_INVALID_PARAMETER;
			mutex_lock(&h->lock);
			h->sample_rate = rate;
			mutex_unlock(&h->lock);
			*info = sizeof(rate);
			return STATUS_SUCCESS;
		}
		{
			u32 rate;

			mutex_lock(&h->lock);
			rate = h->sample_rate;
			mutex_unlock(&h->lock);
			return gb_audio_copy_out(out_ptr, out_len, &rate, sizeof(rate), info);
		}
	}
	case 9U: /* KSPROPERTY_AUDIO_DYNAMIC_SAMPLING_RATE */ {
		u32 dyn = 0U; /* FALSE */

		return gb_audio_copy_out(out_ptr, out_len, &dyn, sizeof(dyn), info);
	}
	case 13U: /* KSPROPERTY_AUDIO_MUTE */ {
		s32 ch = (in_len >= sizeof(struct gb_ksp_node) + sizeof(s32))
			 ? *(const s32 *)(in_buf + sizeof(struct gb_ksp_node)) : -1;

		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			u32 v = 0;

			if (!out_ptr || out_len < sizeof(v))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&v, u64_to_user_ptr(out_ptr), sizeof(v)))
				return STATUS_ACCESS_VIOLATION;
			if (ch == 0 || ch == 1) {
				WRITE_ONCE(gb_audio_muted[h->mic][ch], v ? 1U : 0U);
			} else {
				WRITE_ONCE(gb_audio_muted[h->mic][0], v ? 1U : 0U);
				WRITE_ONCE(gb_audio_muted[h->mic][1], v ? 1U : 0U);
			}
			*info = sizeof(v);
			return STATUS_SUCCESS;
		}
		{
			u32 v = READ_ONCE(gb_audio_muted[h->mic][(ch == 1) ? 1 : 0]);

			return gb_audio_copy_out(out_ptr, out_len, &v, sizeof(v), info);
		}
	}
	case 33U: /* KSPROPERTY_AUDIO_CPU_RESOURCES */ {
		u32 res = 0U; /* KSAUDIO_CPU_RESOURCES_NOT_HOST_CPU */

		return gb_audio_copy_out(out_ptr, out_len, &res, sizeof(res), info);
	}
	case 50U: /* KSPROPERTY_AUDIO_POSITIONEX */ {
		struct gb_ks_audio_positionex px;
		u64 play;
		s64 ts;

		mutex_lock(&h->lock);
		ts = (s64)div_u64(gb_audio_played_at(h), 100U); /* 10 MHz QPC ticks */
		play = gb_audio_current_play_bytes_locked(h);
		if (h->block_align) {
			u64 rem = 0;

			div64_u64_rem(play, h->block_align, &rem);
			play -= rem;
		}
		if (h->buffer_bytes) {
			u64 rem = 0;

			div64_u64_rem(play, h->buffer_bytes, &rem);
			play = rem;
		}
		px.TimerFrequency = 10000000LL;
		px.TimeStamp1 = ts;
		px.Position.PlayOffset = play;
		px.Position.WriteOffset = play;
		px.TimeStamp2 = ts;
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &px, sizeof(px), info);
	}
	case 52U: /* KSPROPERTY_AUDIO_PRESENTATION_POSITION */ {
		struct gb_ks_audio_presentation_pos pp;
		u64 play_bytes;

		mutex_lock(&h->lock);
		play_bytes = gb_audio_current_play_bytes_locked(h);
		pp.u64PositionInBlocks = h->block_align ? div_u64(play_bytes, h->block_align) : 0;
		pp.u64QPCPosition = div_u64(gb_audio_played_at(h), 100U);
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &pp, sizeof(pp), info);
	}
	case 53U: /* KSPROPERTY_AUDIO_WAVERT_CURRENT_WRITE_POSITION */
	case 56U: /* KSPROPERTY_AUDIO_WAVERT_CURRENT_WRITE_LASTBUFFER_POSITION */ {
		if (prop->Flags & KSPROPERTY_TYPE_SET) {
			u32 wpos = 0;

			if (!out_ptr || out_len < sizeof(wpos))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&wpos, u64_to_user_ptr(out_ptr), sizeof(wpos)))
				return STATUS_ACCESS_VIOLATION;
			mutex_lock(&h->lock);
			h->write_pos_bytes = (u64)wpos;
			mutex_unlock(&h->lock);
			*info = sizeof(wpos);
			return STATUS_SUCCESS;
		}
		return STATUS_NOT_SUPPORTED;
	}
	case 54U: /* KSPROPERTY_AUDIO_LINEAR_BUFFER_POSITION */ {
		u64 pos;

		mutex_lock(&h->lock);
		pos = gb_audio_current_play_bytes_locked(h);
		mutex_unlock(&h->lock);
		return gb_audio_copy_out(out_ptr, out_len, &pos, sizeof(pos), info);
	}
	default:
		return STATUS_NOT_FOUND;
	}
}

static NTSTATUS gb_audio_prop_setsupport(struct gb_audio_handle *h,
					 const struct gb_ks_identifier *prop,
					 u64 out_ptr, u32 out_len, u64 *info)
{
	GUID sets[4];
	u32 cnt = 0;
	u32 i;

	if (h->kind == GB_AUDIO_KIND_WAVE) {
		sets[cnt++] = kspropset_general;
		sets[cnt++] = kspropset_pin;
		sets[cnt++] = kspropset_topology;
		sets[cnt++] = kspropset_sigproc;
	} else if (h->kind == GB_AUDIO_KIND_TOPO) {
		sets[cnt++] = kspropset_general;
		sets[cnt++] = kspropset_pin;
		sets[cnt++] = kspropset_topology;
		sets[cnt++] = kspropset_jack;
	} else {
		sets[cnt++] = kspropset_general;
		sets[cnt++] = kspropset_connection;
		sets[cnt++] = kspropset_rtaudio;
		sets[cnt++] = kspropset_audio;
	}

	if (gb_guid_eq(&prop->Set, &gb_guid_null))
		return gb_audio_copy_out(out_ptr, out_len, sets,
					 (size_t)cnt * sizeof(GUID), info);

	for (i = 0; i < cnt; i++) {
		if (gb_guid_eq(&prop->Set, &sets[i])) {
			*info = 0;
			return STATUS_SUCCESS;
		}
	}
	if ((prop->Flags & KSPROPERTY_TYPE_TOPOLOGY) &&
	    gb_guid_eq(&prop->Set, &kspropset_audio)) {
		*info = 0;
		return STATUS_SUCCESS;
	}
	return STATUS_PROPSET_NOT_FOUND;
}

NTSTATUS gb_audio_ioctl(struct gb_audio_handle *h, ACCESS_MASK grant,
			const u64 *a, u64 *info)
{
	u32 ioctl_code = (u32)a[5];
	u64 in_ptr = a[6];
	u32 in_len = (u32)a[7];
	u64 out_ptr = a[8];
	u32 out_len = (u32)a[9];
	u8 sbuf[512];
	u8 *kbuf = sbuf;
	u32 copy_len;
	const struct gb_ks_identifier *prop;
	NTSTATUS st;

	(void)grant;
	*info = 0;
	if (!h || !READ_ONCE(gb_audio_ready))
		return STATUS_INVALID_HANDLE;

	if (ioctl_code == IOCTL_KS_ENABLE_EVENT || ioctl_code == IOCTL_KS_DISABLE_EVENT)
		return STATUS_SUCCESS;
	if (ioctl_code == IOCTL_KS_RESET_STATE) {
		u32 reset_val = 0U;

		if (in_ptr && in_len >= sizeof(reset_val)) {
			if (copy_from_user(&reset_val, u64_to_user_ptr(in_ptr), sizeof(reset_val)))
				return STATUS_ACCESS_VIOLATION;
		}
		if (reset_val == 0U /* KSRESET_BEGIN */) {
			const bool ran = h->state == KSSTATE_RUN;
			const u32 state = h->state;

			mutex_lock(&h->lock);
			gb_audio_halt_locked(h, KSSTATE_STOP);
			h->state = state;
			if (ran)
				gb_audio_start_timer_locked(h);
			mutex_unlock(&h->lock);
		}
		return STATUS_SUCCESS;
	}
	if (ioctl_code != IOCTL_KS_PROPERTY) {
		if (unlikely(gb_trace_session))
			pr_info("glassbone[audio]: unhandled ioctl=0x%08x kind=%u in=%u out=%u -> INVALID_DEVICE_REQUEST\n",
				ioctl_code, h->kind, in_len, out_len);
		return STATUS_INVALID_DEVICE_REQUEST;
	}
	if (!in_ptr || in_len < sizeof(*prop))
		return STATUS_INVALID_PARAMETER;

	copy_len = min_t(u32, in_len, 4096U);
	if (copy_len > sizeof(sbuf)) {
		kbuf = kmalloc(copy_len, GFP_KERNEL);
		if (!kbuf)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (copy_from_user(kbuf, u64_to_user_ptr(in_ptr), copy_len)) {
		if (kbuf != sbuf)
			kfree(kbuf);
		return STATUS_ACCESS_VIOLATION;
	}
	prop = (const struct gb_ks_identifier *)kbuf;

	if (prop->Flags & KSPROPERTY_TYPE_SETSUPPORT)
		st = gb_audio_prop_setsupport(h, prop, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_general))
		st = gb_audio_prop_general(h, prop, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_pin))
		st = gb_audio_prop_pin(h, kbuf, copy_len, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_topology))
		st = gb_audio_prop_topology(h, kbuf, copy_len, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_jack))
		st = gb_audio_prop_jack(h, kbuf, copy_len, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_connection))
		st = gb_audio_prop_connection(h, prop, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_rtaudio))
		st = gb_audio_prop_rtaudio(h, kbuf, copy_len, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_audio))
		st = gb_audio_prop_audio(h, kbuf, copy_len, out_ptr, out_len, info);
	else if (gb_guid_eq(&prop->Set, &kspropset_sigproc))
		st = gb_audio_prop_sigproc(h, kbuf, copy_len, out_ptr, out_len, info);
	else
		st = STATUS_PROPSET_NOT_FOUND;

	if (unlikely(gb_trace_session)) {
		bool is_err = !NT_SUCCESS(st) &&
			      st != STATUS_BUFFER_OVERFLOW &&
			      st != STATUS_BUFFER_TOO_SMALL &&
			      st != STATUS_NO_MATCH;
		int seq = atomic_inc_return(&gb_audio_trace_count);
		int pseq = (h->kind == GB_AUDIO_KIND_PIN)
			   ? atomic_inc_return(&gb_audio_trace_pin_count) : 0;
		bool in_window = (seq <= 450 || (pseq > 0 && pseq <= 100));

		if (in_window || is_err) {
			u32 pin_or_node = (copy_len >= sizeof(struct gb_ksp_pin))
					  ? *(const u32 *)(kbuf + 24) : 0xFFFFFFFFU;

			if (in_window)
				pr_info("glassbone[audio]: KS#%d kind=%u set={%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x} id=%u pin=%u flags=0x%x in=%u out=%u info=%llu -> 0x%08x\n",
					seq, h->kind, prop->Set.Data1, prop->Set.Data2, prop->Set.Data3,
					prop->Set.Data4[0], prop->Set.Data4[1], prop->Set.Data4[2],
					prop->Set.Data4[3], prop->Set.Data4[4], prop->Set.Data4[5],
					prop->Set.Data4[6], prop->Set.Data4[7],
					prop->Id, pin_or_node, prop->Flags, in_len, out_len,
					(unsigned long long)*info, (u32)st);
			else
				pr_info_ratelimited("glassbone[audio]: KS#%d kind=%u set={%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x} id=%u pin=%u flags=0x%x in=%u out=%u info=%llu -> 0x%08x\n",
					seq, h->kind, prop->Set.Data1, prop->Set.Data2, prop->Set.Data3,
					prop->Set.Data4[0], prop->Set.Data4[1], prop->Set.Data4[2],
					prop->Set.Data4[3], prop->Set.Data4[4], prop->Set.Data4[5],
					prop->Set.Data4[6], prop->Set.Data4[7],
					prop->Id, pin_or_node, prop->Flags, in_len, out_len,
					(unsigned long long)*info, (u32)st);
		}
	}
	if (kbuf != sbuf)
		kfree(kbuf);
	return st;
}

/* ---------------- Driver & PnP Registration ---------------- */

static NTSTATUS NTAPI gb_audio_dispatch_ok(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	if (irp) {
		if (unlikely(gb_trace_session) && irp->Tail.CurrentStackLocation &&
		    irp->Tail.CurrentStackLocation->MajorFunction == IRP_MJ_CREATE)
			pr_info("glassbone[audio]: IRP_MJ_CREATE dev=%px\n", dev);
		irp->IoStatus.Status = STATUS_SUCCESS;
		irp->IoStatus.Information = 0;
		gb_nt_complete_request(irp, IO_NO_INCREMENT);
	}
	return STATUS_SUCCESS;
}

struct gb_audio_device_relations_1 {
	ULONG          Count;
	ULONG          Pad;
	PDEVICE_OBJECT Objects[1];
};

static NTSTATUS NTAPI gb_audio_dispatch_pnp(PDEVICE_OBJECT dev, PIRP irp)
{
	PIO_STACK_LOCATION sl;
	NTSTATUS st;

	if (!irp || !irp->Tail.CurrentStackLocation)
		return STATUS_INVALID_PARAMETER;
	sl = irp->Tail.CurrentStackLocation;
	st = irp->IoStatus.Status;

	if (sl->MinorFunction == 0x07 /* IRP_MN_QUERY_DEVICE_RELATIONS */) {
		ULONG rel_type = *(const ULONG *)&sl->Parameters;

		if (rel_type == 4U /* TargetDeviceRelation */) {
			struct gb_audio_device_relations_1 *rel =
				gb_nt_pool_alloc(sizeof(*rel), 0x706E5041U /* 'APnp' */, true);

			if (!rel) {
				st = STATUS_INSUFFICIENT_RESOURCES;
				irp->IoStatus.Information = 0;
			} else {
				rel->Count = 1;
				rel->Objects[0] = dev;
				if (dev)
					gb_ob_reference(dev);
				st = STATUS_SUCCESS;
				irp->IoStatus.Information = (ULONG_PTR)rel;
			}
		}
	}

	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

struct gb_audio_devpropkey {
	GUID  fmtid;
	ULONG pid;
};

static void gb_audio_set_dev_str(PDEVICE_OBJECT dev, const GUID *fmtid, ULONG pid,
				 ULONG type, const char *ascii, bool multi_sz)
{
	WCHAR buf[128];
	struct gb_audio_devpropkey k = { *fmtid, pid };
	int n = gb_ascii_to_utf16(ascii, buf, ARRAY_SIZE(buf) - 2);

	if (n < 0)
		return;
	buf[n] = 0;
	if (multi_sz) {
		buf[n + 1] = 0;
		gb_pnp_set_dev_prop(dev, &k, type, (ULONG)((n + 2) * sizeof(WCHAR)), buf);
	} else {
		gb_pnp_set_dev_prop(dev, &k, type, (ULONG)((n + 1) * sizeof(WCHAR)), buf);
	}
}

static void gb_audio_set_iface_props(const struct gb_audio_interface *of)
{
	const char *link_a = of->link, *friendly = GB_AUDIO_NAME, *ref_str = of->filter;
	const GUID *cls_guid = of->category;
	/* DEVPKEY_DeviceInterface_FriendlyName/Enabled/ClassGuid/ReferenceString:
	 * {026e516e-b814-414b-83cd-856d6fef4822} */
	static const GUID fmt_if = {
		0x026e516eU, 0xb814U, 0x414bU,
		{ 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 }
	};
	/* DEVPKEY_Device_InstanceId: {78c34fc8-104a-4aca-9ea4-524d52996e57}, pid=256 */
	static const GUID fmt_inst = {
		0x78c34fc8U, 0x104aU, 0x4acaU,
		{ 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 }
	};
	/* DEVPKEY_Device_ContainerId: {8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c}, pid=2 */
	static const GUID fmt_cid = {
		0x8c7ed206U, 0x3f8aU, 0x4827U,
		{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
	};
	WCHAR link_w[160], val_w[64];
	UNICODE_STRING us;
	struct gb_audio_devpropkey k;
	s8 enabled = -1;    /* DEVPROP_TRUE */
	s8 restricted = 0;  /* DEVPROP_FALSE */
	int n;

	n = gb_ascii_to_utf16(link_a, link_w, ARRAY_SIZE(link_w) - 1);
	if (n <= 0)
		return;
	link_w[n] = 0;
	us.Buffer = link_w;
	us.Length = (USHORT)(n * sizeof(WCHAR));
	us.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));

	k.fmtid = fmt_if;
	k.pid = 2U; /* FriendlyName */
	n = gb_ascii_to_utf16(friendly, val_w, ARRAY_SIZE(val_w) - 1);
	if (n > 0) {
		val_w[n] = 0;
		gb_pnp_set_iface_prop(&us, &k, 0x12U /* DEVPROP_TYPE_STRING */,
				      (ULONG)((n + 1) * sizeof(WCHAR)), val_w);
	}
	k.pid = 3U; /* Enabled */
	gb_pnp_set_iface_prop(&us, &k, 0x11U /* DEVPROP_TYPE_BOOLEAN */, sizeof(enabled), &enabled);
	k.pid = 4U; /* ClassGuid */
	gb_pnp_set_iface_prop(&us, &k, 0x0DU /* DEVPROP_TYPE_GUID */, sizeof(*cls_guid), (PVOID)cls_guid);
	k.pid = 5U; /* ReferenceString */
	n = gb_ascii_to_utf16(ref_str, val_w, ARRAY_SIZE(val_w) - 1);
	if (n > 0) {
		val_w[n] = 0;
		gb_pnp_set_iface_prop(&us, &k, 0x12U, (ULONG)((n + 1) * sizeof(WCHAR)), val_w);
	}
	k.pid = 6U; /* Restricted */
	gb_pnp_set_iface_prop(&us, &k, 0x11U /* DEVPROP_TYPE_BOOLEAN */,
			      sizeof(restricted), &restricted);

	k.fmtid = fmt_inst;
	k.pid = 256U; /* InstanceId */
	n = gb_ascii_to_utf16("ROOT\\GBAUDIO\\0001", val_w, ARRAY_SIZE(val_w) - 1);
	if (n > 0) {
		val_w[n] = 0;
		gb_pnp_set_iface_prop(&us, &k, 0x12U, (ULONG)((n + 1) * sizeof(WCHAR)), val_w);
	}

	k.fmtid = fmt_cid;
	k.pid = 2U; /* DEVPKEY_Device_ContainerId */
	gb_pnp_set_iface_prop(&us, &k, 0x0DU /* DEVPROP_TYPE_GUID */,
			      sizeof(gb_audio_container_id), (PVOID)&gb_audio_container_id);
}

int gb_audio_init(void)
{
	/* DEVPKEY_Device_* {a45c254e-df1c-4efd-8020-67d146a850e0} */
	static const GUID fmt_dev = {
		0xa45c254eU, 0xdf1cU, 0x4efdU,
		{ 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 }
	};
	/* DEVPKEY_Device_InstanceId {78c34fc8-104a-4aca-9ea4-524d52996e57}, pid=256 */
	static const GUID fmt_inst = {
		0x78c34fc8U, 0x104aU, 0x4acaU,
		{ 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 }
	};
	/* DEVPKEY_Device_ContainerId {8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c}, pid=2 */
	static const GUID fmt_cid = {
		0x8c7ed206U, 0x3f8aU, 0x4827U,
		{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
	};
	/* DEVPKEY_Device_DevNodeStatus/ProblemCode {4340a6c5-93fa-4706-972c-7b648008a5a7} */
	static const GUID fmt_status = {
		0x4340a6c5U, 0x93faU, 0x4706U,
		{ 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 }
	};
	/* DEVPKEY_Device_IsPresent {540b947e-8b40-45bc-a8a2-6a0b894cbda2}, pid=5 */
	static const GUID fmt_present = {
		0x540b947eU, 0x8b40U, 0x45bcU,
		{ 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 }
	};
	/* DEVPKEY_Device_Driver* {a8b865dd-2e3d-4094-ad97-e593a70c75d6} */
	static const GUID fmt_drv = {
		0xa8b865ddU, 0x2e3dU, 0x4094U,
		{ 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 }
	};
	/* GUID_DEVCLASS_MEDIA {4d36e96c-e325-11ce-bfc1-08002be10318} */
	static const GUID cls_media = {
		0x4d36e96cU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	/* GUID_BUS_TYPE_INTERNAL {2530ea73-086b-11d1-a09f-00c04fc340b1} */
	static const GUID bus_internal = {
		0x2530ea73U, 0x086bU, 0x11d1U,
		{ 0xa0, 0x9f, 0x00, 0xc0, 0x4f, 0xc3, 0x40, 0xb1 }
	};
	/* DEVPKEY_NAME {b725f130-47ef-101a-a5f1-02608c9eebac}, pid=10 */
	static const GUID fmt_name = {
		0xb725f130U, 0x47efU, 0x101aU,
		{ 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac }
	};
	/* DEVPKEY_DeviceContainer_InstallInProgress (9), InstallDate (100..102): {83da6326-97a6-4088-9453-a1923f573b29} */
	static const GUID fmt_install = {
		0x83da6326U, 0x97a6U, 0x4088U,
		{ 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 }
	};
	static const WCHAR dev_name[] = u"\\Device\\GbAudio";
	struct gb_audio_devpropkey k_cls = { fmt_dev, 10U };
	struct gb_audio_devpropkey k_bus = { fmt_dev, 21U };
	struct gb_audio_devpropkey k_inst_st = { fmt_dev, 36U }; /* InstallState */
	struct gb_audio_devpropkey k_cont = { fmt_dev, 38U };    /* BaseContainerId */
	struct gb_audio_devpropkey k_cid = { fmt_cid, 2U };      /* ContainerId */
	struct gb_audio_devpropkey k_local = { fmt_cid, 4U };    /* InLocalMachineContainer */
	struct gb_audio_devpropkey k_post_inst = { fmt_present, 13U };
	struct gb_audio_devpropkey k_reboot = { fmt_present, 16U };
	struct gb_audio_devpropkey k_inst_prog = { fmt_install, 9U };
	struct gb_audio_devpropkey k_inst_date = { fmt_install, 100U };
	struct gb_audio_devpropkey k_first_date = { fmt_install, 101U };
	struct gb_audio_devpropkey k_last_arr = { fmt_install, 102U };
	struct gb_audio_devpropkey k_drv_date = { fmt_drv, 2U }; /* DriverDate */
	u32 install_state = 0U; /* InstallStateInstalled */
	s8 is_present = -1; /* DEVPROP_TRUE */
	s8 prop_false = 0;  /* DEVPROP_FALSE */
	u64 install_ft = (ktime_get_real_ns() / 100ULL) + 116444736000000000ULL;
	UNICODE_STRING us;
	NTSTATUS st;
	u32 i;

	BUILD_BUG_ON(sizeof(struct gb_ks_identifier) != 24);
	BUILD_BUG_ON(sizeof(struct gb_ksp_pin) != 32);
	BUILD_BUG_ON(sizeof(struct gb_ks_dataformat) != 64);
	BUILD_BUG_ON(sizeof(struct gb_ks_datarange_audio) != 88);
	BUILD_BUG_ON(sizeof(struct gb_ks_pin_connect) != 72);
	BUILD_BUG_ON(sizeof(struct gb_ks_jack_desc) != 28);
	BUILD_BUG_ON(sizeof(struct gb_ksrt_buf_prop) != 40);
	BUILD_BUG_ON(sizeof(struct gb_ksrt_buffer) != 16);
	BUILD_BUG_ON(sizeof(struct gb_ks_audio_position) != 16);
	BUILD_BUG_ON(sizeof(struct gb_ks_audio_positionex) != 40);
	BUILD_BUG_ON(sizeof(struct gb_ks_audio_presentation_pos) != 16);
	BUILD_BUG_ON(sizeof(struct gb_ksrt_setwritepacket_info) != 12);
	BUILD_BUG_ON(sizeof(struct gb_ks_componentid) != 72);
	BUILD_BUG_ON(sizeof(struct gb_ks_prop_desc) != 40);
	BUILD_BUG_ON(sizeof(struct gb_ks_vol_desc) != 72);

	gb_audio_drv = kzalloc(sizeof(*gb_audio_drv), GFP_KERNEL);
	if (!gb_audio_drv)
		return -ENOMEM;
	gb_audio_drv->Type = 4;
	gb_audio_drv->Size = sizeof(*gb_audio_drv);
	for (i = 0; i <= 27; i++)
		gb_audio_drv->MajorFunction[i] = gb_audio_dispatch_ok;
	gb_audio_drv->MajorFunction[27] = gb_audio_dispatch_pnp; /* IRP_MJ_PNP */

	us.Buffer = (WCHAR *)dev_name;
	us.Length = (USHORT)((ARRAY_SIZE(dev_name) - 1) * sizeof(WCHAR));
	us.MaximumLength = (USHORT)(ARRAY_SIZE(dev_name) * sizeof(WCHAR));
	st = gb_host_register_device(gb_audio_drv, 0, &us, FILE_DEVICE_KS, 0, 0, &gb_audio_dev);
	if (!NT_SUCCESS(st) || !gb_audio_dev) {
		kfree(gb_audio_drv);
		gb_audio_drv = NULL;
		return -ENOMEM;
	}
	gb_audio_dev->Flags &= ~0x00000080U;

	/* Populate device-level PnP properties queried by AudioEndpointBuilder */
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 2U, 0x12U, "Glassbone Audio Device", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 3U, 0x2012U, "ROOT\\GBAUDIO", true);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 4U, 0x2012U, "ROOT\\GBAUDIO", true);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 6U, 0x12U, "gbaudio", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 9U, 0x12U, "MEDIA", false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_cls, 0x0DU, sizeof(cls_media), (PVOID)&cls_media);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 11U, 0x12U,
			     "{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 13U, 0x12U, "Glassbone", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 14U, 0x12U, GB_AUDIO_NAME, false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 16U, 0x12U, "\\Device\\GbAudio", false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_bus, 0x0DU, sizeof(bus_internal), (PVOID)&bus_internal);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_dev, 24U, 0x12U, "ROOT", false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_inst_st, 0x07U, sizeof(install_state), &install_state);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_cont, 0x0DU, sizeof(gb_audio_container_id),
			    (PVOID)&gb_audio_container_id);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_cid, 0x0DU, sizeof(gb_audio_container_id),
			    (PVOID)&gb_audio_container_id);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_local, 0x11U, sizeof(is_present), &is_present);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_inst, 256U, 0x12U, "ROOT\\GBAUDIO\\0001", false);
	gb_devnode_started(gb_audio_dev, 0, 0);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_status, 8U, 0x12U, "HTREE\\ROOT\\0", false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_post_inst, 0x11U, sizeof(prop_false), &prop_false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_reboot, 0x11U, sizeof(prop_false), &prop_false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_inst_prog, 0x11U, sizeof(prop_false), &prop_false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_inst_date, 0x10U /* FILETIME */,
			    sizeof(install_ft), &install_ft);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_first_date, 0x10U /* FILETIME */,
			    sizeof(install_ft), &install_ft);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_last_arr, 0x10U /* FILETIME */,
			    sizeof(install_ft), &install_ft);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_name, 10U, 0x12U, GB_AUDIO_NAME, false);
	gb_pnp_set_dev_prop(gb_audio_dev, &k_drv_date, 0x10U /* FILETIME */,
			    sizeof(install_ft), &install_ft);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_drv, 3U, 0x12U, "10.0.22621.1", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_drv, 4U, 0x12U, "Glassbone Audio Device", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_drv, 5U, 0x12U, "gbaudio.inf", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_drv, 6U, 0x12U, "GbAudio.NT", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_drv, 8U, 0x12U, "ROOT\\GBAUDIO", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_drv, 9U, 0x12U, "Glassbone", false);
	gb_audio_set_dev_str(gb_audio_dev, &fmt_install, 3U, 0x12U,
			     "gbaudio.inf:0000000000000000:GbAudio.NT:10.0.22621.1:ROOT\\GBAUDIO",
			     false);

	/* Populate interface properties before registration so listeners see complete state */
	for (i = 0; i < ARRAY_SIZE(gb_audio_interfaces); i++)
		gb_audio_set_iface_props(&gb_audio_interfaces[i]);

	/* Register WaveRT + Topology KS PnP device interfaces */
	st = STATUS_SUCCESS;
	for (i = 0; i < ARRAY_SIZE(gb_audio_interfaces) && NT_SUCCESS(st); i++)
		st = gb_dev_iface_register_builtin(gb_audio_dev, gb_audio_interfaces[i].category, gb_audio_interfaces[i].link);
	if (!NT_SUCCESS(st)) {
		gb_dev_iface_unregister_pdo(gb_audio_dev);
		gb_host_unregister_device(gb_audio_dev);
		gb_audio_dev = NULL;
		kfree(gb_audio_drv);
		gb_audio_drv = NULL;
		return -ENOMEM;
	}

	WRITE_ONCE(gb_audio_ready, true);
	pr_info("glassbone: Ring-0 KS WaveRT audio device ready (\\Device\\GbAudio)\n");
	return 0;
}

void gb_audio_exit(void)
{
	struct gb_audio_handle *h, *tmp;
	LIST_HEAD(leftovers);

	if (!READ_ONCE(gb_audio_ready)) {
		gb_sound_exit();
		return;
	}
	WRITE_ONCE(gb_audio_ready, false);
	atomic_set(&gb_audio_reg_seeded, 0);
	atomic_set(&gb_audio_trace_count, 0);
	atomic_set(&gb_audio_trace_pin_count, 0);
	memset(gb_audio_volume_db, 0, sizeof(gb_audio_volume_db));
	memset(gb_audio_muted, 0, sizeof(gb_audio_muted));

	mutex_lock(&gb_audio_global_lock);
	list_splice_init(&gb_audio_handles, &leftovers);
	mutex_unlock(&gb_audio_global_lock);

	list_for_each_entry_safe(h, tmp, &leftovers, link) {
		list_del_init(&h->link);
		gb_audio_close(h);
	}

	if (gb_audio_dev) {
		gb_dev_iface_unregister_pdo(gb_audio_dev);
		gb_host_unregister_device(gb_audio_dev);
		gb_audio_dev = NULL;
	}
	kfree(gb_audio_drv);
	gb_audio_drv = NULL;
	gb_sound_exit();
}
