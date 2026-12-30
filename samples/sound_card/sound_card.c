// SPDX-License-Identifier: GPL-2.0-only
/*
 * The sound card from both sides: this program is the audio engine of Windows, which streams through a pin, and also what plays and
 * records in Linux. Every sample has a number. So it shows when one is lost, comes twice or in the wrong place.
 */
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#include "../common/nt_compare.h"

#define KS_PROPERTY      0x002F0003U
#define GET              1U
#define SET              2U
#define STOP             0U
#define PAUSE            2U
#define RUN              3U
#define RATE             48000U
#define FRAME            4U /* two channels, 16 bits */
#define RING             4096U
#define PIECES           2U
#define PIECE            (RING / PIECES)
#define FRAMES_OF_PIECE  (PIECE / FRAME)
#define PORTION          480U /* frames that Linux gives at once: 10 ms */
#define NOT_READY        0xC00000A3U
#define REFUSED          0xC00000BBU
#define TIMEOUT          0x00000102U
#define DATAFLOW_OUT     2U
#define ROUNDS           120U

#define DEVICE           "\\??\\ROOT#GBAUDIO#0001#"
#define RENDER           DEVICE "{65e8773e-8f56-11d0-a3b9-00a0c9223196}\\WaveSpeaker"
#define CAPTURE          DEVICE "{65e8773d-8f56-11d0-a3b9-00a0c9223196}\\WaveMicrophone"
#define MIXER            DEVICE "{dda54a40-1e4c-11d1-a050-405705c10000}\\TopologyMicrophone"
#define PIN              "{146F1A80-4791-11D0-A5D6-28DB04C10000}\\"

typedef struct {
	uint32_t a;
	uint16_t b, c;
	uint8_t d[8];
} guid;

static const guid set_pin = { 0x8C134960, 0x51AD, 0x11CF, { 0x87, 0x8A, 0x94, 0xF8, 0x01, 0xC1, 0x00, 0x00 } };
static const guid set_connection = { 0x1D58C920, 0xAC9B, 0x11CF, { 0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00 } };
static const guid set_streaming = { 0xA855A48C, 0x2F78, 0x4729, { 0x90, 0x51, 0x19, 0x68, 0x74, 0x6B, 0x9E, 0xEF } };
static const guid type_audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const guid format_pcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const guid format_wave = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const guid a_microphone = { 0xDFF21BE1, 0xF70F, 0x11D0, { 0xB9, 0x17, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96 } };

static unsigned int g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	g_failures += !ok;
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000U + (uint64_t)t.tv_nsec / 1000000U;
}

static uint32_t property(uint64_t h, const guid *set, uint32_t id, uint32_t flags, const void *more, uint32_t more_bytes, void *value,
			 uint32_t bytes)
{
	struct {
		guid set;
		uint32_t id, flags;
		uint8_t more[16];
	} ask = { .set = *set, .id = id, .flags = flags };
	uint64_t io[2] = { 0 };

	if (more_bytes)
		memcpy(ask.more, more, more_bytes);
	return CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(io), KS_PROPERTY, PTR(&ask), 24 + more_bytes, PTR(value), bytes);
}

/* @from: the handle that the name belongs to; @more follows the name as it is */
static uint64_t open_name(uint64_t from, const char *name, const void *more, size_t more_bytes, uint32_t *status)
{
	uint16_t wide[512];
	struct nt_text text = { .text = PTR(wide) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .root = from, .name = PTR(&text), .flags = 0x40 };
	uint64_t h = 0, io[2] = { 0 };
	size_t n = 0;

	for (; name[n]; n++)
		wide[n] = (uint8_t)name[n];
	if (more_bytes)
		memcpy(wide + n, more, more_bytes);
	text.length = text.room = (uint16_t)(2 * n + more_bytes);
	*status = CALL("NtCreateFile", PTR(&h), 0xC0100000U, PTR(&oa), PTR(io), 0, 0, 7, 1, 0x20, 0, 0);
	return *status ? 0 : h;
}

static uint64_t open_filter(const char *name)
{
	uint32_t st;

	return open_name(0, name, NULL, 0, &st);
}

/* As KsCreatePin does it: what the pin is to be like follows its name. */
static uint64_t open_pin(uint64_t filter, uint32_t pin, uint32_t *status)
{
	const struct {
		uint8_t interface[24], medium[24];
		uint32_t pin, pad;
		uint64_t to, priority;
		uint32_t format_bytes, flags, sample, reserved;
		guid major, sub, specifier;
		uint16_t tag, channels;
		uint32_t rate, second;
		uint16_t block, bits, extra;
	} __attribute__((packed)) connect = {
		.pin = pin, .format_bytes = 64 + 18, .sample = FRAME, .major = type_audio, .sub = format_pcm, .specifier = format_wave,
		.tag = 1, .channels = 2, .rate = RATE, .second = RATE * FRAME, .block = FRAME, .bits = 16,
	};

	return open_name(filter, PIN, &connect, sizeof(connect), status);
}

struct stream {
	uint64_t pin, event;
	uint8_t *ring;
};

static int begin(struct stream *s, const char *filter, uint32_t pin)
{
	struct { uint64_t base; uint32_t bytes, pieces; } wanted = { 0, RING, PIECES };
	struct { uint64_t at; uint32_t bytes, barrier; } got = { 0 };
	const uint64_t of = open_filter(filter);
	uint32_t st;

	memset(s, 0, sizeof(*s));
	s->pin = open_pin(of, pin, &st);
	CALL("NtClose", of);
	if (!st)
		st = property(s->pin, &set_streaming, 5, GET, &wanted, sizeof(wanted), &got, sizeof(got));
	if (st || got.bytes != RING) {
		printf("     open and buffer: %08x, %u bytes\n", st, got.bytes);
		return 0;
	}
	s->ring = (uint8_t *)(uintptr_t)got.at;
	/* An event that lets one waiting thread go */
	if (CALL("NtCreateEvent", PTR(&s->event), 0x1F0003, 0, 1, 0))
		return 0;
	return !property(s->pin, &set_streaming, 6, GET, &s->event, sizeof(s->event), NULL, 0);
}

static uint32_t set_state(struct stream *s, uint32_t state)
{
	return property(s->pin, &set_connection, 0, SET, NULL, 0, &state, sizeof(state));
}

static uint32_t wait_for(const struct stream *s, int64_t ms)
{
	const int64_t most = -ms * 10000;

	return CALL("NtWaitForSingleObject", s->event, 0, PTR(&most));
}

/* The number of a frame is in both channels: as it is, and all bits turned around. 0 stays silence. */
static uint32_t frame_of(uint32_t number)
{
	const uint16_t n = (uint16_t)(number % 65000U + 1U);

	return n | (uint32_t)(uint16_t)~n << 16;
}

struct order {
	uint32_t next, right, wrong, silent;
	int began;
};

/* Goes on where the sound went on, so that one mistake counts once */
static void look(struct order *o, const uint32_t *frames, uint32_t count)
{
	uint32_t i;

	for (i = 0; i < count; i++) {
		if (!frames[i]) {
			o->silent += o->began;
			continue;
		}
		if (o->began && frames[i] == frame_of(o->next)) {
			o->right++;
		} else {
			o->wrong += o->began;
			o->next = (frames[i] & 0xFFFFU) - 1U;
			o->began = 1;
		}
		o->next++;
	}
}

/* ---- The microphone ---- */

struct giver {
	pthread_t thread;
	volatile int stop, silent;
	int fd, good_format, ended;
	uint32_t given;
};

/* What "gbctl display" does: it waits until somebody listens and then gives samples in real time */
static void *give(void *arg)
{
	uint32_t frames[PORTION], i, number = 0;
	struct giver *g = arg;
	struct gb_sound_in in = { .wait_ms = 100 };

	while (!g->stop) {
		if (ioctl(g->fd, GLASSBONE_IOC_GIVE_SOUND, &in))
			break;
		in.length = 0;
		if (!in.records) {
			g->ended = number != 0;
			continue;
		}
		g->good_format = in.rate == RATE && in.channels == 2 && in.bits == 16 && !in.is_float;
		usleep(PORTION * 1000000U / RATE);
		if (g->silent)
			continue;
		for (i = 0; i < PORTION; i++)
			frames[i] = frame_of(number++);
		in.buffer = PTR(frames);
		in.length = sizeof(frames);
		g->given = number;
	}
	return NULL;
}

struct packet {
	uint32_t number, flags;
	uint64_t counter;
	uint32_t more, pad;
};

/* Reads every piece that is there. The number of the piece says where it is. */
static uint32_t read_pieces(struct stream *s, struct order *o, uint32_t *expected, uint32_t *lost)
{
	uint32_t frames[FRAMES_OF_PIECE], pieces = 0;
	struct packet p;

	while (!property(s->pin, &set_streaming, 11, GET, NULL, 0, &p, sizeof(p))) {
		*lost += p.number - *expected;
		*expected = p.number + 1;
		memcpy(frames, s->ring + p.number % PIECES * PIECE, sizeof(frames));
		look(o, frames, FRAMES_OF_PIECE);
		pieces++;
		if (!p.more)
			break;
	}
	return pieces;
}

static void test_microphone(void)
{
	struct giver g = { .fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC) };
	struct gb_sound_in other = { 0 };
	uint32_t expected = 0, lost = 0, i, pieces, number = 0;
	struct order o = { 0 };
	struct packet p;
	struct stream s;
	uint64_t since;
	int second;

	second = begin(&s, CAPTURE, 1);
	check(second, "a pin of the microphone, its buffer and its event");
	if (!second)
		return;
	check(g.fd >= 0 && !pthread_create(&g.thread, NULL, give, &g), "somebody in Linux who gives");
	usleep(250000);
	check(!g.given, "nobody records as long as nobody listens");
	second = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	check(ioctl(second, GLASSBONE_IOC_GIVE_SOUND, &other) == -1 && errno == EBUSY, "only one can give");
	close(second);
	check(property(s.pin, &set_streaming, 11, GET, NULL, 0, &p, sizeof(p)) == NOT_READY, "there is nothing to read yet");
	check(property(s.pin, &set_streaming, 12, SET, NULL, 0, &number, sizeof(number)) == REFUSED, "a microphone does not play");

	check(!set_state(&s, PAUSE) && !set_state(&s, RUN), "it listens");
	for (i = 0; i < ROUNDS; i++) {
		if (wait_for(&s, 1000) == TIMEOUT)
			break;
		if (i % 16 == 15)
			usleep(25000); /* a busy moment: two pieces and a half */
		read_pieces(&s, &o, &expected, &lost);
	}
	check(i == ROUNDS && g.good_format, "it says in time that there is more, and Linux knows the format");
	check(o.right > ROUNDS / 2 * FRAMES_OF_PIECE, "the sound arrives");
	check(!o.wrong && !o.silent && !lost, "every sample once, in order");
	if (o.wrong || o.silent || lost)
		printf("     %u right, %u wrong, %u silent, %u pieces lost\n", o.right, o.wrong, o.silent, lost);

	g.silent = 1;
	for (since = now_ms(); now_ms() - since < 400;) { /* until what was given has been read */
		wait_for(&s, 100);
		read_pieces(&s, &o, &expected, &lost);
	}
	since = now_ms();
	for (pieces = 0; now_ms() - since < 500;) {
		wait_for(&s, 100);
		pieces += read_pieces(&s, &o, &expected, &lost);
	}
	/* 500 ms are 47 pieces */
	check(pieces >= 30 && pieces <= 60, "without Linux there is silence, as long as the sound would be");
	if (pieces < 30 || pieces > 60)
		printf("     %u pieces\n", pieces);
	check(!set_state(&s, STOP), "it ends");
	usleep(250000);
	check(g.ended, "and Linux hears about it");
	check(property(s.pin, &set_streaming, 11, GET, NULL, 0, &p, sizeof(p)) == NOT_READY, "nothing more to read");
	g.stop = 1;
	pthread_join(g.thread, NULL);
	close(g.fd);
	CALL("NtClose", s.pin);
	CALL("NtClose", s.event);
}

/* ---- The loudspeakers ---- */

struct listener {
	pthread_t thread;
	volatile int stop;
	int fd;
	struct order order;
};

static void *listen_to(void *arg)
{
	struct listener *l = arg;
	uint32_t frames[4096];
	struct gb_sound sound = { .wait_ms = 50 };

	while (!l->stop) {
		sound.buffer = PTR(frames);
		sound.length = sizeof(frames);
		if (ioctl(l->fd, GLASSBONE_IOC_READ_SOUND, &sound))
			break;
		look(&l->order, frames, sound.length / FRAME);
	}
	return NULL;
}

static void test_loudspeakers(void)
{
	struct listener l = { .fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC) };
	uint32_t n, i, number = 0;
	struct { uint32_t number, flags, end; } written = { 0 };
	struct stream s;

	n = (uint32_t)begin(&s, RENDER, 0);
	check(n != 0, "a pin of the loudspeakers, its buffer and its event");
	if (!n)
		return;
	check(l.fd >= 0 && !pthread_create(&l.thread, NULL, listen_to, &l), "somebody in Linux who listens");
	usleep(100000);
	check(!set_state(&s, PAUSE), "it is ready");
	for (n = 0; n < ROUNDS; n++) {
		uint32_t *piece = (uint32_t *)(void *)(s.ring + n % PIECES * PIECE);

		for (i = 0; i < FRAMES_OF_PIECE; i++)
			piece[i] = frame_of(number++);
		if (!n && set_state(&s, RUN))
			break;
		written.number = n;
		if (property(s.pin, &set_streaming, 12, SET, NULL, 0, &written, sizeof(written)))
			break;
		if (n % 16 == 15)
			usleep(25000);
		if (n && wait_for(&s, 1000) == TIMEOUT) /* one piece plays, one is ready */
			break;
	}
	check(n == ROUNDS, "it plays and says in time when it needs more");
	usleep(100000);
	check(!set_state(&s, STOP), "it ends");
	l.stop = 1;
	pthread_join(l.thread, NULL);
	check(l.order.right > ROUNDS / 2 * FRAMES_OF_PIECE && !l.order.wrong && !l.order.silent, "Linux gets every sample once, in order");
	if (l.order.wrong || l.order.silent)
		printf("     %u right, %u wrong, %u silent\n", l.order.right, l.order.wrong, l.order.silent);
	close(l.fd);
	CALL("NtClose", s.pin);
	CALL("NtClose", s.event);
}

/* ---- What the audio service asks before it makes an endpoint ---- */

static void test_filters(void)
{
	struct { uint32_t bytes, pin; uint16_t name[128]; } peer = { 0 };
	const uint32_t bridge[2] = { 0, 0 }, streams[2] = { 1, 0 };
	uint32_t st, flow = 0, i;
	char name[128] = "";
	guid category = { 0 };
	uint64_t h;

	h = open_filter(CAPTURE);
	check(h && !property(h, &set_pin, 2, GET, streams, sizeof(streams), &flow, sizeof(flow)) && flow == DATAFLOW_OUT,
	      "the microphone gives sound out through pin 1");
	st = property(h, &set_pin, 10, GET, bridge, sizeof(bridge), &peer, sizeof(peer));
	for (i = 0; i < 127 && peer.name[i]; i++)
		name[i] = (char)peer.name[i];
	check(!st && peer.pin == 1 && strstr(name, "\\TopologyMicrophone"), "it gets it from its mixer");
	open_pin(h, 0, &st);
	check(st != 0, "nobody can stream through the other pin");
	CALL("NtClose", h);
	h = open_filter(MIXER);
	check(h && !property(h, &set_pin, 11, GET, bridge, sizeof(bridge), &category, sizeof(category)) &&
		      !memcmp(&category, &a_microphone, sizeof(category)),
	      "and the mixer from a microphone");
	CALL("NtClose", h);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!start()) {
		perror("/dev/glassbone");
		return 2;
	}
	test_filters();
	test_microphone();
	test_loudspeakers();
	printf("sound_card: %u failures\n", g_failures);
	return g_failures != 0;
}
