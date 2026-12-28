// SPDX-License-Identifier: GPL-2.0-only
/*
 * Transactions: their objects, and registry keys that are changed in them. All
 * answers were measured on Windows 11.
 *
 *	cc -O2 -Wall -Wextra -Werror -Iinclude samples/transactions/transactions.c -o transactions
 *	transactions [folder for the files]
 *
 * Needs glassbone.ko after `gbctl boot`. Works in a hive of its own. The cases
 * run twice: with keys that are in the hive's file, and with keys that are
 * only in its log.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CALL(s, ...) service(s, (uint64_t[11]){ __VA_ARGS__ })

#define SUCCESS            0U
#define TIMEOUT            0x102U
#define BUFFER_OVERFLOW    0x80000005U
#define INVALID_CLASS      0xC0000003U
#define LENGTH_MISMATCH    0xC0000004U
#define INVALID_HANDLE     0xC0000008U
#define INVALID_PARAMETER  0xC000000DU
#define ACCESS_DENIED      0xC0000022U
#define BUFFER_TOO_SMALL   0xC0000023U
#define TYPE_MISMATCH      0xC0000024U
#define NAME_NOT_FOUND     0xC0000034U
#define NAME_COLLISION     0xC0000035U
#define KEY_DELETED        0xC000017CU
#define CONFLICT           0xC0190001U
#define OTHER_TRANSACTION  0xC0190002U
#define NOT_ACTIVE         0xC0190003U
#define ALREADY_ABORTED    0xC0190015U
#define ALREADY_COMMITTED  0xC0190016U
#define NO_SUCH_ID         0xC019004EU
#define NO_SUPERIOR        0xC019005FU

#define KEY_ALL            0xF003FU
#define TX_ALL             0x1F003FU
#define SYNCHRONIZE        0x100000U
#define REG_SZ_TYPE        1U
#define CHANGE_ALL         5U   /* names and values */
#define NO_ATTRIBUTES      0x40U
#define MAX_CHARS          300
#define CASES              48   /* fresh keys for each run */
#define TICKS_PER_MS       10000LL
#define RECORD_HEAD        16

#define TOP                "\\REGISTRY\\USER\\gb-transactions"
#define COPY               "\\REGISTRY\\USER\\gb-transactions-copy"
#define HIVE               "transactions.dat"
#define CRASHED            "transactions-crash.dat"

struct ustr { uint16_t length, maximum; uint32_t pad; uint64_t text; };
struct object { uint64_t length, root, name, attributes, security, quality; };
struct iosb { int64_t status; uint64_t bytes; };
struct basic { uint8_t id[16]; uint32_t state, outcome; };
struct properties { uint32_t level, flags; int64_t timeout; uint32_t outcome, bytes; uint16_t text[20]; };

static int fd, passed, failed;
static const char *folder = "/tmp/gb-registry";
static const char *run_name = "";
static uint64_t top;
static char prefix;
static int next_case;
static int light;

static uint32_t service(const char *name, const uint64_t *args)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lookup.name, name, sizeof(lookup.name) - 1);
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return ~0U;
	call.service = (uint32_t)lookup.service;
	memcpy(call.args, args, 11 * sizeof(*args));
	return ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call) ? ~1U : (uint32_t)call.nt_status;
}

static void check(int ok, const char *what)
{
	if (ok)
		passed++;
	else
		failed++;
	if (!ok)
		printf("FAIL %s: %s\n", run_name, what);
}

static void check_status(uint32_t st, uint32_t wanted, const char *what)
{
	check(st == wanted, what);
	if (st != wanted)
		printf("     0x%08x instead of 0x%08x\n", st, wanted);
}

static void check_text(const char *got, const char *wanted, const char *what)
{
	check(!strcmp(got, wanted), what);
	if (strcmp(got, wanted))
		printf("     '%s' instead of '%s'\n", got, wanted);
}

static struct ustr name_of(uint16_t *wide, const char *text)
{
	size_t n = strlen(text), i;

	for (i = 0; i <= n; i++)
		wide[i] = (uint8_t)text[i];
	return (struct ustr){ (uint16_t)(2 * n), (uint16_t)(2 * n + 2), 0, PTR(wide) };
}

static void release(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	if (h)
		ioctl(fd, GLASSBONE_IOC_HANDLE, &op);
}

/* ---- Keys ---- */

/* `tx` 0: without naming a transaction */
static uint32_t key_call(int create, uint64_t tx, uint64_t root, const char *name, uint64_t *h)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);
	struct object oa = { sizeof(oa), root, PTR(&u), NO_ATTRIBUTES, 0, 0 };

	*h = 0;
	if (create && tx)
		return CALL("NtCreateKeyTransacted", PTR(h), KEY_ALL, PTR(&oa), 0, 0, 0, tx, 0);
	if (create)
		return CALL("NtCreateKey", PTR(h), KEY_ALL, PTR(&oa), 0, 0, 0, 0);
	if (tx)
		return CALL("NtOpenKeyTransacted", PTR(h), KEY_ALL, PTR(&oa), tx);
	return CALL("NtOpenKey", PTR(h), KEY_ALL, PTR(&oa));
}

static uint32_t create(uint64_t tx, uint64_t root, const char *name)
{
	uint64_t h;
	const uint32_t st = key_call(1, tx, root, name, &h);

	release(h);
	return st;
}

static uint64_t open_key(uint64_t tx, uint64_t root, const char *name)
{
	uint64_t h;

	key_call(0, tx, root, name, &h);
	return h;
}

static uint32_t open_status(uint64_t tx, uint64_t root, const char *name)
{
	uint64_t h;
	const uint32_t st = key_call(0, tx, root, name, &h);

	release(h);
	return st;
}

static uint32_t put(uint64_t key, const char *name, const char *text)
{
	uint16_t wide[MAX_CHARS], data[MAX_CHARS];
	struct ustr u = name_of(wide, name), d = name_of(data, text);

	return CALL("NtSetValueKey", key, PTR(&u), 0, REG_SZ_TYPE, PTR(data), d.maximum);
}

static uint32_t drop(uint64_t key, const char *name)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);

	return CALL("NtDeleteValueKey", key, PTR(&u));
}

/* A value's text, or "-" */
static const char *get(uint64_t key, const char *name)
{
	static char text[4][MAX_CHARS];
	static int turn;
	char *out = text[turn++ % 4];
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);
	uint8_t raw[12 + 2 * MAX_CHARS];
	uint32_t need = 0, len, i;

	if (CALL("NtQueryValueKey", key, PTR(&u), 2, PTR(raw), sizeof(raw), PTR(&need)))
		return "-";
	memcpy(&len, raw + 8, sizeof(len));
	for (i = 0; i < len / 2; i++)
		out[i] = (char)raw[12 + 2 * i];
	out[i] = 0;
	return out;
}

/* Deletes a subkey, by a handle of its own */
static uint32_t remove_key(uint64_t tx, uint64_t root, const char *name)
{
	uint64_t h;
	uint32_t st = key_call(0, tx, root, name, &h);

	if (!st)
		st = CALL("NtDeleteKey", h);
	release(h);
	return st;
}

static int by_name(const void *a, const void *b)
{
	return *(const char *)a - *(const char *)b;
}

/* One letter for each subkey, a bar, and one for each value in alphabetical order; "!" when the counts differ */
static const char *list(uint64_t key)
{
	static char out[4][80];
	static int turn;
	char *text = out[turn++ % 4];
	uint8_t raw[1024];
	uint32_t n = 0, i, need, counts[2] = { 0, 0 }, first;

	for (i = 0; !CALL("NtEnumerateKey", key, i, 0, PTR(raw), sizeof(raw), PTR(&need)); i++)
		text[n++] = (char)raw[16];
	first = i;
	text[n++] = '|';
	for (i = 0; !CALL("NtEnumerateValueKey", key, i, 0, PTR(raw), sizeof(raw), PTR(&need)); i++)
		text[n++] = (char)raw[12];
	qsort(text + n - i, i, 1, by_name);
	/* KEY_FULL_INFORMATION: subkeys at 0x14, values at 0x20 */
	if (!CALL("NtQueryKey", key, 2, PTR(raw), sizeof(raw), PTR(&need))) {
		memcpy(&counts[0], raw + 0x14, 4);
		memcpy(&counts[1], raw + 0x20, 4);
	}
	if (counts[0] != first || counts[1] != i)
		text[n++] = '!';
	text[n] = 0;
	return text;
}

static uint64_t time_of(uint64_t key)
{
	uint8_t raw[1024];
	uint32_t need;
	uint64_t t = 0;

	if (!CALL("NtQueryKey", key, 0, PTR(raw), sizeof(raw), PTR(&need)))
		memcpy(&t, raw, sizeof(t));
	return t;
}

/* ---- Transactions ---- */

static uint32_t begin_with(uint64_t *tx, uint32_t access, const uint8_t *id, const int64_t *timeout, const char *text)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, text ? text : "");

	*tx = 0;
	return CALL("NtCreateTransaction", PTR(tx), access, 0, PTR(id), 0, 0, 0, 0, PTR(timeout), text ? PTR(&u) : 0);
}

static uint64_t begin(void)
{
	uint64_t tx = 0;

	if (light)
		CALL("NtCreateRegistryTransaction", PTR(&tx), TX_ALL, 0, 0);
	else
		begin_with(&tx, TX_ALL, NULL, NULL, NULL);
	return tx;
}

static uint32_t commit(uint64_t tx)
{
	return light ? CALL("NtCommitRegistryTransaction", tx, 0) : CALL("NtCommitTransaction", tx, 1);
}

static uint32_t rollback(uint64_t tx)
{
	return light ? CALL("NtRollbackRegistryTransaction", tx, 0) : CALL("NtRollbackTransaction", tx, 1);
}

static uint32_t wait_for(uint64_t h, int64_t ms)
{
	const int64_t ticks = -ms * TICKS_PER_MS;

	return CALL("NtWaitForSingleObject", h, 0, PTR(&ticks));
}

/* ---- The objects ---- */

static uint32_t query(uint64_t tx, uint32_t class, void *data, uint32_t size, uint32_t *used)
{
	memset(data, 0xee, 64);
	*used = 0x55;
	return CALL("NtQueryInformationTransaction", tx, class, PTR(data), size, PTR(used));
}

static uint32_t outcome(uint64_t tx)
{
	struct basic b = { .outcome = 0 };
	uint8_t raw[64];
	uint32_t used;

	if (!query(tx, 0, raw, sizeof(b), &used))
		memcpy(&b, raw, sizeof(b));
	return b.state == 1 ? b.outcome : 0;
}

static void test_objects(void)
{
	static const uint8_t id[16] = { 0x67, 0x62, 0x2d, 0x74, 0x78, 0x74, 0x65, 0x73, 0x74 };
	static const struct { uint32_t right, commit, commit_wait, rollback, rollback_wait; } rights[] = {
		{ 0x000008, SUCCESS, ACCESS_DENIED, ACCESS_DENIED, ACCESS_DENIED },
		{ 0x000010, ACCESS_DENIED, ACCESS_DENIED, SUCCESS, ACCESS_DENIED },
		{ 0x100008, SUCCESS, SUCCESS, ACCESS_DENIED, ACCESS_DENIED },
		{ 0x100010, ACCESS_DENIED, ACCESS_DENIED, SUCCESS, SUCCESS },
	};
	const int64_t minute = -600000000LL, soon = -50 * TICKS_PER_MS, never = 0;
	struct object oa = { sizeof(oa), 0, 0, 0, 0, 0 };
	struct properties p;
	uint64_t tx, other, event = 0, k;
	uint32_t used, i;
	uint8_t raw[64];

	run_name = "objects";
	light = 0;
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 1, 0);
	check_status(begin_with(&tx, TX_ALL, id, &minute, "some text"), SUCCESS, "create one");
	check_status(query(tx, 0, raw, 0x18, &used), SUCCESS, "basic information");
	check(used == 0x18 && !memcmp(raw, id, sizeof(id)) && outcome(tx) == 1, "has the id, and it is running");
	check(query(tx, 0, raw, 0x20, &used) == LENGTH_MISMATCH && used == 0x55, "its size is exact");
	check(query(tx, 1, raw, 0x1f, &used) == BUFFER_TOO_SMALL && !used, "properties need a whole structure");
	check(query(tx, 1, raw, 0x20, &used) == BUFFER_OVERFLOW && used == 0x2a && raw[0x1f] != 0xee && raw[0x20] == 0xee,
	      "the text may be cut");
	check_status(query(tx, 1, raw, sizeof(raw), &used), SUCCESS, "properties");
	memcpy(&p, raw, sizeof(p));
	check(used == 0x2a && !p.level && !p.flags && p.timeout == minute && p.outcome == 1 && p.bytes == 18 &&
	      p.text[0] == 's' && p.text[8] == 't', "are those it was created with");
	check(query(tx, 2, raw, 0x20, &used) == BUFFER_TOO_SMALL && !used, "enlistments have room for one");
	check(!query(tx, 2, raw, 0x40, &used) && used == 0x24 && !raw[0], "there is none");
	check(query(tx, 3, raw, 0x20, &used) == NO_SUPERIOR && !used, "nor a superior one");
	check(query(tx, 3, raw, 0x24, &used) == LENGTH_MISMATCH, "of another size");
	check(query(tx, 4, raw, 0x20, &used) == INVALID_CLASS && query(tx, 6, raw, 0x20, &used) == INVALID_CLASS,
	      "other classes do not exist");
	check(!query(tx, 5, raw, 0x20, &used) && !used, "nothing is stored for the coordinator");

	check_status(begin_with(&other, TX_ALL, id, NULL, NULL), NAME_COLLISION, "an id is there once");
	check_status(CALL("NtOpenTransaction", PTR(&other), TX_ALL, 0, PTR(id), 0), SUCCESS, "open it by its id");
	release(other);
	check_status(CALL("NtOpenTransaction", PTR(&other), TX_ALL, PTR(&oa), 0, 0), INVALID_PARAMETER, "or not at all");
	check_status(CALL("NtOpenTransaction", PTR(&other), TX_ALL, 0, PTR(id), event), TYPE_MISMATCH, "an event is no manager");
	check_status(wait_for(tx, 0), TIMEOUT, "closing the second handle did not end it");

	memset(&p, 0, sizeof(p));
	p.timeout = 2 * minute;
	p.bytes = 4;
	p.text[0] = 'a';
	p.text[1] = 'b';
	check_status(CALL("NtSetInformationTransaction", tx, 1, PTR(&p), 0x18), LENGTH_MISMATCH, "set too little");
	check_status(CALL("NtSetInformationTransaction", tx, 0, PTR(&p), 0x18), INVALID_CLASS, "the id stays");
	check_status(CALL("NtSetInformationTransaction", tx, 1, PTR(&p), 0x20), SUCCESS, "set the properties");
	check(!query(tx, 1, raw, 0x40, &used) && used == 0x20 && raw[0x14] == 4 && raw[0x1a] == 'b', "they are set");
	check_status(rollback(tx), SUCCESS, "roll it back");
	check(!wait_for(tx, 0) && outcome(tx) == 3, "waiting ends");
	check_status(rollback(tx), SUCCESS, "roll it back twice");
	check_status(commit(tx), ALREADY_ABORTED, "too late to commit");
	check_status(CALL("NtSetInformationTransaction", tx, 1, PTR(&p), 0x20), NOT_ACTIVE, "or to change it");
	check_status(CALL("NtOpenTransaction", PTR(&other), TX_ALL, 0, PTR(id), 0), NO_SUCH_ID, "nobody finds it");
	release(tx);

	tx = begin();
	check(!commit(tx) && !wait_for(tx, 0) && outcome(tx) == 2, "commit");
	check_status(commit(tx), ALREADY_COMMITTED, "commit twice");
	check_status(rollback(tx), ALREADY_COMMITTED, "too late to roll back");
	release(tx);
	begin_with(&tx, TX_ALL, NULL, &soon, NULL);
	check(wait_for(tx, 0) == TIMEOUT && !wait_for(tx, 2000) && outcome(tx) == 3, "its time is over");
	check_status(commit(tx), ALREADY_ABORTED, "commit it then");
	release(tx);
	begin_with(&tx, TX_ALL, NULL, &never, NULL);
	check(wait_for(tx, 60) == TIMEOUT && !commit(tx), "zero is no limit");
	release(tx);

	check_status(CALL("NtCreateTransaction", PTR(&tx), TX_ALL, 0, 0, 0, 0x80, 0, 0, 0, 0), INVALID_PARAMETER, "unknown option");
	check_status(CALL("NtCreateTransaction", PTR(&tx), TX_ALL, 0, 0, 0, 1, 0, 0, 0, 0), SUCCESS, "known option");
	release(tx);
	check_status(commit(0), INVALID_HANDLE, "no handle");
	check_status(commit(event), TYPE_MISMATCH, "an event");
	for (i = 0; i < sizeof(rights) / sizeof(rights[0]); i++) {
		uint32_t got[4], n;

		for (n = 0; n < 4; n++) {
			begin_with(&tx, rights[i].right, NULL, NULL, NULL);
			got[n] = CALL(n < 2 ? "NtCommitTransaction" : "NtRollbackTransaction", tx, n & 1);
			release(tx);
		}
		check(got[0] == rights[i].commit && got[1] == rights[i].commit_wait && got[2] == rights[i].rollback &&
		      got[3] == rights[i].rollback_wait, "rights to end it");
	}
	begin_with(&tx, 4, NULL, NULL, NULL);
	check_status(query(tx, 0, raw, 0x18, &used), ACCESS_DENIED, "the right to ask");
	check_status(key_call(0, tx, top, "h00", &k), SUCCESS, "keys need the right to take part");
	release(k);
	release(tx);
	begin_with(&tx, 0x1B, NULL, NULL, NULL);
	check_status(key_call(0, tx, top, "h00", &k), ACCESS_DENIED, "and nothing else will do");
	release(tx);

	/* Light ones */
	light = 1;
	tx = begin();
	check(tx && !wait_for(tx, 0), "a light one has no end to wait for");
	check_status(CALL("NtCommitRegistryTransaction", tx, 1), INVALID_PARAMETER, "there are no flags");
	check_status(CALL("NtCommitTransaction", tx, 1), TYPE_MISMATCH, "it is not a full one");
	check_status(commit(tx), SUCCESS, "commit a light one");
	check_status(commit(tx), NOT_ACTIVE, "twice");
	check_status(rollback(tx), NOT_ACTIVE, "and roll it back");
	release(tx);
	tx = begin();
	check_status(rollback(tx), SUCCESS, "roll a light one back");
	check_status(rollback(tx), ALREADY_ABORTED, "twice");
	check_status(commit(tx), ALREADY_ABORTED, "and commit it");
	release(tx);
	release(event);
}

/* ---- Keys in transactions ---- */

/* The key of a case: values v and w ("old"), subkeys d, s and t */
static uint64_t fresh_key(char *name)
{
	sprintf(name, "%c%02d", prefix, next_case++ % CASES);
	return open_key(0, top, name);
}

static void make_cases(char with)
{
	char name[8];
	uint64_t k;
	int i;

	for (i = 0; i < CASES; i++) {
		sprintf(name, "%c%02d", with, i);
		create(0, top, name);
		k = open_key(0, top, name);
		put(k, "v", "old");
		put(k, "w", "old");
		create(0, k, "d");
		create(0, k, "s");
		create(0, k, "t");
		release(k);
	}
}

struct one {
	char     name[8];
	uint64_t tx;
	uint64_t outside;
	uint64_t inside;
};

static struct one start(void)
{
	struct one c;

	c.outside = fresh_key(c.name);
	c.tx = begin();
	c.inside = open_key(c.tx, top, c.name);
	return c;
}

static void end(struct one *c)
{
	release(c->inside);
	release(c->outside);
	release(c->tx);
}

static void test_isolation(void)
{
	struct one c = start();
	uint64_t again, below, made;
	uint64_t before, inside_time;

	check_text(list(c.inside), "dst|vw", "the start");
	before = time_of(c.outside);
	check(!put(c.inside, "v", "new") && !drop(c.inside, "w") && !put(c.inside, "x", "new"), "change values");
	check_text(get(c.inside, "v"), "new", "a changed value inside");
	check_text(get(c.outside, "v"), "old", "a changed value outside");
	check_text(list(c.inside), "dst|vx", "values inside");
	check_text(list(c.outside), "dst|vw", "values outside");
	inside_time = time_of(c.inside);
	check(inside_time == before && time_of(c.outside) == before, "the time of the key stays until the commit");
	again = open_key(c.tx, top, c.name);
	check_text(get(again, "v"), "new", "a second handle inside");
	release(again);

	check_status(create(c.tx, c.inside, "b"), SUCCESS, "create a key inside");
	check_status(create(0, c.outside, "c"), SUCCESS, "create a key outside");
	check_text(list(c.inside), "cdstb|vx", "its own new keys come last");
	check_text(list(c.outside), "cdst|vw", "the others do not see them");
	check_status(open_status(0, c.outside, "b"), NAME_NOT_FOUND, "or open them");
	check_status(create(0, c.outside, "b"), NAME_NOT_FOUND, "or create them");
	below = open_key(0, c.inside, "b");
	check(below != 0, "a handle of the transaction leads into it");
	check(!put(below, "v", "deep"), "write there");
	key_call(0, 0, c.outside, "b", &made);
	check(!made, "which is not visible outside");
	check_status(remove_key(c.tx, c.inside, "s"), SUCCESS, "delete a key inside");
	check_text(list(c.inside), "cdtb|vx", "it is gone inside");
	check_status(open_status(0, c.inside, "s"), NAME_NOT_FOUND, "and cannot be opened");
	check_status(open_status(0, c.outside, "s"), SUCCESS, "outside it is still there");
	check_text(list(c.outside), "cdst|vw", "in the list as well");
	check(!remove_key(c.tx, c.inside, "t") && !create(c.tx, c.inside, "t"), "delete a key and create it again");

	check_status(commit(c.tx), SUCCESS, "commit");
	check_text(list(c.outside), "bcdt|vx", "now everybody sees it");
	check_text(get(c.outside, "v"), "new", "the value too");
	made = open_key(0, c.outside, "b");
	check_text(get(made, "v"), "deep", "and that in the new key");
	release(made);
	check(time_of(c.outside) > before, "with a new time");
	check_status(put(c.inside, "v", "late"), NOT_ACTIVE, "the handles are dead");
	check_status(open_status(c.tx, top, c.name), NOT_ACTIVE, "nothing opens in it");
	release(below);
	end(&c);

	c = start();
	put(c.inside, "v", "new");
	key_call(1, c.tx, c.inside, "n", &made);
	check(!remove_key(c.tx, c.inside, "d") && !rollback(c.tx), "roll changes back");
	check_text(list(c.outside), "dst|vw", "nothing happened");
	check_text(get(c.outside, "v"), "old", "nothing happened to the value");
	check_status(put(c.inside, "v", "late"), NOT_ACTIVE, "the key's handle is dead");
	check_status(put(made, "v", "late"), KEY_DELETED, "the new key never was");
	release(made);
	end(&c);

	c = start();
	put(c.inside, "v", "new");
	release(c.tx);
	c.tx = 0;
	check_status(put(c.inside, "w", "new"), NOT_ACTIVE, "closing its last handle rolls it back");
	check_text(get(c.outside, "v"), "old", "at once");
	end(&c);

	/* Delete the key itself */
	c = start();
	check(!remove_key(c.tx, c.inside, "d") && !remove_key(c.tx, c.inside, "s") && !remove_key(c.tx, c.inside, "t"),
	      "empty a key");
	check_status(CALL("NtDeleteKey", c.inside), SUCCESS, "delete it");
	check_status(put(c.inside, "v", "new"), KEY_DELETED, "its handle knows");
	check_status(open_status(c.tx, top, c.name), NAME_NOT_FOUND, "it is gone inside");
	check_status(open_status(0, top, c.name), SUCCESS, "and there outside");
	check_status(commit(c.tx), SUCCESS, "commit the deletion");
	check_status(open_status(0, top, c.name), NAME_NOT_FOUND, "now it is gone");
	check_status(put(c.outside, "v", "new"), KEY_DELETED, "for old handles too");
	end(&c);
}

static void after(struct one *c, uint32_t wanted, const char *what)
{
	check_status(commit(c->tx), wanted, what);
	end(c);
}

static void test_outside(void)
{
	struct one c;
	uint64_t sub, tx;

	c = start();
	check(!put(c.outside, "v", "now"), "write outside");
	check_text(get(c.inside, "v"), "now", "the transaction sees it");
	after(&c, SUCCESS, "reading is in nobody's way");

	c = start();
	put(c.inside, "v", "new");
	check_status(put(c.outside, "v", "now"), SUCCESS, "write the same value outside");
	check_status(put(c.inside, "w", "new"), NOT_ACTIVE, "that ended the transaction");
	check_text(get(c.outside, "v"), "now", "the one outside counts");
	after(&c, ALREADY_ABORTED, "commit after the same value was written");

	c = start();
	put(c.inside, "v", "new");
	put(c.outside, "other", "now");
	after(&c, ALREADY_ABORTED, "another value of the key is in the way too");

	c = start();
	put(c.inside, "v", "new");
	check(drop(c.outside, "missing") == NAME_NOT_FOUND, "delete a value that is not there");
	after(&c, ALREADY_ABORTED, "that is in the way as well");

	c = start();
	put(c.inside, "v", "new");
	remove_key(0, c.outside, "s");
	create(0, c.outside, "n");
	check_text(list(c.inside), "dnt|vw", "other subkeys come and go");
	after(&c, SUCCESS, "subkeys are not in the way of values");

	c = start();
	put(c.inside, "v", "new");
	sub = open_key(0, c.outside, "s");
	put(sub, "v", "now");
	release(sub);
	put(top, "v", "now");
	after(&c, SUCCESS, "nor are other keys");

	c = start();
	remove_key(c.tx, c.inside, "s");
	sub = open_key(0, c.outside, "s");
	check(!put(sub, "v", "now"), "write in a key that was deleted inside");
	release(sub);
	after(&c, ALREADY_ABORTED, "that is in the way");

	c = start();
	remove_key(c.tx, c.inside, "s");
	sub = open_key(0, c.outside, "s");
	check(!create(0, sub, "new"), "create a key in one that was deleted inside");
	release(sub);
	after(&c, ALREADY_ABORTED, "that is in the way as well");

	c = start();
	sub = open_key(0, c.inside, "s");
	create(0, sub, "new");
	release(sub);
	check_status(remove_key(0, c.outside, "s"), SUCCESS, "delete a key in which one was created inside");
	after(&c, ALREADY_ABORTED, "that ends it");

	/* Two transactions */
	c = start();
	tx = begin();
	sub = open_key(tx, top, c.name);
	check(!put(c.inside, "v", "one"), "the first writes");
	check_status(put(sub, "w", "two"), CONFLICT, "the second cannot write into the same key");
	check_text(get(sub, "v"), "old", "but read, what everybody sees");
	check_status(create(tx, sub, "b"), SUCCESS, "it can create a subkey");
	check_status(create(c.tx, c.inside, "b"), NAME_NOT_FOUND, "of which there is only one");
	check_status(create(c.tx, c.inside, "c"), SUCCESS, "the first creates another one");
	check_status(open_status(tx, c.inside, "c"), OTHER_TRANSACTION, "keys of one do not lead into the other");
	check_status(commit(c.tx), SUCCESS, "commit the first");
	check_status(put(sub, "w", "two"), SUCCESS, "now the second can write");
	check_status(commit(tx), SUCCESS, "commit the second");
	check_text(list(c.outside), "bcdst|vw", "both are there");
	check(!strcmp(get(c.outside, "v"), "one") && !strcmp(get(c.outside, "w"), "two"), "with both values");
	release(sub);
	release(tx);
	end(&c);
}

/* NtNotifyChangeKey: a watch, by which the event is set */
static void watch(uint64_t key, uint64_t event, struct iosb *io)
{
	CALL("NtNotifyChangeKey", key, event, 0, 0, PTR(io), CHANGE_ALL, 1, 0, 0, 1);
}

static void test_watches(void)
{
	static struct iosb io[2];
	uint64_t out = 0, in = 0;
	struct one c = start();

	CALL("NtCreateEvent", PTR(&out), 0x1F0003, 0, 1, 0);
	CALL("NtCreateEvent", PTR(&in), 0x1F0003, 0, 1, 0);
	watch(c.outside, out, &io[0]);
	watch(c.inside, in, &io[1]);
	put(c.inside, "v", "new");
	check_status(wait_for(in, 0), SUCCESS, "a watch inside hears of it at once");
	check_status(wait_for(out, 0), TIMEOUT, "one outside does not");
	commit(c.tx);
	check_status(wait_for(out, 1000), SUCCESS, "until the commit");
	end(&c);

	c = start();
	watch(c.outside, out, &io[0]);
	watch(c.inside, in, &io[1]);
	put(c.outside, "v", "now");
	check(!wait_for(in, 0) && !wait_for(out, 0), "both hear of changes outside");
	watch(c.outside, out, &io[0]);
	put(c.inside, "v", "new");
	rollback(c.tx);
	check_status(wait_for(out, 20), TIMEOUT, "nobody hears of what was rolled back");
	end(&c);
	release(out);
	release(in);
}

/* ---- The hive's file and its log ---- */

static struct ustr file_name(uint16_t *wide, const char *file)
{
	char path[250];
	char *c;

	snprintf(path, sizeof(path), "\\??\\Z:%s/%s", folder, file);
	for (c = path; *c; c++)
		if (*c == '/')
			*c = '\\';
	return name_of(wide, path);
}

static uint32_t load(const char *key_name, const char *file)
{
	uint16_t key_wide[MAX_CHARS], file_wide[MAX_CHARS];
	struct ustr ku = name_of(key_wide, key_name), fu = file_name(file_wide, file);
	struct object key = { sizeof(key), 0, PTR(&ku), NO_ATTRIBUTES, 0, 0 };
	struct object source = { sizeof(source), 0, PTR(&fu), NO_ATTRIBUTES, 0, 0 };

	return CALL("NtLoadKey", PTR(&key), PTR(&source));
}

static uint32_t unload(const char *key_name)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, key_name);
	struct object key = { sizeof(key), 0, PTR(&u), NO_ATTRIBUTES, 0, 0 };

	return CALL("NtUnloadKey", PTR(&key));
}

static const char *path_of(const char *file, const char *more)
{
	static char path[2][250];
	static int turn;
	char *out = path[turn++ % 2];

	snprintf(out, sizeof(path[0]), "%s/%s%s", folder, file, more);
	return out;
}

/* Copies a file without its last `less` bytes; returns the size it had */
static long copy_file(const char *from, const char *to, long less)
{
	FILE *in = fopen(from, "r"), *out = fopen(to, "w");
	long size = 0, i;
	int c;

	if (in && !fseek(in, 0, SEEK_END)) {
		size = ftell(in);
		rewind(in);
	}
	for (i = 0; in && out && i < size - less && (c = fgetc(in)) != EOF; i++)
		fputc(c, out);
	if (out)
		fclose(out);
	if (in)
		fclose(in);
	return size;
}

static long size_of(const char *path)
{
	struct stat s;

	return stat(path, &s) ? -1 : (long)s.st_size;
}

/* After a crash all changes of a transaction are there, or none. */
static void test_crash(void)
{
	long before, whole;
	uint64_t root, k;
	struct one c;

	run_name = "crash";
	light = 0;
	prefix = 'h';
	c = start();
	CALL("NtFlushKey", c.inside);
	before = size_of(path_of(HIVE, ".gblog"));
	put(c.inside, "v", "new");
	put(c.inside, "x", "new");
	create(0, c.inside, "n");
	CALL("NtFlushKey", c.inside);
	check(size_of(path_of(HIVE, ".gblog")) == before, "before the commit nothing is in the log");
	commit(c.tx);
	CALL("NtFlushKey", c.outside);
	whole = size_of(path_of(HIVE, ".gblog"));
	check(whole > before + RECORD_HEAD, "then everything is");

	copy_file(path_of(HIVE, ""), path_of(CRASHED, ""), 0);
	copy_file(path_of(HIVE, ".gblog"), path_of(CRASHED, ".gblog"), 3);
	check_status(load(COPY, CRASHED), SUCCESS, "load a copy whose log lacks the last bytes");
	check(size_of(path_of(CRASHED, ".gblog")) < whole, "the incomplete transaction is cut off");
	root = open_key(0, 0, COPY);
	k = open_key(0, root, c.name);
	check_text(list(k), "dst|vw", "none of its changes is there");
	check_text(get(k, "v"), "old", "not even the first");
	check(!put(k, "after", "crash"), "a change after that");
	check_status(CALL("NtFlushKey", k), SUCCESS, "on the disk");
	release(k);
	release(root);
	copy_file(path_of(CRASHED, ".gblog"), path_of("again.dat", ".gblog"), 0);
	copy_file(path_of(CRASHED, ""), path_of("again.dat", ""), 0);
	check_status(unload(COPY), SUCCESS, "unload the copy");
	check_status(load(COPY, "again.dat"), SUCCESS, "load what a second crash would leave");
	root = open_key(0, 0, COPY);
	k = open_key(0, root, c.name);
	check_text(get(k, "after"), "crash", "has the later change");
	release(k);
	release(root);
	check_status(unload(COPY), SUCCESS, "unload it");

	copy_file(path_of(HIVE, ""), path_of(CRASHED, ""), 0);
	copy_file(path_of(HIVE, ".gblog"), path_of(CRASHED, ".gblog"), 0);
	check_status(load(COPY, CRASHED), SUCCESS, "load a copy with the whole log");
	root = open_key(0, 0, COPY);
	k = open_key(0, root, c.name);
	check_text(list(k), "dnst|vwx", "all changes are there");
	check_text(get(k, "v"), "new", "all of them");
	release(k);
	release(root);
	check_status(unload(COPY), SUCCESS, "unload it");
	end(&c);
}

int main(int argc, char **argv)
{
	static const char *const files[] = { HIVE, CRASHED, "again.dat" };
	static const struct { char prefix; int light; const char *name; } runs[] = {
		{ 'h', 0, "keys of the file, full" }, { 'l', 0, "keys of the log, full" },
		{ 'i', 1, "keys of the file, light" }, { 'm', 1, "keys of the log, light" },
	};
	uint32_t i;

	if (argc > 1)
		folder = argv[1];
	mkdir(folder, 0755);
	fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		unlink(path_of(files[i], ""));
		unlink(path_of(files[i], ".gblog"));
		unlink(path_of(files[i], ".gbnew"));
	}
	run_name = "start";
	check_status(load(TOP, HIVE), SUCCESS, "load a new hive");
	top = open_key(0, 0, TOP);
	make_cases('h');
	make_cases('i');
	release(top);
	check_status(unload(TOP), SUCCESS, "write it into its file");
	check_status(load(TOP, HIVE), SUCCESS, "and load it again");
	top = open_key(0, 0, TOP);
	make_cases('l');
	make_cases('m');

	test_objects();
	for (i = 0; i < sizeof(runs) / sizeof(runs[0]); i++) {
		run_name = runs[i].name;
		prefix = runs[i].prefix;
		light = runs[i].light;
		next_case = 0;
		test_isolation();
		test_outside();
		test_watches();
	}
	next_case = CASES - 1; /* one that no other case has used */
	test_crash();
	run_name = "end";
	release(top);
	check_status(unload(TOP), SUCCESS, "unload the hive");
	printf("transactions: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
