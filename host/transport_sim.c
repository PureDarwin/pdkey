/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * In-process sim transport, TESTS ONLY. Compiled only into the PDKEY_WITH_SIM
 * build and selected at run time by PDKEY_SIM=1. Calls pdkey_core_handle()
 * directly on a simulated platform.
 *
 * PDKEY_SIM_FLASH=<path>[:<path>...]: one simulated stick per path (up to
 *   4). Serials: the first stick is "SIMPDKEY", stick n is "SIMPDK0n" (as hex
 *   in iSerial style, 16 digits). The 64 KiB sim flash is loaded from and
 *   saved to this file so state survives across processes. An open takes an exclusive
 *   flock on <path>.lock and close drops it, like claiming the USB interface,
 *   so two processes holding the "device" at once fail the same way libusb
 *   does. Within one process the core stays alive between opens (the stick
 *   stays plugged in, an unlock survives a close) as long as no other
 *   process changed the flash meanwhile; a new process starts locked.
 *   Without the variable the flash lives in RAM only.
 * PDKEY_SIM_PRESENCE=0: the button is never pressed (CONFIRM_TIMEOUT).
 * PDKEY_SIM_PRESENCE_MODE=passphrase: simulate the passphrase-mode firmware
 *   (one key operation per unlock, no button).
 * PDKEY_SIM_REPLUG=1: this open simulates unplugging and replugging (locks).
 * Several sticks in one process: the single core is reloaded on a switch,
 * and an unlock is carried over by replaying the stick's UNLOCK frame.
 * PDKEY_SIM_CLOCK=<file>: the sim clock in ms is read from this file (one
 *   decimal number) before each command, to drive the auto-lock in tests.
 *
 * This file includes only the core headers; libpdkey.h is not included here
 * because both define the protocol constants.
 */
#include "pdkey_core.h"
#include "pdkey_sim.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <unistd.h>

/* From libpdkey.h, repeated to keep the two headers apart. */
struct pdkey_transport {
	int (*xfer)(void *ctx, const uint8_t *req, size_t req_len, uint8_t *resp, size_t cap);
	void (*close)(void *ctx);
	void *ctx;
};
int pdkey_transport_sim_open(struct pdkey_transport *t, const char *serial);
int pdkey_transport_sim_list(char (*serials)[17], size_t cap, size_t *n);

#define E_IO (-2)
#define E_NOMEM (-5)
#define PACKET 64

#define MAX_STICKS 4

struct stick {
	char *path;
	uint8_t ser[8];
	char hex[17];
	/*
	 * The core is a single instance, so switching sticks reloads it. To
	 * behave like two real sticks that each stay unlocked, the sim keeps
	 * the last successful UNLOCK frame per stick (test build only) and
	 * replays it when it switches back, unless another process changed
	 * that stick's flash meanwhile (then it is a replug: locked).
	 */
	uint8_t *last;            /* flash as this process last saved it */
	uint8_t unlock[PDKEY_MAX_FRAME];
	size_t unlock_len;
};
static struct stick sticks[MAX_STICKS];
static int nsticks = -1;
static int cur = -1; /* stick whose state the (single) core holds */

struct sim_ctx {
	pdkey_sim sim;
	char *path;
	int lock_fd;
	int open;
	int core_ready;
};

/* One simulated stick per process, kept across opens. */
static struct sim_ctx g;
static uint8_t file_buf[PDKEY_SIM_FLASH_SIZE];

static void read_clock(struct sim_ctx *c)
{
	const char *p = getenv("PDKEY_SIM_CLOCK");
	FILE *f;
	unsigned long v;

	if (!p || !*p || !(f = fopen(p, "r")))
		return;
	if (fscanf(f, "%lu", &v) == 1)
		c->sim.now_ms = (uint32_t)v;
	fclose(f);
}

static int save_flash(struct sim_ctx *c)
{
	if (!c->path)
		return 0;
	size_t pl = strlen(c->path);
	char *tmp = malloc(pl + 5);
	if (!tmp)
		return -1;
	memcpy(tmp, c->path, pl);
	memcpy(tmp + pl, ".tmp", 5);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	int ok = fd >= 0 && write(fd, c->sim.flash, sizeof(c->sim.flash)) ==
	                        (ssize_t)sizeof(c->sim.flash);
	if (fd >= 0 && close(fd))
		ok = 0;
	if (ok && rename(tmp, c->path))
		ok = 0;
	if (ok && cur >= 0) {
		if (!sticks[cur].last)
			sticks[cur].last = malloc(sizeof(c->sim.flash));
		if (sticks[cur].last)
			memcpy(sticks[cur].last, c->sim.flash, sizeof(c->sim.flash));
	}
	if (!ok)
		unlink(tmp);
	free(tmp);
	return ok ? 0 : -1;
}

static int sim_xfer(void *vctx, const uint8_t *req, size_t req_len, uint8_t *resp, size_t cap)
{
	struct sim_ctx *c = vctx;
	/* Reassemble the request from 64-byte packets the way the firmware does. */
	uint8_t in[PDKEY_MAX_FRAME];
	size_t got = 0, want = 0;
	for (size_t off = 0; off < req_len; off += PACKET) {
		size_t n = req_len - off < PACKET ? req_len - off : PACKET;
		if (got + n > sizeof(in))
			return E_IO;
		memcpy(in + got, req + off, n);
		got += n;
		if (!want && got >= 6) {
			want = pdkey_frame_expected_len(in, got);
			if (!want)
				return E_IO;
		}
	}
	if (got != want)
		return E_IO;
	read_clock(c);
	size_t r = pdkey_sim_transact(in, got, resp, cap);
	if (cur >= 0 && r >= 3) {
		struct stick *k = &sticks[cur];
		if (in[2] == PDKEY_CMD_UNLOCK && resp[2] == PDKEY_OK) {
			memcpy(k->unlock, in, got);
			k->unlock_len = got;
		} else if (in[2] == PDKEY_CMD_LOCK || resp[2] == PDKEY_LOCKED ||
		           resp[2] == PDKEY_WIPED || in[2] == PDKEY_CMD_INIT) {
			memset(k->unlock, 0, sizeof(k->unlock));
			k->unlock_len = 0;
		}
	}
	memset(in, 0, sizeof(in));
	if (r == 0)
		return E_IO;
	if (save_flash(c))
		return E_IO;
	return (int)r;
}

static void sim_close(void *vctx)
{
	struct sim_ctx *c = vctx;
	if (c->lock_fd >= 0) {
		flock(c->lock_fd, LOCK_UN);
		close(c->lock_fd);
	}
	c->lock_fd = -1;
	c->open = 0;
}

static void parse_sticks(void)
{
	if (nsticks >= 0)
		return;
	nsticks = 0;
	const char *env = getenv("PDKEY_SIM_FLASH");
	char *all = env && *env ? strdup(env) : NULL;
	char *save = NULL;
	char *tok = all ? strtok_r(all, ":", &save) : NULL;
	do {
		struct stick *k = &sticks[nsticks];
		if (tok)
			k->path = strdup(tok);
		memcpy(k->ser, "SIMPDKEY", 8);
		if (nsticks) {
			k->ser[6] = '0';
			k->ser[7] = (uint8_t)('0' + nsticks);
		}
		for (int i = 0; i < 8; i++)
			snprintf(k->hex + 2 * i, 3, "%02x", k->ser[i]);
		nsticks++;
	} while (nsticks < MAX_STICKS && tok && (tok = strtok_r(NULL, ":", &save)));
	free(all);
}

int pdkey_transport_sim_list(char (*serials)[17], size_t cap, size_t *n)
{
	parse_sticks();
	size_t k = 0;
	for (int i = 0; i < nsticks && k < cap; i++)
		memcpy(serials[k++], sticks[i].hex, 17);
	*n = k;
	return 0;
}

int pdkey_transport_sim_open(struct pdkey_transport *t, const char *serial)
{
	struct sim_ctx *c = &g;
	if (c->open)
		return E_IO;
	parse_sticks();
	int idx = -1;
	for (int i = 0; i < nsticks; i++)
		if (!serial || strcasecmp(serial, sticks[i].hex) == 0) {
			idx = i;
			break;
		}
	if (idx < 0)
		return -3; /* PDKEY_E_NODEV */
	if (!c->core_ready)
		pdkey_sim_setup(&c->sim);
	c->path = sticks[idx].path;
	memcpy(c->sim.serial, sticks[idx].ser, 8);
	const char *p = getenv("PDKEY_SIM_PRESENCE");
	c->sim.presence_answer = !(p && strcmp(p, "0") == 0);
	const char *pm = getenv("PDKEY_SIM_PRESENCE_MODE");
	c->sim.plat.presence_mode = pm && strcmp(pm, "passphrase") == 0 ? PDKEY_PRESENCE_PASSPHRASE
	                                                                 : PDKEY_PRESENCE_BUTTON;
	c->lock_fd = -1;
	int reload = !c->core_ready || cur != idx;
	int replay = c->core_ready && cur != idx; /* switch between sticks */
	if (c->path) {
		size_t pl = strlen(c->path);
		char *lp = malloc(pl + 6);
		if (!lp)
			return E_NOMEM;
		memcpy(lp, c->path, pl);
		memcpy(lp + pl, ".lock", 6);
		c->lock_fd = open(lp, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
		free(lp);
		if (c->lock_fd < 0)
			return E_IO;
		if (flock(c->lock_fd, LOCK_EX | LOCK_NB)) {
			close(c->lock_fd); /* busy: held by another process */
			c->lock_fd = -1;
			return E_IO;
		}
		int fd = open(c->path, O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			ssize_t n = read(fd, file_buf, sizeof(file_buf));
			close(fd);
			if (n != (ssize_t)sizeof(file_buf)) {
				fprintf(stderr, "pdkey sim: %s is not a sim flash image\n", c->path);
				sim_close(c);
				return E_IO;
			}
		} else {
			memset(file_buf, 0xFF, sizeof(file_buf)); /* new stick: erased flash */
		}
		if (memcmp(file_buf, c->sim.flash, sizeof(file_buf)) != 0) {
			memcpy(c->sim.flash, file_buf, sizeof(file_buf));
			reload = 1; /* other stick, or another process changed it: replug */
		}
		if (!sticks[idx].last || memcmp(file_buf, sticks[idx].last, sizeof(file_buf)) != 0)
			replay = 0; /* changed by another process: a replug, locked */
	}
	const char *rp = getenv("PDKEY_SIM_REPLUG");
	if (rp && strcmp(rp, "1") == 0) {
		reload = 1;
		replay = 0;
	}
	read_clock(c);
	if (reload) {
		if (pdkey_core_init(&c->sim.plat)) {
			sim_close(c);
			return E_IO;
		}
		c->core_ready = 1;
		cur = idx;
		struct stick *k = &sticks[idx];
		if (!replay) {
			memset(k->unlock, 0, sizeof(k->unlock));
			k->unlock_len = 0;
		} else if (k->unlock_len) {
			uint8_t r[PDKEY_MAX_FRAME];
			pdkey_sim_transact(k->unlock, k->unlock_len, r, sizeof(r));
			save_flash(c);
		}
	}
	c->open = 1;
	t->xfer = sim_xfer;
	t->close = sim_close;
	t->ctx = c;
	return 0;
}
