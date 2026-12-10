/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * In-process sim transport, TESTS ONLY. Compiled only into the PDKEY_WITH_SIM
 * build and selected at run time by PDKEY_SIM=1. Calls pdkey_core_handle()
 * directly on a simulated platform.
 *
 * PDKEY_SIM_FLASH=<path>: the 64 KiB sim flash is loaded from and saved to this
 *   file so state survives across processes (each open is a fresh "plug-in",
 *   i.e. the device starts locked). Without it the flash lives in RAM only.
 *   One process at a time per file: the core caches state in RAM.
 * PDKEY_SIM_PRESENCE=0: the button is never pressed (CONFIRM_TIMEOUT).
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
#include <unistd.h>

/* From libpdkey.h, repeated to keep the two headers apart. */
struct pdkey_transport {
	int (*xfer)(void *ctx, const uint8_t *req, size_t req_len, uint8_t *resp, size_t cap);
	void (*close)(void *ctx);
	void *ctx;
};
int pdkey_transport_sim_open(struct pdkey_transport *t);

#define E_IO (-2)
#define E_NOMEM (-5)
#define PACKET 64

struct sim_ctx {
	pdkey_sim sim;
	char *path;
};

/* Only one core instance exists per process. */
static int sim_open_count;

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
	size_t r = pdkey_sim_transact(in, got, resp, cap);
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
	pdkey_core_reset();
	free(c->path);
	memset(c, 0, sizeof(*c));
	free(c);
	sim_open_count--;
}

int pdkey_transport_sim_open(struct pdkey_transport *t)
{
	if (sim_open_count)
		return E_IO;
	struct sim_ctx *c = calloc(1, sizeof(*c));
	if (!c)
		return E_NOMEM;
	pdkey_sim_setup(&c->sim);
	const char *p = getenv("PDKEY_SIM_PRESENCE");
	if (p && strcmp(p, "0") == 0)
		c->sim.presence_answer = 0;
	const char *path = getenv("PDKEY_SIM_FLASH");
	if (path && *path) {
		c->path = strdup(path);
		if (!c->path) {
			free(c);
			return E_NOMEM;
		}
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			ssize_t n = read(fd, c->sim.flash, sizeof(c->sim.flash));
			close(fd);
			if (n != (ssize_t)sizeof(c->sim.flash)) {
				fprintf(stderr, "pdkey sim: %s is not a sim flash image\n", path);
				free(c->path);
				free(c);
				return E_IO;
			}
		}
	}
	if (pdkey_core_init(&c->sim.plat)) {
		free(c->path);
		free(c);
		return E_IO;
	}
	sim_open_count++;
	t->xfer = sim_xfer;
	t->close = sim_close;
	t->ctx = c;
	return 0;
}
