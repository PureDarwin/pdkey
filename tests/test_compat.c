/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * Firmware 1.0 -> 1.1 upgrade: boot a flash image written by the 1.0 core
 * under the current core, with power cuts at every write of the first
 * unlock, and check that the keys, the passphrase and the tries survive.
 * Usage: test_compat <1.0 flash image> <passphrase> <passphrase-mode 0|1>
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pdkey_core.h"
#include "pdkey_sim.h"
#include "pdkey-deps/monocypher-ed25519.h"

static pdkey_sim sim;
static int fails;
static uint8_t image[PDKEY_SIM_FLASH_SIZE];
static jmp_buf cut;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static uint8_t rp[PDKEY_MAX_PAYLOAD];
static size_t rl;

static int cmd(uint8_t c, const uint8_t *p, size_t n)
{
	static uint8_t req[PDKEY_MAX_FRAME], resp[PDKEY_MAX_FRAME];
	const uint8_t *pl;
	uint8_t st;
	size_t r = pdkey_core_handle(req, pdkey_frame_build(req, sizeof(req), c, p, n), resp, sizeof(resp));
	if (pdkey_frame_parse(resp, r, &st, &pl, &rl))
		return -1;
	memcpy(rp, pl, rl);
	return st;
}

static int unlock(const char *pass)
{
	uint8_t p[65];
	size_t l = strlen(pass);
	p[0] = (uint8_t)l;
	memcpy(p + 1, pass, l);
	return cmd(PDKEY_CMD_UNLOCK, p, 1 + l);
}

static void on_cut(void *u) { (void)u; longjmp(cut, 1); }

static void boot(int mode)
{
	pdkey_sim_setup(&sim);
	memcpy(sim.flash, image, sizeof(image));
	sim.plat.presence_mode = (uint8_t)mode;
	sim.cut_cb = on_cut;
	CHECK(pdkey_core_init(&sim.plat) == 0);
}

static void reboot_keep(void)
{
	CHECK(pdkey_core_init(&sim.plat) == 0);
}

int main(int argc, char **argv)
{
	if (argc != 4)
		return 2;
	const char *pass = argv[2];
	int mode = atoi(argv[3]);
	FILE *f = fopen(argv[1], "rb");
	if (!f || fread(image, 1, sizeof(image), f) != sizeof(image)) {
		perror(argv[1]);
		return 2;
	}
	fclose(f);

	/* boots with the 1.0 record: initialised, both keys, 5 tries */
	boot(mode);
	CHECK(cmd(PDKEY_CMD_STATUS, NULL, 0) == PDKEY_OK);
	CHECK(rp[0] == 1 && rp[3] == 5 && rp[4] == 1 && rp[5] == 1);
	uint8_t slot0 = 0, pub[32];
	CHECK(cmd(PDKEY_CMD_PUBKEY, &slot0, 1) == PDKEY_OK && rl == 32);
	memcpy(pub, rp, 32);

	/* power cut at each write of the first unlock under the new firmware */
	for (long budget = 0; budget < 4; budget++) {
		boot(mode);
		sim.program_budget = budget;
		if (setjmp(cut) == 0)
			unlock(pass);
		sim.program_budget = -1;
		reboot_keep();
		CHECK(cmd(PDKEY_CMD_STATUS, NULL, 0) == PDKEY_OK);
		CHECK(rp[0] == 1 && rp[4] == 1 && rp[5] == 1);
		CHECK(rp[3] >= 4); /* at most the interrupted try is spent */
		CHECK(cmd(PDKEY_CMD_PUBKEY, &slot0, 1) == PDKEY_OK && memcmp(rp, pub, 32) == 0);
		CHECK(unlock(pass) == PDKEY_OK);
		CHECK(cmd(PDKEY_CMD_STATUS, NULL, 0) == PDKEY_OK && rp[3] == 5);
		/* signs with the key 1.0 stored */
		uint8_t req[1 + 16] = { 0 };
		memcpy(req + 1, "upgrade-compat!!", 16);
		CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_OK && rl == 64);
		CHECK(crypto_ed25519_check(rp, pub, req + 1, 16) == 0);
		/* and keeps working across a normal reboot */
		reboot_keep();
		CHECK(unlock(pass) == PDKEY_OK);
	}
	printf("test_compat: %s\n", fails ? "FAILED" : "1.0 image boots, keys intact, power cuts safe");
	return fails ? 1 : 0;
}
