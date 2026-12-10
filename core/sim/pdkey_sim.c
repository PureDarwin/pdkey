/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
#include "pdkey_sim.h"

#include <stdio.h>
#include <string.h>

static int sim_read(void *ctx, uint32_t off, void *buf, size_t len)
{
	pdkey_sim *s = ctx;
	if (off > PDKEY_SIM_FLASH_SIZE || len > PDKEY_SIM_FLASH_SIZE - off)
		return -1;
	memcpy(buf, s->flash + off, len);
	return 0;
}

static int sim_erase(void *ctx, uint32_t off, size_t len)
{
	pdkey_sim *s = ctx;
	if (off % 4096u || len % 4096u || off > PDKEY_SIM_FLASH_SIZE ||
	    len > PDKEY_SIM_FLASH_SIZE - off)
		return -1;
	memset(s->flash + off, 0xFF, len);
	s->erases++;
	return 0;
}

static int sim_program(void *ctx, uint32_t off, const void *buf, size_t len)
{
	pdkey_sim *s = ctx;
	const uint8_t *b = buf;
	size_t i, n = len;

	if (off % 256u || len % 256u || off > PDKEY_SIM_FLASH_SIZE ||
	    len > PDKEY_SIM_FLASH_SIZE - off)
		return -1;
	if (s->program_budget == 0)
		n = len / 2;
	for (i = 0; i < n; i++)
		s->flash[off + i] &= b[i]; /* NOR: program only clears bits */
	if (s->program_budget == 0) {
		s->program_budget = -1;
		if (s->cut_cb)
			s->cut_cb(s->cut_user);
		return -1;
	}
	if (s->program_budget > 0)
		s->program_budget--;
	s->programs++;
	return 0;
}

static int sim_rng(void *ctx, uint8_t *buf, size_t len)
{
	FILE *f = fopen("/dev/urandom", "rb");
	size_t n;
	(void)ctx;
	if (!f)
		return -1;
	n = fread(buf, 1, len, f);
	fclose(f);
	return n == len ? 0 : -1;
}

static int sim_otp(void *ctx, uint8_t dsk[32])
{
	pdkey_sim *s = ctx;
	if (!s->otp_present)
		return 0;
	memcpy(dsk, s->dsk, 32);
	return 1;
}

static int sim_presence(void *ctx, uint32_t timeout_ms)
{
	pdkey_sim *s = ctx;
	s->presence_calls++;
	if (s->presence_cb)
		return s->presence_cb(s->presence_user, timeout_ms);
	return s->presence_answer;
}

static void sim_serial(void *ctx, uint8_t serial[8])
{
	pdkey_sim *s = ctx;
	memcpy(serial, s->serial, 8);
}

static uint32_t sim_now(void *ctx)
{
	pdkey_sim *s = ctx;
	return s->now_ms;
}

static int sim_ctr_read(void *ctx, uint32_t *count, uint32_t *max)
{
	pdkey_sim *s = ctx;
	if (!s->ctr_enabled)
		return 0;
	if (s->ctr_read_fails)
		return -1;
	*count = s->ctr_count;
	*max = s->ctr_max;
	return 1;
}

static int sim_ctr_burn(void *ctx)
{
	pdkey_sim *s = ctx;
	if (!s->ctr_enabled || s->ctr_count >= s->ctr_max)
		return -1;
	if (s->ctr_fail_burn) {
		s->ctr_fail_burn = 0;
		return -1;
	}
	if (s->ctr_burn_lies) {
		s->ctr_burn_lies = 0;
		s->ctr_count++; /* the bit is burnt, the caller is told it was not */
		return -1;
	}
	s->ctr_count++;
	return 0;
}

static uint8_t sim_stepping(void *ctx)
{
	pdkey_sim *s = ctx;
	return s->stepping;
}

void pdkey_sim_enable_counter(pdkey_sim *s, uint32_t max)
{
	s->ctr_enabled = 1;
	s->ctr_count = 0;
	s->ctr_max = max;
}

void pdkey_sim_setup(pdkey_sim *s)
{
	memset(s, 0, sizeof(*s));
	memset(s->flash, 0xFF, sizeof(s->flash));
	s->plat.ctx = s;
	s->plat.storage_size = PDKEY_SIM_FLASH_SIZE;
	s->plat.erase_size = 4096u;
	s->plat.storage_read = sim_read;
	s->plat.storage_erase = sim_erase;
	s->plat.storage_program = sim_program;
	s->plat.rng = sim_rng;
	s->plat.otp_dsk = sim_otp;
	s->plat.presence = sim_presence;
	s->plat.serial = sim_serial;
	s->plat.now_ms = sim_now;
	s->plat.ctr_read = sim_ctr_read;
	s->plat.ctr_burn = sim_ctr_burn;
	s->plat.stepping = sim_stepping;
	s->plat.presence_mode = PDKEY_PRESENCE_BUTTON;
	s->stepping = PDKEY_STEPPING_NONE;
	s->presence_answer = 1;
	s->program_budget = -1;
	memcpy(s->serial, "SIMPDKEY", 8);
}

void pdkey_sim_set_otp(pdkey_sim *s, const uint8_t dsk[32])
{
	s->otp_present = 1;
	memcpy(s->dsk, dsk, 32);
}

size_t pdkey_sim_transact(const uint8_t *req, size_t len, uint8_t *resp, size_t cap)
{
	return pdkey_core_handle(req, len, resp, cap);
}
