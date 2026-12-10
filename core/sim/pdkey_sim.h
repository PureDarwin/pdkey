/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * Simulated pdkey platform for host builds: RAM flash, fixed or absent OTP
 * DSK, OS RNG, controllable user presence, optional power-cut injection.
 */
#ifndef PDKEY_SIM_H
#define PDKEY_SIM_H

#include "pdkey_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PDKEY_SIM_FLASH_SIZE (64u * 1024u)

typedef struct pdkey_sim {
	pdkey_platform plat;              /* pass &sim.plat to pdkey_core_init */
	uint8_t flash[PDKEY_SIM_FLASH_SIZE];

	int otp_present;                  /* 1: otp_dsk returns `dsk` */
	uint8_t dsk[32];

	/* presence: if `presence_cb` is set it decides, else `presence_answer` */
	int (*presence_cb)(void *user, uint32_t timeout_ms);
	void *presence_user;
	int presence_answer;              /* default 1 = pressed */
	unsigned presence_calls;

	/*
	 * Power cut: when program_budget reaches 0 the next program writes
	 * only its first half, then cut_cb is called (it should longjmp out).
	 * -1 = never cut.
	 */
	long program_budget;
	void (*cut_cb)(void *user);
	void *cut_user;

	/*
	 * OTP attempt counter: off by default (development mode). When
	 * ctr_enabled, ctr_count bits of ctr_max are burnt. ctr_fail_burn
	 * makes the next burn fail without burning.
	 */
	int ctr_enabled;
	uint32_t ctr_count, ctr_max;
	int ctr_fail_burn;
	int ctr_burn_lies;   /* next burn burns the bit but reports failure */
	int ctr_read_fails;  /* counter reads fail while set */

	/* clock: milliseconds, set by the test */
	uint32_t now_ms;

	uint8_t stepping;                 /* STATUS chip_stepping, default NONE */

	unsigned programs, erases;
	uint8_t serial[8];
} pdkey_sim;

/* Fill in callbacks, erase flash, no OTP DSK, presence pressed. */
void pdkey_sim_setup(pdkey_sim *s);

/* Enable the OTP attempt counter with `max` bits, none burnt. */
void pdkey_sim_enable_counter(pdkey_sim *s, uint32_t max);

/* Load fixed OTP DSK (provisioned = 1). */
void pdkey_sim_set_otp(pdkey_sim *s, const uint8_t dsk[32]);

/*
 * Convenience for in-process transports: one request frame in, one
 * response frame out (calls pdkey_core_handle).
 */
size_t pdkey_sim_transact(const uint8_t *req, size_t len, uint8_t *resp, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
