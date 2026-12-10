/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* Host unit tests for pdkey core against the simulated platform. */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pdkey_core.h"
#include "pdkey_sim.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "mbedtls/rsa.h"
#include "rsa_internal.h"

static pdkey_sim sim;
static int failures;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: CHECK failed: %s\n", \
	__FILE__, __LINE__, #c); failures++; return; } } while (0)

static uint8_t rbuf[PDKEY_MAX_FRAME];
static uint8_t resp_payload[PDKEY_MAX_PAYLOAD];
static size_t resp_len;

static int cmd(uint8_t c, const uint8_t *p, size_t plen)
{
	uint8_t req[PDKEY_MAX_FRAME];
	size_t n = pdkey_frame_build(req, sizeof(req), c, p, plen);
	size_t r;
	uint8_t st;
	const uint8_t *pl;

	if (n == 0)
		return -1;
	r = pdkey_core_handle(req, n, rbuf, sizeof(rbuf));
	if (pdkey_frame_parse(rbuf, r, &st, &pl, &resp_len) != 0)
		return -2;
	memcpy(resp_payload, pl, resp_len);
	return st;
}

static int pin_cmd(uint8_t c, const char *pin)
{
	uint8_t p[65];
	size_t l = strlen(pin);
	p[0] = (uint8_t)l;
	memcpy(p + 1, pin, l);
	return cmd(c, p, l + 1);
}

static const char PASS1[] = "correct horse battery staple";
static const char PASS2[] = "another quite long passphrase";
static const char PASS3[] = "six random words make a passphrase";

static int changepin(const char *o, const char *n)
{
	uint8_t p[2 + 2 * 64];
	size_t ol = strlen(o), nl = strlen(n);
	p[0] = (uint8_t)ol;
	memcpy(p + 1, o, ol);
	p[1 + ol] = (uint8_t)nl;
	memcpy(p + 2 + ol, n, nl);
	return cmd(PDKEY_CMD_CHANGEPIN, p, 2 + ol + nl);
}

static int slot_cmd(uint8_t c, uint8_t slot)
{
	return cmd(c, &slot, 1);
}

static void fresh(void)
{
	pdkey_sim_setup(&sim);
	pdkey_core_init(&sim.plat);
}

static void reboot(void)
{
	pdkey_core_init(&sim.plat);
}

static int status(int idx)
{
	if (cmd(PDKEY_CMD_STATUS, NULL, 0) != PDKEY_OK || resp_len != PDKEY_STATUS_LEN)
		return -1;
	return resp_payload[idx];
}

static void init_unlock(void)
{
	fresh();
	pin_cmd(PDKEY_CMD_INIT, PASS1);
	pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
}

/* ---- tests ---- */

static void test_status_init(void)
{
	fresh();
	CHECK(status(0) == 0);
	CHECK(status(1) == 0);
	CHECK(status(3) == 5);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_NOT_INITIALISED);
	CHECK(pin_cmd(PDKEY_CMD_INIT, "nineteen bytes long") == PDKEY_PIN_TOO_SHORT);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_OK);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_BAD_REQUEST);
	CHECK(status(0) == 1);
	CHECK(status(2) == 0);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_LOCKED);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(status(2) == 1);
	CHECK(cmd(PDKEY_CMD_LOCK, NULL, 0) == PDKEY_OK);
	CHECK(status(2) == 0);
	reboot();
	CHECK(status(0) == 1);
}

static void test_pin_wipe(void)
{
	int i;
	init_unlock();
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	for (i = 4; i >= 1; i--) {
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_BAD_PIN);
		CHECK(resp_len == 1 && resp_payload[0] == i);
		CHECK(status(2) == 0);
	}
	/* a correct PIN restores the counter */
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(status(3) == 5);
	for (i = 0; i < 4; i++)
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_BAD_PIN);
	reboot(); /* the counter survives a reboot */
	CHECK(status(3) == 1);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_WIPED);
	CHECK(status(0) == 0);
	CHECK(status(4) == 0);
	CHECK(status(3) == 5);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_NOT_INITIALISED);
	reboot();
	CHECK(status(0) == 0 && status(4) == 0);
	/* re-initialisable */
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS2) == PDKEY_OK);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS2) == PDKEY_OK);
	CHECK(slot_cmd(PDKEY_CMD_PUBKEY, 0) == PDKEY_NO_KEY);
}

static jmp_buf cut_jmp;
static void on_cut(void *u) { (void)u; longjmp(cut_jmp, 1); }

static void test_power_cut(void)
{
	init_unlock();
	sim.cut_cb = on_cut;

	/* cut during the restore write after a correct PIN: counter stays 4 */
	sim.program_budget = 1;
	if (setjmp(cut_jmp) == 0) {
		pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
		CHECK(!"power cut did not happen");
	}
	reboot();
	CHECK(status(0) == 1);
	CHECK(status(3) == 4);

	/* cut during the decrement write: old copy intact, PIN not checked */
	sim.program_budget = 0;
	if (setjmp(cut_jmp) == 0) {
		pin_cmd(PDKEY_CMD_UNLOCK, "badpin");
		CHECK(!"power cut did not happen");
	}
	reboot();
	CHECK(status(0) == 1);
	CHECK(status(3) == 4);

	/* cut right after the decrement of a wrong PIN, repeatedly: no free guesses */
	{
		int k;
		for (k = 0; k < 3; k++) {
			sim.program_budget = 1; /* decrement ok, any later write is cut */
			if (setjmp(cut_jmp) == 0)
				pin_cmd(PDKEY_CMD_UNLOCK, "badpin");
			reboot();
		}
		CHECK(status(3) == 1);
	}
	/* last guess wrong, cut during the wipe write: reboot finishes the wipe */
	sim.program_budget = 1;
	if (setjmp(cut_jmp) == 0) {
		pin_cmd(PDKEY_CMD_UNLOCK, "badpin");
		CHECK(!"power cut did not happen");
	}
	reboot();
	CHECK(status(0) == 0);
	sim.cut_cb = NULL;
}

static void test_ed25519(void)
{
	static const uint8_t msg[] = "SSHSIG test blob";
	uint8_t req[1 + sizeof(msg)], pub[32];

	init_unlock();
	CHECK(slot_cmd(PDKEY_CMD_SIGN, 0) == PDKEY_NO_KEY);
	sim.presence_answer = 0;
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_CONFIRM_TIMEOUT);
	CHECK(status(4) == 0);
	sim.presence_answer = 1;
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	CHECK(resp_len == 32);
	memcpy(pub, resp_payload, 32);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_SLOT_FULL);
	req[0] = 0;
	memcpy(req + 1, msg, sizeof(msg));
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_OK);
	CHECK(resp_len == 64);
	CHECK(crypto_ed25519_check(resp_payload, pub, msg, sizeof(msg)) == 0);
	CHECK(crypto_ed25519_check(resp_payload, pub, msg, sizeof(msg) - 1) != 0);

	/* locked: no signature */
	cmd(PDKEY_CMD_LOCK, NULL, 0);
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_LOCKED);
	/* PUBKEY works while locked and after a reboot */
	reboot();
	CHECK(slot_cmd(PDKEY_CMD_PUBKEY, 0) == PDKEY_OK);
	CHECK(resp_len == 32 && memcmp(resp_payload, pub, 32) == 0);

	/* CHANGEPIN keeps the key usable */
	{
		CHECK(changepin("x", "short new pin") == PDKEY_PIN_TOO_SHORT);
		CHECK(status(3) == 5); /* refused before any try was spent */
		CHECK(changepin(PASS1, PASS3) == PDKEY_OK);
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_BAD_PIN);
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS3) == PDKEY_OK);
		CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_OK);
		CHECK(crypto_ed25519_check(resp_payload, pub, msg, sizeof(msg)) == 0);
	}
	CHECK(slot_cmd(PDKEY_CMD_DELETE, 0) == PDKEY_OK);
	CHECK(slot_cmd(PDKEY_CMD_PUBKEY, 0) == PDKEY_NO_KEY);
}

static void test_ed25519_import(void)
{
	uint8_t req[33], sk[64], pub[32], seed[32];
	int i;

	init_unlock();
	for (i = 0; i < 32; i++)
		req[1 + i] = (uint8_t)(i * 7 + 1);
	req[0] = 0;
	memcpy(seed, req + 1, 32);
	crypto_ed25519_key_pair(sk, pub, seed);
	CHECK(cmd(PDKEY_CMD_IMPORT, req, 33) == PDKEY_OK);
	CHECK(resp_len == 32 && memcmp(resp_payload, pub, 32) == 0);
	CHECK(slot_cmd(PDKEY_CMD_PUBKEY, 0) == PDKEY_OK);
	CHECK(resp_len == 32 && memcmp(resp_payload, pub, 32) == 0);
	CHECK(cmd(PDKEY_CMD_IMPORT, req, 33) == PDKEY_SLOT_FULL);
}

static int test_rng(void *u, unsigned char *b, size_t n)
{
	(void)u;
	return sim.plat.rng(sim.plat.ctx, b, n);
}

static const uint8_t DI[19] = {
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};

static int rsa_verify(const uint8_t *pubresp, const uint8_t di[51], const uint8_t *sig)
{
	mbedtls_rsa_context v;
	uint8_t e_be[4];
	uint32_t e;
	int r;

	e = (uint32_t)pubresp[258] | ((uint32_t)pubresp[259] << 8) |
	    ((uint32_t)pubresp[260] << 16) | ((uint32_t)pubresp[261] << 24);
	e_be[0] = (uint8_t)(e >> 24); e_be[1] = (uint8_t)(e >> 16);
	e_be[2] = (uint8_t)(e >> 8); e_be[3] = (uint8_t)e;
	mbedtls_rsa_init(&v);
	r = mbedtls_rsa_import_raw(&v, pubresp + 2, 256, NULL, 0, NULL, 0, NULL, 0, e_be, 4);
	if (r == 0)
		r = mbedtls_rsa_complete(&v);
	if (r == 0)
		r = mbedtls_rsa_pkcs1_verify(&v, MBEDTLS_MD_NONE, 51, di, sig);
	mbedtls_rsa_free(&v);
	return r;
}

static void test_rsa(void)
{
	mbedtls_rsa_context k;
	static uint8_t der[1400], req[1400], pub[262], di[51], sig[256];
	unsigned char *p = der + sizeof(der);
	int dlen, i;

	init_unlock();
	mbedtls_rsa_init(&k);
	CHECK(mbedtls_rsa_gen_key(&k, test_rng, NULL, 2048, 65537) == 0);
	dlen = mbedtls_rsa_write_key(&k, der, &p);
	CHECK(dlen > 0);
	req[0] = 1;
	memcpy(req + 1, p, (size_t)dlen);
	CHECK(cmd(PDKEY_CMD_IMPORT, req, (size_t)dlen + 1) == PDKEY_OK);
	CHECK(resp_len == 262);
	memcpy(pub, resp_payload, 262);
	CHECK(pub[0] == 0 && pub[1] == 1); /* u16 256 little-endian */
	CHECK(pub[258] == 0x01 && pub[259] == 0x00 && pub[260] == 0x01 && pub[261] == 0);
	{
		uint8_t n[256];
		CHECK(mbedtls_rsa_export_raw(&k, n, 256, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
		CHECK(memcmp(n, pub + 2, 256) == 0);
	}
	mbedtls_rsa_free(&k);

	/* IMPORT then PUBKEY round trip, across a reboot */
	reboot();
	CHECK(slot_cmd(PDKEY_CMD_PUBKEY, 1) == PDKEY_OK);
	CHECK(resp_len == 262 && memcmp(resp_payload, pub, 262) == 0);

	pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
	memcpy(di, DI, 19);
	for (i = 0; i < 32; i++)
		di[19 + i] = (uint8_t)i;
	req[0] = 1;
	memcpy(req + 1, di, 51);
	CHECK(cmd(PDKEY_CMD_SIGN, req, 52) == PDKEY_OK);
	CHECK(resp_len == 256);
	memcpy(sig, resp_payload, 256);
	CHECK(rsa_verify(pub, di, sig) == 0);
	di[50] ^= 1;
	CHECK(rsa_verify(pub, di, sig) != 0);
	/* not a SHA-256 DigestInfo */
	req[1] ^= 0xff;
	CHECK(cmd(PDKEY_CMD_SIGN, req, 52) == PDKEY_BAD_REQUEST);
	CHECK(cmd(PDKEY_CMD_SIGN, req, 40) == PDKEY_BAD_LENGTH);
	/* garbage DER */
	CHECK(slot_cmd(PDKEY_CMD_DELETE, 1) == PDKEY_OK);
	memset(req + 1, 0x30, 100);
	CHECK(cmd(PDKEY_CMD_IMPORT, req, 101) == PDKEY_BAD_REQUEST);
}

static void test_rsa_genkey(void)
{
	static uint8_t req[52], pub[262];
	int i;

	init_unlock();
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 1) == PDKEY_OK);
	CHECK(resp_len == 262);
	memcpy(pub, resp_payload, 262);
	req[0] = 1;
	memcpy(req + 1, DI, 19);
	for (i = 0; i < 32; i++)
		req[20 + i] = (uint8_t)(0xA0 + i);
	CHECK(cmd(PDKEY_CMD_SIGN, req, 52) == PDKEY_OK);
	CHECK(rsa_verify(pub, req + 1, resp_payload) == 0);
}

static void test_bad_frames(void)
{
	uint8_t req[64], resp[64];
	size_t n, r;
	uint8_t st;
	const uint8_t *pl;
	size_t pll;

	fresh();
	n = pdkey_frame_build(req, sizeof(req), PDKEY_CMD_STATUS, NULL, 0);
	CHECK(n == 8);
	/* good frame */
	r = pdkey_core_handle(req, n, resp, sizeof(resp));
	CHECK(pdkey_frame_parse(resp, r, &st, &pl, &pll) == 0 && st == PDKEY_OK);
	/* crc corrupted */
	req[6] ^= 1;
	r = pdkey_core_handle(req, n, resp, sizeof(resp));
	CHECK(pdkey_frame_parse(resp, r, &st, &pl, &pll) == 0 && st == PDKEY_BAD_REQUEST && pll == 0);
	req[6] ^= 1;
	/* payload byte corrupted */
	{
		uint8_t pp[2] = { 6, 'x' };
		n = pdkey_frame_build(req, sizeof(req), PDKEY_CMD_UNLOCK, pp, 2);
		req[9] ^= 0x40;
		r = pdkey_core_handle(req, n, resp, sizeof(resp));
		CHECK(pdkey_frame_parse(resp, r, &st, &pl, &pll) == 0 && st == PDKEY_BAD_REQUEST);
	}
	/* bad magic */
	n = pdkey_frame_build(req, sizeof(req), PDKEY_CMD_STATUS, NULL, 0);
	req[0] = 0x51;
	r = pdkey_core_handle(req, n, resp, sizeof(resp));
	CHECK(pdkey_frame_parse(resp, r, &st, &pl, &pll) == 0 && st == PDKEY_BAD_REQUEST);
	/* truncated */
	n = pdkey_frame_build(req, sizeof(req), PDKEY_CMD_STATUS, NULL, 0);
	r = pdkey_core_handle(req, n - 1, resp, sizeof(resp));
	CHECK(pdkey_frame_parse(resp, r, &st, &pl, &pll) == 0 && st == PDKEY_BAD_LENGTH);
	/* unknown command */
	n = pdkey_frame_build(req, sizeof(req), 0x7f, NULL, 0);
	r = pdkey_core_handle(req, n, resp, sizeof(resp));
	CHECK(pdkey_frame_parse(resp, r, &st, &pl, &pll) == 0 && st == PDKEY_BAD_REQUEST);
	/* crc reference value: CRC-16/CCITT-FALSE("123456789") = 0x29B1 */
	CHECK(pdkey_crc16((const uint8_t *)"123456789", 9) == 0x29B1);
	CHECK(pdkey_frame_expected_len(req, 6) == 8);
}

static void test_flash_tamper(void)
{
	init_unlock();
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	/* corrupt both copies: device comes up uninitialised, not with junk */
	sim.flash[100] ^= 1;
	sim.flash[32768 + 100] ^= 1;
	reboot();
	CHECK(status(0) == 0);
}

static void test_otp(void)
{
	uint8_t d[32];
	memset(d, 0x5a, 32);
	pdkey_sim_setup(&sim);
	pdkey_sim_set_otp(&sim, d);
	pdkey_core_init(&sim.plat);
	CHECK(status(1) == 1);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_OK);
	reboot();
	CHECK(status(0) == 1);
	/* other DSK: record does not authenticate */
	sim.dsk[0] ^= 1;
	reboot();
	CHECK(status(0) == 0);
}

static int status16(int idx)
{
	if (cmd(PDKEY_CMD_STATUS, NULL, 0) != PDKEY_OK || resp_len != PDKEY_STATUS_LEN)
		return -1;
	return resp_payload[idx] | (resp_payload[idx + 1] << 8);
}

static void init_unlock_ctr(uint32_t max)
{
	pdkey_sim_setup(&sim);
	pdkey_sim_enable_counter(&sim, max);
	pdkey_core_init(&sim.plat);
	pin_cmd(PDKEY_CMD_INIT, PASS1);
	pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
}

static void test_otp_replay(void)
{
	static uint8_t snap[PDKEY_SIM_FLASH_SIZE];
	int i;

	init_unlock_ctr(1000);
	CHECK(sim.ctr_count == 1);
	CHECK(status16(18) == 999);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	memcpy(snap, sim.flash, sizeof(snap)); /* tries 5, key present */
	for (i = 0; i < 3; i++)
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_BAD_PIN);
	CHECK(sim.ctr_count == 4);
	/* roll the flash back: OTP says 3 tries were used since */
	memcpy(sim.flash, snap, sizeof(snap));
	reboot();
	CHECK(status(0) == 1);
	CHECK(status(3) == 2);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_BAD_PIN);
	CHECK(resp_payload[0] == 1);
	/* replay again: still only 1 */
	memcpy(sim.flash, snap, sizeof(snap));
	reboot();
	CHECK(status(3) == 1);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_WIPED);
	CHECK(status(0) == 0);
	/* replaying the pre-wipe record after the wipe: no tries, wiped at boot */
	memcpy(sim.flash, snap, sizeof(snap));
	reboot();
	CHECK(status(0) == 0);
	CHECK(status(4) == 0);
	/* a correct PIN resets the window */
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_OK);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_BAD_PIN);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(status(3) == 5);
	reboot();
	CHECK(status(3) == 5);
}

static void test_otp_power_cut(void)
{
	uint32_t c;

	init_unlock_ctr(1000);
	sim.cut_cb = on_cut;
	/* burn done, flash write cut: the try is consumed, even for a good PIN */
	c = sim.ctr_count;
	sim.program_budget = 0;
	if (setjmp(cut_jmp) == 0) {
		pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
		CHECK(!"power cut did not happen");
	}
	CHECK(sim.ctr_count == c + 1);
	reboot();
	CHECK(status(3) == 4);
	/* cut also during the restore write after a correct PIN: still 4 - 1 */
	sim.program_budget = 1;
	if (setjmp(cut_jmp) == 0) {
		pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
		CHECK(!"power cut did not happen");
	}
	reboot();
	CHECK(status(3) == 3);
	sim.cut_cb = NULL;
	/* a failed burn: no PIN check at all, not even a correct one */
	c = sim.ctr_count;
	sim.ctr_fail_burn = 1;
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_INTERNAL);
	CHECK(status(2) == 0);
	CHECK(sim.ctr_count == c);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(status(3) == 5);
}

static void test_otp_exhaustion(void)
{
	int i;

	init_unlock_ctr(6); /* INIT, then 1 bit used by UNLOCK */
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	for (i = 0; i < 5; i++)
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(sim.ctr_count == 6);
	CHECK(status16(18) == 0);
	/* no bit left: fail closed, wipe, even with the right PIN */
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_WIPED);
	CHECK(status(0) == 0 && status(4) == 0);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_WIPED);
	reboot();
	CHECK(status(0) == 0);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_WIPED);
}

static void test_exhaustion_at_boot(void)
{
	init_unlock_ctr(3);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	sim.ctr_count = 3; /* used up elsewhere (or bits set by an attacker) */
	reboot();
	CHECK(status(0) == 0 && status(4) == 0);
}

static void test_otp_burn_fault(void)
{
	uint8_t req[5] = { 0, 'a', 'b', 'c', 'd' };

	init_unlock_ctr(1000);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	/* burn succeeds physically but reports failure, during a correct UNLOCK */
	sim.ctr_burn_lies = 1;
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_INTERNAL);
	CHECK(status(2) == 0);                        /* locked by the fault */
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_LOCKED);
	/* no reboot: the next attempt first folds in the lost bit */
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "wrong passphrase") == PDKEY_BAD_PIN);
	CHECK(resp_payload[0] == 3);                  /* 5 - lost bit - this try */
	/* counter unreadable: refuse everything, stay refused, no burn */
	sim.ctr_read_fails = 1;
	sim.ctr_burn_lies = 1;
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_INTERNAL);
	{
		uint32_t c = sim.ctr_count;
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_INTERNAL);
		CHECK(changepin(PASS1, PASS3) == PDKEY_INTERNAL);
		CHECK(sim.ctr_count == c);            /* nothing burnt, nothing checked */
	}
	/* the counter reads again: reconciled, then a correct UNLOCK works */
	sim.ctr_read_fails = 0;
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(status(3) == 5);
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_OK);
}

static void test_no_stale_copy(void)
{
	uint8_t a[4], b[4];

	init_unlock();
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	CHECK(slot_cmd(PDKEY_CMD_DELETE, 0) == PDKEY_OK);
	/* only the current copy holds a record; the other is erased */
	memcpy(a, sim.flash, 4);
	memcpy(b, sim.flash + PDKEY_SIM_FLASH_SIZE / 2, 4);
	CHECK((a[0] == 0xFF) != (b[0] == 0xFF));
	reboot();
	CHECK(status(4) == 0);                        /* the deleted key stays deleted */
}

static void sign0(int expect)
{
	uint8_t req[5] = { 0, 'a', 'b', 'c', 'd' };
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == expect);
}

#define MIN_MS (60u * 1000u)

static void test_idle_lock(void)
{
	init_unlock();
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	sim.now_ms = 4 * MIN_MS;
	sign0(PDKEY_OK);             /* restarts the idle timer */
	CHECK(status16(16) == 300);
	sim.now_ms = 8 * MIN_MS;     /* 4 min idle: STATUS does not refresh */
	CHECK(status(2) == 1);
	CHECK(status16(16) == 60);
	sim.now_ms = 9 * MIN_MS - 1;
	CHECK(status(2) == 1);
	sim.now_ms = 9 * MIN_MS;
	CHECK(status(2) == 0);
	CHECK(status16(16) == 0);
	sign0(PDKEY_LOCKED);
	/* poll() alone locks too */
	pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
	sim.now_ms += 6 * MIN_MS;
	pdkey_core_poll();
	sim.now_ms -= 6 * MIN_MS;    /* even if the clock was read again earlier */
	CHECK(status(2) == 0);
}

static void test_absolute_lock(void)
{
	uint32_t t;

	init_unlock();
	sim.now_ms = 0xFFFFFFFFu - 10u * MIN_MS; /* also crosses the 2^32 wrap */
	pin_cmd(PDKEY_CMD_UNLOCK, PASS1);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	for (t = 1; t < 8; t++) {
		sim.now_ms += 4 * MIN_MS;    /* used every 4 minutes */
		sign0(PDKEY_OK);
	}
	CHECK(status(2) == 1);           /* 28 min */
	CHECK(status16(16) == 120);
	sim.now_ms += 2 * MIN_MS - 1;
	CHECK(status(2) == 1);
	sim.now_ms += 1;                 /* 30 min since UNLOCK */
	sign0(PDKEY_LOCKED);
	CHECK(status(2) == 0);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	sign0(PDKEY_OK);
}

static void test_passphrase_rules(void)
{
	fresh();
	CHECK(status(20) == PDKEY_STEPPING_NONE);
	sim.stepping = 2;
	CHECK(status(20) == 2);
	CHECK(pin_cmd(PDKEY_CMD_INIT, "nineteen bytes long") == PDKEY_PIN_TOO_SHORT);
	CHECK(status(0) == 0);
	CHECK(pin_cmd(PDKEY_CMD_INIT, "twenty bytes long ok") == PDKEY_OK);
	/* UNLOCK takes any length and does not reveal the rule */
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "x") == PDKEY_BAD_PIN);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "short") == PDKEY_BAD_PIN);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "twenty bytes long ok") == PDKEY_OK);
	{
		uint8_t z = 0;
		CHECK(cmd(PDKEY_CMD_UNLOCK, &z, 1) == PDKEY_BAD_LENGTH);
	}
}

static void test_passphrase_mode(void)
{
	uint8_t req[5] = { 0, 'a', 'b', 'c', 'd' };

	pdkey_sim_setup(&sim);
	sim.plat.presence_mode = PDKEY_PRESENCE_PASSPHRASE;
	pdkey_core_init(&sim.plat);
	CHECK(status(21) == PDKEY_PRESENCE_PASSPHRASE);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_OK);
	/* no unlock: refused */
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_LOCKED);
	/* one operation per unlock, no button involved */
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	CHECK(status(2) == 0);
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_LOCKED);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_OK);
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_LOCKED);
	/* a failed operation also uses up the unlock */
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_SLOT_FULL);
	CHECK(status(2) == 0);
	/* an unused unlock lapses after 5 s */
	sim.now_ms = 1000;
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	sim.now_ms += PDKEY_ONE_OP_UNLOCK_MS - 1;
	CHECK(status(2) == 1);
	sim.now_ms += 1;
	CHECK(status(2) == 0);
	CHECK(cmd(PDKEY_CMD_SIGN, req, sizeof(req)) == PDKEY_LOCKED);
	/* CHANGEPIN still needs the old passphrase, no button */
	CHECK(changepin(PASS2, PASS3) == PDKEY_BAD_PIN);
	CHECK(changepin(PASS1, PASS3) == PDKEY_OK);
	CHECK(sim.presence_calls == 0);
	/* the wrong-passphrase wipe still applies */
	{
		int i;
		for (i = 0; i < 4; i++)
			CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_BAD_PIN);
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_WIPED);
	}
}

static void test_button_mode_status(void)
{
	fresh();
	CHECK(status(21) == PDKEY_PRESENCE_BUTTON);
	CHECK(pin_cmd(PDKEY_CMD_INIT, PASS1) == PDKEY_OK);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, PASS1) == PDKEY_OK);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_OK);
	CHECK(status(2) == 1); /* button mode: still unlocked after an operation */
	CHECK(sim.presence_calls == 1);
}

int main(void)
{
#define RUN(t) do { int f = failures; t(); printf("%-22s %s\n", #t, f == failures ? "ok" : "FAIL"); } while (0)
	RUN(test_bad_frames);
	RUN(test_status_init);
	RUN(test_pin_wipe);
	RUN(test_power_cut);
	RUN(test_ed25519);
	RUN(test_ed25519_import);
	RUN(test_rsa);
	RUN(test_rsa_genkey);
	RUN(test_flash_tamper);
	RUN(test_otp);
	RUN(test_otp_replay);
	RUN(test_otp_power_cut);
	RUN(test_otp_exhaustion);
	RUN(test_exhaustion_at_boot);
	RUN(test_otp_burn_fault);
	RUN(test_no_stale_copy);
	RUN(test_idle_lock);
	RUN(test_absolute_lock);
	RUN(test_passphrase_rules);
	RUN(test_passphrase_mode);
	RUN(test_button_mode_status);
	printf("%d failure(s)\n", failures);
	return failures ? 1 : 0;
}
