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
	if (cmd(PDKEY_CMD_STATUS, NULL, 0) != PDKEY_OK || resp_len != 16)
		return -1;
	return resp_payload[idx];
}

static void init_unlock(void)
{
	fresh();
	pin_cmd(PDKEY_CMD_INIT, "123456");
	pin_cmd(PDKEY_CMD_UNLOCK, "123456");
}

/* ---- tests ---- */

static void test_status_init(void)
{
	fresh();
	CHECK(status(0) == 0);
	CHECK(status(1) == 0);
	CHECK(status(3) == 5);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_NOT_INITIALISED);
	CHECK(pin_cmd(PDKEY_CMD_INIT, "12345") == PDKEY_BAD_LENGTH);
	CHECK(pin_cmd(PDKEY_CMD_INIT, "123456") == PDKEY_OK);
	CHECK(pin_cmd(PDKEY_CMD_INIT, "123456") == PDKEY_BAD_REQUEST);
	CHECK(status(0) == 1);
	CHECK(status(2) == 0);
	CHECK(slot_cmd(PDKEY_CMD_GENKEY, 0) == PDKEY_LOCKED);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "123456") == PDKEY_OK);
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
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "123456") == PDKEY_OK);
	CHECK(status(3) == 5);
	for (i = 0; i < 4; i++)
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_BAD_PIN);
	reboot(); /* the counter survives a reboot */
	CHECK(status(3) == 1);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "badpin") == PDKEY_WIPED);
	CHECK(status(0) == 0);
	CHECK(status(4) == 0);
	CHECK(status(3) == 5);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "123456") == PDKEY_NOT_INITIALISED);
	reboot();
	CHECK(status(0) == 0 && status(4) == 0);
	/* re-initialisable */
	CHECK(pin_cmd(PDKEY_CMD_INIT, "654321") == PDKEY_OK);
	CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "654321") == PDKEY_OK);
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
		pin_cmd(PDKEY_CMD_UNLOCK, "123456");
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
		uint8_t p[] = { 6, '1','2','3','4','5','6', 7, 'a','b','c','d','e','f','g' };
		CHECK(cmd(PDKEY_CMD_CHANGEPIN, p, sizeof(p)) == PDKEY_OK);
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "123456") == PDKEY_BAD_PIN);
		CHECK(pin_cmd(PDKEY_CMD_UNLOCK, "abcdefg") == PDKEY_OK);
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

	pin_cmd(PDKEY_CMD_UNLOCK, "123456");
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
	CHECK(pin_cmd(PDKEY_CMD_INIT, "123456") == PDKEY_OK);
	reboot();
	CHECK(status(0) == 1);
	/* other DSK: record does not authenticate */
	sim.dsk[0] ^= 1;
	reboot();
	CHECK(status(0) == 0);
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
	printf("%d failure(s)\n", failures);
	return failures ? 1 : 0;
}
