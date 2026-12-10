/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * pdkey core: frame handling, PIN logic, encrypted slot storage, signing.
 * See PROTOCOL.md (including its "Decisions" section).
 */
#include "pdkey_core.h"

#include <string.h>

#include "monocypher.h"
#include "monocypher-ed25519.h"

#include "mbedtls/rsa.h"
#include "mbedtls/bignum.h"
#include "rsa_internal.h" /* mbedtls_rsa_parse_key / mbedtls_rsa_write_key */

/* ---- tunables ---------------------------------------------------------- */

#ifndef PDKEY_ARGON2_BLOCKS
#define PDKEY_ARGON2_BLOCKS 256u /* KiB of work area, see Decisions */
#endif
/*
 * Passes for NEW passphrases. Estimated ~22.7 ms per pass on the RP2350 M33
 * at 150 MHz (about 13k cycles per 1 KiB block, 256 blocks), so 72 passes
 * is about 1.6 s per UNLOCK. Existing records keep the parameters they were
 * sealed with (stored in the record), so changing this never locks anyone out.
 */
#ifndef PDKEY_ARGON2_PASSES
#define PDKEY_ARGON2_PASSES 72u
#endif

#define RSA_BITS        2048
#define RSA_BYTES       256u
#define RSA_DER_MAX     1280u
#define ED_MSG_MAX      1000u

/* ---- persistent record ------------------------------------------------- */

#define REC_MAGIC   0x524b4450u /* "PDKR" little-endian */
#define REC_VERSION 3u
#define REC_SIZE    2048u       /* bytes programmed per copy, multiple of 256 */

/* Only uint8_t members, so there is no padding and the layout is fixed. */
struct rec {
	uint8_t magic[4];
	uint8_t version[4];
	uint8_t generation[4];
	uint8_t initialised;
	uint8_t tries_left;
	uint8_t present[2];
	uint8_t has_flash_dsk;
	uint8_t pad0[3];
	uint8_t otp_base[4];     /* OTP attempt count at which tries_left was valid */
	uint8_t flash_dsk[32];   /* only used while OTP is not provisioned */
	uint8_t salt[16];
	uint8_t kdf_blocks[4];   /* Argon2i parameters the MK was sealed with */
	uint8_t kdf_passes[4];
	/* master key wrapped under KEK = BLAKE2b(DSK || Argon2i(PIN, salt)) */
	uint8_t mk_nonce[24];
	uint8_t mk_mac[16];
	uint8_t mk_ct[32];
	/* slot 0: Ed25519 seed under MK */
	uint8_t s0_nonce[24];
	uint8_t s0_mac[16];
	uint8_t s0_ct[32];
	uint8_t s0_pub[32];
	/* slot 1: RSA private key DER under MK */
	uint8_t s1_len[2];
	uint8_t pad1[2];
	uint8_t s1_nonce[24];
	uint8_t s1_mac[16];
	uint8_t s1_ct[RSA_DER_MAX];
	uint8_t s1_n[RSA_BYTES];
	uint8_t s1_e[4];
	/* BLAKE2b-256 keyed with the DSK over everything above */
	uint8_t tag[32];
};

typedef char rec_fits[(sizeof(struct rec) <= REC_SIZE) ? 1 : -1];

/* ---- state -------------------------------------------------------------- */

static const pdkey_platform *P;
static struct rec R;            /* current committed record (plaintext metadata) */
static uint32_t cur_copy;        /* 0 or 1: copy holding R, 2 = none yet */
static uint8_t dsk[32];
static int provisioned;
static int unlocked;
static int broken; /* storage or OTP unreadable: refuse everything */

/* OTP attempt counter (rollback protection), see Decisions */
static int ctr_present;
static uint32_t ctr_cur, ctr_max;
/*
 * Set after any failed burn or counter read: the OTP may hold bits the RAM
 * state does not know about. Every PIN check and key operation is refused
 * until the counter has been re-read and folded into tries_left.
 */
static int ctr_bad;

/* auto-lock clock */
static uint32_t t_unlock, t_active;
static uint8_t mk[32];

static uint8_t recbuf[REC_SIZE];
static uint8_t verifybuf[256];
static uint64_t argon_work[PDKEY_ARGON2_BLOCKS * 128u];

/* ---- small helpers ------------------------------------------------------ */

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | (p[1] << 8));
}

uint16_t pdkey_crc16(const uint8_t *data, size_t len)
{
	uint16_t crc = 0xFFFFu;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		crc ^= (uint16_t)data[i] << 8;
		for (b = 0; b < 8; b++)
			crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u)
			                      : (uint16_t)(crc << 1);
	}
	return crc;
}

static uint16_t frame_crc(const uint8_t *hdr, const uint8_t *payload, size_t plen)
{
	/* crc over header bytes 0..5 then the payload */
	uint8_t tmp[6];
	uint16_t crc = 0xFFFFu;
	size_t i;
	int b;

	memcpy(tmp, hdr, 6);
	for (i = 0; i < 6 + plen; i++) {
		uint8_t c = i < 6 ? tmp[i] : payload[i - 6];
		crc ^= (uint16_t)c << 8;
		for (b = 0; b < 8; b++)
			crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u)
			                      : (uint16_t)(crc << 1);
	}
	return crc;
}

size_t pdkey_frame_build(uint8_t *out, size_t cap, uint8_t cmd_or_status,
                         const uint8_t *payload, size_t plen)
{
	if (plen > PDKEY_MAX_PAYLOAD || cap < PDKEY_HDR_LEN + plen)
		return 0;
	out[0] = PDKEY_MAGIC;
	out[1] = PDKEY_VERSION;
	out[2] = cmd_or_status;
	out[3] = 0;
	put16(out + 4, (uint16_t)plen);
	if (plen)
		memmove(out + PDKEY_HDR_LEN, payload, plen);
	put16(out + 6, frame_crc(out, out + PDKEY_HDR_LEN, plen));
	return PDKEY_HDR_LEN + plen;
}

int pdkey_frame_parse(const uint8_t *in, size_t len, uint8_t *cmd,
                      const uint8_t **payload, size_t *plen)
{
	size_t l;

	if (len < PDKEY_HDR_LEN)
		return PDKEY_BAD_LENGTH;
	if (in[0] != PDKEY_MAGIC || in[1] != PDKEY_VERSION || in[3] != 0)
		return PDKEY_BAD_REQUEST;
	l = get16(in + 4);
	if (l > PDKEY_MAX_PAYLOAD || len != PDKEY_HDR_LEN + l)
		return PDKEY_BAD_LENGTH;
	if (get16(in + 6) != frame_crc(in, in + PDKEY_HDR_LEN, l))
		return PDKEY_BAD_REQUEST;
	*cmd = in[2];
	*payload = in + PDKEY_HDR_LEN;
	*plen = l;
	return 0;
}

size_t pdkey_frame_expected_len(const uint8_t *hdr, size_t have)
{
	size_t l;

	if (have < 6 || hdr[0] != PDKEY_MAGIC || hdr[1] != PDKEY_VERSION)
		return 0;
	l = get16(hdr + 4);
	if (l > PDKEY_MAX_PAYLOAD)
		return 0;
	return PDKEY_HDR_LEN + l;
}

/* ---- RNG adaptor for Mbed TLS ------------------------------------------- */

static int rng_ok = 1;

static int mbed_rng(void *unused, unsigned char *buf, size_t len)
{
	(void)unused;
	if (P->rng(P->ctx, buf, len) != 0) {
		rng_ok = 0;
		return -1;
	}
	return 0;
}

static int rng(uint8_t *buf, size_t len)
{
	return P->rng(P->ctx, buf, len);
}

/* ---- record storage ----------------------------------------------------- */

static void rec_tag(const struct rec *r, const uint8_t key[32], uint8_t out[32])
{
	crypto_blake2b_keyed(out, 32, key, 32, (const uint8_t *)r,
	                     offsetof(struct rec, tag));
}

static int rec_valid(const struct rec *r, const uint8_t key_otp[32], int have_otp)
{
	uint8_t t[32];
	const uint8_t *key;

	if (get32(r->magic) != REC_MAGIC || get32(r->version) != REC_VERSION)
		return 0;
	if (have_otp)
		key = key_otp;
	else if (r->has_flash_dsk == 1)
		key = r->flash_dsk;
	else
		return 0;
	rec_tag(r, key, t);
	if (crypto_verify32(t, r->tag) != 0)
		return 0;
	if (r->tries_left > PDKEY_MAX_TRIES || get16(r->s1_len) > RSA_DER_MAX)
		return 0;
	return 1;
}

static uint32_t copy_off(uint32_t c)
{
	return c * (P->storage_size / 2u);
}

/*
 * Commit R as the next generation into the copy not currently in use,
 * then read it back. The previous copy is left untouched, so a power cut
 * at any point leaves at least one valid record.
 */
static int rec_save(void)
{
	uint32_t target = (cur_copy == 0) ? 1u : 0u;
	uint32_t off = copy_off(target);
	uint32_t erase = P->erase_size;
	size_t i;

	put32(R.magic, REC_MAGIC);
	put32(R.version, REC_VERSION);
	put32(R.generation, get32(R.generation) + 1u);
	if (provisioned) {
		R.has_flash_dsk = 0;
		crypto_wipe(R.flash_dsk, sizeof(R.flash_dsk));
	}
	rec_tag(&R, dsk, R.tag);

	memset(recbuf, 0xFF, sizeof(recbuf));
	memcpy(recbuf, &R, sizeof(R));

	while (erase < REC_SIZE)
		erase += P->erase_size;
	if (P->storage_erase(P->ctx, off, erase) != 0)
		return -1;
	if (P->storage_program(P->ctx, off, recbuf, REC_SIZE) != 0)
		return -1;
	for (i = 0; i < REC_SIZE; i += sizeof(verifybuf)) {
		if (P->storage_read(P->ctx, off + (uint32_t)i, verifybuf, sizeof(verifybuf)) != 0)
			return -1;
		if (memcmp(verifybuf, recbuf + i, sizeof(verifybuf)) != 0)
			return -1;
	}
	cur_copy = target;
	/*
	 * The new copy is verified: erase the previous one, so no older
	 * authenticated record stays in flash for a later boot to pick up.
	 * A power cut here leaves the old copy half-erased, which fails its
	 * MAC and is ignored. Best effort: a failed erase is not an error,
	 * the next save overwrites that copy anyway.
	 */
	(void)P->storage_erase(P->ctx, copy_off(target == 0 ? 1u : 0u), erase);
	return 0;
}

static void lock_now(void)
{
	crypto_wipe(mk, sizeof(mk));
	unlocked = 0;
}

static void wipe_secrets(void)
{
	uint8_t keep_dsk = R.has_flash_dsk;
	uint8_t fdsk[32];

	lock_now();
	memcpy(fdsk, R.flash_dsk, 32);
	{
		uint8_t gen[4];
		memcpy(gen, R.generation, 4);
		crypto_wipe(&R, sizeof(R));
		memcpy(R.generation, gen, 4);
	}
	/* the flash DSK keys the record tag; keep it so the record stays valid */
	R.has_flash_dsk = keep_dsk;
	memcpy(R.flash_dsk, fdsk, 32);
	crypto_wipe(fdsk, sizeof(fdsk));
	R.tries_left = PDKEY_MAX_TRIES;
	put32(R.otp_base, ctr_cur);
}

static int ctr_worn(void)
{
	return ctr_present && ctr_cur >= ctr_max;
}

static int ctr_refresh(void)
{
	uint32_t c = 0, m = 0;
	int r;

	if (!P->ctr_read) {
		ctr_present = 0;
		ctr_cur = 0;
		return 0;
	}
	r = P->ctr_read(P->ctx, &c, &m);
	if (r < 0)
		return -1;
	ctr_present = (r == 1);
	ctr_cur = ctr_present ? c : 0;
	ctr_max = ctr_present ? m : 0;
	return 0;
}

/*
 * Fold OTP attempts the record does not know about into tries_left:
 * every OTP bit burnt after otp_base is a consumed try. A record ahead of
 * the OTP (forged or from another device state) is treated as exhausted.
 */
static void ctr_fold(void)
{
	uint32_t base = get32(R.otp_base);
	uint32_t used;

	if (ctr_cur < base) {
		R.tries_left = 0;
	} else {
		used = ctr_cur - base;
		R.tries_left = used >= R.tries_left ? 0 : (uint8_t)(R.tries_left - used);
	}
	put32(R.otp_base, ctr_cur);
}

int pdkey_core_init(const pdkey_platform *plat)
{
	static struct rec a, b;
	int va, vb;

	int o;

	P = plat;
	lock_now();
	memset(&R, 0, sizeof(R));
	cur_copy = 1; /* so the first save goes to copy 0 */
	broken = 1;

	o = P->otp_dsk ? P->otp_dsk(P->ctx, dsk) : 0;
	if (o < 0)
		return -1; /* never fall back to a flash DSK on an OTP read error */
	provisioned = (o == 1);
	if (!provisioned)
		crypto_wipe(dsk, sizeof(dsk));

	if (P->storage_read(P->ctx, copy_off(0), &a, sizeof(a)) != 0 ||
	    P->storage_read(P->ctx, copy_off(1), &b, sizeof(b)) != 0)
		return -1;
	va = rec_valid(&a, dsk, provisioned);
	vb = rec_valid(&b, dsk, provisioned);
	if (va && vb) {
		/* generation wraps after 2^32 writes: never in practice */
		if (get32(b.generation) > get32(a.generation))
			va = 0;
		else
			vb = 0;
	}
	if (va) {
		R = a;
		cur_copy = 0;
	} else if (vb) {
		R = b;
		cur_copy = 1;
	} else {
		R.tries_left = PDKEY_MAX_TRIES;
	}
	crypto_wipe(&a, sizeof(a));
	crypto_wipe(&b, sizeof(b));

	if (ctr_refresh() != 0)
		return -1;
	if (R.initialised)
		ctr_fold();
	else
		put32(R.otp_base, ctr_cur);
	if (R.initialised && ctr_worn())
		R.tries_left = 0; /* no attempts left in the device's life */

	if (!provisioned) {
		if (R.has_flash_dsk != 1) {
			if (rng(R.flash_dsk, 32) != 0)
				return -1;
			R.has_flash_dsk = 1;
		}
		memcpy(dsk, R.flash_dsk, 32);
	}

	/* a counter that reached 0 (power cut between decrement and wipe,
	 * replayed record, exhausted OTP) */
	if (R.initialised && R.tries_left == 0) {
		wipe_secrets();
		if (rec_save() != 0)
			return -1;
	}
	broken = 0;
	return 0;
}

void pdkey_core_reset(void)
{
	lock_now();
}

/* ---- PIN ---------------------------------------------------------------- */

static int derive_kek(const uint8_t *pin, size_t pin_len, const uint8_t salt[16],
                      uint32_t blocks, uint32_t passes, uint8_t kek[32])
{
	crypto_argon2_config cfg;
	crypto_argon2_inputs in;
	uint8_t buf[64];

	/* the work area is fixed; a record asking for more cannot be opened */
	if (blocks < 8 || blocks > PDKEY_ARGON2_BLOCKS || passes < 1 || passes > 10000)
		return -1;
	cfg.algorithm = CRYPTO_ARGON2_I;
	cfg.nb_blocks = blocks;
	cfg.nb_passes = passes;
	cfg.nb_lanes = 1;
	in.pass = pin;
	in.pass_size = (uint32_t)pin_len;
	in.salt = salt;
	in.salt_size = 16;
	memcpy(buf, dsk, 32);
	crypto_argon2(buf + 32, 32, argon_work, cfg, in, crypto_argon2_no_extras);
	crypto_wipe(argon_work, sizeof(argon_work));
	crypto_blake2b(kek, 32, buf, 64);
	crypto_wipe(buf, sizeof(buf));
	return 0;
}

static const uint8_t AD_MK[] = "pdkey-mk-v1";

/* Try a PIN against the wrapped master key. On success mk_out holds MK. */
static int pin_open(const uint8_t *pin, size_t pin_len, uint8_t mk_out[32])
{
	uint8_t kek[32];
	int r;

	if (derive_kek(pin, pin_len, R.salt, get32(R.kdf_blocks), get32(R.kdf_passes), kek) != 0)
		return -1;
	r = crypto_aead_unlock(mk_out, R.mk_mac, kek, R.mk_nonce,
	                       AD_MK, sizeof(AD_MK) - 1, R.mk_ct, 32);
	crypto_wipe(kek, sizeof(kek));
	if (r != 0)
		crypto_wipe(mk_out, 32);
	return r;
}

/* Wrap mk_in under a PIN with a fresh salt and nonce (in R, not saved). */
static int pin_seal(const uint8_t *pin, size_t pin_len, const uint8_t mk_in[32])
{
	uint8_t kek[32];

	if (rng(R.salt, 16) != 0 || rng(R.mk_nonce, 24) != 0)
		return -1;
	put32(R.kdf_blocks, PDKEY_ARGON2_BLOCKS);
	put32(R.kdf_passes, PDKEY_ARGON2_PASSES);
	if (derive_kek(pin, pin_len, R.salt, PDKEY_ARGON2_BLOCKS, PDKEY_ARGON2_PASSES, kek) != 0)
		return -1;
	crypto_aead_lock(R.mk_ct, R.mk_mac, kek, R.mk_nonce,
	                 AD_MK, sizeof(AD_MK) - 1, mk_in, 32);
	crypto_wipe(kek, sizeof(kek));
	return 0;
}

/*
 * Counted PIN check: decrement and commit the counter, then check, then
 * restore on success or wipe when it reaches 0. Returns a status code;
 * on BAD_PIN *tries holds the remaining tries.
 */
/*
 * After a counter fault: re-read the counter and fold whatever was burnt
 * into tries_left before anything else is allowed. Returns 0 when the
 * state is reconciled (or there was nothing to do).
 */
static int ctr_reconcile(void)
{
	if (!ctr_bad)
		return 0;
	if (ctr_refresh() != 0)
		return -1; /* still unreadable: stay refused, retry next time */
	if (R.initialised) {
		ctr_fold();
		if (ctr_worn())
			R.tries_left = 0;
		if (rec_save() != 0)
			return -1;
	}
	ctr_bad = 0;
	return 0;
}

static int pin_check_counted(const uint8_t *pin, size_t pin_len, uint8_t mk_out[32],
                             uint8_t *tries)
{
	if (ctr_reconcile() != 0)
		return PDKEY_INTERNAL;
	if (R.tries_left == 0 || ctr_worn()) {
		/* fail closed: no attempt without a counter bit to burn */
		wipe_secrets();
		(void)rec_save();
		return PDKEY_WIPED;
	}
	if (ctr_present) {
		uint32_t before = ctr_cur;
		/* burn one OTP bit BEFORE the check */
		if (P->ctr_burn(P->ctx) != 0 || ctr_refresh() != 0 ||
		    !ctr_present || ctr_cur <= before) {
			/*
			 * The bit may have been burnt anyway. No check now, and
			 * nothing else until the counter is re-read and folded in.
			 */
			ctr_bad = 1;
			lock_now();
			return PDKEY_INTERNAL;
		}
		ctr_fold(); /* the bit just burnt is this attempt's try */
	} else {
		R.tries_left--;
	}
	if (rec_save() != 0) {
		/* with a counter the burnt bit still counts on the next boot */
		if (!ctr_present)
			R.tries_left++;
		return PDKEY_INTERNAL;
	}
	if (pin_open(pin, pin_len, mk_out) == 0) {
		R.tries_left = PDKEY_MAX_TRIES;
		if (rec_save() != 0) {
			crypto_wipe(mk_out, 32);
			return PDKEY_INTERNAL;
		}
		return PDKEY_OK;
	}
	if (R.tries_left == 0) {
		wipe_secrets();
		(void)rec_save();
		return PDKEY_WIPED;
	}
	*tries = R.tries_left;
	return PDKEY_BAD_PIN;
}

/* Parse "u8 len, pin" at *p; advance. Returns status. */
static int take_pin(const uint8_t **p, size_t *left, const uint8_t **pin, size_t *pin_len)
{
	size_t l;

	if (*left < 1)
		return PDKEY_BAD_LENGTH;
	l = (*p)[0];
	if (l < PDKEY_PIN_MIN || l > PDKEY_PIN_MAX || *left < 1 + l)
		return PDKEY_BAD_LENGTH;
	*pin = *p + 1;
	*pin_len = l;
	*p += 1 + l;
	*left -= 1 + l;
	return PDKEY_OK;
}

/* ---- slot crypto -------------------------------------------------------- */

static void slot_ad(uint8_t slot, uint8_t ad[12])
{
	memcpy(ad, "pdkey-slot-", 11);
	ad[11] = slot;
}

static int slot_decrypt(uint8_t slot, uint8_t *out, size_t *out_len)
{
	uint8_t ad[12];

	slot_ad(slot, ad);
	if (slot == 0) {
		*out_len = 32;
		return crypto_aead_unlock(out, R.s0_mac, mk, R.s0_nonce, ad, 12, R.s0_ct, 32);
	}
	*out_len = get16(R.s1_len);
	return crypto_aead_unlock(out, R.s1_mac, mk, R.s1_nonce, ad, 12, R.s1_ct, *out_len);
}

static int slot_encrypt(uint8_t slot, const uint8_t *in, size_t len)
{
	uint8_t ad[12];

	slot_ad(slot, ad);
	if (slot == 0) {
		if (len != 32 || rng(R.s0_nonce, 24) != 0)
			return -1;
		crypto_aead_lock(R.s0_ct, R.s0_mac, mk, R.s0_nonce, ad, 12, in, 32);
		return 0;
	}
	if (len > RSA_DER_MAX || rng(R.s1_nonce, 24) != 0)
		return -1;
	put16(R.s1_len, (uint16_t)len);
	crypto_aead_lock(R.s1_ct, R.s1_mac, mk, R.s1_nonce, ad, 12, in, len);
	return 0;
}

static size_t pubkey_out(uint8_t slot, uint8_t *out)
{
	if (slot == 0) {
		memcpy(out, R.s0_pub, 32);
		return 32;
	}
	put16(out, (uint16_t)RSA_BYTES);
	memcpy(out + 2, R.s1_n, RSA_BYTES);
	/* u32 exponent, little-endian like every other protocol integer */
	memcpy(out + 2 + RSA_BYTES, R.s1_e, 4);
	return 2 + RSA_BYTES + 4;
}

static uint8_t keybuf[RSA_DER_MAX];

static int rsa_from_der(mbedtls_rsa_context *ctx, const uint8_t *der, size_t len)
{
	mbedtls_rsa_init(ctx);
	if (mbedtls_rsa_parse_key(ctx, der, len) != 0)
		return -1;
	if (mbedtls_rsa_get_len(ctx) != RSA_BYTES)
		return -1;
	if (mbedtls_rsa_check_privkey(ctx) != 0)
		return -1;
	return 0;
}

/* Store an RSA key from a parsed context: canonical DER + public part. */
static int rsa_store(mbedtls_rsa_context *ctx)
{
	mbedtls_mpi n, e;
	uint8_t ebuf[4];
	unsigned char *p = keybuf + sizeof(keybuf);
	int len, ret = -1;

	mbedtls_mpi_init(&n);
	mbedtls_mpi_init(&e);
	len = mbedtls_rsa_write_key(ctx, keybuf, &p);
	if (len <= 0)
		goto out;
	if (mbedtls_rsa_export(ctx, &n, NULL, NULL, NULL, &e) != 0)
		goto out;
	if (mbedtls_mpi_size(&e) > 4)
		goto out;
	if (mbedtls_mpi_write_binary(&n, R.s1_n, RSA_BYTES) != 0)
		goto out;
	if (mbedtls_mpi_write_binary(&e, ebuf, 4) != 0)
		goto out;
	put32(R.s1_e, ((uint32_t)ebuf[0] << 24) | ((uint32_t)ebuf[1] << 16) |
	              ((uint32_t)ebuf[2] << 8) | ebuf[3]);
	if (slot_encrypt(1, p, (size_t)len) != 0)
		goto out;
	ret = 0;
out:
	crypto_wipe(keybuf, sizeof(keybuf));
	mbedtls_mpi_free(&n);
	mbedtls_mpi_free(&e);
	return ret;
}

static int set_slot_ed(const uint8_t seed_in[32])
{
	uint8_t seed[32], sk[64];

	memcpy(seed, seed_in, 32);
	if (slot_encrypt(0, seed, 32) != 0) {
		crypto_wipe(seed, 32);
		return -1;
	}
	crypto_ed25519_key_pair(sk, R.s0_pub, seed); /* wipes seed */
	crypto_wipe(sk, sizeof(sk));
	return 0;
}

/* ---- command handlers --------------------------------------------------- */

/* response payload scratch */
static uint8_t out[PDKEY_MAX_PAYLOAD];

static uint32_t now(void)
{
	return P->now_ms ? P->now_ms(P->ctx) : 0;
}

/* ms until auto-lock, 0 when locked */
static uint32_t lock_in_ms(void)
{
	uint32_t t, a, b;

	if (!unlocked)
		return 0;
	t = now();
	a = t - t_active;
	b = t - t_unlock;
	if (P->presence_mode == PDKEY_PRESENCE_PASSPHRASE)
		return b >= PDKEY_ONE_OP_UNLOCK_MS ? 0 : PDKEY_ONE_OP_UNLOCK_MS - b;
	if (a >= PDKEY_IDLE_LOCK_MS || b >= PDKEY_ABS_LOCK_MS)
		return 0;
	a = PDKEY_IDLE_LOCK_MS - a;
	b = PDKEY_ABS_LOCK_MS - b;
	return a < b ? a : b;
}

void pdkey_core_poll(void)
{
	if (P && unlocked && P->now_ms && lock_in_ms() == 0)
		lock_now();
}

static int need_presence(void)
{
	if (P->presence_mode == PDKEY_PRESENCE_PASSPHRASE)
		return PDKEY_OK; /* the one-operation unlock stands in for the button */
	if (!P->presence || P->presence(P->ctx, PDKEY_PRESENCE_TIMEOUT_MS) != 1)
		return PDKEY_CONFIRM_TIMEOUT;
	return PDKEY_OK;
}

static int cmd_status(size_t plen, size_t *olen)
{
	if (plen != 0)
		return PDKEY_BAD_LENGTH;
	out[0] = R.initialised;
	out[1] = (uint8_t)provisioned;
	out[2] = (uint8_t)unlocked;
	out[3] = R.tries_left;
	out[4] = R.present[0];
	out[5] = R.present[1];
	memset(out + 6, 0, 8);
	if (P->serial)
		P->serial(P->ctx, out + 6);
	put16(out + 14, PDKEY_FW_VERSION);
	put16(out + 16, (uint16_t)(lock_in_ms() / 1000u));
	if (!ctr_present)
		put16(out + 18, 0xFFFFu);
	else
		put16(out + 18, (uint16_t)(ctr_worn() ? 0 :
		      (ctr_max - ctr_cur > 0xFFFEu ? 0xFFFEu : ctr_max - ctr_cur)));
	out[20] = P->stepping ? P->stepping(P->ctx) : PDKEY_STEPPING_NONE;
	out[21] = P->presence_mode;
	*olen = PDKEY_STATUS_LEN;
	return PDKEY_OK;
}

static int cmd_init(const uint8_t *p, size_t plen)
{
	const uint8_t *pin;
	size_t pin_len, left = plen;
	int st;

	if ((st = take_pin(&p, &left, &pin, &pin_len)) != PDKEY_OK)
		return st;
	if (left != 0)
		return PDKEY_BAD_LENGTH;
	if (R.initialised)
		return PDKEY_BAD_REQUEST;
	if (pin_len < PDKEY_PASS_MIN)
		return PDKEY_PIN_TOO_SHORT;
	if (ctr_worn())
		return PDKEY_WIPED;
	wipe_secrets();
	if (rng(mk, 32) != 0 || pin_seal(pin, pin_len, mk) != 0) {
		lock_now();
		return PDKEY_INTERNAL;
	}
	lock_now(); /* INIT leaves the device locked */
	R.initialised = 1;
	R.tries_left = PDKEY_MAX_TRIES;
	if (rec_save() != 0) {
		R.initialised = 0;
		return PDKEY_INTERNAL;
	}
	return PDKEY_OK;
}

static int cmd_unlock(const uint8_t *p, size_t plen, size_t *olen)
{
	const uint8_t *pin;
	size_t pin_len, left = plen;
	uint8_t tries = 0;
	int st;

	if ((st = take_pin(&p, &left, &pin, &pin_len)) != PDKEY_OK)
		return st;
	if (left != 0)
		return PDKEY_BAD_LENGTH;
	if (!R.initialised)
		return PDKEY_NOT_INITIALISED;
	lock_now();
	st = pin_check_counted(pin, pin_len, mk, &tries);
	if (st == PDKEY_OK) {
		unlocked = 1;
		t_unlock = t_active = now();
	}
	else if (st == PDKEY_BAD_PIN) {
		out[0] = tries;
		*olen = 1;
	}
	return st;
}

static int cmd_changepin(const uint8_t *p, size_t plen, size_t *olen)
{
	const uint8_t *opin, *npin;
	size_t olen_pin, nlen_pin, left = plen;
	uint8_t tmp[32], tries = 0;
	int st;

	if ((st = take_pin(&p, &left, &opin, &olen_pin)) != PDKEY_OK)
		return st;
	if ((st = take_pin(&p, &left, &npin, &nlen_pin)) != PDKEY_OK)
		return st;
	if (left != 0)
		return PDKEY_BAD_LENGTH;
	if (!R.initialised)
		return PDKEY_NOT_INITIALISED;
	if (nlen_pin < PDKEY_PASS_MIN)
		return PDKEY_PIN_TOO_SHORT; /* before any try is spent */
	if ((st = need_presence()) != PDKEY_OK)
		return st;
	st = pin_check_counted(opin, olen_pin, tmp, &tries);
	if (st == PDKEY_BAD_PIN) {
		lock_now();
		out[0] = tries;
		*olen = 1;
		return st;
	}
	if (st != PDKEY_OK) {
		lock_now();
		return st;
	}
	{
		static struct rec save;
		save = R;
		if (pin_seal(npin, nlen_pin, tmp) != 0 || rec_save() != 0) {
			R = save;
			crypto_wipe(&save, sizeof(save));
			crypto_wipe(tmp, sizeof(tmp));
			return PDKEY_INTERNAL;
		}
		crypto_wipe(&save, sizeof(save));
	}
	crypto_wipe(tmp, sizeof(tmp));
	return PDKEY_OK;
}

static int slot_arg(const uint8_t *p, size_t plen, uint8_t *slot)
{
	if (plen < 1)
		return PDKEY_BAD_LENGTH;
	if (p[0] > 1)
		return PDKEY_BAD_REQUEST;
	*slot = p[0];
	return PDKEY_OK;
}

static int need_unlocked(void)
{
	if (!R.initialised)
		return PDKEY_NOT_INITIALISED;
	if (ctr_bad && ctr_reconcile() != 0)
		return PDKEY_INTERNAL;
	if (!unlocked)
		return PDKEY_LOCKED;
	return PDKEY_OK;
}

static int cmd_genkey(const uint8_t *p, size_t plen, size_t *olen)
{
	uint8_t slot;
	int st;

	if ((st = slot_arg(p, plen, &slot)) != PDKEY_OK)
		return st;
	if (plen != 1)
		return PDKEY_BAD_LENGTH;
	if ((st = need_unlocked()) != PDKEY_OK)
		return st;
	if (R.present[slot])
		return PDKEY_SLOT_FULL;
	if ((st = need_presence()) != PDKEY_OK)
		return st;

	if (slot == 0) {
		uint8_t seed[32];
		if (rng(seed, 32) != 0)
			return PDKEY_INTERNAL;
		st = set_slot_ed(seed);
		crypto_wipe(seed, 32);
		if (st != 0)
			return PDKEY_INTERNAL;
	} else {
		mbedtls_rsa_context ctx;
		mbedtls_rsa_init(&ctx);
		rng_ok = 1;
		st = mbedtls_rsa_gen_key(&ctx, mbed_rng, NULL, RSA_BITS, 65537);
		if (st == 0 && rng_ok)
			st = rsa_store(&ctx);
		else
			st = -1;
		mbedtls_rsa_free(&ctx);
		if (st != 0)
			return PDKEY_INTERNAL;
	}
	R.present[slot] = 1;
	if (rec_save() != 0) {
		R.present[slot] = 0;
		return PDKEY_INTERNAL;
	}
	*olen = pubkey_out(slot, out);
	return PDKEY_OK;
}

static int cmd_import(const uint8_t *p, size_t plen, size_t *olen)
{
	uint8_t slot;
	int st;

	if ((st = slot_arg(p, plen, &slot)) != PDKEY_OK)
		return st;
	if (slot == 0 && plen != 33)
		return PDKEY_BAD_LENGTH;
	if (slot == 1 && (plen < 2 || plen - 1 > RSA_DER_MAX))
		return PDKEY_BAD_LENGTH;
	if ((st = need_unlocked()) != PDKEY_OK)
		return st;
	if (R.present[slot])
		return PDKEY_SLOT_FULL;

	if (slot == 1) {
		/* validate before asking for presence */
		mbedtls_rsa_context ctx;
		if (rsa_from_der(&ctx, p + 1, plen - 1) != 0) {
			mbedtls_rsa_free(&ctx);
			return PDKEY_BAD_REQUEST;
		}
		if ((st = need_presence()) != PDKEY_OK) {
			mbedtls_rsa_free(&ctx);
			return st;
		}
		st = rsa_store(&ctx);
		mbedtls_rsa_free(&ctx);
		if (st != 0)
			return PDKEY_INTERNAL;
	} else {
		if ((st = need_presence()) != PDKEY_OK)
			return st;
		if (set_slot_ed(p + 1) != 0)
			return PDKEY_INTERNAL;
	}
	R.present[slot] = 1;
	if (rec_save() != 0) {
		R.present[slot] = 0;
		return PDKEY_INTERNAL;
	}
	*olen = pubkey_out(slot, out);
	return PDKEY_OK;
}

static int cmd_pubkey(const uint8_t *p, size_t plen, size_t *olen)
{
	uint8_t slot;
	int st;

	if ((st = slot_arg(p, plen, &slot)) != PDKEY_OK)
		return st;
	if (plen != 1)
		return PDKEY_BAD_LENGTH;
	if (!R.initialised)
		return PDKEY_NOT_INITIALISED;
	if (!R.present[slot])
		return PDKEY_NO_KEY;
	*olen = pubkey_out(slot, out);
	return PDKEY_OK;
}

/* DigestInfo prefix for SHA-256 (RFC 8017 section 9.2 note 1) */
static const uint8_t SHA256_DI[19] = {
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};

static int cmd_sign(const uint8_t *p, size_t plen, size_t *olen)
{
	uint8_t slot;
	size_t klen;
	int st;

	if ((st = slot_arg(p, plen, &slot)) != PDKEY_OK)
		return st;
	if (slot == 0 && plen - 1 > ED_MSG_MAX)
		return PDKEY_BAD_LENGTH;
	if (slot == 1) {
		if (plen - 1 != 51)
			return PDKEY_BAD_LENGTH;
		if (memcmp(p + 1, SHA256_DI, sizeof(SHA256_DI)) != 0)
			return PDKEY_BAD_REQUEST;
	}
	if ((st = need_unlocked()) != PDKEY_OK)
		return st;
	if (!R.present[slot])
		return PDKEY_NO_KEY;
	if ((st = need_presence()) != PDKEY_OK)
		return st;

	if (slot_decrypt(slot, keybuf, &klen) != 0) {
		crypto_wipe(keybuf, sizeof(keybuf));
		return PDKEY_INTERNAL;
	}
	if (slot == 0) {
		uint8_t sk[64], pub[32];
		crypto_ed25519_key_pair(sk, pub, keybuf);
		crypto_ed25519_sign(out, sk, p + 1, plen - 1);
		crypto_wipe(sk, sizeof(sk));
		*olen = 64;
		st = crypto_verify32(pub, R.s0_pub) == 0 ? PDKEY_OK : PDKEY_INTERNAL;
	} else {
		mbedtls_rsa_context ctx;
		st = PDKEY_INTERNAL;
		if (rsa_from_der(&ctx, keybuf, klen) == 0) {
			rng_ok = 1;
			/* f_rng given: Mbed TLS blinds the private operation */
			if (mbedtls_rsa_pkcs1_sign(&ctx, mbed_rng, NULL, MBEDTLS_MD_NONE,
			                           51, p + 1, out) == 0 && rng_ok) {
				*olen = RSA_BYTES;
				st = PDKEY_OK;
			}
		}
		mbedtls_rsa_free(&ctx);
	}
	crypto_wipe(keybuf, sizeof(keybuf));
	if (st != PDKEY_OK)
		*olen = 0;
	return st;
}

static int cmd_delete(const uint8_t *p, size_t plen)
{
	uint8_t slot;
	int st;

	if ((st = slot_arg(p, plen, &slot)) != PDKEY_OK)
		return st;
	if (plen != 1)
		return PDKEY_BAD_LENGTH;
	if ((st = need_unlocked()) != PDKEY_OK)
		return st;
	if (!R.present[slot])
		return PDKEY_NO_KEY;
	if ((st = need_presence()) != PDKEY_OK)
		return st;
	R.present[slot] = 0;
	if (slot == 0) {
		crypto_wipe(R.s0_nonce, sizeof(R.s0_nonce));
		crypto_wipe(R.s0_mac, sizeof(R.s0_mac));
		crypto_wipe(R.s0_ct, sizeof(R.s0_ct));
		crypto_wipe(R.s0_pub, sizeof(R.s0_pub));
	} else {
		crypto_wipe(R.s1_len, sizeof(R.s1_len));
		crypto_wipe(R.s1_nonce, sizeof(R.s1_nonce));
		crypto_wipe(R.s1_mac, sizeof(R.s1_mac));
		crypto_wipe(R.s1_ct, sizeof(R.s1_ct));
		crypto_wipe(R.s1_n, sizeof(R.s1_n));
		crypto_wipe(R.s1_e, sizeof(R.s1_e));
	}
	if (rec_save() != 0)
		return PDKEY_INTERNAL;
	return PDKEY_OK;
}

size_t pdkey_core_handle(const uint8_t *req, size_t len, uint8_t *resp, size_t cap)
{
	const uint8_t *p;
	size_t plen, olen = 0;
	uint8_t cmd;
	int st;

	if (!P || broken)
		return pdkey_frame_build(resp, cap, PDKEY_INTERNAL, NULL, 0);

	pdkey_core_poll();
	st = pdkey_frame_parse(req, len, &cmd, &p, &plen);
	if (st != 0)
		return pdkey_frame_build(resp, cap, (uint8_t)st, NULL, 0);

	switch (cmd) {
	case PDKEY_CMD_STATUS:    st = cmd_status(plen, &olen); break;
	case PDKEY_CMD_INIT:      st = cmd_init(p, plen); break;
	case PDKEY_CMD_UNLOCK:    st = cmd_unlock(p, plen, &olen); break;
	case PDKEY_CMD_LOCK:
		st = plen ? PDKEY_BAD_LENGTH : PDKEY_OK;
		lock_now();
		break;
	case PDKEY_CMD_CHANGEPIN: st = cmd_changepin(p, plen, &olen); break;
	case PDKEY_CMD_GENKEY:    st = cmd_genkey(p, plen, &olen); break;
	case PDKEY_CMD_IMPORT:    st = cmd_import(p, plen, &olen); break;
	case PDKEY_CMD_PUBKEY:    st = cmd_pubkey(p, plen, &olen); break;
	case PDKEY_CMD_SIGN:      st = cmd_sign(p, plen, &olen); break;
	case PDKEY_CMD_DELETE:    st = cmd_delete(p, plen); break;
	default:                  st = PDKEY_BAD_REQUEST; break;
	}
	if (st == PDKEY_OK && unlocked &&
	    (cmd == PDKEY_CMD_GENKEY || cmd == PDKEY_CMD_IMPORT ||
	     cmd == PDKEY_CMD_SIGN || cmd == PDKEY_CMD_DELETE))
		t_active = now(); /* idle timer restarts on a successful use */
	if (P->presence_mode == PDKEY_PRESENCE_PASSPHRASE &&
	    (cmd == PDKEY_CMD_GENKEY || cmd == PDKEY_CMD_IMPORT ||
	     cmd == PDKEY_CMD_SIGN || cmd == PDKEY_CMD_DELETE))
		lock_now(); /* one key operation per unlock, whatever its outcome */
	if (st != PDKEY_OK && st != PDKEY_BAD_PIN)
		olen = 0;
	return pdkey_frame_build(resp, cap, (uint8_t)st, out, olen);
}
