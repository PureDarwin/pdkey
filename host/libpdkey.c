/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* libpdkey: framing and typed command wrappers. */
#include "libpdkey.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct pdkey_dev {
	struct pdkey_transport t;
	int tries_left;
};

void pdkey_wipe(void *p, size_t n)
{
	volatile uint8_t *v = p;
	while (n--)
		*v++ = 0;
}

/* CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no xorout. */
uint16_t pdkh_crc16_update(uint16_t crc, const uint8_t *p, size_t n)
{
	while (n--) {
		crc ^= (uint16_t)(*p++) << 8;
		for (int i = 0; i < 8; i++)
			crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
	}
	return crc;
}

uint16_t pdkh_crc16(const uint8_t *p, size_t n)
{
	return pdkh_crc16_update(0xFFFF, p, n);
}

int pdkh_frame_build(uint8_t *out, size_t cap, uint8_t cmd,
                      const uint8_t *payload, size_t len)
{
	if (len > PDKEY_MAX_PAYLOAD || cap < PDKEY_HDR_LEN + len || (len && !payload))
		return PDKEY_E_ARG;
	out[0] = PDKEY_MAGIC;
	out[1] = PDKEY_VERSION;
	out[2] = cmd;
	out[3] = 0;
	out[4] = (uint8_t)(len & 0xff);
	out[5] = (uint8_t)(len >> 8);
	if (len)
		memmove(out + PDKEY_HDR_LEN, payload, len);
	uint16_t crc = pdkh_crc16(out, 6);
	crc = pdkh_crc16_update(crc, out + PDKEY_HDR_LEN, len);
	out[6] = (uint8_t)(crc & 0xff);
	out[7] = (uint8_t)(crc >> 8);
	return (int)(PDKEY_HDR_LEN + len);
}

int pdkh_frame_parse(const uint8_t *in, size_t n, uint8_t *code,
                      const uint8_t **payload, size_t *len)
{
	if (n < PDKEY_HDR_LEN || in[0] != PDKEY_MAGIC || in[1] != PDKEY_VERSION || in[3] != 0)
		return PDKEY_E_PROTO;
	size_t l = (size_t)in[4] | ((size_t)in[5] << 8);
	if (l > PDKEY_MAX_PAYLOAD || n != PDKEY_HDR_LEN + l)
		return PDKEY_E_PROTO;
	uint16_t crc = pdkh_crc16(in, 6);
	crc = pdkh_crc16_update(crc, in + PDKEY_HDR_LEN, l);
	if (in[6] != (crc & 0xff) || in[7] != (crc >> 8))
		return PDKEY_E_PROTO;
	*code = in[2];
	*payload = in + PDKEY_HDR_LEN;
	*len = l;
	return 0;
}

#ifdef PDKEY_WITH_SIM
static int use_sim(void)
{
	const char *sim = getenv("PDKEY_SIM");
	return sim && strcmp(sim, "1") == 0;
}
#endif

int pdkey_list_serials(char (*serials)[PDKEY_SERIAL_LEN + 1], size_t cap, size_t *n)
{
#ifdef PDKEY_WITH_SIM
	if (use_sim())
		return pdkey_transport_sim_list(serials, cap, n);
#endif
	return pdkey_transport_usb_list(serials, cap, n);
}

static char open_err[1024];

const char *pdkey_open_error(void)
{
	return open_err;
}

static int open_exact(struct pdkey_dev **out, const char *serial)
{
	struct pdkey_dev *d = calloc(1, sizeof(*d));
	if (!d)
		return PDKEY_E_NOMEM;
	d->tries_left = -1;
	int rc;
#ifdef PDKEY_WITH_SIM
	if (use_sim())
		rc = pdkey_transport_sim_open(&d->t, serial);
	else
#endif
		rc = pdkey_transport_usb_open(&d->t, serial);
	if (rc) {
		free(d);
		return rc;
	}
	*out = d;
	return 0;
}

int pdkey_open_serial(struct pdkey_dev **out, const char *serial)
{
	char ser[PDKEY_MAX_STICKS][PDKEY_SERIAL_LEN + 1];
	size_t n = 0;
	open_err[0] = 0;
	if (!serial || !*serial)
		serial = getenv("PDKEY_SERIAL");
	if (serial && *serial) {
		if (strlen(serial) != PDKEY_SERIAL_LEN) {
			snprintf(open_err, sizeof(open_err),
			         "serial must be %d hex digits (see 'pdkey list')", PDKEY_SERIAL_LEN);
			return PDKEY_E_ARG;
		}
		int rc = open_exact(out, serial);
		if (rc == PDKEY_E_NODEV)
			snprintf(open_err, sizeof(open_err), "no pdkey with serial %s", serial);
		return rc;
	}
	int rc = pdkey_list_serials(ser, PDKEY_MAX_STICKS, &n);
	if (rc)
		return rc;
	if (n == 0)
		return PDKEY_E_NODEV;
	if (n == 1)
		return open_exact(out, ser[0]);
	/* Several sticks: list them and refuse to guess. */
	size_t off = (size_t)snprintf(open_err, sizeof(open_err),
	                              "%zu pdkey sticks found, choose one with --serial or "
	                              "PDKEY_SERIAL:", n);
	for (size_t i = 0; i < n && off < sizeof(open_err); i++) {
		struct pdkey_dev *d;
		struct pdkey_status_info st;
		char step[16] = "?";
		if (open_exact(&d, ser[i]) == 0) {
			if (pdkey_get_status(d, &st) == 0) {
				if (st.chip_stepping == 0xFF)
					snprintf(step, sizeof(step), "sim");
				else
					snprintf(step, sizeof(step), "A%u", st.chip_stepping);
			}
			pdkey_close(d);
		}
		off += (size_t)snprintf(open_err + off, sizeof(open_err) - off, "\n  %s  %s",
		                        ser[i], step);
	}
	return PDKEY_E_AMBIGUOUS;
}

int pdkey_open(struct pdkey_dev **out)
{
	return pdkey_open_serial(out, NULL);
}

void pdkey_close(struct pdkey_dev *d)
{
	if (!d)
		return;
	if (d->t.close)
		d->t.close(d->t.ctx);
	free(d);
}

int pdkey_last_tries_left(const struct pdkey_dev *d)
{
	return d->tries_left;
}

int pdkey_command(struct pdkey_dev *d, uint8_t cmd, const uint8_t *req, size_t req_len,
                  uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
	uint8_t txb[PDKEY_MAX_FRAME], rxb[PDKEY_MAX_FRAME];
	int n = pdkh_frame_build(txb, sizeof(txb), cmd, req, req_len);
	if (n < 0)
		return n;
	int r = d->t.xfer(d->t.ctx, txb, (size_t)n, rxb, sizeof(rxb));
	pdkey_wipe(txb, sizeof(txb)); /* may hold a PIN or private key */
	if (r < 0)
		return r;
	uint8_t status;
	const uint8_t *pl;
	size_t pl_len;
	int rc = pdkh_frame_parse(rxb, (size_t)r, &status, &pl, &pl_len);
	if (rc)
		return rc;
	if (status == PDKEY_BAD_PIN)
		d->tries_left = pl_len >= 1 ? pl[0] : -1;
	if (resp_len)
		*resp_len = 0;
	int ret = status;
	if (status == PDKEY_OK && resp) {
		if (pl_len > resp_cap) {
			ret = PDKEY_E_PROTO;
		} else {
			memcpy(resp, pl, pl_len);
			if (resp_len)
				*resp_len = pl_len;
		}
	}
	pdkey_wipe(rxb, sizeof(rxb));
	return ret;
}

int pdkey_get_status(struct pdkey_dev *d, struct pdkey_status_info *st)
{
	uint8_t b[32];
	size_t n;
	int rc = pdkey_command(d, PDKEY_CMD_STATUS, NULL, 0, b, sizeof(b), &n);
	if (rc)
		return rc;
	if (n < 20) /* firmware 1.0 sends 20 bytes; more is room for later fields */
		return PDKEY_E_PROTO;
	st->initialised = b[0];
	st->provisioned = b[1];
	st->unlocked = b[2];
	st->tries_left = b[3];
	st->slot_present[0] = b[4];
	st->slot_present[1] = b[5];
	memcpy(st->serial, b + 6, 8);
	st->fw_version = (uint16_t)(b[14] | (b[15] << 8));
	st->lock_in_s = (uint16_t)(b[16] | (b[17] << 8));
	st->attempts_left = (uint16_t)(b[18] | (b[19] << 8));
	st->chip_stepping = n > 20 ? b[20] : 0xFF;
	st->presence_mode = n > 21 ? b[21] : PDKEY_PRESENCE_BUTTON;
	return 0;
}

static int pin_cmd(struct pdkey_dev *d, uint8_t cmd, const char *pin, size_t len)
{
	uint8_t b[1 + PDKEY_PIN_MAX];
	if (!pin || len < PDKEY_PIN_MIN || len > PDKEY_PIN_MAX)
		return PDKEY_E_ARG;
	b[0] = (uint8_t)len;
	memcpy(b + 1, pin, len);
	int rc = pdkey_command(d, cmd, b, 1 + len, NULL, 0, NULL);
	pdkey_wipe(b, sizeof(b));
	return rc;
}

int pdkey_init(struct pdkey_dev *d, const char *pin, size_t len)
{
	return pin_cmd(d, PDKEY_CMD_INIT, pin, len);
}

int pdkey_unlock(struct pdkey_dev *d, const char *pin, size_t len)
{
	return pin_cmd(d, PDKEY_CMD_UNLOCK, pin, len);
}

int pdkey_lock(struct pdkey_dev *d)
{
	return pdkey_command(d, PDKEY_CMD_LOCK, NULL, 0, NULL, 0, NULL);
}

int pdkey_changepin(struct pdkey_dev *d, const char *o, size_t ol, const char *n, size_t nl)
{
	uint8_t b[2 + 2 * PDKEY_PIN_MAX];
	if (!o || !n || ol < PDKEY_PIN_MIN || ol > PDKEY_PIN_MAX ||
	    nl < PDKEY_PIN_MIN || nl > PDKEY_PIN_MAX)
		return PDKEY_E_ARG;
	b[0] = (uint8_t)ol;
	memcpy(b + 1, o, ol);
	b[1 + ol] = (uint8_t)nl;
	memcpy(b + 2 + ol, n, nl);
	int rc = pdkey_command(d, PDKEY_CMD_CHANGEPIN, b, 2 + ol + nl, NULL, 0, NULL);
	pdkey_wipe(b, sizeof(b));
	return rc;
}

static int parse_pub(int slot, const uint8_t *b, size_t n, struct pdkey_pubkey *pub)
{
	memset(pub, 0, sizeof(*pub));
	pub->slot = slot;
	if (slot == PDKEY_SLOT_ED25519) {
		if (n != PDKEY_ED25519_PUB_LEN)
			return PDKEY_E_PROTO;
		memcpy(pub->ed25519, b, 32);
		return 0;
	}
	if (n < 2)
		return PDKEY_E_PROTO;
	size_t ml = (size_t)b[0] | ((size_t)b[1] << 8);
	if (ml != PDKEY_RSA_MOD_LEN || n != 2 + ml + 4)
		return PDKEY_E_PROTO;
	memcpy(pub->modulus, b + 2, ml);
	pub->modulus_len = ml;
	const uint8_t *e = b + 2 + ml;
	pub->exponent = (uint32_t)e[0] | ((uint32_t)e[1] << 8) | ((uint32_t)e[2] << 16) |
	                ((uint32_t)e[3] << 24);
	if (!(pub->modulus[0] & 0x80) || pub->exponent < 3 || !(pub->exponent & 1))
		return PDKEY_E_PROTO;
	return 0;
}

static int slot_ok(int slot)
{
	return slot == PDKEY_SLOT_ED25519 || slot == PDKEY_SLOT_RSA;
}

static int slot_pub_cmd(struct pdkey_dev *d, uint8_t cmd, int slot, struct pdkey_pubkey *pub)
{
	uint8_t s = (uint8_t)slot, b[300];
	size_t n;
	if (!slot_ok(slot))
		return PDKEY_E_ARG;
	int rc = pdkey_command(d, cmd, &s, 1, b, sizeof(b), &n);
	if (rc)
		return rc;
	return pub ? parse_pub(slot, b, n, pub) : 0;
}

int pdkey_genkey(struct pdkey_dev *d, int slot, struct pdkey_pubkey *pub)
{
	return slot_pub_cmd(d, PDKEY_CMD_GENKEY, slot, pub);
}

int pdkey_pubkey(struct pdkey_dev *d, int slot, struct pdkey_pubkey *pub)
{
	return slot_pub_cmd(d, PDKEY_CMD_PUBKEY, slot, pub);
}

int pdkey_import(struct pdkey_dev *d, int slot, const uint8_t *priv, size_t len,
                 struct pdkey_pubkey *pub)
{
	uint8_t b[PDKEY_MAX_PAYLOAD], r[300];
	size_t n;
	if (!slot_ok(slot) || !priv || len == 0 || len > PDKEY_MAX_PAYLOAD - 1)
		return PDKEY_E_ARG;
	if (slot == PDKEY_SLOT_ED25519 && len != 32)
		return PDKEY_E_ARG;
	b[0] = (uint8_t)slot;
	memcpy(b + 1, priv, len);
	int rc = pdkey_command(d, PDKEY_CMD_IMPORT, b, 1 + len, r, sizeof(r), &n);
	pdkey_wipe(b, sizeof(b));
	if (rc)
		return rc;
	return pub ? parse_pub(slot, r, n, pub) : 0;
}

int pdkey_sign(struct pdkey_dev *d, int slot, const uint8_t *data, size_t len,
               uint8_t *sig, size_t cap, size_t *sig_len)
{
	uint8_t b[PDKEY_MAX_PAYLOAD], r[PDKEY_RSA_SIG_LEN];
	size_t n;
	if (!slot_ok(slot) || (len && !data) || !sig)
		return PDKEY_E_ARG;
	if (slot == PDKEY_SLOT_ED25519 && len > PDKEY_ED25519_MSG_MAX)
		return PDKEY_E_ARG;
	if (slot == PDKEY_SLOT_RSA && len != 51)
		return PDKEY_E_ARG;
	b[0] = (uint8_t)slot;
	if (len)
		memcpy(b + 1, data, len);
	int rc = pdkey_command(d, PDKEY_CMD_SIGN, b, 1 + len, r, sizeof(r), &n);
	if (rc)
		return rc;
	size_t want = slot == PDKEY_SLOT_ED25519 ? PDKEY_ED25519_SIG_LEN : PDKEY_RSA_SIG_LEN;
	if (n != want)
		return PDKEY_E_PROTO;
	if (cap < n)
		return PDKEY_E_ARG;
	memcpy(sig, r, n);
	if (sig_len)
		*sig_len = n;
	return 0;
}

int pdkey_delete(struct pdkey_dev *d, int slot)
{
	uint8_t s = (uint8_t)slot;
	if (!slot_ok(slot))
		return PDKEY_E_ARG;
	return pdkey_command(d, PDKEY_CMD_DELETE, &s, 1, NULL, 0, NULL);
}

const char *pdkey_strerror(int rc)
{
	switch (rc) {
	case PDKEY_OK: return "ok";
	case PDKEY_BAD_REQUEST: return "bad request";
	case PDKEY_LOCKED: return "locked (PIN needed)";
	case PDKEY_BAD_PIN: return "wrong PIN";
	case PDKEY_WIPED: return "device wiped";
	case PDKEY_NO_KEY: return "no key in slot";
	case PDKEY_SLOT_FULL: return "slot already holds a key";
	case PDKEY_BAD_LENGTH: return "bad length";
	case PDKEY_INTERNAL: return "internal device error";
	case PDKEY_NOT_INITIALISED: return "device not initialised";
	case PDKEY_CONFIRM_TIMEOUT: return "no button press (confirm timeout)";
	case PDKEY_PIN_TOO_SHORT: return "passphrase too short (at least 20 bytes)";
	case PDKEY_E_ARG: return "invalid argument";
	case PDKEY_E_IO: return "transport error";
	case PDKEY_E_NODEV: return "no pdkey device found";
	case PDKEY_E_PROTO: return "protocol error";
	case PDKEY_E_NOMEM: return "out of memory";
	case PDKEY_E_AMBIGUOUS: return "several pdkey sticks, choose one with --serial";
	default: return "unknown error";
	}
}
