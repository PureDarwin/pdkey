/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* libpdkey: host side of the pdkey protocol (see PROTOCOL.md). */
#ifndef LIBPDKEY_H
#define LIBPDKEY_H

#include <stddef.h>
#include <stdint.h>

#define PDKEY_VID 0x2E8A
#define PDKEY_PID 0x10FD

#define PDKEY_MAGIC 0x50
#define PDKEY_VERSION 1
#define PDKEY_HDR_LEN 8
#define PDKEY_MAX_PAYLOAD 2048 /* matches core, see PROTOCOL.md Decisions */
#define PDKEY_MAX_FRAME (PDKEY_HDR_LEN + PDKEY_MAX_PAYLOAD)
#define PDKEY_PACKET 64

#define PDKEY_PIN_MIN 1   /* UNLOCK accepts any length */
#define PDKEY_PASS_MIN 20 /* new passphrases (INIT, CHANGEPIN) */
#define PDKEY_PRESENCE_BUTTON 0     /* BOOT press per key operation */
#define PDKEY_PRESENCE_PASSPHRASE 1 /* one key operation per unlock, no button */
#define PDKEY_PIN_MAX 64
#define PDKEY_ED25519_MSG_MAX 1000

enum pdkey_cmd {
	PDKEY_CMD_STATUS = 0x01,
	PDKEY_CMD_INIT = 0x02,
	PDKEY_CMD_UNLOCK = 0x03,
	PDKEY_CMD_LOCK = 0x04,
	PDKEY_CMD_CHANGEPIN = 0x05,
	PDKEY_CMD_GENKEY = 0x10,
	PDKEY_CMD_IMPORT = 0x11,
	PDKEY_CMD_PUBKEY = 0x12,
	PDKEY_CMD_SIGN = 0x13,
	PDKEY_CMD_DELETE = 0x14,
};

/* Device status codes are >= 0. Host-side errors are negative. */
enum pdkey_status {
	PDKEY_OK = 0,
	PDKEY_BAD_REQUEST = 1,
	PDKEY_LOCKED = 2,
	PDKEY_BAD_PIN = 3,
	PDKEY_WIPED = 4,
	PDKEY_NO_KEY = 5,
	PDKEY_SLOT_FULL = 6,
	PDKEY_BAD_LENGTH = 7,
	PDKEY_INTERNAL = 8,
	PDKEY_NOT_INITIALISED = 9,
	PDKEY_CONFIRM_TIMEOUT = 10,
	PDKEY_PIN_TOO_SHORT = 11,

	PDKEY_E_ARG = -1,       /* bad argument from caller */
	PDKEY_E_IO = -2,        /* transport error */
	PDKEY_E_NODEV = -3,     /* no device found */
	PDKEY_E_PROTO = -4,     /* malformed response, CRC mismatch */
	PDKEY_E_NOMEM = -5,
	PDKEY_E_AMBIGUOUS = -6, /* several sticks, no serial chosen */
};

enum pdkey_slot { PDKEY_SLOT_ED25519 = 0, PDKEY_SLOT_RSA = 1 };

#define PDKEY_RSA_MOD_LEN 256
#define PDKEY_ED25519_PUB_LEN 32
#define PDKEY_ED25519_SIG_LEN 64
#define PDKEY_RSA_SIG_LEN 256

struct pdkey_status_info {
	uint8_t initialised;
	uint8_t provisioned;
	uint8_t unlocked;
	uint8_t tries_left;
	uint8_t slot_present[2];
	uint8_t serial[8];
	uint16_t fw_version;
	uint16_t lock_in_s;        /* seconds until auto-lock, 0 when locked */
	uint16_t attempts_left;    /* lifetime PIN attempts left (OTP), 0xFFFF = no counter */
	uint8_t chip_stepping;     /* RP2350 stepping: 2 = A2, 4 = A4, 0xFF = none (sim) */
	uint8_t presence_mode;     /* PDKEY_PRESENCE_BUTTON or _PASSPHRASE */
};

struct pdkey_pubkey {
	int slot;
	uint8_t ed25519[PDKEY_ED25519_PUB_LEN];
	uint8_t modulus[PDKEY_RSA_MOD_LEN];
	size_t modulus_len;
	uint32_t exponent;
};

/* ---- frames ---- */
uint16_t pdkh_crc16(const uint8_t *p, size_t n);
uint16_t pdkh_crc16_update(uint16_t crc, const uint8_t *p, size_t n);
/* Returns the frame length, or a negative error. */
int pdkh_frame_build(uint8_t *out, size_t cap, uint8_t cmd,
                      const uint8_t *payload, size_t len);
/* Parses one complete frame. *code = cmd or status. */
int pdkh_frame_parse(const uint8_t *in, size_t n, uint8_t *code,
                      const uint8_t **payload, size_t *len);

/* ---- transport ---- */
struct pdkey_transport {
	/* Send one request frame, receive one response frame. Returns response length or <0. */
	int (*xfer)(void *ctx, const uint8_t *req, size_t req_len,
	            uint8_t *resp, size_t resp_cap);
	void (*close)(void *ctx);
	void *ctx;
};

#define PDKEY_SERIAL_LEN 16 /* hex digits of the 8-byte RP2350 unique id */
#define PDKEY_MAX_STICKS 8

/* Open the stick with this serial (NULL = the first one found). */
int pdkey_transport_usb_open(struct pdkey_transport *t, const char *serial);
/* Serials (lowercase hex) of all pdkey sticks present, no claim needed. */
int pdkey_transport_usb_list(char (*serials)[PDKEY_SERIAL_LEN + 1], size_t cap, size_t *n);
#ifdef PDKEY_WITH_SIM
int pdkey_transport_sim_open(struct pdkey_transport *t, const char *serial);
int pdkey_transport_sim_list(char (*serials)[PDKEY_SERIAL_LEN + 1], size_t cap, size_t *n);
#endif

/* ---- device ---- */
struct pdkey_dev;

/*
 * Device selection. pdkey_open_serial picks the stick with this serial
 * (16 hex digits, any case); with serial NULL it uses $PDKEY_SERIAL, else
 * the only stick present. Two or more sticks and no serial gives
 * PDKEY_E_AMBIGUOUS, never a silent pick; pdkey_open_error() then lists
 * the sticks found. pdkey_open(d) = pdkey_open_serial(d, NULL).
 * In a PDKEY_WITH_SIM build, PDKEY_SIM=1 selects the sim.
 */
int pdkey_open(struct pdkey_dev **out);
int pdkey_open_serial(struct pdkey_dev **out, const char *serial);
const char *pdkey_open_error(void);
/* Serials of all sticks present (lowercase hex). */
int pdkey_list_serials(char (*serials)[PDKEY_SERIAL_LEN + 1], size_t cap, size_t *n);
void pdkey_close(struct pdkey_dev *d);
/* Raw command. resp_payload may be NULL when no payload is expected. */
int pdkey_command(struct pdkey_dev *d, uint8_t cmd, const uint8_t *req, size_t req_len,
                  uint8_t *resp, size_t resp_cap, size_t *resp_len);
/* After PDKEY_BAD_PIN, the tries left reported by the device. */
int pdkey_last_tries_left(const struct pdkey_dev *d);

int pdkey_get_status(struct pdkey_dev *d, struct pdkey_status_info *st);
int pdkey_init(struct pdkey_dev *d, const char *pin, size_t pin_len);
int pdkey_unlock(struct pdkey_dev *d, const char *pin, size_t pin_len);
int pdkey_lock(struct pdkey_dev *d);
int pdkey_changepin(struct pdkey_dev *d, const char *old_pin, size_t old_len,
                    const char *new_pin, size_t new_len);
int pdkey_genkey(struct pdkey_dev *d, int slot, struct pdkey_pubkey *pub);
int pdkey_import(struct pdkey_dev *d, int slot, const uint8_t *priv, size_t len,
                 struct pdkey_pubkey *pub);
int pdkey_pubkey(struct pdkey_dev *d, int slot, struct pdkey_pubkey *pub);
int pdkey_sign(struct pdkey_dev *d, int slot, const uint8_t *data, size_t len,
               uint8_t *sig, size_t sig_cap, size_t *sig_len);
int pdkey_delete(struct pdkey_dev *d, int slot);

const char *pdkey_strerror(int rc);

/* ---- encodings (pdkey_encode.c) ---- */
/* OpenSSH wire blob for ssh-ed25519. Returns length (51). */
size_t pdkey_ssh_ed25519_blob(const uint8_t pk[32], uint8_t out[51]);
/* "ssh-ed25519 AAAA... comment". Caller frees. */
char *pdkey_ssh_ed25519_line(const uint8_t pk[32], const char *comment);
/* DER SubjectPublicKeyInfo for RSA. Returns length or <0. */
int pdkey_rsa_spki_der(const struct pdkey_pubkey *pub, uint8_t *out, size_t cap);
/* PEM "PUBLIC KEY". Caller frees. */
char *pdkey_rsa_spki_pem(const struct pdkey_pubkey *pub);
size_t pdkey_base64(const uint8_t *in, size_t n, char *out); /* out needs 4*((n+2)/3)+1 */
/* Decodes base64, skipping whitespace. Returns length or -1. */
int pdkey_unbase64(const char *in, uint8_t *out, size_t cap);

/* Securely clear memory. */
void pdkey_wipe(void *p, size_t n);

#endif
