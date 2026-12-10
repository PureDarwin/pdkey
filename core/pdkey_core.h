/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * pdkey core: transport-independent device logic.
 *
 * The firmware feeds whole reassembled request frames into
 * pdkey_core_handle() and sends back the response frame it produces.
 * Host tests do the same through an in-process fake transport, using the
 * simulated platform in core/sim/.
 */
#ifndef PDKEY_CORE_H
#define PDKEY_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Frame layout (PROTOCOL.md, "USB transport") */
#define PDKEY_MAGIC          0x50u
#define PDKEY_VERSION        1u
#define PDKEY_HDR_LEN        8u
#define PDKEY_MAX_PAYLOAD    2048u /* PROTOCOL.md said 1024, see Decisions */
#define PDKEY_MAX_FRAME      (PDKEY_HDR_LEN + PDKEY_MAX_PAYLOAD)

#define PDKEY_FW_VERSION     0x0101u /* 1.1: counter-fault lockout, no stale record copy */

/* Commands */
#define PDKEY_CMD_STATUS     0x01u
#define PDKEY_CMD_INIT       0x02u
#define PDKEY_CMD_UNLOCK     0x03u
#define PDKEY_CMD_LOCK       0x04u
#define PDKEY_CMD_CHANGEPIN  0x05u
#define PDKEY_CMD_GENKEY     0x10u
#define PDKEY_CMD_IMPORT     0x11u
#define PDKEY_CMD_PUBKEY     0x12u
#define PDKEY_CMD_SIGN       0x13u
#define PDKEY_CMD_DELETE     0x14u

/* Status codes */
#define PDKEY_OK               0u
#define PDKEY_BAD_REQUEST      1u
#define PDKEY_LOCKED           2u
#define PDKEY_BAD_PIN          3u
#define PDKEY_WIPED            4u
#define PDKEY_NO_KEY           5u
#define PDKEY_SLOT_FULL        6u
#define PDKEY_BAD_LENGTH       7u
#define PDKEY_INTERNAL         8u
#define PDKEY_NOT_INITIALISED  9u
#define PDKEY_CONFIRM_TIMEOUT  10u
#define PDKEY_PIN_TOO_SHORT    11u /* INIT/CHANGEPIN new passphrase < PDKEY_PASS_MIN */

#define PDKEY_SLOT_ED25519   0u
#define PDKEY_SLOT_RSA2048   1u

#define PDKEY_PIN_MIN        1u  /* any length is accepted to unlock */
#define PDKEY_PASS_MIN       20u /* minimum for a new passphrase (INIT, CHANGEPIN) */
#define PDKEY_PIN_MAX        64u
#define PDKEY_MAX_TRIES      5u

#define PDKEY_PRESENCE_TIMEOUT_MS 10000u

/* Auto-lock: idle since the last successful unlocked command, and absolute
 * since UNLOCK. The only place these are defined. */
#define PDKEY_IDLE_LOCK_MS   (5u * 60u * 1000u)
#define PDKEY_ABS_LOCK_MS    (30u * 60u * 1000u)

/*
 * Presence modes (platform field presence_mode, STATUS byte 21).
 * BUTTON: GENKEY, IMPORT, SIGN, DELETE, CHANGEPIN need a BOOT press.
 * PASSPHRASE: no button; an UNLOCK allows exactly one GENKEY, IMPORT, SIGN
 * or DELETE, then the device locks; an unused unlock lapses after
 * PDKEY_ONE_OP_UNLOCK_MS. For headless hosts.
 */
#define PDKEY_PRESENCE_BUTTON     0u
#define PDKEY_PRESENCE_PASSPHRASE 1u
#define PDKEY_ONE_OP_UNLOCK_MS    5000u

#define PDKEY_STATUS_LEN     22u

/* STATUS chip_stepping: RP2350 revision (2 = A2, 4 = A4), or this for no chip */
#define PDKEY_STEPPING_NONE  0xFFu

/*
 * Platform hooks. All return 0 on success, nonzero on failure unless noted.
 *
 * Storage region: `storage_size` bytes (64 KiB on the device), erase unit
 * `erase_size` (4096), program unit 256. Offsets are relative to the start
 * of the region. The core keeps two record copies, at 0 and size/2.
 */
typedef struct pdkey_platform {
	void *ctx;

	uint32_t storage_size;
	uint32_t erase_size;
	int (*storage_read)(void *ctx, uint32_t off, void *buf, size_t len);
	int (*storage_erase)(void *ctx, uint32_t off, size_t len);
	int (*storage_program)(void *ctx, uint32_t off, const void *buf, size_t len);

	/* Fill buf with len random bytes from a hardware/OS RNG. */
	int (*rng)(void *ctx, uint8_t *buf, size_t len);

	/*
	 * OTP device storage key. Return 1 and fill dsk if the OTP holds one,
	 * 0 if not provisioned (the core then uses a DSK kept in flash and
	 * reports provisioned = 0), negative on a read error (the core then
	 * refuses all commands with INTERNAL rather than fall back).
	 * May be NULL (= not provisioned).
	 */
	int (*otp_dsk)(void *ctx, uint8_t dsk[32]);

	/*
	 * User presence: block up to timeout_ms waiting for the button,
	 * blinking the LED. Return 1 if pressed, 0 on timeout.
	 */
	int (*presence)(void *ctx, uint32_t timeout_ms);

	/* 8-byte unique serial. */
	void (*serial)(void *ctx, uint8_t serial[8]);

	/* Monotonic milliseconds (wraps at 2^32). NULL = no auto-lock. */
	uint32_t (*now_ms)(void *ctx);

	/*
	 * One-way PIN attempt counter (OTP thermometer on the device).
	 * ctr_read: return 1 and set *count (bits burnt) and *max (capacity),
	 * 0 if there is no counter (development mode), negative on error.
	 * ctr_burn: burn exactly one more bit, 0 on success.
	 * NULL = no counter.
	 */
	int (*ctr_read)(void *ctx, uint32_t *count, uint32_t *max);
	int (*ctr_burn)(void *ctx);

	/* Chip stepping for STATUS (2 = A2, 4 = A4). NULL = PDKEY_STEPPING_NONE. */
	uint8_t (*stepping)(void *ctx);

	/* PDKEY_PRESENCE_BUTTON or PDKEY_PRESENCE_PASSPHRASE (fixed at build). */
	uint8_t presence_mode;
} pdkey_platform;

/*
 * Load state from storage. Call once at boot (and in tests to simulate a
 * reboot). The platform struct must outlive the core. Returns 0 on success;
 * on failure every command is answered with INTERNAL.
 */
int pdkey_core_init(const pdkey_platform *plat);

/* Drop the unlock state (USB reset / unplug). */
void pdkey_core_reset(void);

/* Apply the auto-lock timers; call often from the main loop. */
void pdkey_core_poll(void);

/*
 * Handle one request frame (`len` bytes at `req`), write one response frame
 * to `resp` (capacity `cap`, PDKEY_MAX_FRAME is always enough). Returns the
 * response frame length, or 0 if nothing could be written (cap too small).
 * Frames with bad magic/version/flags/crc get a BAD_REQUEST response, a
 * length mismatch gets BAD_LENGTH, both with an empty payload.
 * Response frames carry the status in the cmd byte position.
 */
size_t pdkey_core_handle(const uint8_t *req, size_t len, uint8_t *resp, size_t cap);

/* Helpers shared with host code and tests. */
uint16_t pdkey_crc16(const uint8_t *data, size_t len); /* CCITT-FALSE: poly 0x1021, init 0xFFFF */

/* Build a frame; returns total length or 0 if it does not fit / too long. */
size_t pdkey_frame_build(uint8_t *out, size_t cap, uint8_t cmd_or_status,
                         const uint8_t *payload, size_t plen);

/*
 * Parse a frame. Returns 0 if valid and sets *cmd, *payload, *plen.
 * Returns a PDKEY_* status (BAD_REQUEST / BAD_LENGTH) otherwise.
 */
int pdkey_frame_parse(const uint8_t *in, size_t len, uint8_t *cmd,
                      const uint8_t **payload, size_t *plen);

/*
 * Total frame length announced by a partial frame header (>= 6 bytes
 * available), for transport reassembly. Returns 0 if the header is invalid.
 */
size_t pdkey_frame_expected_len(const uint8_t *hdr, size_t have);

#ifdef __cplusplus
}
#endif

#endif
