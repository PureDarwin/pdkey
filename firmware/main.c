/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * pdkey firmware: reassemble 64-byte bulk packets into request frames,
 * hand them to the core, send the response frame back.
 */
#include <string.h>

#include "pico/stdlib.h"
#include "pico/binary_info.h"
#include "tusb.h"

#include "pdkey_core.h"
#include "platform.h"
#include "led.h"
#include "monocypher.h"

#define RX_IDLE_TIMEOUT_MS 1000u
#define TX_TIMEOUT_MS      2000u /* host not reading: drop the reply, lock */

static uint8_t rx[PDKEY_MAX_FRAME];
static uint8_t tx[PDKEY_MAX_FRAME];
static size_t rx_len;
static absolute_time_t rx_deadline;
static volatile bool usb_lost;

void tud_umount_cb(void) { usb_lost = true; }
void tud_suspend_cb(bool remote_wakeup_en) { (void)remote_wakeup_en; usb_lost = true; }
void tud_mount_cb(void) { usb_lost = true; } /* a (re)configuration starts locked */

/*
 * Send one response frame. The host has TX_TIMEOUT_MS to make room; if it
 * does not read, the reply is dropped and the device locks (a transport
 * failure must not leave it unlocked). USB and the auto-lock timers keep
 * running while we wait.
 */
static void send_frame(const uint8_t *buf, size_t len)
{
	size_t sent = 0;
	absolute_time_t deadline = make_timeout_time_ms(TX_TIMEOUT_MS);

	while (sent < len) {
		uint32_t room, n;

		tud_task();
		pdkey_core_poll();
		if (!tud_vendor_mounted())
			return;
		room = tud_vendor_write_available();
		if (!room) {
			if (time_reached(deadline)) {
				pdkey_core_reset();
				return;
			}
			continue;
		}
		n = (uint32_t)(len - sent);
		if (n > room)
			n = room;
		sent += tud_vendor_write(buf + sent, n);
		tud_vendor_write_flush();
	}
}

/* rx can hold a passphrase or a private key, tx a public key or signature */
static void wipe_rx(void)
{
	crypto_wipe(rx, sizeof(rx));
	rx_len = 0;
}

static void drop_rx(void)
{
	wipe_rx();
	tud_vendor_read_flush();
}

static void poll_rx(void)
{
	size_t want, exp = 0;
	uint32_t avail, n;

	avail = tud_vendor_available();
	if (!avail) {
		if (rx_len && time_reached(rx_deadline))
			wipe_rx(); /* stale partial frame */
		return;
	}
	if (rx_len >= 6)
		exp = pdkey_frame_expected_len(rx, rx_len);
	want = rx_len < 6 ? 6 - rx_len : exp - rx_len;
	n = tud_vendor_read(rx + rx_len, avail < want ? avail : (uint32_t)want);
	rx_len += n;
	rx_deadline = make_timeout_time_ms(RX_IDLE_TIMEOUT_MS);

	if (rx_len < 6)
		return;
	exp = pdkey_frame_expected_len(rx, rx_len);
	if (exp == 0) {
		/* not a frame header: answer once, resync on the next packet */
		size_t r = pdkey_frame_build(tx, sizeof(tx), PDKEY_BAD_REQUEST, NULL, 0);
		drop_rx();
		send_frame(tx, r);
		return;
	}
	if (rx_len < exp)
		return;
	{
		size_t r = pdkey_core_handle(rx, rx_len, tx, sizeof(tx));
		uint8_t cmd = rx[2], status = r >= PDKEY_HDR_LEN ? tx[2] : PDKEY_INTERNAL;

		wipe_rx();
		send_frame(tx, r);
		crypto_wipe(tx, sizeof(tx));
		/* red for a refused passphrase (the button cues are in platform.c) */
		if (status == PDKEY_BAD_PIN || status == PDKEY_WIPED) {
			led_flash(LED_RED, 800);
			return;
		}
#if PDKEY_PRESENCE_MODE == PDKEY_PRESENCE_PASSPHRASE
		/* no button in this mode: a short green flash shows each signature */
		if (cmd == PDKEY_CMD_SIGN && status == PDKEY_OK)
			led_flash(LED_GREEN, 150);
#else
		(void)cmd;
#endif
	}
}

/* tools/provision.sh seal looks for this string to recognise passphrase-mode images */
#if PDKEY_PRESENCE_MODE == PDKEY_PRESENCE_PASSPHRASE
bi_decl(bi_program_feature("pdkey presence: passphrase"))
#else
bi_decl(bi_program_feature("pdkey presence: button"))
#endif

int main(void)
{
	pdkey_platform_setup();
	pdkey_core_init(&pdkey_rp2350_platform);
	tud_init(0);

	for (;;) {
		tud_task();
		pdkey_core_poll();
		if (usb_lost) {
			usb_lost = false;
			pdkey_core_reset();
			rx_len = 0;
		}
		if (tud_vendor_mounted())
			poll_rx();
	}
}
