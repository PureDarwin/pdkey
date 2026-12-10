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

#define RX_IDLE_TIMEOUT_MS 1000u

static uint8_t rx[PDKEY_MAX_FRAME];
static uint8_t tx[PDKEY_MAX_FRAME];
static size_t rx_len;
static absolute_time_t rx_deadline;
static volatile bool usb_lost;

void tud_umount_cb(void) { usb_lost = true; }
void tud_suspend_cb(bool remote_wakeup_en) { (void)remote_wakeup_en; usb_lost = true; }
void tud_mount_cb(void) { usb_lost = true; } /* a (re)configuration starts locked */

static void send_frame(const uint8_t *buf, size_t len)
{
	size_t sent = 0;

	while (sent < len) {
		uint32_t room, n;

		tud_task();
		if (!tud_vendor_mounted())
			return;
		room = tud_vendor_write_available();
		if (!room)
			continue;
		n = (uint32_t)(len - sent);
		if (n > room)
			n = room;
		sent += tud_vendor_write(buf + sent, n);
		tud_vendor_write_flush();
	}
}

static void drop_rx(void)
{
	rx_len = 0;
	tud_vendor_read_flush();
}

static void poll_rx(void)
{
	size_t want, exp = 0;
	uint32_t avail, n;

	avail = tud_vendor_available();
	if (!avail) {
		if (rx_len && time_reached(rx_deadline))
			rx_len = 0; /* stale partial frame */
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
		rx_len = 0;
		/* red for a refused passphrase (the button cues are in platform.c) */
		if (r >= PDKEY_HDR_LEN && (tx[2] == PDKEY_BAD_PIN || tx[2] == PDKEY_WIPED)) {
			send_frame(tx, r);
			led_flash(LED_RED, 800);
			return;
		}
		send_frame(tx, r);
#if PDKEY_PRESENCE_MODE == PDKEY_PRESENCE_PASSPHRASE
		/* no button in this mode: a short green flash shows each signature */
		if (r >= PDKEY_HDR_LEN && rx[2] == PDKEY_CMD_SIGN && tx[2] == PDKEY_OK)
			led_flash(LED_GREEN, 150);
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
