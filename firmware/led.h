/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
#ifndef PDKEY_LED_H
#define PDKEY_LED_H

#include <stdint.h>

/*
 * Status LED, chosen at build time:
 *   PDKEY_LED_GPIO   plain LED on PDKEY_LED_PIN (on = any colour)
 *   PDKEY_LED_WS2812 WS2812 RGB LED on PDKEY_LED_PIN, driven by PIO
 *   neither          no LED
 * Cues: blinking blue = waiting for the BOOT button, green flash =
 * confirmed, red = refused or timed out, off otherwise.
 */
enum led_colour { LED_OFF, LED_BLUE, LED_GREEN, LED_RED };

void led_init(void);
void led_set(enum led_colour c);
/* Show a colour for ms milliseconds, then off. Keeps USB serviced. */
void led_flash(enum led_colour c, uint32_t ms);

#endif
