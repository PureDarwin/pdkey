/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
#include "led.h"

#include "pico/stdlib.h"
#include "tusb.h"

#if defined(PDKEY_LED_WS2812)
#include "hardware/pio.h"
#include "ws2812.pio.h"

static PIO led_pio;
static uint led_sm;

void led_init(void)
{
	uint offset;

	if (!pio_claim_free_sm_and_add_program_for_gpio_range(&ws2812_program, &led_pio, &led_sm,
	                                                      &offset, PDKEY_LED_PIN, 1, true)) {
		led_pio = NULL;
		return;
	}
	ws2812_program_init(led_pio, led_sm, offset, PDKEY_LED_PIN, 800000.0f);
	led_set(LED_OFF);
}

void led_set(enum led_colour c)
{
	/* GRB order, kept dim (32 of 255) */
	static const uint32_t grb[] = {
		[LED_OFF] = 0,
		[LED_BLUE] = 32u << 8,
		[LED_GREEN] = 32u << 24,
		[LED_RED] = 32u << 16,
	};
	if (led_pio)
		pio_sm_put_blocking(led_pio, led_sm, grb[c]);
}

#elif defined(PDKEY_LED_GPIO)

void led_init(void)
{
	gpio_init(PDKEY_LED_PIN);
	gpio_set_dir(PDKEY_LED_PIN, GPIO_OUT);
	gpio_put(PDKEY_LED_PIN, 0);
}

void led_set(enum led_colour c)
{
	gpio_put(PDKEY_LED_PIN, c != LED_OFF);
}

#else

void led_init(void) {}
void led_set(enum led_colour c) { (void)c; }

#endif

void led_flash(enum led_colour c, uint32_t ms)
{
	absolute_time_t end = make_timeout_time_ms(ms);

	led_set(c);
	while (!time_reached(end)) {
		tud_task();
		sleep_ms(5);
	}
	led_set(LED_OFF);
}
