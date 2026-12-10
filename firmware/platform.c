/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * RP2350 platform hooks for the pdkey core: flash storage in the last
 * 64 KiB, DSK from OTP (read only, never written), TRNG, BOOTSEL presence.
 */
#include <string.h>

#include "platform.h"
#include "led.h"

#include "pico/stdlib.h"
#include "pico/bootrom.h"
#include "pico/rand.h"
#include "pico/unique_id.h"
#include "hardware/flash.h"
#include "hardware/sync.h"
#include "hardware/gpio.h"
#include "hardware/structs/ioqspi.h"
#include "hardware/structs/sio.h"
#include "hardware/structs/trng.h"
#include "hardware/regs/addressmap.h"
#include "tusb.h"

#include "monocypher.h"

#define STORAGE_SIZE   (64u * 1024u)
#define STORAGE_OFFSET (PICO_FLASH_SIZE_BYTES - STORAGE_SIZE)

/*
 * OTP rows holding the 32-byte DSK as 16 ECC rows. Page 48 (rows
 * 0xC00..0xC3F) is in the user area; the provisioning script (not the
 * firmware) writes it and locks the page to secure-only reads.
 */
#ifndef PDKEY_OTP_DSK_ROW
#define PDKEY_OTP_DSK_ROW 0xC00u
#endif

/*
 * OTP PIN-attempt counter: a thermometer code over raw (non-ECC) rows,
 * 24 bits per row, burnt one bit per PIN attempt. Pages 49..56, rows
 * 0xC40..0xE3F: 512 rows = 12288 attempts over the device's life. The
 * firmware writes OTP for this purpose only, and only once the DSK is in
 * OTP (provisioned); development boards never burn it.
 */
#ifndef PDKEY_OTP_CTR_ROW
#define PDKEY_OTP_CTR_ROW  0xC40u
#endif
#ifndef PDKEY_OTP_CTR_ROWS
#define PDKEY_OTP_CTR_ROWS 512u
#endif
#define OTP_ROW_BITS 24u

static bool dsk_in_otp;


/* ---- storage ---------------------------------------------------------- */

static int fl_read(void *ctx, uint32_t off, void *buf, size_t len)
{
	(void)ctx;
	if (off > STORAGE_SIZE || len > STORAGE_SIZE - off)
		return -1;
	/* uncached alias so we never see stale XIP cache lines */
	memcpy(buf, (const void *)(XIP_NOCACHE_NOALLOC_BASE + STORAGE_OFFSET + off), len);
	return 0;
}

static int fl_erase(void *ctx, uint32_t off, size_t len)
{
	uint32_t irq;

	(void)ctx;
	if (off % FLASH_SECTOR_SIZE || len % FLASH_SECTOR_SIZE ||
	    off > STORAGE_SIZE || len > STORAGE_SIZE - off)
		return -1;
	irq = save_and_disable_interrupts();
	flash_range_erase(STORAGE_OFFSET + off, len);
	restore_interrupts(irq);
	return 0;
}

static int fl_program(void *ctx, uint32_t off, const void *buf, size_t len)
{
	uint32_t irq;

	(void)ctx;
	if (off % FLASH_PAGE_SIZE || len % FLASH_PAGE_SIZE ||
	    off > STORAGE_SIZE || len > STORAGE_SIZE - off)
		return -1;
	irq = save_and_disable_interrupts();
	flash_range_program(STORAGE_OFFSET + off, buf, len);
	restore_interrupts(irq);
	return 0;
}

/* ---- OTP DSK (read only) ------------------------------------------------ */

static int otp_dsk(void *ctx, uint8_t dsk[32])
{
	uint8_t buf[32];
	int i, any = 0;

	(void)ctx;
	/*
	 * Read through the ECC data window rather than the bootrom OTP API:
	 * the hardware only applies the Secure lock (LOCK_S, read-only here),
	 * so the LOCK_BL "bootloader inaccessible" setting cannot get in the
	 * way of the firmware.
	 */
	for (i = 0; i < 16; i++) {
		uint16_t v = ((const volatile uint16_t *)OTP_DATA_BASE)[PDKEY_OTP_DSK_ROW + i];
		buf[2 * i] = (uint8_t)v;
		buf[2 * i + 1] = (uint8_t)(v >> 8);
	}
	for (i = 0; i < 32; i++)
		any |= buf[i];
	if (!any)
		return 0; /* blank OTP: development device */
	memcpy(dsk, buf, 32);
	crypto_wipe(buf, sizeof(buf));
	dsk_in_otp = true;
	return 1;
}

static int otp_raw_read(uint32_t row, uint32_t *val)
{
	/* raw window, 24 bits per row; hardware enforces LOCK_S only */
	*val = ((const volatile uint32_t *)OTP_DATA_RAW_BASE)[row] & 0xFFFFFFu;
	return 0;
}

static int ctr_read(void *ctx, uint32_t *count, uint32_t *max)
{
	uint32_t r, v, n = 0;

	(void)ctx;
	if (!dsk_in_otp)
		return 0;
	for (r = 0; r < PDKEY_OTP_CTR_ROWS; r++) {
		if (otp_raw_read(PDKEY_OTP_CTR_ROW + r, &v) != 0)
			return -1;
		n += (uint32_t)__builtin_popcount(v);
	}
	*count = n;
	*max = PDKEY_OTP_CTR_ROWS * OTP_ROW_BITS;
	return 1;
}

static int ctr_burn(void *ctx)
{
	otp_cmd_t cmd;
	uint32_t r, v, nv;

	(void)ctx;
	if (!dsk_in_otp)
		return -1;
	for (r = 0; r < PDKEY_OTP_CTR_ROWS; r++) {
		if (otp_raw_read(PDKEY_OTP_CTR_ROW + r, &v) != 0)
			return -1;
		if (v == 0xFFFFFFu)
			continue;
		nv = v | (~v & (v + 1u)); /* set the lowest clear bit */
		cmd.flags = ((PDKEY_OTP_CTR_ROW + r) & OTP_CMD_ROW_BITS) | OTP_CMD_WRITE_BITS;
		if (rom_func_otp_access((uint8_t *)&nv, 4, cmd) != BOOTROM_OK)
			return -1;
		return 0; /* the core re-reads the count to verify */
	}
	return -1; /* exhausted */
}

/*
 * Chip stepping for STATUS. The bootrom version byte (rp2350_rom_version(),
 * ROM address 0x13) is 2 for A2, 3 for A3, 4 for A4. rp2350_chip_version()
 * decodes the SYSINFO revision field, which per the pico-sdk only tells
 * A0..A2 apart and reports 3 on an A4, so it is only a fallback if the ROM
 * byte is out of range.
 */
static uint8_t stepping(void *ctx)
{
	(void)ctx;
	uint8_t v = rp2350_rom_version();
	if (v >= 1 && v <= 15)
		return v;
	return rp2350_chip_version();
}

static uint32_t now_ms(void *ctx)
{
	(void)ctx;
	return to_ms_since_boot(get_absolute_time());
}

/* ---- RNG ---------------------------------------------------------------- */

/*
 * Raw TRNG samples (192 ROSC bits per EHR fill) plus pico_rand, hashed
 * with BLAKE2b. pico_rand alone is a seeded xoroshiro and must not be the
 * only source for key material.
 */
static void trng_raw(uint32_t out[6])
{
	spin_lock_t *lock = spin_lock_instance(PICO_SPINLOCK_ID_RAND);
	uint32_t save = spin_lock_blocking(lock);
	unsigned i;

	trng_hw->sample_cnt1 = 0;
	trng_hw->trng_debug_control = -1u;
	trng_hw->rnd_source_enable = -1u;
	trng_hw->rng_icr = -1u;
	while (trng_hw->trng_busy)
		;
	for (i = 0; i < 6; i++)
		out[i] = trng_hw->ehr_data[i];
	spin_unlock(lock, save);
}

static uint64_t rng_counter;

static int rng(void *ctx, uint8_t *buf, size_t len)
{
	crypto_blake2b_ctx h;
	uint8_t blk[32];
	uint32_t raw[6];
	rng_128_t r;
	int k;

	(void)ctx;
	while (len) {
		size_t n = len < 32 ? len : 32;

		crypto_blake2b_init(&h, 32);
		for (k = 0; k < 8; k++) { /* 1536 raw ROSC bits per 32 bytes */
			trng_raw(raw);
			crypto_blake2b_update(&h, (const uint8_t *)raw, sizeof(raw));
		}
		get_rand_128(&r);
		crypto_blake2b_update(&h, (const uint8_t *)&r, sizeof(r));
		rng_counter++;
		crypto_blake2b_update(&h, (const uint8_t *)&rng_counter, sizeof(rng_counter));
		crypto_blake2b_final(&h, blk);
		memcpy(buf, blk, n);
		buf += n;
		len -= n;
	}
	crypto_wipe(blk, sizeof(blk));
	crypto_wipe(raw, sizeof(raw));
	crypto_wipe(&r, sizeof(r));
	return 0;
}

/* ---- BOOTSEL presence ---------------------------------------------------- */

/*
 * The documented pico-sdk/pico-examples way: float QSPI CS, read it via
 * SIO, with interrupts off and from RAM since flash is unusable meanwhile.
 */
static bool __no_inline_not_in_flash_func(bootsel_pressed)(void)
{
	const uint cs_index = 1;
	uint32_t flags = save_and_disable_interrupts();
	bool pressed;

	hw_write_masked(&ioqspi_hw->io[cs_index].ctrl,
	                GPIO_OVERRIDE_LOW << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
	                IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
	for (volatile int i = 0; i < 1000; ++i)
		;
	pressed = !(sio_hw->gpio_hi_in & SIO_GPIO_HI_IN_QSPI_CSN_BITS);
	hw_write_masked(&ioqspi_hw->io[cs_index].ctrl,
	                GPIO_OVERRIDE_NORMAL << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
	                IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
	restore_interrupts(flags);
	return pressed;
}


/*
 * Wait for a fresh press: the button must be seen released first, so a
 * button held (or taped) down does not approve anything.
 */
static int presence(void *ctx, uint32_t timeout_ms)
{
	absolute_time_t end = make_timeout_time_ms(timeout_ms);
	bool seen_release = false;
	int hits = 0;
	uint32_t t;

	(void)ctx;
	while (!time_reached(end)) {
		tud_task(); /* keep the USB stack serviced; data only queues */
		t = to_ms_since_boot(get_absolute_time());
		led_set(((t / 125u) & 1u) ? LED_BLUE : LED_OFF);
		if (bootsel_pressed()) {
			if (seen_release && ++hits >= 3) { /* ~30 ms debounce */
				led_flash(LED_GREEN, 300);
				return 1;
			}
		} else {
			seen_release = true;
			hits = 0;
		}
		sleep_ms(10);
	}
	led_flash(LED_RED, 800);
	return 0;
}

static void serial(void *ctx, uint8_t out[8])
{
	pico_unique_board_id_t id;

	(void)ctx;
	pico_get_unique_board_id(&id);
	memcpy(out, id.id, 8);
}

const pdkey_platform pdkey_rp2350_platform = {
	.ctx = NULL,
	.storage_size = STORAGE_SIZE,
	.erase_size = FLASH_SECTOR_SIZE,
	.storage_read = fl_read,
	.storage_erase = fl_erase,
	.storage_program = fl_program,
	.rng = rng,
	.otp_dsk = otp_dsk,
	.presence = presence,
	.serial = serial,
	.now_ms = now_ms,
	.ctr_read = ctr_read,
	.ctr_burn = ctr_burn,
	.stepping = stepping,
	.presence_mode = PDKEY_PRESENCE_MODE,
};

void pdkey_platform_setup(void)
{
	led_init();
}
