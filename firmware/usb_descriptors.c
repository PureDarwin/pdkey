/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* USB descriptors: one vendor interface (class 0xFF), bulk OUT 0x01, bulk IN 0x81. */
#include "tusb.h"
#include "pico/unique_id.h"

#define PDKEY_VID 0x2E8Au
#define PDKEY_PID 0x10FDu /* placeholder test PID, see PROTOCOL.md */

static const tusb_desc_device_t dev_desc = {
	.bLength = sizeof(tusb_desc_device_t),
	.bDescriptorType = TUSB_DESC_DEVICE,
	.bcdUSB = 0x0200,
	.bDeviceClass = 0x00,
	.bDeviceSubClass = 0x00,
	.bDeviceProtocol = 0x00,
	.bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
	.idVendor = PDKEY_VID,
	.idProduct = PDKEY_PID,
	.bcdDevice = 0x0100,
	.iManufacturer = 1,
	.iProduct = 2,
	.iSerialNumber = 3,
	.bNumConfigurations = 1,
};

const uint8_t *tud_descriptor_device_cb(void)
{
	return (const uint8_t *)&dev_desc;
}

#define CONFIG_LEN (TUD_CONFIG_DESC_LEN + TUD_VENDOR_DESC_LEN)

static const uint8_t cfg_desc[] = {
	TUD_CONFIG_DESCRIPTOR(1, 1, 0, CONFIG_LEN, 0x80, 100),
	TUD_VENDOR_DESCRIPTOR(0, 4, 0x01, 0x81, 64),
};

const uint8_t *tud_descriptor_configuration_cb(uint8_t index)
{
	(void)index;
	return cfg_desc;
}

static const char *const strings[] = {
	NULL,                 /* 0: language, handled below */
	"PureDarwin",
	"PureDarwin pdkey",
	NULL,                 /* 3: serial from the unique id */
	"pdkey",
};

static uint16_t str_buf[33];

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
	char serial[2 * PICO_UNIQUE_BOARD_ID_SIZE_BYTES + 1];
	const char *s;
	size_t n, i;

	(void)langid;
	if (index == 0) {
		str_buf[1] = 0x0409;
		n = 1;
	} else {
		if (index >= sizeof(strings) / sizeof(strings[0]))
			return NULL;
		if (index == 3) {
			pico_get_unique_board_id_string(serial, sizeof(serial));
			s = serial;
		} else {
			s = strings[index];
		}
		n = strlen(s);
		if (n > 32)
			n = 32;
		for (i = 0; i < n; i++)
			str_buf[1 + i] = (uint8_t)s[i];
	}
	str_buf[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2 * n + 2));
	return str_buf;
}
