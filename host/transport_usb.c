/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* libusb-1.0 transport: vendor interface, bulk IN/OUT, 64-byte packets. */
#include "libpdkey.h"

#include <libusb.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* OUT packets are taken at once. IN waits for Argon2i, up to 10 s for the button and
   RSA key generation on the M33, which can take a minute or more (PROTOCOL.md). */
#define PDKEY_USB_OUT_TIMEOUT_MS 5000
#define PDKEY_USB_TIMEOUT_MS 300000

struct usb_ctx {
	libusb_context *lu;
	libusb_device_handle *h;
	int iface;
	uint8_t ep_in, ep_out;
};

static int usb_xfer(void *vctx, const uint8_t *req, size_t req_len, uint8_t *resp, size_t cap)
{
	struct usb_ctx *c = vctx;
	int done;
	/* OUT: the frame split into 64-byte packets. The header carries the length,
	   so no zero-length packet is sent after a full last packet. */
	for (size_t off = 0; off < req_len; off += PDKEY_PACKET) {
		size_t n = req_len - off < PDKEY_PACKET ? req_len - off : PDKEY_PACKET;
		if (libusb_bulk_transfer(c->h, c->ep_out, (uint8_t *)req + off, (int)n, &done,
		                         PDKEY_USB_OUT_TIMEOUT_MS) || (size_t)done != n)
			return PDKEY_E_IO;
	}
	/* IN: reassemble until header + payload length is complete. */
	size_t got = 0, want = PDKEY_HDR_LEN;
	while (got < want) {
		uint8_t pkt[PDKEY_PACKET];
		if (libusb_bulk_transfer(c->h, c->ep_in, pkt, sizeof(pkt), &done,
		                         PDKEY_USB_TIMEOUT_MS))
			return PDKEY_E_IO;
		if (done == 0)
			continue;
		if (got + (size_t)done > cap)
			return PDKEY_E_PROTO;
		memcpy(resp + got, pkt, (size_t)done);
		got += (size_t)done;
		if (got >= PDKEY_HDR_LEN && want == PDKEY_HDR_LEN) {
			if (resp[0] != PDKEY_MAGIC)
				return PDKEY_E_PROTO;
			size_t l = (size_t)resp[4] | ((size_t)resp[5] << 8);
			if (l > PDKEY_MAX_PAYLOAD)
				return PDKEY_E_PROTO;
			want = PDKEY_HDR_LEN + l;
		}
	}
	if (got != want)
		return PDKEY_E_PROTO; /* trailing bytes: device and host out of step */
	return (int)got;
}

static void usb_close(void *vctx)
{
	struct usb_ctx *c = vctx;
	if (c->h) {
		libusb_release_interface(c->h, c->iface);
		libusb_close(c->h);
	}
	if (c->lu)
		libusb_exit(c->lu);
	free(c);
}

static int find_iface(libusb_device *dev, struct usb_ctx *c)
{
	struct libusb_config_descriptor *cfg;
	if (libusb_get_active_config_descriptor(dev, &cfg))
		return -1;
	int found = -1;
	for (int i = 0; i < cfg->bNumInterfaces && found < 0; i++) {
		const struct libusb_interface *it = &cfg->interface[i];
		for (int a = 0; a < it->num_altsetting && found < 0; a++) {
			const struct libusb_interface_descriptor *id = &it->altsetting[a];
			if (id->bInterfaceClass != LIBUSB_CLASS_VENDOR_SPEC)
				continue;
			uint8_t in = 0, out = 0;
			for (int e = 0; e < id->bNumEndpoints; e++) {
				const struct libusb_endpoint_descriptor *ep = &id->endpoint[e];
				if ((ep->bmAttributes & 3) != LIBUSB_TRANSFER_TYPE_BULK)
					continue;
				if (ep->bEndpointAddress & LIBUSB_ENDPOINT_IN)
					in = ep->bEndpointAddress;
				else
					out = ep->bEndpointAddress;
			}
			if (in && out) {
				c->iface = id->bInterfaceNumber;
				c->ep_in = in;
				c->ep_out = out;
				found = 0;
			}
		}
	}
	libusb_free_config_descriptor(cfg);
	return found;
}

/* iSerial of a pdkey device as 16 lowercase hex digits; 0 on success. */
static int read_serial(libusb_device *dev, const struct libusb_device_descriptor *dd,
                       char out[17])
{
	libusb_device_handle *h;
	unsigned char buf[64];
	if (!dd->iSerialNumber || libusb_open(dev, &h))
		return -1;
	int n = libusb_get_string_descriptor_ascii(h, dd->iSerialNumber, buf, sizeof(buf));
	libusb_close(h);
	if (n != 16)
		return -1;
	for (int i = 0; i < 16; i++) {
		unsigned char ch = buf[i];
		if (ch >= 'A' && ch <= 'F')
			ch = (unsigned char)(ch - 'A' + 'a');
		if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
			return -1;
		out[i] = (char)ch;
	}
	out[16] = 0;
	return 0;
}

int pdkey_transport_usb_list(char (*serials)[17], size_t cap, size_t *count)
{
	libusb_context *lu;
	libusb_device **list;
	*count = 0;
	if (libusb_init(&lu))
		return PDKEY_E_IO;
	ssize_t n = libusb_get_device_list(lu, &list);
	for (ssize_t i = 0; i < n && *count < cap; i++) {
		struct libusb_device_descriptor dd;
		if (libusb_get_device_descriptor(list[i], &dd) ||
		    dd.idVendor != PDKEY_VID || dd.idProduct != PDKEY_PID)
			continue;
		if (read_serial(list[i], &dd, serials[*count]) == 0)
			(*count)++;
	}
	if (n > 0)
		libusb_free_device_list(list, 1);
	libusb_exit(lu);
	return 0;
}

int pdkey_transport_usb_open(struct pdkey_transport *t, const char *serial)
{
	struct usb_ctx *c = calloc(1, sizeof(*c));
	if (!c)
		return PDKEY_E_NOMEM;
	if (libusb_init(&c->lu)) {
		free(c);
		return PDKEY_E_IO;
	}
	libusb_device **list;
	ssize_t n = libusb_get_device_list(c->lu, &list);
	int rc = PDKEY_E_NODEV;
	for (ssize_t i = 0; i < n; i++) {
		struct libusb_device_descriptor dd;
		if (libusb_get_device_descriptor(list[i], &dd))
			continue;
		if (dd.idVendor != PDKEY_VID || dd.idProduct != PDKEY_PID)
			continue;
		char ser[17];
		if (serial && (read_serial(list[i], &dd, ser) || strcasecmp(ser, serial) != 0))
			continue;
		if (find_iface(list[i], c))
			continue;
		if (libusb_open(list[i], &c->h)) {
			rc = PDKEY_E_IO;
			continue;
		}
		/* Linux: detach a kernel driver if one claimed the interface. macOS has no
		   kernel driver on a vendor-class interface and answers NOT_SUPPORTED,
		   which is fine, so the result is ignored. */
		(void)libusb_set_auto_detach_kernel_driver(c->h, 1);
		if (libusb_claim_interface(c->h, c->iface)) {
			libusb_close(c->h);
			c->h = NULL;
			rc = PDKEY_E_IO;
			continue;
		}
		rc = 0;
		break;
	}
	if (n > 0)
		libusb_free_device_list(list, 1);
	if (rc) {
		usb_close(c);
		return rc;
	}
	t->xfer = usb_xfer;
	t->close = usb_close;
	t->ctx = c;
	return 0;
}
