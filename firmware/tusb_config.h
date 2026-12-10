/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
#ifndef PDKEY_TUSB_CONFIG_H
#define PDKEY_TUSB_CONFIG_H

#define CFG_TUSB_RHPORT0_MODE      OPT_MODE_DEVICE
#define CFG_TUSB_OS                OPT_OS_PICO
#define CFG_TUD_ENDPOINT0_SIZE     64

#define CFG_TUD_CDC                0
#define CFG_TUD_MSC                0
#define CFG_TUD_HID                0
#define CFG_TUD_MIDI               0
#define CFG_TUD_VENDOR             1

#define CFG_TUD_VENDOR_EPSIZE      64
#define CFG_TUD_VENDOR_RX_BUFSIZE  64
#define CFG_TUD_VENDOR_TX_BUFSIZE  64

#endif
