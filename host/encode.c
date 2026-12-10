/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* Public key encodings: OpenSSH ed25519 line, RSA SubjectPublicKeyInfo (DER/PEM). */
#include "libpdkey.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t pdkey_base64(const uint8_t *in, size_t n, char *out)
{
	size_t o = 0;
	for (size_t i = 0; i < n; i += 3) {
		uint32_t v = (uint32_t)in[i] << 16;
		if (i + 1 < n)
			v |= (uint32_t)in[i + 1] << 8;
		if (i + 2 < n)
			v |= in[i + 2];
		out[o++] = b64[(v >> 18) & 63];
		out[o++] = b64[(v >> 12) & 63];
		out[o++] = i + 1 < n ? b64[(v >> 6) & 63] : '=';
		out[o++] = i + 2 < n ? b64[v & 63] : '=';
	}
	out[o] = 0;
	return o;
}

int pdkey_unbase64(const char *in, uint8_t *out, size_t cap)
{
	uint32_t acc = 0;
	int bits = 0;
	size_t o = 0;
	for (; *in; in++) {
		int v;
		char ch = *in;
		if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t')
			continue;
		if (ch == '=')
			break;
		const char *p = strchr(b64, ch);
		if (!p || ch == 0)
			return -1;
		v = (int)(p - b64);
		acc = (acc << 6) | (uint32_t)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (o >= cap)
				return -1;
			out[o++] = (uint8_t)(acc >> bits);
		}
	}
	return (int)o;
}

static size_t put_str(uint8_t *o, const void *s, size_t n)
{
	o[0] = (uint8_t)(n >> 24);
	o[1] = (uint8_t)(n >> 16);
	o[2] = (uint8_t)(n >> 8);
	o[3] = (uint8_t)n;
	memcpy(o + 4, s, n);
	return 4 + n;
}

size_t pdkey_ssh_ed25519_blob(const uint8_t pk[32], uint8_t out[51])
{
	size_t n = put_str(out, "ssh-ed25519", 11);
	n += put_str(out + n, pk, 32);
	return n;
}

char *pdkey_ssh_ed25519_line(const uint8_t pk[32], const char *comment)
{
	uint8_t blob[51];
	char enc[80];
	pdkey_ssh_ed25519_blob(pk, blob);
	pdkey_base64(blob, sizeof(blob), enc);
	size_t len = 12 + strlen(enc) + 1 + (comment ? strlen(comment) : 0) + 1;
	char *s = malloc(len);
	if (!s)
		return NULL;
	snprintf(s, len, "ssh-ed25519 %s%s%s", enc, comment ? " " : "", comment ? comment : "");
	return s;
}

/* Minimal DER writer. Writes backwards is simpler, but forward with known sizes is clear. */
static size_t der_len_size(size_t n)
{
	return n < 0x80 ? 1 : n < 0x100 ? 2 : 3;
}

static size_t der_hdr(uint8_t *o, uint8_t tag, size_t n)
{
	o[0] = tag;
	if (n < 0x80) {
		o[1] = (uint8_t)n;
		return 2;
	}
	if (n < 0x100) {
		o[1] = 0x81;
		o[2] = (uint8_t)n;
		return 3;
	}
	o[1] = 0x82;
	o[2] = (uint8_t)(n >> 8);
	o[3] = (uint8_t)n;
	return 4;
}

/* Unsigned big-endian integer body: strip leading zeros, add 0x00 if top bit set. */
static size_t der_uint_body(const uint8_t *be, size_t n, uint8_t *o)
{
	while (n > 1 && be[0] == 0) {
		be++;
		n--;
	}
	size_t k = 0;
	if (be[0] & 0x80)
		o[k++] = 0;
	memcpy(o + k, be, n);
	return k + n;
}

int pdkey_rsa_spki_der(const struct pdkey_pubkey *pub, uint8_t *out, size_t cap)
{
	static const uint8_t algid[] = {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
	                                0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
	uint8_t nb[PDKEY_RSA_MOD_LEN + 1], eb[5], ebe[4];
	if (pub->modulus_len == 0 || pub->modulus_len > PDKEY_RSA_MOD_LEN)
		return PDKEY_E_ARG;
	size_t nl = der_uint_body(pub->modulus, pub->modulus_len, nb);
	ebe[0] = (uint8_t)(pub->exponent >> 24);
	ebe[1] = (uint8_t)(pub->exponent >> 16);
	ebe[2] = (uint8_t)(pub->exponent >> 8);
	ebe[3] = (uint8_t)pub->exponent;
	size_t el = der_uint_body(ebe, 4, eb);
	size_t rsapub = (1 + der_len_size(nl) + nl) + (1 + der_len_size(el) + el);
	size_t seq_rsapub = 1 + der_len_size(rsapub) + rsapub;
	size_t bitstr = 1 + seq_rsapub;
	size_t body = sizeof(algid) + 1 + der_len_size(bitstr) + bitstr;
	size_t total = 1 + der_len_size(body) + body;
	if (total > cap)
		return PDKEY_E_ARG;
	size_t o = der_hdr(out, 0x30, body);
	memcpy(out + o, algid, sizeof(algid));
	o += sizeof(algid);
	o += der_hdr(out + o, 0x03, bitstr);
	out[o++] = 0;
	o += der_hdr(out + o, 0x30, rsapub);
	o += der_hdr(out + o, 0x02, nl);
	memcpy(out + o, nb, nl);
	o += nl;
	o += der_hdr(out + o, 0x02, el);
	memcpy(out + o, eb, el);
	o += el;
	return (int)o;
}

char *pdkey_rsa_spki_pem(const struct pdkey_pubkey *pub)
{
	uint8_t der[400];
	char enc[600];
	int n = pdkey_rsa_spki_der(pub, der, sizeof(der));
	if (n < 0)
		return NULL;
	size_t el = pdkey_base64(der, (size_t)n, enc);
	size_t cap = 64 + el + el / 64 + 2;
	char *s = malloc(cap);
	if (!s)
		return NULL;
	size_t o = (size_t)sprintf(s, "-----BEGIN PUBLIC KEY-----\n");
	for (size_t i = 0; i < el; i += 64) {
		size_t k = el - i < 64 ? el - i : 64;
		memcpy(s + o, enc + i, k);
		o += k;
		s[o++] = '\n';
	}
	strcpy(s + o, "-----END PUBLIC KEY-----\n");
	return s;
}
