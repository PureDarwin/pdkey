/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * End-to-end host tests: libpdkey over the in-process sim transport, signatures
 * checked with OpenSSL. Needs a PDKEY_WITH_SIM build of libpdkey.
 */
#include "libpdkey.h"

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(c)                                                              \
	do {                                                                  \
		if (!(c)) {                                                   \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++;                                           \
		}                                                             \
	} while (0)

#define CHECK_RC(expr, want)                                                  \
	do {                                                                  \
		int _r = (expr);                                              \
		if (_r != (want)) {                                           \
			fprintf(stderr, "FAIL %s:%d: %s = %d (%s), want %d\n", __FILE__, \
			        __LINE__, #expr, _r, pdkey_strerror(_r), (int)(want)); \
			failures++;                                           \
		}                                                             \
	} while (0)

static const char PIN[] = "correct horse battery staple";
static const char PIN2[] = "battery staple horse correct";

static void unhex(const char *h, uint8_t *o)
{
	for (; h[0] && h[1]; h += 2)
		sscanf(h, "%2hhx", o++);
}

static struct pdkey_dev *reopen(struct pdkey_dev *d)
{
	pdkey_close(d);
	struct pdkey_dev *n = NULL;
	setenv("PDKEY_SIM_REPLUG", "1", 1); /* unplug and plug back in */
	int rc = pdkey_open(&n);
	unsetenv("PDKEY_SIM_REPLUG");
	if (rc) {
		fprintf(stderr, "pdkey_open: %s\n", pdkey_strerror(rc));
		exit(1);
	}
	return n;
}

static int verify_ed25519(const uint8_t pk[32], const uint8_t *msg, size_t n,
                          const uint8_t sig[64])
{
	EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, 32);
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	int ok = k && c && EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) == 1 &&
	         EVP_DigestVerify(c, sig, 64, msg, n) == 1;
	EVP_MD_CTX_free(c);
	EVP_PKEY_free(k);
	return ok;
}

static int verify_rsa(const struct pdkey_pubkey *pub, const uint8_t *msg, size_t n,
                      const uint8_t *sig, size_t sl)
{
	uint8_t der[400];
	int dl = pdkey_rsa_spki_der(pub, der, sizeof(der));
	if (dl < 0)
		return 0;
	const uint8_t *p = der;
	EVP_PKEY *k = d2i_PUBKEY(NULL, &p, dl);
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	int ok = k && c && EVP_DigestVerifyInit(c, NULL, EVP_sha256(), NULL, k) == 1 &&
	         EVP_DigestVerify(c, sig, sl, msg, n) == 1;
	EVP_MD_CTX_free(c);
	EVP_PKEY_free(k);
	return ok;
}

static void digestinfo_sha256(const uint8_t *msg, size_t n, uint8_t out[51])
{
	static const uint8_t pre[19] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60,
	                                0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
	                                0x01, 0x05, 0x00, 0x04, 0x20};
	unsigned int l = 32;
	memcpy(out, pre, 19);
	EVP_Digest(msg, n, out + 19, &l, EVP_sha256(), NULL);
}

static void test_frames(void)
{
	CHECK(pdkh_crc16((const uint8_t *)"123456789", 9) == 0x29B1);
	uint8_t f[PDKEY_MAX_FRAME], code;
	const uint8_t *pl;
	size_t pn;
	uint8_t data[200];
	for (size_t i = 0; i < sizeof(data); i++)
		data[i] = (uint8_t)i;
	int n = pdkh_frame_build(f, sizeof(f), 0x13, data, sizeof(data));
	CHECK(n == 208);
	CHECK(pdkh_frame_parse(f, (size_t)n, &code, &pl, &pn) == 0 && code == 0x13 &&
	      pn == 200 && memcmp(pl, data, 200) == 0);
	f[100] ^= 1;
	CHECK(pdkh_frame_parse(f, (size_t)n, &code, &pl, &pn) == PDKEY_E_PROTO);
	f[100] ^= 1;
	CHECK(pdkh_frame_parse(f, (size_t)n - 1, &code, &pl, &pn) == PDKEY_E_PROTO);
	CHECK(pdkh_frame_build(f, sizeof(f), 1, data, PDKEY_MAX_PAYLOAD + 1) < 0);
}

static void test_encode(void)
{
	/* RFC 8032 test 1 public key, line checked against ssh-keygen output shape. */
	uint8_t pk[32];
	unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk);
	char *s = pdkey_ssh_ed25519_line(pk, "pdkey");
	CHECK(s && strcmp(s, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJ"
	                     "a8CGmj3B1Ea pdkey") == 0);
	free(s);
	uint8_t b[8];
	CHECK(pdkey_unbase64("aGVs\nbG8=", b, sizeof(b)) == 5 && memcmp(b, "hello", 5) == 0);
}

int main(int argc, char **argv)
{
	char flash[512];
	const char *td = getenv("TMPDIR");
	snprintf(flash, sizeof(flash), "%s/pdkey-test-flash-XXXXXX", td && *td ? td : "/tmp");
	(void)argc;
	(void)argv;
	int fd = mkstemp(flash);
	if (fd < 0)
		return 1;
	close(fd);
	unlink(flash); /* start with blank flash */
	setenv("PDKEY_SIM", "1", 1);
	setenv("PDKEY_SIM_FLASH", flash, 1);

	test_frames();
	test_encode();

	struct pdkey_dev *d = reopen(NULL);
	struct pdkey_status_info st;
	struct pdkey_pubkey p0, p1, q;
	uint8_t sig[256];
	size_t sl;
	const uint8_t msg[] = "PureDarwin 26.5 SHA256SUMS";

	/* fresh device */
	CHECK_RC(pdkey_get_status(d, &st), 0);
	CHECK(!st.initialised && !st.provisioned && !st.unlocked);
	CHECK(memcmp(st.serial, "SIMPDKEY", 8) == 0);
	CHECK(pdkey_genkey(d, 0, &p0) == PDKEY_NOT_INITIALISED);
	CHECK_RC(pdkey_init(d, "12345", 5), PDKEY_PIN_TOO_SHORT);
	CHECK_RC(pdkey_init(d, PIN, strlen(PIN)), 0);
	CHECK(pdkey_init(d, PIN, strlen(PIN)) != 0); /* only once */

	/* replug: locked */
	d = reopen(d);
	CHECK_RC(pdkey_get_status(d, &st), 0);
	CHECK(st.initialised && !st.unlocked && st.tries_left == 5);
	CHECK_RC(pdkey_genkey(d, 0, &p0), PDKEY_LOCKED);
	CHECK_RC(pdkey_unlock(d, PIN2, strlen(PIN2)), PDKEY_BAD_PIN);
	CHECK(pdkey_last_tries_left(d) == 4);
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), 0);
	CHECK_RC(pdkey_get_status(d, &st), 0);
	CHECK(st.unlocked && st.tries_left == 5);

	/* genkey both slots */
	CHECK_RC(pdkey_genkey(d, 0, &p0), 0);
	CHECK_RC(pdkey_genkey(d, 1, &p1), 0);
	CHECK(p1.modulus_len == 256 && p1.exponent == 65537);
	CHECK_RC(pdkey_genkey(d, 0, &q), PDKEY_SLOT_FULL);
	CHECK_RC(pdkey_pubkey(d, 0, &q), 0);
	CHECK(memcmp(q.ed25519, p0.ed25519, 32) == 0);
	CHECK_RC(pdkey_pubkey(d, 1, &q), 0);
	CHECK(memcmp(q.modulus, p1.modulus, 256) == 0);

	/* sign and verify */
	CHECK_RC(pdkey_sign(d, 0, msg, sizeof(msg) - 1, sig, sizeof(sig), &sl), 0);
	CHECK(sl == 64 && verify_ed25519(p0.ed25519, msg, sizeof(msg) - 1, sig));
	sig[5] ^= 1;
	CHECK(!verify_ed25519(p0.ed25519, msg, sizeof(msg) - 1, sig));
	uint8_t di[51];
	digestinfo_sha256(msg, sizeof(msg) - 1, di);
	CHECK_RC(pdkey_sign(d, 1, di, sizeof(di), sig, sizeof(sig), &sl), 0);
	CHECK(sl == 256 && verify_rsa(&p1, msg, sizeof(msg) - 1, sig, sl));
	uint8_t big[PDKEY_ED25519_MSG_MAX];
	memset(big, 0xab, sizeof(big));
	CHECK_RC(pdkey_sign(d, 0, big, sizeof(big), sig, sizeof(sig), &sl), 0);
	CHECK(verify_ed25519(p0.ed25519, big, sizeof(big), sig));

	/* persistence across replug */
	d = reopen(d);
	CHECK_RC(pdkey_sign(d, 0, msg, 4, sig, sizeof(sig), &sl), PDKEY_LOCKED);
	CHECK_RC(pdkey_pubkey(d, 0, &q), 0); /* public key readable while locked */
	CHECK(memcmp(q.ed25519, p0.ed25519, 32) == 0);
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), 0);

	/* presence timeout */
	setenv("PDKEY_SIM_PRESENCE", "0", 1);
	d = reopen(d);
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), 0);
	CHECK_RC(pdkey_sign(d, 0, msg, 4, sig, sizeof(sig), &sl), PDKEY_CONFIRM_TIMEOUT);
	CHECK_RC(pdkey_delete(d, 0), PDKEY_CONFIRM_TIMEOUT);
	unsetenv("PDKEY_SIM_PRESENCE");
	d = reopen(d);
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), 0);

	/* import: RFC 8032 test 1 */
	uint8_t seed[32], want_sig[64];
	unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed);
	unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
	      want_sig);
	CHECK_RC(pdkey_import(d, 0, seed, 32, &q), PDKEY_SLOT_FULL);
	CHECK_RC(pdkey_delete(d, 0), 0);
	CHECK_RC(pdkey_pubkey(d, 0, &q), PDKEY_NO_KEY);
	CHECK_RC(pdkey_import(d, 0, seed, 32, &q), 0);
	uint8_t want_pk[32];
	unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", want_pk);
	CHECK(memcmp(q.ed25519, want_pk, 32) == 0);
	CHECK_RC(pdkey_sign(d, 0, NULL, 0, sig, sizeof(sig), &sl), 0);
	CHECK(sl == 64 && memcmp(sig, want_sig, 64) == 0);

	/* import RSA: PKCS#1 RSAPrivateKey DER from OpenSSL */
	EVP_PKEY *rk = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
	CHECK(rk != NULL);
	uint8_t *der = NULL;
	int dl = rk ? i2d_PrivateKey(rk, &der) : -1;
	CHECK(dl > 1024); /* over the original 1024-byte payload limit */
	CHECK_RC(pdkey_delete(d, 1), 0);
	CHECK_RC(pdkey_import(d, 1, der, (size_t)dl, &q), 0);
	OPENSSL_clear_free(der, (size_t)(dl > 0 ? dl : 0));
	if (rk) {
		uint8_t spki[400], *sp = spki;
		int sn = i2d_PUBKEY(rk, &sp);
		uint8_t mine[400];
		int mn = pdkey_rsa_spki_der(&q, mine, sizeof(mine));
		CHECK(sn == mn && memcmp(spki, mine, (size_t)sn) == 0);
	}
	EVP_PKEY_free(rk);
	CHECK_RC(pdkey_sign(d, 1, di, sizeof(di), sig, sizeof(sig), &sl), 0);
	CHECK(verify_rsa(&q, msg, sizeof(msg) - 1, sig, sl));
	CHECK_RC(pdkey_sign(d, 1, di, 50, sig, sizeof(sig), &sl), PDKEY_E_ARG);

	/* changepin */
	CHECK_RC(pdkey_changepin(d, PIN2, strlen(PIN2), PIN2, strlen(PIN2)), PDKEY_BAD_PIN);
	CHECK_RC(pdkey_changepin(d, PIN, strlen(PIN), PIN2, strlen(PIN2)), 0);
	d = reopen(d);
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), PDKEY_BAD_PIN);
	CHECK_RC(pdkey_unlock(d, PIN2, strlen(PIN2)), 0);

	/* lock */
	CHECK_RC(pdkey_lock(d), 0);
	CHECK_RC(pdkey_sign(d, 0, msg, 4, sig, sizeof(sig), &sl), PDKEY_LOCKED);

	/* wrong PIN counting survives replug, a correct PIN restores it */
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), PDKEY_BAD_PIN);
	CHECK(pdkey_last_tries_left(d) == 4);
	d = reopen(d);
	CHECK_RC(pdkey_get_status(d, &st), 0);
	CHECK(st.tries_left == 4);
	CHECK_RC(pdkey_unlock(d, PIN2, strlen(PIN2)), 0);
	CHECK_RC(pdkey_get_status(d, &st), 0);
	CHECK(st.tries_left == 5);
	CHECK_RC(pdkey_lock(d), 0);

	/* wipe on the 5th consecutive wrong PIN */
	for (int i = 0; i < 4; i++) {
		CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), PDKEY_BAD_PIN);
		CHECK(pdkey_last_tries_left(d) == 4 - i);
	}
	int rc = pdkey_unlock(d, PIN, strlen(PIN));
	CHECK(rc == PDKEY_WIPED || (rc == PDKEY_BAD_PIN && pdkey_last_tries_left(d) == 0));
	d = reopen(d);
	CHECK_RC(pdkey_get_status(d, &st), 0);
	CHECK(!st.initialised && !st.slot_present[0] && !st.slot_present[1]);
	CHECK(pdkey_unlock(d, PIN2, strlen(PIN2)) != 0);
	CHECK(pdkey_pubkey(d, 0, &q) != 0);
	/* re-initialise after wipe */
	CHECK_RC(pdkey_init(d, PIN, strlen(PIN)), 0);
	d = reopen(d);
	CHECK_RC(pdkey_unlock(d, PIN, strlen(PIN)), 0);
	CHECK_RC(pdkey_genkey(d, 0, &p0), 0);

	pdkey_close(d);
	unlink(flash);
	if (failures) {
		fprintf(stderr, "test_host: %d failures\n", failures);
		return 1;
	}
	printf("test_host: all passed\n");
	return 0;
}
