/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* pdkey: command line tool for the pdkey release signing stick. */
#include "libpdkey.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static int pin_fd = -1;

static void usage(void)
{
	fprintf(stderr,
	        "usage: pdkey [--serial HEX] [--pin-fd N] <command> [args]\n"
	        "  list                    all sticks: serial, chip, state, slots\n"
	        "  status\n"
	        "  init                    set the PIN on a fresh device\n"
	        "  unlock                  unlock until unplug or 'lock'\n"
	        "  lock\n"
	        "  genkey <slot>           0 = Ed25519, 1 = RSA-2048 (press BOOT)\n"
	        "  import <slot> <file>    slot 0: 32-byte raw seed, slot 1: PKCS#1 RSAPrivateKey\n"
	        "                          DER or PEM (press BOOT)\n"
	        "  pubkey <slot>           slot 0: OpenSSH line, slot 1: PEM SubjectPublicKeyInfo\n"
	        "  delete <slot>           (press BOOT)\n"
	        "  changepin               (press BOOT)\n"
	        "PINs are read from the terminal with echo off, or one per line from --pin-fd.\n"
	        "With several sticks plugged in, choose one with --serial or PDKEY_SERIAL.\n");
}

/* Reads one line (without newline) from fd, byte at a time so nothing past it is consumed. */
static int read_line_fd(int fd, char *buf, size_t cap)
{
	size_t n = 0;
	for (;;) {
		char ch;
		ssize_t r = read(fd, &ch, 1);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			break;
		if (ch == '\n')
			break;
		if (n + 1 >= cap) {
			pdkey_wipe(buf, cap);
			return -1;
		}
		buf[n++] = ch;
	}
	if (n && buf[n - 1] == '\r')
		n--;
	buf[n] = 0;
	return (int)n;
}

static int read_pin(const char *prompt, char *buf, size_t cap)
{
	int n;
	if (pin_fd >= 0) {
		n = read_line_fd(pin_fd, buf, cap);
	} else {
		int fd = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "pdkey: no terminal for the PIN, use --pin-fd\n");
			return -1;
		}
		struct termios old, t;
		if (tcgetattr(fd, &old)) {
			close(fd);
			return -1;
		}
		t = old;
		t.c_lflag &= (tcflag_t)~(ECHO | ECHOE | ECHOK | ECHONL);
		t.c_lflag |= ICANON;
		(void)!write(fd, prompt, strlen(prompt));
		tcsetattr(fd, TCSAFLUSH, &t);
		n = read_line_fd(fd, buf, cap);
		tcsetattr(fd, TCSAFLUSH, &old);
		(void)!write(fd, "\n", 1);
		close(fd);
	}
	if (n < PDKEY_PIN_MIN || n > PDKEY_PIN_MAX) {
		pdkey_wipe(buf, cap);
		fprintf(stderr, "pdkey: PIN must be %d to %d bytes\n", PDKEY_PIN_MIN, PDKEY_PIN_MAX);
		return -1;
	}
	return n;
}

static int read_new_pin(char *buf, size_t cap)
{
	char again[PDKEY_PIN_MAX + 2];
	int n = read_pin("New passphrase: ", buf, cap);
	if (n < 0)
		return -1;
	if (n < PDKEY_PASS_MIN) {
		pdkey_wipe(buf, cap);
		fprintf(stderr, "pdkey: the passphrase must be at least %d bytes; "
		        "use 6 random words (e.g. from a diceware list)\n", PDKEY_PASS_MIN);
		return -1;
	}
	if (pin_fd >= 0)
		return n; /* scripted: no confirmation line */
	int m = read_pin("Repeat new passphrase: ", again, sizeof(again));
	int same = m == n && memcmp(buf, again, (size_t)n) == 0;
	pdkey_wipe(again, sizeof(again));
	if (!same) {
		pdkey_wipe(buf, cap);
		fprintf(stderr, "pdkey: PINs do not match\n");
		return -1;
	}
	return n;
}

static void note_presence(uint8_t mode)
{
	if (mode == PDKEY_PRESENCE_PASSPHRASE)
		fprintf(stderr, "pdkey: note: passphrase mode: no button, see PROVISIONING.md 'Advanced'\n");
}

static void warn_stepping(uint8_t s)
{
	if (s != 0xFF && s < 4)
		fprintf(stderr, "pdkey: WARNING: A%u stepping: OTP can be read with a glitch attack, "
		        "the passphrase is the main protection.\n", s);
}

static int report(int rc, struct pdkey_dev *d)
{
	if (rc == PDKEY_BAD_PIN && pdkey_last_tries_left(d) >= 0)
		fprintf(stderr, "pdkey: wrong PIN, %d tries left\n", pdkey_last_tries_left(d));
	else if (rc)
		fprintf(stderr, "pdkey: %s\n", pdkey_strerror(rc));
	return rc ? 1 : 0;
}

static int do_unlock(struct pdkey_dev *d)
{
	char pin[PDKEY_PIN_MAX + 2];
	int n = read_pin("PIN: ", pin, sizeof(pin));
	if (n < 0)
		return PDKEY_E_ARG;
	int rc = pdkey_unlock(d, pin, (size_t)n);
	pdkey_wipe(pin, sizeof(pin));
	return rc;
}

static int parse_slot(const char *s)
{
	if (s && (strcmp(s, "0") == 0 || strcmp(s, "1") == 0))
		return s[0] - '0';
	fprintf(stderr, "pdkey: slot must be 0 or 1\n");
	return -1;
}

static int read_file(const char *path, uint8_t *buf, size_t cap)
{
	FILE *f = fopen(path, "rb");
	if (!f) {
		perror(path);
		return -1;
	}
	size_t n = fread(buf, 1, cap, f);
	int extra = fgetc(f) != EOF;
	fclose(f);
	if (extra) {
		fprintf(stderr, "pdkey: %s too large\n", path);
		return -1;
	}
	return (int)n;
}

/* Accepts DER or PEM "RSA PRIVATE KEY". Returns DER length in out. */
static int load_rsa_priv(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
	static const char beg[] = "-----BEGIN RSA PRIVATE KEY-----";
	static const char end[] = "-----END RSA PRIVATE KEY-----";
	if (n && in[0] == 0x30) {
		if (n > cap)
			return -1;
		memcpy(out, in, n);
		return (int)n;
	}
	char *s = malloc(n + 1);
	if (!s)
		return -1;
	memcpy(s, in, n);
	s[n] = 0;
	char *b = strstr(s, beg), *e = b ? strstr(b, end) : NULL;
	int r = -1;
	if (b && e) {
		*e = 0;
		r = pdkey_unbase64(b + sizeof(beg) - 1, out, cap);
	} else if (strstr(s, "BEGIN PRIVATE KEY")) {
		fprintf(stderr, "pdkey: PKCS#8 given, convert with: openssl rsa -traditional\n");
	}
	pdkey_wipe(s, n);
	free(s);
	return r;
}

/*
 * Runs a command that needs the device unlocked. Button mode: try, and ask
 * for the passphrase once on LOCKED. Passphrase mode (one operation per
 * unlock): ask and unlock right before.
 */
static int one_op_mode = -1;
static int presence_is_passphrase(struct pdkey_dev *d)
{
	if (one_op_mode < 0) {
		struct pdkey_status_info st;
		one_op_mode = pdkey_get_status(d, &st) == 0 &&
		              st.presence_mode == PDKEY_PRESENCE_PASSPHRASE;
	}
	return one_op_mode;
}

static void press_hint(struct pdkey_dev *d)
{
	if (!presence_is_passphrase(d))
		fprintf(stderr, "Press the BOOT button on the stick.\n");
}

#define WITH_UNLOCK(d, expr)                         \
	({                                           \
		int _rc = presence_is_passphrase(d) ? do_unlock(d) : 0; \
		if (_rc == 0)                        \
			_rc = (expr);                \
		if (_rc == PDKEY_LOCKED) {           \
			_rc = do_unlock(d);          \
			if (_rc == 0)                \
				_rc = (expr);        \
		}                                    \
		_rc;                                 \
	})

static int print_pub(const struct pdkey_pubkey *p)
{
	char *s = p->slot == 0 ? pdkey_ssh_ed25519_line(p->ed25519, "pdkey") : pdkey_rsa_spki_pem(p);
	if (!s)
		return 1;
	if (p->slot == 0)
		printf("%s\n", s);
	else
		fputs(s, stdout);
	free(s);
	return 0;
}

static int cmd_list(void)
{
	char ser[PDKEY_MAX_STICKS][PDKEY_SERIAL_LEN + 1];
	size_t n = 0;
	int rc = pdkey_list_serials(ser, PDKEY_MAX_STICKS, &n);
	if (rc) {
		fprintf(stderr, "pdkey: %s\n", pdkey_strerror(rc));
		return 1;
	}
	if (n == 0) {
		fprintf(stderr, "pdkey: no pdkey device found\n");
		return 1;
	}
	printf("%-16s  %-4s  %-11s  %-11s  %s\n", "serial", "chip", "initialised", "provisioned",
	       "slots");
	for (size_t k = 0; k < n; k++) {
		struct pdkey_dev *d;
		struct pdkey_status_info st;
		if (pdkey_open_serial(&d, ser[k])) {
			printf("%-16s  (busy)\n", ser[k]);
			continue;
		}
		rc = pdkey_get_status(d, &st);
		pdkey_close(d);
		if (rc) {
			printf("%-16s  (not answering)\n", ser[k]);
			continue;
		}
		char chip[8];
		if (st.chip_stepping == 0xFF)
			snprintf(chip, sizeof(chip), "sim");
		else
			snprintf(chip, sizeof(chip), "A%u", st.chip_stepping);
		printf("%-16s  %-4s  %-11s  %-11s  %s%s%s\n", ser[k], chip,
		       st.initialised ? "yes" : "no", st.provisioned ? "yes" : "no",
		       st.slot_present[0] ? "0:ed25519 " : "", st.slot_present[1] ? "1:rsa2048" : "",
		       st.slot_present[0] || st.slot_present[1] ? "" : "-");
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *serial = NULL;
	int i = 1;
	while (i < argc && strncmp(argv[i], "--", 2) == 0) {
		if (strcmp(argv[i], "--pin-fd") == 0 && i + 1 < argc) {
			char *end;
			long v = strtol(argv[i + 1], &end, 10);
			if (*end || v < 0 || v > 1000000) {
				usage();
				return 2;
			}
			pin_fd = (int)v;
			i += 2;
		} else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc) {
			serial = argv[i + 1];
			i += 2;
		} else {
			usage();
			return 2;
		}
	}
	if (i >= argc) {
		usage();
		return 2;
	}
	const char *cmd = argv[i++];
	const char *a1 = i < argc ? argv[i] : NULL;
	const char *a2 = i + 1 < argc ? argv[i + 1] : NULL;

	if (strcmp(cmd, "list") == 0)
		return cmd_list();

	struct pdkey_dev *d;
	int rc = pdkey_open_serial(&d, serial);
	if (rc) {
		const char *why = pdkey_open_error();
		fprintf(stderr, "pdkey: %s\n", *why ? why : pdkey_strerror(rc));
		return 1;
	}
	int ret = 0;

	if (strcmp(cmd, "status") == 0) {
		struct pdkey_status_info st;
		rc = pdkey_get_status(d, &st);
		if (rc == 0) {
			printf("serial:       ");
			for (int k = 0; k < 8; k++)
				printf("%02x", st.serial[k]);
			printf("\nfirmware:     %u.%u\n", st.fw_version >> 8, st.fw_version & 0xff);
			printf("initialised:  %s\n", st.initialised ? "yes" : "no");
			printf("provisioned:  %s\n", st.provisioned ? "yes (OTP)" : "no (development)");
			if (st.unlocked)
				printf("unlocked:     yes, auto-lock in %u s\n", st.lock_in_s);
			else
				printf("unlocked:     no\n");
			printf("tries left:   %u\n", st.tries_left);
			printf("presence:     %s\n", st.presence_mode == PDKEY_PRESENCE_PASSPHRASE
			                                  ? "passphrase (one operation per unlock)"
			                                  : "button");
			if (st.chip_stepping == 0xFF)
				printf("chip:         none (simulator)\n");
			else
				printf("chip:         RP2350 A%u\n", st.chip_stepping);
			if (st.attempts_left == 0xFFFF)
				printf("OTP counter:  none (development)\n");
			else
				printf("OTP counter:  %u PIN attempts left in the device's life\n",
				       st.attempts_left);
			printf("slot 0 (Ed25519):  %s\n", st.slot_present[0] ? "key" : "empty");
			printf("slot 1 (RSA-2048): %s\n", st.slot_present[1] ? "key" : "empty");
		}
		if (rc == 0) {
			warn_stepping(st.chip_stepping);
			note_presence(st.presence_mode);
		}
		ret = report(rc, d);
	} else if (strcmp(cmd, "init") == 0) {
		char pin[PDKEY_PIN_MAX + 2];
		struct pdkey_status_info st;
		int already = 0;
		if (pdkey_get_status(d, &st) == 0) {
			warn_stepping(st.chip_stepping);
			note_presence(st.presence_mode);
			already = st.initialised;
		}
		if (already) {
			fprintf(stderr, "pdkey: already initialised, use 'pdkey changepin', "
			        "or wipe it (5 wrong passphrases) to start over\n");
			ret = 1;
		} else {
			int n = read_new_pin(pin, sizeof(pin));
			rc = n < 0 ? PDKEY_E_ARG : pdkey_init(d, pin, (size_t)n);
			pdkey_wipe(pin, sizeof(pin));
			ret = report(rc, d);
		}
	} else if (strcmp(cmd, "unlock") == 0) {
		ret = report(do_unlock(d), d);
	} else if (strcmp(cmd, "lock") == 0) {
		ret = report(pdkey_lock(d), d);
	} else if (strcmp(cmd, "changepin") == 0) {
		char o[PDKEY_PIN_MAX + 2], nw[PDKEY_PIN_MAX + 2];
		int ol = read_pin("Current PIN: ", o, sizeof(o));
		int nl = ol < 0 ? -1 : read_new_pin(nw, sizeof(nw));
		if (ol < 0 || nl < 0) {
			rc = PDKEY_E_ARG;
		} else {
			press_hint(d);
			rc = pdkey_changepin(d, o, (size_t)ol, nw, (size_t)nl);
		}
		pdkey_wipe(o, sizeof(o));
		pdkey_wipe(nw, sizeof(nw));
		ret = report(rc, d);
	} else if (strcmp(cmd, "genkey") == 0 || strcmp(cmd, "pubkey") == 0 ||
	           strcmp(cmd, "delete") == 0) {
		int slot = parse_slot(a1);
		struct pdkey_pubkey pub;
		if (slot < 0) {
			ret = 2;
		} else if (cmd[0] == 'g') {
			press_hint(d);
			rc = WITH_UNLOCK(d, pdkey_genkey(d, slot, &pub));
			ret = report(rc, d);
			if (!rc)
				ret = print_pub(&pub);
		} else if (cmd[0] == 'p') {
			rc = pdkey_pubkey(d, slot, &pub);
			ret = report(rc, d);
			if (!rc)
				ret = print_pub(&pub);
		} else {
			press_hint(d);
			ret = report(WITH_UNLOCK(d, pdkey_delete(d, slot)), d);
		}
	} else if (strcmp(cmd, "import") == 0) {
		int slot = parse_slot(a1);
		static uint8_t raw[8192], key[PDKEY_MAX_PAYLOAD];
		int n = slot < 0 || !a2 ? -1 : read_file(a2, raw, sizeof(raw));
		int kl = -1;
		if (n >= 0) {
			if (slot == 0) {
				if (n == 32) {
					memcpy(key, raw, 32);
					kl = 32;
				} else {
					fprintf(stderr, "pdkey: slot 0 wants a 32-byte raw seed\n");
				}
			} else {
				kl = load_rsa_priv(raw, (size_t)n, key, PDKEY_MAX_PAYLOAD - 1);
				if (kl < 0)
					fprintf(stderr, "pdkey: not a PKCS#1 RSA private key\n");
			}
		}
		pdkey_wipe(raw, sizeof(raw));
		if (kl < 0) {
			ret = 2;
		} else {
			struct pdkey_pubkey pub;
			press_hint(d);
			rc = WITH_UNLOCK(d, pdkey_import(d, slot, key, (size_t)kl, &pub));
			ret = report(rc, d);
			if (!rc)
				ret = print_pub(&pub);
		}
		pdkey_wipe(key, sizeof(key));
	} else {
		usage();
		ret = 2;
	}
	pdkey_close(d);
	return ret;
}
