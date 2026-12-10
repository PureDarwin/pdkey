/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * pdkey-pkcs11.so: minimal PKCS#11 2.40 module for the pdkey stick.
 * One slot (id 0), one token. Per present key slot: a public key object and a
 * sign-only, non-extractable private key object. Object handles:
 *   1 = slot 0 public, 2 = slot 0 private (Ed25519, CKM_EDDSA)
 *   3 = slot 1 public, 4 = slot 1 private (RSA-2048, CKM_RSA_PKCS over a DigestInfo)
 *
 * The USB device is opened and claimed per operation and released right
 * after, so the pdkey CLI, ssh-agent and OpenSSL can take turns. The login
 * state lives here; the stick itself auto-locks (5 min idle, 30 min
 * absolute) and a LOCKED reply maps to CKR_USER_NOT_LOGGED_IN.
 */
#include "libpdkey.h"
#include "pkcs11_min.h"

#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
/* A shared library on macOS cannot reference environ directly. */
#include <crt_externs.h>
#define host_environ (*_NSGetEnviron())
#else
extern char **environ;
#define host_environ environ
#endif

#define EXPORT __attribute__((visibility("default")))
#define MAX_SESSIONS 16
#define MAX_FIND 4

struct session {
	int used;
	CK_FLAGS flags;
	int find_active;
	CK_OBJECT_HANDLE found[MAX_FIND];
	CK_ULONG nfound, fpos;
	int sign_active;
	CK_OBJECT_HANDLE sign_key;
	CK_SLOT_ID slot;
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int initialised;
/*
 * One PKCS#11 slot per stick. Slot IDs are indexes into tok[] and stay
 * bound to a serial for the life of the process; a stick that is unplugged
 * keeps its slot (token not present) and gets it back when replugged.
 */
#define MAX_TOKENS PDKEY_MAX_STICKS

struct token {
	char serial[PDKEY_SERIAL_LEN + 1];
	int present;
	struct pdkey_status_info st;
	int have_pub[2];
	struct pdkey_pubkey pubs[2];
	int logged_in;
	/*
	 * Passphrase-mode sticks allow one key operation per UNLOCK, so the
	 * module keeps the C_Login PIN (in mlock'ed memory, never on disk) for
	 * as long as the login lasts and unlocks right before each C_Sign.
	 */
	size_t pin_len;
};

static char pin_mem[PDKEY_MAX_STICKS][PDKEY_PIN_MAX];
static int pin_mem_locked;

static struct pdkey_dev *dev;
static struct token tok[MAX_TOKENS];
static int ntok;
static struct token *cur; /* token of the call in progress, under `lock` */
static struct session sessions[MAX_SESSIONS];

static CK_FUNCTION_LIST function_list;

static void pad(CK_UTF8CHAR *dst, size_t n, const char *s)
{
	memset(dst, ' ', n);
	size_t l = strlen(s);
	memcpy(dst, s, l < n ? l : n);
}

/*
 * Open and claim the device for one operation. Another process may hold it
 * for a moment (CLI, another agent): retry for up to 2 s.
 */
static int dev_get(void)
{
	if (dev)
		return 0;
	int rc = PDKEY_E_NODEV;
	for (int i = 0; i < 40; i++) {
		rc = pdkey_open_serial(&dev, cur->serial);
		if (rc != PDKEY_E_IO)
			break;
		struct timespec ts = {0, 50 * 1000 * 1000};
		nanosleep(&ts, NULL);
	}
	return rc;
}

/* Release the device right after the operation. */
static void dev_put(void)
{
	pdkey_close(dev);
	dev = NULL;
}

static void forget_pin(struct token *t)
{
	if (!t)
		return;
	pdkey_wipe(pin_mem[t - tok], sizeof(pin_mem[0]));
	t->pin_len = 0;
}

static void drop_device(void)
{
	dev_put();
	if (cur) {
		cur->have_pub[0] = cur->have_pub[1] = 0;
		cur->logged_in = 0;
		forget_pin(cur);
	}
}

/* Find the sticks present now; new serials get the next free slot ID. */
static void scan(void)
{
	char ser[MAX_TOKENS][PDKEY_SERIAL_LEN + 1];
	size_t n = 0;
	if (pdkey_list_serials(ser, MAX_TOKENS, &n))
		n = 0;
	for (int t = 0; t < ntok; t++)
		tok[t].present = 0;
	for (size_t i = 0; i < n; i++) {
		int t;
		for (t = 0; t < ntok; t++)
			if (strcmp(tok[t].serial, ser[i]) == 0)
				break;
		if (t == ntok) {
			if (ntok == MAX_TOKENS)
				continue;
			memset(&tok[t], 0, sizeof(tok[t]));
			memcpy(tok[t].serial, ser[i], sizeof(tok[t].serial));
			ntok++;
		}
		tok[t].present = 1;
	}
}

static int select_slot(CK_SLOT_ID id);

static int slot_ok(CK_SLOT_ID id)
{
	pthread_mutex_lock(&lock);
	int ok = select_slot(id) == 0;
	pthread_mutex_unlock(&lock);
	return ok;
}

/* Select the token of a slot ID for this call. */
static int select_slot(CK_SLOT_ID id)
{
	if (!ntok)
		scan();
	if (id >= (CK_SLOT_ID)ntok)
		return -1;
	cur = &tok[id];
	return 0;
}

/* Opens the device, refreshes status and public keys, releases it. */
static CK_RV refresh(void)
{
	if (dev_get())
		return CKR_TOKEN_NOT_PRESENT;
	int rc = pdkey_get_status(dev, &cur->st);
	if (rc < 0) {
		drop_device();
		return CKR_DEVICE_REMOVED;
	}
	if (rc) {
		dev_put();
		return CKR_DEVICE_ERROR;
	}
	if (!cur->st.unlocked)
		cur->logged_in = 0;
	for (int s = 0; s < 2; s++) {
		cur->have_pub[s] = 0;
		if (cur->st.slot_present[s] && pdkey_pubkey(dev, s, &cur->pubs[s]) == 0)
			cur->have_pub[s] = 1;
	}
	dev_put();
	return CKR_OK;
}

/*
 * Tell the user to press BOOT: on the controlling terminal if there is one
 * (never the host program's stdout/stderr), and as a desktop notification
 * through notify-send (Linux, with a display) or osascript (macOS) if it is
 * there. Returns the notifier
 * pid (to reap after the signature) or -1.
 */
static void tty_say(const char *msg)
{
	int fd = open("/dev/tty", O_WRONLY | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		return;
	(void)!write(fd, msg, strlen(msg));
	close(fd);
}

static pid_t prompt_presence(void)
{
	tty_say("pdkey: press the BOOT button on the stick\n");
#ifdef __APPLE__
	char *argv[] = {"/usr/bin/osascript", "-e",
	                "display notification \"Press the BOOT button on the stick\" with title \"pdkey\"",
	                NULL};
	if (access(argv[0], X_OK))
		return -1;
#else
	if (!getenv("DISPLAY") && !getenv("WAYLAND_DISPLAY"))
		return -1;
	char *argv[] = {"notify-send", "-a", "pdkey", "pdkey",
	                "Press the BOOT button on the stick", NULL};
#endif
	posix_spawn_file_actions_t fa;
	pid_t pid = -1;
	if (posix_spawn_file_actions_init(&fa))
		return -1;
	posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
	posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
	posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
	if (posix_spawnp(&pid, argv[0], &fa, NULL, argv, host_environ))
		pid = -1;
	posix_spawn_file_actions_destroy(&fa);
	return pid;
}

static CK_RV map_rc(int rc)
{
	switch (rc) {
	case PDKEY_OK: return CKR_OK;
	case PDKEY_LOCKED: cur->logged_in = 0; return CKR_USER_NOT_LOGGED_IN;
	case PDKEY_BAD_PIN: return CKR_PIN_INCORRECT;
	case PDKEY_WIPED: cur->logged_in = 0; return CKR_PIN_LOCKED;
	case PDKEY_NO_KEY: return CKR_KEY_HANDLE_INVALID;
	case PDKEY_BAD_LENGTH: return CKR_DATA_LEN_RANGE;
	case PDKEY_CONFIRM_TIMEOUT: return CKR_FUNCTION_CANCELED;
	case PDKEY_NOT_INITIALISED: return CKR_TOKEN_NOT_RECOGNIZED;
	case PDKEY_E_IO:
	case PDKEY_E_NODEV: drop_device(); return CKR_DEVICE_REMOVED;
	case PDKEY_E_ARG: return CKR_ARGUMENTS_BAD;
	default: return CKR_DEVICE_ERROR;
	}
}

static struct session *get_session(CK_SESSION_HANDLE h)
{
	if (h < 1 || h > MAX_SESSIONS || !sessions[h - 1].used)
		return NULL;
	cur = &tok[sessions[h - 1].slot];
	return &sessions[h - 1];
}

static int obj_valid(CK_OBJECT_HANDLE h)
{
	return h >= 1 && h <= 4 && cur->have_pub[(h - 1) / 2];
}

/* ---- attributes ---- */

static const CK_BYTE ed25519_oid[] = {0x06, 0x03, 0x2b, 0x65, 0x70};

struct attrval {
	const void *p;
	size_t n;
	CK_BYTE buf[400];
	CK_ULONG ul;
	CK_BBOOL b;
	int sensitive;
};

#define SETB(v) (av->b = (v), av->p = &av->b, av->n = sizeof(CK_BBOOL), 0)
#define SETUL(v) (av->ul = (v), av->p = &av->ul, av->n = sizeof(CK_ULONG), 0)

/* Returns 0 if the object has the attribute, -1 if not. */
static int get_attr(CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE t, struct attrval *av)
{
	int slot = (int)(h - 1) / 2, priv = !((h - 1) & 1) ? 0 : 1;
	const struct pdkey_pubkey *pk = &cur->pubs[slot];
	av->sensitive = 0;
	switch (t) {
	case CKA_CLASS: return SETUL(priv ? CKO_PRIVATE_KEY : CKO_PUBLIC_KEY);
	case CKA_TOKEN: return SETB(CK_TRUE);
	/* The private key object exposes only public attributes, so it is visible
	   before login; signing still needs the device unlocked. */
	case CKA_PRIVATE: return SETB(CK_FALSE);
	case CKA_MODIFIABLE:
	case CKA_COPYABLE:
	case CKA_DESTROYABLE:
	case CKA_DERIVE:
	case CKA_LOCAL:
		return SETB(CK_FALSE);
	case CKA_LABEL: {
		const char *l = slot == 0 ? "pdkey release ed25519" : "pdkey secure boot rsa2048";
		av->p = l;
		av->n = strlen(l);
		return 0;
	}
	case CKA_ID:
		av->buf[0] = (CK_BYTE)(slot + 1);
		av->p = av->buf;
		av->n = 1;
		return 0;
	case CKA_KEY_TYPE: return SETUL(slot == 0 ? CKK_EC_EDWARDS : CKK_RSA);
	case CKA_KEY_GEN_MECHANISM: return SETUL(CK_UNAVAILABLE_INFORMATION);
	case CKA_ALLOWED_MECHANISMS: return SETUL(slot == 0 ? CKM_EDDSA : CKM_RSA_PKCS);
	case CKA_SUBJECT:
		av->p = av->buf;
		av->n = 0;
		return 0;
	case CKA_PUBLIC_KEY_INFO:
		if (slot == 0) {
			static const CK_BYTE pre[] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03,
			                              0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
			memcpy(av->buf, pre, sizeof(pre));
			memcpy(av->buf + sizeof(pre), pk->ed25519, 32);
			av->n = sizeof(pre) + 32;
		} else {
			int n = pdkey_rsa_spki_der(pk, av->buf, sizeof(av->buf));
			if (n < 0)
				return -1;
			av->n = (size_t)n;
		}
		av->p = av->buf;
		return 0;
	}
	if (priv) {
		switch (t) {
		case CKA_SIGN: return SETB(CK_TRUE);
		case CKA_SENSITIVE: return SETB(CK_TRUE);
		case CKA_EXTRACTABLE: return SETB(CK_FALSE);
		/* Imported keys existed outside the device, so these are not claimed. */
		case CKA_ALWAYS_SENSITIVE: return SETB(CK_FALSE);
		case CKA_NEVER_EXTRACTABLE: return SETB(CK_FALSE);
		case CKA_ALWAYS_AUTHENTICATE: return SETB(CK_FALSE);
		case CKA_DECRYPT:
		case CKA_UNWRAP:
		case CKA_SIGN_RECOVER:
			return SETB(CK_FALSE);
		}
	} else {
		switch (t) {
		case CKA_VERIFY: return SETB(CK_TRUE);
		case CKA_ENCRYPT:
		case CKA_WRAP:
		case CKA_VERIFY_RECOVER:
			return SETB(CK_FALSE);
		}
	}
	if (slot == 0) {
		switch (t) {
		case CKA_EC_PARAMS:
			av->p = ed25519_oid;
			av->n = sizeof(ed25519_oid);
			return 0;
		case CKA_EC_POINT: /* DER OCTET STRING holding the 32-byte point */
			av->buf[0] = 0x04;
			av->buf[1] = 32;
			memcpy(av->buf + 2, pk->ed25519, 32);
			av->p = av->buf;
			av->n = 34;
			return 0;
		}
	} else {
		switch (t) {
		case CKA_MODULUS:
			av->p = pk->modulus;
			av->n = pk->modulus_len;
			return 0;
		case CKA_MODULUS_BITS: return SETUL(pk->modulus_len * 8);
		case CKA_PUBLIC_EXPONENT: {
			size_t k = 0;
			for (int sh = 24; sh >= 0; sh -= 8)
				if (k || (pk->exponent >> sh) & 0xff)
					av->buf[k++] = (CK_BYTE)(pk->exponent >> sh);
			av->p = av->buf;
			av->n = k;
			return 0;
		}
		}
	}
	return -1;
}

/* ---- general ---- */

static CK_RV C_Initialize(CK_VOID_PTR args)
{
	if (args) {
		CK_C_INITIALIZE_ARGS *a = args;
		if (a->pReserved)
			return CKR_ARGUMENTS_BAD;
		/* We use pthreads ourselves; application mutex callbacks are not needed. */
	}
	pthread_mutex_lock(&lock);
	CK_RV rv = CKR_OK;
	if (initialised)
		rv = CKR_CRYPTOKI_ALREADY_INITIALIZED;
	else {
		initialised = 1;
		memset(sessions, 0, sizeof(sessions));
		memset(tok, 0, sizeof(tok));
		ntok = 0;
		cur = NULL;
		if (!pin_mem_locked && mlock(pin_mem, sizeof(pin_mem)) == 0) {
#ifdef MADV_DONTDUMP
			madvise(pin_mem, sizeof(pin_mem), MADV_DONTDUMP); /* Linux only */
#endif
			pin_mem_locked = 1;
		}
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_Finalize(CK_VOID_PTR r)
{
	if (r)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	CK_RV rv = CKR_OK;
	if (!initialised)
		rv = CKR_CRYPTOKI_NOT_INITIALIZED;
	else {
		dev_put();
		memset(sessions, 0, sizeof(sessions));
		pdkey_wipe(pin_mem, sizeof(pin_mem));
		for (int t = 0; t < ntok; t++)
			tok[t].pin_len = 0;
		cur = NULL;
		initialised = 0;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_GetInfo(CK_INFO_PTR info)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!info)
		return CKR_ARGUMENTS_BAD;
	memset(info, 0, sizeof(*info));
	info->cryptokiVersion.major = 2;
	info->cryptokiVersion.minor = 40;
	pad(info->manufacturerID, 32, "PureDarwin");
	pad(info->libraryDescription, 32, "pdkey PKCS#11 module");
	info->libraryVersion.major = 1;
	return CKR_OK;
}

EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR pp)
{
	if (!pp)
		return CKR_ARGUMENTS_BAD;
	*pp = &function_list;
	return CKR_OK;
}

/* ---- slots and tokens ---- */

static CK_RV C_GetSlotList(CK_BBOOL present, CK_SLOT_ID_PTR list, CK_ULONG_PTR count)
{
	if (!count)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	CK_RV rv = CKR_OK;
	CK_ULONG n = 0;
	if (!initialised) {
		rv = CKR_CRYPTOKI_NOT_INITIALIZED;
		goto out;
	}
	scan(); /* sticks plugged or unplugged since the last call */
	for (int t = 0; t < ntok; t++)
		if (!present || tok[t].present)
			n++;
	if (list) {
		if (*count < n) {
			rv = CKR_BUFFER_TOO_SMALL;
		} else {
			CK_ULONG k = 0;
			for (int t = 0; t < ntok; t++)
				if (!present || tok[t].present)
					list[k++] = (CK_SLOT_ID)t;
		}
	}
	*count = n;
out:
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_GetSlotInfo(CK_SLOT_ID id, CK_SLOT_INFO_PTR info)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!slot_ok(id))
		return CKR_SLOT_ID_INVALID;
	if (!info)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	cur = &tok[id];
	memset(info, 0, sizeof(*info));
	char desc[64];
	snprintf(desc, sizeof(desc), "pdkey USB %s", cur->serial);
	pad(info->slotDescription, 64, desc);
	pad(info->manufacturerID, 32, "PureDarwin");
	info->flags = CKF_REMOVABLE_DEVICE | CKF_HW_SLOT;
	if (cur->present && refresh() == CKR_OK) {
		info->flags |= CKF_TOKEN_PRESENT;
		info->firmwareVersion.major = (CK_BYTE)(cur->st.fw_version >> 8);
		info->firmwareVersion.minor = (CK_BYTE)cur->st.fw_version;
	}
	pthread_mutex_unlock(&lock);
	return CKR_OK;
}

static CK_RV C_GetTokenInfo(CK_SLOT_ID id, CK_TOKEN_INFO_PTR info)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!slot_ok(id))
		return CKR_SLOT_ID_INVALID;
	if (!info)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	cur = &tok[id];
	CK_RV rv = refresh();
	if (rv == CKR_OK) {
		char ser[17];
		memset(info, 0, sizeof(*info));
		pad(info->label, 32, "pdkey");
		pad(info->manufacturerID, 32, "PureDarwin");
		pad(info->model, 16, "pdkey RP2350");
		for (int i = 0; i < 8; i++)
			snprintf(ser + 2 * i, 3, "%02x", cur->st.serial[i]);
		memcpy(info->serialNumber, ser, 16);
		info->flags = CKF_LOGIN_REQUIRED | CKF_WRITE_PROTECTED;
		if (cur->st.initialised)
			info->flags |= CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED;
		if (cur->st.tries_left == 0)
			info->flags |= CKF_USER_PIN_LOCKED;
		else if (cur->st.tries_left == 1)
			info->flags |= CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_COUNT_LOW;
		else if (cur->st.tries_left < 5)
			info->flags |= CKF_USER_PIN_COUNT_LOW;
		info->ulMaxSessionCount = MAX_SESSIONS;
		info->ulMaxRwSessionCount = MAX_SESSIONS;
		CK_ULONG c = 0, rw = 0;
		for (int i = 0; i < MAX_SESSIONS; i++)
			if (sessions[i].used && sessions[i].slot == id) {
				c++;
				if (sessions[i].flags & CKF_RW_SESSION)
					rw++;
			}
		info->ulSessionCount = c;
		info->ulRwSessionCount = rw;
		info->ulMaxPinLen = PDKEY_PIN_MAX;
		info->ulMinPinLen = PDKEY_PIN_MIN;
		info->ulTotalPublicMemory = CK_UNAVAILABLE_INFORMATION;
		info->ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
		info->ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION;
		info->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
		info->firmwareVersion.major = (CK_BYTE)(cur->st.fw_version >> 8);
		info->firmwareVersion.minor = (CK_BYTE)cur->st.fw_version;
		memset(info->utcTime, ' ', 16);
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_GetMechanismList(CK_SLOT_ID id, CK_MECHANISM_TYPE_PTR list, CK_ULONG_PTR count)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!slot_ok(id))
		return CKR_SLOT_ID_INVALID;
	if (!count)
		return CKR_ARGUMENTS_BAD;
	if (list) {
		if (*count < 2) {
			*count = 2;
			return CKR_BUFFER_TOO_SMALL;
		}
		list[0] = CKM_EDDSA;
		list[1] = CKM_RSA_PKCS;
	}
	*count = 2;
	return CKR_OK;
}

static CK_RV C_GetMechanismInfo(CK_SLOT_ID id, CK_MECHANISM_TYPE m, CK_MECHANISM_INFO_PTR info)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!slot_ok(id))
		return CKR_SLOT_ID_INVALID;
	if (!info)
		return CKR_ARGUMENTS_BAD;
	if (m == CKM_EDDSA) {
		info->ulMinKeySize = info->ulMaxKeySize = 256;
	} else if (m == CKM_RSA_PKCS) {
		info->ulMinKeySize = info->ulMaxKeySize = 2048;
	} else {
		return CKR_MECHANISM_INVALID;
	}
	info->flags = CKF_HW | CKF_SIGN;
	return CKR_OK;
}

/* ---- sessions ---- */

static CK_RV C_OpenSession(CK_SLOT_ID id, CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify,
                           CK_SESSION_HANDLE_PTR out)
{
	(void)app;
	(void)notify;
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!slot_ok(id))
		return CKR_SLOT_ID_INVALID;
	if (!(flags & CKF_SERIAL_SESSION))
		return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
	if (!out)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	cur = &tok[id];
	CK_RV rv = refresh();
	if (rv == CKR_OK) {
		rv = CKR_SESSION_COUNT;
		for (int i = 0; i < MAX_SESSIONS; i++)
			if (!sessions[i].used) {
				memset(&sessions[i], 0, sizeof(sessions[i]));
				sessions[i].used = 1;
				sessions[i].flags = flags;
				sessions[i].slot = id;
				*out = (CK_SESSION_HANDLE)(i + 1);
				rv = CKR_OK;
				break;
			}
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static int any_session(void)
{
	for (int i = 0; i < MAX_SESSIONS; i++)
		if (sessions[i].used && &tok[sessions[i].slot] == cur)
			return 1;
	return 0;
}

/* Logging out of the token locks the device, also when the last session closes. */
static void logout_device(void)
{
	if (cur->logged_in && dev_get() == 0) {
		pdkey_lock(dev);
		dev_put();
	}
	cur->logged_in = 0;
	forget_pin(cur);
}

static CK_RV C_CloseSession(CK_SESSION_HANDLE h)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv = CKR_SESSION_HANDLE_INVALID;
	if (s) {
		memset(s, 0, sizeof(*s));
		if (!any_session())
			logout_device();
		rv = CKR_OK;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_CloseAllSessions(CK_SLOT_ID id)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!slot_ok(id))
		return CKR_SLOT_ID_INVALID;
	pthread_mutex_lock(&lock);
	cur = &tok[id];
	for (int i = 0; i < MAX_SESSIONS; i++)
		if (sessions[i].used && sessions[i].slot == id)
			memset(&sessions[i], 0, sizeof(sessions[i]));
	logout_device();
	pthread_mutex_unlock(&lock);
	return CKR_OK;
}

static CK_RV C_GetSessionInfo(CK_SESSION_HANDLE h, CK_SESSION_INFO_PTR info)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!info)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv = CKR_SESSION_HANDLE_INVALID;
	if (s) {
		int rw = (s->flags & CKF_RW_SESSION) != 0;
		info->slotID = s->slot;
		info->state = cur->logged_in ? (rw ? CKS_RW_USER_FUNCTIONS : CKS_RO_USER_FUNCTIONS)
		                        : (rw ? CKS_RW_PUBLIC_SESSION : CKS_RO_PUBLIC_SESSION);
		info->flags = s->flags;
		info->ulDeviceError = 0;
		rv = CKR_OK;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_Login(CK_SESSION_HANDLE h, CK_USER_TYPE ut, CK_UTF8CHAR_PTR pin, CK_ULONG len)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (ut == CKU_SO)
		return CKR_FUNCTION_NOT_SUPPORTED; /* there is no SO PIN */
	if (ut != CKU_USER && ut != CKU_CONTEXT_SPECIFIC)
		return CKR_USER_TYPE_INVALID;
	pthread_mutex_lock(&lock);
	CK_RV rv;
	if (!get_session(h)) {
		rv = CKR_SESSION_HANDLE_INVALID;
	} else if (!pin) {
		rv = CKR_ARGUMENTS_BAD; /* no protected authentication path */
	} else if (len < PDKEY_PIN_MIN || len > PDKEY_PIN_MAX) {
		rv = CKR_PIN_LEN_RANGE;
	} else if (cur->logged_in && ut == CKU_USER) {
		rv = CKR_USER_ALREADY_LOGGED_IN;
	} else if (dev_get()) {
		rv = CKR_DEVICE_REMOVED;
	} else {
		struct pdkey_status_info s;
		int one_op = pdkey_get_status(dev, &s) == 0 &&
		             s.presence_mode == PDKEY_PRESENCE_PASSPHRASE;
		rv = map_rc(pdkey_unlock(dev, (const char *)pin, len));
		dev_put();
		if (rv == CKR_OK && one_op) {
			if (!pin_mem_locked) {
				rv = CKR_HOST_MEMORY; /* never keep a PIN in swappable memory */
			} else {
				memcpy(pin_mem[cur - tok], pin, len);
				cur->pin_len = len;
			}
		}
		if (rv == CKR_OK)
			cur->logged_in = 1;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_Logout(CK_SESSION_HANDLE h)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	pthread_mutex_lock(&lock);
	CK_RV rv;
	if (!get_session(h))
		rv = CKR_SESSION_HANDLE_INVALID;
	else if (!cur->logged_in)
		rv = CKR_USER_NOT_LOGGED_IN;
	else {
		logout_device();
		rv = CKR_OK;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

/* ---- objects ---- */

static CK_RV C_GetAttributeValue(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o, CK_ATTRIBUTE_PTR tpl,
                                 CK_ULONG n)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!tpl && n)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	CK_RV rv = CKR_OK;
	if (!get_session(h)) {
		rv = CKR_SESSION_HANDLE_INVALID;
		goto out;
	}
	if (!obj_valid(o)) {
		rv = CKR_OBJECT_HANDLE_INVALID;
		goto out;
	}
	for (CK_ULONG i = 0; i < n; i++) {
		struct attrval av;
		if (get_attr(o, tpl[i].type, &av)) {
			tpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
			if (rv == CKR_OK)
				rv = CKR_ATTRIBUTE_TYPE_INVALID;
			continue;
		}
		if (!tpl[i].pValue) {
			tpl[i].ulValueLen = av.n;
		} else if (tpl[i].ulValueLen < av.n) {
			tpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
			if (rv == CKR_OK)
				rv = CKR_BUFFER_TOO_SMALL;
		} else {
			memcpy(tpl[i].pValue, av.p, av.n);
			tpl[i].ulValueLen = av.n;
		}
	}
out:
	pthread_mutex_unlock(&lock);
	return rv;
}

static int matches(CK_OBJECT_HANDLE o, CK_ATTRIBUTE_PTR tpl, CK_ULONG n)
{
	for (CK_ULONG i = 0; i < n; i++) {
		struct attrval av;
		if (get_attr(o, tpl[i].type, &av))
			return 0;
		if (av.n != tpl[i].ulValueLen || (av.n && !tpl[i].pValue) ||
		    memcmp(av.p, tpl[i].pValue, av.n) != 0)
			return 0;
	}
	return 1;
}

static CK_RV C_FindObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR tpl, CK_ULONG n)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!tpl && n)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv = CKR_OK;
	if (!s)
		rv = CKR_SESSION_HANDLE_INVALID;
	else if (s->find_active)
		rv = CKR_OPERATION_ACTIVE;
	else if ((rv = refresh()) == CKR_OK) {
		s->nfound = s->fpos = 0;
		for (CK_OBJECT_HANDLE o = 1; o <= 4; o++)
			if (obj_valid(o) && matches(o, tpl, n))
				s->found[s->nfound++] = o;
		s->find_active = 1;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_FindObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR out, CK_ULONG max,
                           CK_ULONG_PTR count)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!out || !count)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv = CKR_OK;
	if (!s)
		rv = CKR_SESSION_HANDLE_INVALID;
	else if (!s->find_active)
		rv = CKR_OPERATION_NOT_INITIALIZED;
	else {
		CK_ULONG k = 0;
		while (k < max && s->fpos < s->nfound)
			out[k++] = s->found[s->fpos++];
		*count = k;
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE h)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv = CKR_OK;
	if (!s)
		rv = CKR_SESSION_HANDLE_INVALID;
	else if (!s->find_active)
		rv = CKR_OPERATION_NOT_INITIALIZED;
	else
		s->find_active = 0;
	pthread_mutex_unlock(&lock);
	return rv;
}

/* ---- signing ---- */

/* CK_EDDSA_PARAMS from PKCS#11 3.0; only pure Ed25519 without context is supported. */
struct eddsa_params {
	CK_BBOOL phFlag;
	CK_ULONG ulContextDataLen;
	CK_BYTE_PTR pContextData;
};

static CK_RV C_SignInit(CK_SESSION_HANDLE h, CK_MECHANISM_PTR m, CK_OBJECT_HANDLE key)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!m)
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv = CKR_OK;
	if (!s) {
		rv = CKR_SESSION_HANDLE_INVALID;
	} else if (s->sign_active) {
		rv = CKR_OPERATION_ACTIVE;
	} else if (!obj_valid(key) || ((key - 1) & 1) == 0) {
		rv = CKR_KEY_HANDLE_INVALID; /* must be a private key object */
	} else {
		int slot = (int)(key - 1) / 2;
		if (slot == 0 && m->mechanism == CKM_EDDSA) {
			if (m->pParameter) {
				const struct eddsa_params *p = m->pParameter;
				if (m->ulParameterLen != sizeof(*p) || p->phFlag ||
				    p->ulContextDataLen)
					rv = CKR_MECHANISM_PARAM_INVALID;
			}
		} else if (slot == 1 && m->mechanism == CKM_RSA_PKCS) {
			if (m->pParameter || m->ulParameterLen)
				rv = CKR_MECHANISM_PARAM_INVALID;
		} else if (m->mechanism == CKM_EDDSA || m->mechanism == CKM_RSA_PKCS) {
			rv = CKR_KEY_TYPE_INCONSISTENT;
		} else {
			rv = CKR_MECHANISM_INVALID;
		}
		if (rv == CKR_OK) {
			s->sign_active = 1;
			s->sign_key = key;
		}
	}
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV C_Sign(CK_SESSION_HANDLE h, CK_BYTE_PTR data, CK_ULONG len, CK_BYTE_PTR sig,
                    CK_ULONG_PTR sig_len)
{
	if (!initialised)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (!sig_len || (!data && len))
		return CKR_ARGUMENTS_BAD;
	pthread_mutex_lock(&lock);
	struct session *s = get_session(h);
	CK_RV rv;
	if (!s) {
		rv = CKR_SESSION_HANDLE_INVALID;
		goto out;
	}
	if (!s->sign_active) {
		rv = CKR_OPERATION_NOT_INITIALIZED;
		goto out;
	}
	int slot = (int)(s->sign_key - 1) / 2;
	CK_ULONG want = slot == 0 ? PDKEY_ED25519_SIG_LEN : PDKEY_RSA_SIG_LEN;
	/* Length query and short buffer keep the operation active (PKCS#11 5.2). */
	if (!sig) {
		*sig_len = want;
		rv = CKR_OK;
		goto out;
	}
	if (*sig_len < want) {
		*sig_len = want;
		rv = CKR_BUFFER_TOO_SMALL;
		goto out;
	}
	s->sign_active = 0;
	if ((slot == 0 && len > PDKEY_ED25519_MSG_MAX) || (slot == 1 && len != 51)) {
		rv = CKR_DATA_LEN_RANGE;
		goto out;
	}
	if (dev_get()) {
		rv = CKR_DEVICE_REMOVED;
		goto out;
	}
	size_t n;
	int rc = 0;
	pid_t note = -1;
	if (cur->pin_len) {
		/* passphrase mode: this unlock allows exactly this signature */
		rc = pdkey_unlock(dev, pin_mem[cur - tok], cur->pin_len);
		if (rc == PDKEY_BAD_PIN || rc == PDKEY_WIPED) {
			forget_pin(cur); /* changed elsewhere: do not burn more tries */
			cur->logged_in = 0;
			rc = rc == PDKEY_WIPED ? rc : PDKEY_LOCKED;
		}
	} else {
		note = prompt_presence();
	}
	if (rc == 0)
		rc = pdkey_sign(dev, slot, data, len, sig, *sig_len, &n);
	dev_put();
	if (note > 0)
		waitpid(note, NULL, 0);
	if (rc == PDKEY_CONFIRM_TIMEOUT)
		tty_say("pdkey: no BOOT button press within 10 s, signature refused\n");
	else if (rc == PDKEY_LOCKED)
		tty_say("pdkey: the stick locked itself (auto-lock), log in again\n");
	rv = map_rc(rc);
	if (rv == CKR_OK)
		*sig_len = n;
out:
	pthread_mutex_unlock(&lock);
	return rv;
}

static CK_RV notsup(void)
{
	return CKR_FUNCTION_NOT_SUPPORTED;
}

/* The unsupported entries are called with arguments through a (void) prototype; on the
   SysV and AAPCS64 ABIs the caller owns the arguments, so ignoring them is safe. */
static CK_FUNCTION_LIST function_list = {
	.version = {2, 40},
	.C_Initialize = C_Initialize,
	.C_Finalize = C_Finalize,
	.C_GetInfo = C_GetInfo,
	.C_GetFunctionList = C_GetFunctionList,
	.C_GetSlotList = C_GetSlotList,
	.C_GetSlotInfo = C_GetSlotInfo,
	.C_GetTokenInfo = C_GetTokenInfo,
	.C_GetMechanismList = C_GetMechanismList,
	.C_GetMechanismInfo = C_GetMechanismInfo,
	.C_InitToken = notsup,
	.C_InitPIN = notsup,
	.C_SetPIN = notsup,
	.C_OpenSession = C_OpenSession,
	.C_CloseSession = C_CloseSession,
	.C_CloseAllSessions = C_CloseAllSessions,
	.C_GetSessionInfo = C_GetSessionInfo,
	.C_GetOperationState = notsup,
	.C_SetOperationState = notsup,
	.C_Login = C_Login,
	.C_Logout = C_Logout,
	.C_CreateObject = notsup,
	.C_CopyObject = notsup,
	.C_DestroyObject = notsup,
	.C_GetObjectSize = notsup,
	.C_GetAttributeValue = C_GetAttributeValue,
	.C_SetAttributeValue = notsup,
	.C_FindObjectsInit = C_FindObjectsInit,
	.C_FindObjects = C_FindObjects,
	.C_FindObjectsFinal = C_FindObjectsFinal,
	.C_EncryptInit = notsup,
	.C_Encrypt = notsup,
	.C_EncryptUpdate = notsup,
	.C_EncryptFinal = notsup,
	.C_DecryptInit = notsup,
	.C_Decrypt = notsup,
	.C_DecryptUpdate = notsup,
	.C_DecryptFinal = notsup,
	.C_DigestInit = notsup,
	.C_Digest = notsup,
	.C_DigestUpdate = notsup,
	.C_DigestKey = notsup,
	.C_DigestFinal = notsup,
	.C_SignInit = C_SignInit,
	.C_Sign = C_Sign,
	.C_SignUpdate = notsup,
	.C_SignFinal = notsup,
	.C_SignRecoverInit = notsup,
	.C_SignRecover = notsup,
	.C_VerifyInit = notsup,
	.C_Verify = notsup,
	.C_VerifyUpdate = notsup,
	.C_VerifyFinal = notsup,
	.C_VerifyRecoverInit = notsup,
	.C_VerifyRecover = notsup,
	.C_DigestEncryptUpdate = notsup,
	.C_DecryptDigestUpdate = notsup,
	.C_SignEncryptUpdate = notsup,
	.C_DecryptVerifyUpdate = notsup,
	.C_GenerateKey = notsup,
	.C_GenerateKeyPair = notsup,
	.C_WrapKey = notsup,
	.C_UnwrapKey = notsup,
	.C_DeriveKey = notsup,
	.C_SeedRandom = notsup,
	.C_GenerateRandom = notsup,
	.C_GetFunctionStatus = notsup,
	.C_CancelFunction = notsup,
	.C_WaitForSlotEvent = notsup,
};
