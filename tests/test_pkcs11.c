/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/*
 * PKCS#11 module over the sim (test build of pdkey-pkcs11.so):
 *  - the module releases the device between operations, so the pdkey CLI
 *    in another process works while the module is loaded and logged in;
 *  - a LOCKED reply after the stick's auto-lock comes back as
 *    CKR_USER_NOT_LOGGED_IN, and a new C_Login recovers.
 * Usage: test_pkcs11 <module.so> <pdkey CLI> <clock file> <passphrase> [passphrase-mode]
 * With a 5th argument the sim runs the passphrase-mode firmware: the module
 * must unlock before every C_Sign.
 * Expects PDKEY_SIM=1, PDKEY_SIM_FLASH and PDKEY_SIM_CLOCK in the env and an
 * initialised sim with an Ed25519 key in slot 0.
 */
#include "pkcs11_min.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void set_clock(const char *path, unsigned long ms)
{
	FILE *f = fopen(path, "w");
	if (!f) { perror(path); exit(2); }
	fprintf(f, "%lu\n", ms);
	fclose(f);
}

static CK_RV sign(CK_FUNCTION_LIST_PTR f, CK_SESSION_HANDLE s)
{
	CK_MECHANISM m = {CKM_EDDSA, NULL, 0};
	CK_BYTE msg[] = "pdkey pkcs11 test", sig[64];
	CK_ULONG sl = sizeof(sig);
	CK_RV rv = f->C_SignInit(s, &m, 2); /* handle 2 = slot 0 private key */
	if (rv != CKR_OK)
		return rv;
	return f->C_Sign(s, msg, sizeof(msg), sig, &sl);
}

int main(int argc, char **argv)
{
	if (argc != 5 && argc != 6) {
		fprintf(stderr, "usage: %s module cli clockfile passphrase\n", argv[0]);
		return 2;
	}
	const char *clock = argv[3], *pass = argv[4];
	char cmd[4096];
	set_clock(clock, 0);
	void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
	if (!h) { fprintf(stderr, "%s\n", dlerror()); return 2; }
	CK_RV (*gfl)(CK_FUNCTION_LIST_PTR_PTR) = (CK_RV (*)(CK_FUNCTION_LIST_PTR_PTR))dlsym(h, "C_GetFunctionList");
	CK_FUNCTION_LIST_PTR f;
	CHECK(gfl && gfl(&f) == CKR_OK);
	if (fails)
		return 1;
	CHECK(f->C_Initialize(NULL) == CKR_OK);
	CK_SESSION_HANDLE s;
	CHECK(f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL, NULL, &s) == CKR_OK);
	CHECK(f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)pass, strlen(pass)) == CKR_OK);
	CHECK(sign(f, s) == CKR_OK);

	if (argc == 6) {
		/* one operation per unlock: the module re-unlocks for each C_Sign */
		CHECK(sign(f, s) == CKR_OK);
		CHECK(sign(f, s) == CKR_OK);
		set_clock(clock, 10000); /* past the 5 s window of the last unlock */
		CHECK(sign(f, s) == CKR_OK);
		snprintf(cmd, sizeof(cmd), "'%s' status | grep -q 'unlocked:     no'", argv[2]);
		CHECK(system(cmd) == 0); /* locked again right after the signature */
		CHECK(f->C_Logout(s) == CKR_OK);
		CHECK(sign(f, s) == CKR_USER_NOT_LOGGED_IN); /* PIN forgotten at logout */
		printf("PASS passphrase mode: module unlocks before every C_Sign\n");
		CHECK(f->C_CloseSession(s) == CKR_OK);
		CHECK(f->C_Finalize(NULL) == CKR_OK);
		printf("test_pkcs11 (passphrase mode): %s\n", fails ? "FAILED" : "all passed");
		return fails ? 1 : 0;
	}

	/* the CLI in another process gets the device while we stay logged in */
	snprintf(cmd, sizeof(cmd), "'%s' status >/dev/null", argv[2]);
	CHECK(system(cmd) == 0);
	CHECK(sign(f, s) == CKR_OK);
	printf("PASS CLI usable while the module is loaded and logged in\n");

	/* 6 minutes idle: the stick auto-locks, the module reports not logged in */
	set_clock(clock, 6ul * 60 * 1000);
	CHECK(sign(f, s) == CKR_USER_NOT_LOGGED_IN);
	CK_SESSION_INFO si;
	CHECK(f->C_GetSessionInfo(s, &si) == CKR_OK && si.state == CKS_RO_PUBLIC_SESSION);
	CHECK(f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)pass, strlen(pass)) == CKR_OK);
	CHECK(sign(f, s) == CKR_OK);
	printf("PASS auto-lock maps to CKR_USER_NOT_LOGGED_IN, re-login works\n");

	CHECK(f->C_CloseSession(s) == CKR_OK);
	CHECK(f->C_Finalize(NULL) == CKR_OK);
	printf("test_pkcs11: %s\n", fails ? "FAILED" : "all passed");
	return fails ? 1 : 0;
}
