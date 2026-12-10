/* SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause */
/* Minimal Mbed TLS 3.6 configuration for pdkey: RSA PKCS#1 v1.5 only. */
#ifndef PDKEY_MBEDTLS_CONFIG_H
#define PDKEY_MBEDTLS_CONFIG_H

#define MBEDTLS_HAVE_ASM
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_GENPRIME
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_OID_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_PLATFORM_C

#endif
