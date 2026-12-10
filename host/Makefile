# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# Host tools. Production build (USB only):
#   make
# Test build with the in-process sim transport (never ship this one):
#   make WITH_SIM=1 CORE_PREFIX=<installed core>   or
#   make WITH_SIM=1 CORE_CFLAGS="-I../core -I../core/sim" CORE_LIBS="-lpdkey_sim -lpdkey_core -lpdkey_crypto"

CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -fPIC -fvisibility=hidden -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LIBUSB_CFLAGS ?= $(shell pkg-config --cflags libusb-1.0)
LIBUSB_LIBS ?= $(shell pkg-config --libs libusb-1.0)
PREFIX ?= /usr/local
UNAME_S := $(shell uname -s)

# The PKCS#11 module keeps the name pdkey-pkcs11.so on every platform:
# OpenSSH and pkcs11-provider dlopen() any path, and OpenSC uses .so on
# macOS too. On macOS it is a Mach-O dynamic library.
ifeq ($(UNAME_S),Darwin)
SHARED_LDFLAGS = -dynamiclib -Wl,-undefined,error
else
SHARED_LDFLAGS = -shared -Wl,-z,defs -Wl,-z,now -Wl,-z,relro
endif

ifneq ($(CORE_PREFIX),)
CORE_CFLAGS ?= -I$(CORE_PREFIX)/include
CORE_LIBS ?= -L$(CORE_PREFIX)/lib -lpdkey_sim -lpdkey_core -lpdkey_crypto
endif

LIB_SRCS = libpdkey.c encode.c transport_usb.c
ifeq ($(WITH_SIM),1)
LIB_SRCS += transport_sim.c
SIM_DEFS = -DPDKEY_WITH_SIM
endif
LIB_OBJS = $(LIB_SRCS:.c=.o)

all: libpdkey.a pdkey pdkey-pkcs11.so

transport_sim.o: transport_sim.c
	$(CC) $(CFLAGS) $(SIM_DEFS) $(CORE_CFLAGS) -c -o $@ $<

%.o: %.c libpdkey.h pkcs11_min.h
	$(CC) $(CFLAGS) $(SIM_DEFS) $(LIBUSB_CFLAGS) -c -o $@ $<

libpdkey.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

pdkey: pdkey.o libpdkey.a
	$(CC) $(CFLAGS) -o $@ pdkey.o libpdkey.a $(CORE_LIBS) $(LIBUSB_LIBS) $(LDFLAGS)

pdkey-pkcs11.so: pdkey_pkcs11.o libpdkey.a
	$(CC) $(CFLAGS) $(SHARED_LDFLAGS) -o $@ pdkey_pkcs11.o libpdkey.a \
		$(CORE_LIBS) $(LIBUSB_LIBS) -lpthread $(LDFLAGS)

install: all
	install -Dm755 pdkey $(DESTDIR)$(PREFIX)/bin/pdkey
	install -Dm755 pdkey-pkcs11.so $(DESTDIR)$(PREFIX)/lib/pdkey-pkcs11.so
	install -Dm644 libpdkey.a $(DESTDIR)$(PREFIX)/lib/libpdkey.a
	install -Dm644 libpdkey.h $(DESTDIR)$(PREFIX)/include/libpdkey.h

clean:
	rm -f *.o libpdkey.a pdkey pdkey-pkcs11.so

.PHONY: all install clean
