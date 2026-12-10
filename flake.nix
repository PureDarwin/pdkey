# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
{
  description = "pdkey: PureDarwin release signing key (RP2350)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # nixpkgs 26.11 dropped x86_64-darwin; 26.05 is its last release, used for
  # Intel Macs only.
  inputs.nixpkgs-x86_64-darwin.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";

  outputs = { self, nixpkgs, nixpkgs-x86_64-darwin }:
    let
      lib = nixpkgs.lib;
      # Host tools and the core library build on Linux and macOS; the firmware
      # is built on x86_64-linux only (the UF2 is the same for every host).
      hostSystems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = lib.genAttrs hostSystems;

      perSystem = system:
    let
      pkgs = (if system == "x86_64-darwin" then nixpkgs-x86_64-darwin else nixpkgs).legacyPackages.${system};
      isLinux = pkgs.stdenv.hostPlatform.isLinux;
      # pkcs11-provider before 1.3.0 cuts every PIN, also a PIN file, to 32
      # characters, too short for a 6-word passphrase. nixpkgs 26.05 (Intel
      # Macs) has 1.2.0, so build 1.3.0 there.
      pkcs11-provider =
        if lib.versionOlder pkgs.pkcs11-provider.version "1.3.0" then
          pkgs.pkcs11-provider.overrideAttrs (_: {
            version = "1.3.0";
            # one upstream softokn test (hkdf) fails on macOS with 26.05 (exit
            # 127, a missing tool); the pdkey checks below exercise the provider
            doCheck = false;
            src = pkgs.fetchFromGitHub {
              owner = "openssl-projects";
              repo = "pkcs11-provider";
              rev = "v1.3.0";
              hash = "sha256-//sVGWSXCRc7zimD78ykoyJ0gQk/LFrdf+A6yKJkxGs=";
            };
          })
        else pkgs.pkcs11-provider;

      # Vendored crypto, fetched not copied.
      monocypher = pkgs.fetchFromGitHub {
        owner = "LoupVaillant";
        repo = "Monocypher";
        rev = "4.0.2";
        hash = "sha256-RrM8Ep/CM7U5Q4+4FAHfBknb6b0upohoiqy4f7eMye0=";
      };
      mbedtls = pkgs.fetchFromGitHub {
        owner = "Mbed-TLS";
        repo = "mbedtls";
        rev = "v3.6.4";
        hash = "sha256-lSIdoqfIeBYJPQDBuKvXpPADZEqEuuFaJxM9LPhlgZ4=";
      };
      # TinyUSB at the commit pico-sdk 2.3.1 pins as its submodule (MIT).
      tinyusb = pkgs.fetchFromGitHub {
        owner = "hathach";
        repo = "tinyusb";
        rev = "86ad6e56c1700e85f1c5678607a762cfe3aa2f47";
        hash = "sha256-h2/OaZ5wVPUOg7uJ0b+J0Feq8V/NuhW2UWsUWpefgsc=";
      };

      cryptoFlags = [
        "-DMONOCYPHER_DIR=${monocypher}"
        "-DMBEDTLS_DIR=${mbedtls}"
      ];

      # Host build of core: libpdkey_core.a, libpdkey_crypto.a,
      # libpdkey_sim.a, headers, and the test_core binary.
      core = pkgs.stdenv.mkDerivation {
        pname = "pdkey-core";
        version = "0.1";
        src = lib.fileset.toSource {
          root = ./core;
          fileset = ./core;
        };
        nativeBuildInputs = [ pkgs.cmake ];
        cmakeFlags = cryptoFlags;
        doCheck = true;
        checkPhase = "./test_core";
        postInstall = ''
          mkdir -p $out/include/pdkey-deps
          cp ${monocypher}/src/monocypher.h ${monocypher}/src/optional/monocypher-ed25519.h $out/include/pdkey-deps/
        '';
        passthru = { inherit monocypher mbedtls; };
      };

      # led: "gpio" (board LED), "ws2812" (RGB LED on ledPin) or "none".
      mkFirmware = { suffix ? "", led ? "gpio", ledPin ? "", presence ? "button", board ? "pico2" }: pkgs.stdenv.mkDerivation {
        pname = "pdkey-firmware${suffix}";
        version = "0.1";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [ ./core ./firmware ];
        };
        nativeBuildInputs = [ pkgs.cmake pkgs.gcc-arm-embedded pkgs.python3 pkgs.picotool ];
        dontUseCmakeConfigure = true;
        PICO_SDK_PATH = "${pkgs.pico-sdk}/lib/pico-sdk";
        buildPhase = ''
          runHook preBuild
          cmake -S firmware -B build \
            -DCMAKE_BUILD_TYPE=Release \
            -DPICO_TOOLCHAIN_PATH=${pkgs.gcc-arm-embedded} \
            -DPICO_TINYUSB_PATH=${tinyusb} \
            -Dpicotool_DIR=${pkgs.picotool}/lib/cmake/picotool \
            -DPDKEY_LED=${led} -DPDKEY_LED_PIN=${ledPin} -DPDKEY_PRESENCE=${presence} -DPICO_BOARD=${board} \
            ${lib.concatStringsSep " " cryptoFlags}
          cmake --build build -j $NIX_BUILD_CORES
          runHook postBuild
        '';
        installPhase = ''
          mkdir -p $out
          cp build/pdkey.uf2 build/pdkey.elf build/pdkey.bin $out/
          arm-none-eabi-size build/pdkey.elf > $out/size.txt
        '';
        dontFixup = true;
      };

      firmware = mkFirmware { };
      firmware-ws2812-gpio16 = mkFirmware { suffix = "-ws2812-gpio16"; led = "ws2812"; ledPin = "16"; };
      firmware-ws2812-gpio22 = mkFirmware { suffix = "-ws2812-gpio22"; led = "ws2812"; ledPin = "22"; };
      # Headless hosts: no BOOT press, one key operation per unlock.
      firmware-passphrase = mkFirmware { suffix = "-passphrase"; presence = "passphrase"; };
      firmware-passphrase-ws2812-gpio16 = mkFirmware {
        suffix = "-passphrase-ws2812-gpio16"; led = "ws2812"; ledPin = "16"; presence = "passphrase";
      };
      # Pico 2 W: GPIO 23/24/25/29 belong to the CYW43 wireless chip, so no
      # LED at all (pdkey does not drive CYW43; nothing wireless is linked).
      firmware-pico2w = mkFirmware { suffix = "-pico2w"; led = "none"; board = "pico2_w"; };
      firmware-passphrase-pico2w = mkFirmware {
        suffix = "-passphrase-pico2w"; led = "none"; board = "pico2_w"; presence = "passphrase";
      };
      firmware-passphrase-ws2812-gpio22 = mkFirmware {
        suffix = "-passphrase-ws2812-gpio22"; led = "ws2812"; ledPin = "22"; presence = "passphrase";
      };

      # Host tools (USB transport only). This is what gets installed.
      host = pkgs.stdenv.mkDerivation {
        pname = "pdkey-host";
        version = "0.1";
        src = lib.fileset.toSource { root = ./host; fileset = ./host; };
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.libusb1 ];
        makeFlags = [ "PREFIX=$(out)" ];
      };

      # TESTS ONLY: host tools with the in-process sim transport (PDKEY_SIM=1),
      # linked against a PIC build of core. Never installed or exported as a package.
      corePic = core.overrideAttrs (o: {
        cmakeFlags = o.cmakeFlags ++ [ "-DCMAKE_POSITION_INDEPENDENT_CODE=ON" ];
      });
      hostSim = host.overrideAttrs (o: {
        pname = "pdkey-host-sim-test-only";
        makeFlags = o.makeFlags ++ [ "WITH_SIM=1" "CORE_PREFIX=${corePic}" ];
      });

      # TESTS ONLY: the core of firmware 1.0, which the provisioned sticks run
      # (commit 0a4e310), so the current host tools are tested against it and a
      # 1.0 flash image can be booted by the current core (tests/run-compat.sh).
      pdkey10 = pkgs.fetchFromGitHub {
        owner = "PureDarwin";
        repo = "pdkey";
        rev = "0a4e3109ce188f897ab13a7533a8cce46721a683";
        hash = "sha256-MLFyjXH0i15l4ymyHowgES2S/A4sWgFVySvEH1CmK54=";
      };
      corePic10 = corePic.overrideAttrs (_: {
        pname = "pdkey-core-1.0";
        src = "${pdkey10}/core";
      });
      hostSim10 = host.overrideAttrs (o: {
        pname = "pdkey-host-sim-fw1.0-test-only";
        makeFlags = o.makeFlags ++ [ "WITH_SIM=1" "CORE_PREFIX=${corePic10}" ];
      });

      hostTests = pkgs.stdenv.mkDerivation {
        pname = "pdkey-host-tests";
        version = "0.1";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [ ./host/libpdkey.h ./host/pkcs11_min.h ./tests ./tools ];
        };
        # systemd-sbsign and sbsigntool exist on Linux only; macOS skips the
        # Secure Boot signing test (that is a Linux task).
        nativeBuildInputs = [ pkgs.pkg-config pkgs.openssh pkgs.openssl ]
          ++ lib.optional isLinux pkgs.sbsigntool;
        buildInputs = [ pkgs.openssl pkgs.libusb1 ];
        buildPhase = ''
          cc -std=gnu11 -O1 -g -Wall -Wextra -Ihost -o test_host tests/test_host.c \
            ${hostSim}/lib/libpdkey.a -L${corePic}/lib -lpdkey_sim -lpdkey_core -lpdkey_crypto \
            $(pkg-config --libs libusb-1.0 libcrypto)
          cc -std=gnu11 -O1 -g -Wall -Wextra -Ihost -o test_pkcs11 tests/test_pkcs11.c -ldl
          cc -std=gnu11 -O1 -g -Wall -Wextra -I${corePic}/include -o test_compat tests/test_compat.c \
            -L${corePic}/lib -lpdkey_sim -lpdkey_core -lpdkey_crypto
        '';
        doCheck = true;
        checkPhase = ''
          ./test_host
          bash tests/test-provision.sh
          bash tests/run-compat.sh ${hostSim10}/bin ${hostSim10}/lib/pdkey-pkcs11.so \
            ${hostSim}/bin ${hostSim}/lib/pdkey-pkcs11.so ./test_pkcs11 ./test_compat
          (
            export PDKEY_SIM=1 PDKEY_SIM_FLASH=$TMPDIR/p11.flash PDKEY_SIM_CLOCK=$TMPDIR/p11.clock
            P="pkcs11 test passphrase, long"
            echo 0 > $PDKEY_SIM_CLOCK
            printf '%s\n' "$P" > $TMPDIR/p11.pin
            ${hostSim}/bin/pdkey --pin-fd 3 init 3<$TMPDIR/p11.pin
            ${hostSim}/bin/pdkey --pin-fd 3 genkey 0 3<$TMPDIR/p11.pin >/dev/null
            ./test_pkcs11 ${hostSim}/lib/pdkey-pkcs11.so ${hostSim}/bin/pdkey $PDKEY_SIM_CLOCK "$P"
          )
          (
            export PDKEY_SIM=1 PDKEY_SIM_FLASH=$TMPDIR/pp.flash PDKEY_SIM_CLOCK=$TMPDIR/pp.clock
            export PDKEY_SIM_PRESENCE_MODE=passphrase PDKEY_SIM_PRESENCE=0 # no button at all
            P="passphrase mode test, long"
            echo 0 > $PDKEY_SIM_CLOCK
            printf '%s\n' "$P" > $TMPDIR/pp.pin
            ${hostSim}/bin/pdkey --pin-fd 3 init 3<$TMPDIR/pp.pin
            ${hostSim}/bin/pdkey status | grep -q "presence:     passphrase (one operation per unlock)"
            ${hostSim}/bin/pdkey --pin-fd 3 genkey 0 3<$TMPDIR/pp.pin >/dev/null
            ${hostSim}/bin/pdkey status | grep -q "unlocked:     no"
            echo "PASS CLI genkey in passphrase mode, locked after it"
            ./test_pkcs11 ${hostSim}/lib/pdkey-pkcs11.so ${hostSim}/bin/pdkey $PDKEY_SIM_CLOCK "$P" passphrase
          )
          bash tests/run-multi.sh ${hostSim}/bin ${hostSim}/lib/pdkey-pkcs11.so \
            ${pkcs11-provider}/lib/ossl-modules/pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}
          ${lib.optionalString isLinux ''
          export PDKEY_SBSIGN=${pkgs.systemd.out}/lib/systemd/systemd-sbsign
          export PDKEY_TEST_EFI=${pkgs.systemd.out}/lib/systemd/boot/efi/systemd-bootx64.efi
          ''}
          bash tests/run-tools.sh ${hostSim}/bin ${hostSim}/lib/pdkey-pkcs11.so \
            ${pkcs11-provider}/lib/ossl-modules/pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}
        '';
        installPhase = "touch $out";
      };
    in
      {
        inherit core host hostTests pkcs11-provider;
        firmwares = {
          inherit firmware firmware-ws2812-gpio16 firmware-ws2812-gpio22
            firmware-passphrase firmware-passphrase-ws2812-gpio16 firmware-passphrase-ws2812-gpio22
            firmware-pico2w firmware-passphrase-pico2w;
        };
      };
    in
    {
      packages = forAllSystems (system:
        let p = perSystem system; in
        {
          inherit (p) core;
          pdkey-host = p.host;
          # the pkcs11-provider the tests use (1.3.0 or newer, see above)
          inherit (p) pkcs11-provider;
          default = p.host;
        }
        // lib.optionalAttrs (system == "x86_64-linux") (p.firmwares // { default = p.firmwares.firmware; }));
      checks = forAllSystems (system:
        let p = perSystem system; in
        {
          core-tests = p.core;
          host-tests = p.hostTests;
        });
    };
}
