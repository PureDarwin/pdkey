# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
{
  description = "pdkey: PureDarwin release signing key (RP2350)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      lib = pkgs.lib;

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

      firmware = pkgs.stdenv.mkDerivation {
        pname = "pdkey-firmware";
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
    in
    {
      packages.${system} = {
        inherit core firmware;
        default = firmware;
      };
      checks.${system} = {
        core-tests = core;
      };
    };
}
