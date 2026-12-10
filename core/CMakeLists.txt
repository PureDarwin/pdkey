# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# pdkey core. Used two ways:
#  - standalone host build (cmake -S core): libs, sim, tests
#  - add_subdirectory() from firmware/ (PDKEY_CORE_EMBEDDED=ON)
cmake_minimum_required(VERSION 3.13)
if(NOT PDKEY_CORE_EMBEDDED)
  project(pdkey_core C)
endif()

set(MONOCYPHER_DIR "" CACHE PATH "Monocypher 4.x source tree")
set(MBEDTLS_DIR "" CACHE PATH "Mbed TLS 3.6 source tree")
if(NOT MONOCYPHER_DIR OR NOT MBEDTLS_DIR)
  message(FATAL_ERROR "set MONOCYPHER_DIR and MBEDTLS_DIR")
endif()

set(PDKEY_MBEDTLS_SRCS
  asn1parse.c asn1write.c bignum.c bignum_core.c constant_time.c oid.c
  platform.c platform_util.c rsa.c rsa_alt_helpers.c sha256.c md.c)
list(TRANSFORM PDKEY_MBEDTLS_SRCS PREPEND "${MBEDTLS_DIR}/library/")

add_library(pdkey_crypto STATIC
  ${MONOCYPHER_DIR}/src/monocypher.c
  ${MONOCYPHER_DIR}/src/optional/monocypher-ed25519.c
  ${PDKEY_MBEDTLS_SRCS})
target_include_directories(pdkey_crypto PUBLIC
  ${MONOCYPHER_DIR}/src ${MONOCYPHER_DIR}/src/optional
  ${MBEDTLS_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(pdkey_crypto PRIVATE ${MBEDTLS_DIR}/library)
target_compile_definitions(pdkey_crypto PUBLIC
  MBEDTLS_CONFIG_FILE="pdkey_mbedtls_config.h")

add_library(pdkey_core STATIC pdkey_core.c)
target_include_directories(pdkey_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(pdkey_core PRIVATE ${MBEDTLS_DIR}/library)
target_link_libraries(pdkey_core PUBLIC pdkey_crypto)
set_property(TARGET pdkey_core pdkey_crypto PROPERTY C_STANDARD 99)

if(NOT PDKEY_CORE_EMBEDDED)
  add_library(pdkey_sim STATIC sim/pdkey_sim.c)
  target_include_directories(pdkey_sim PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/sim)
  target_link_libraries(pdkey_sim PUBLIC pdkey_core)
  target_compile_options(pdkey_core PRIVATE -Wall -Wextra)
  target_compile_options(pdkey_sim PRIVATE -Wall -Wextra)

  enable_testing()
  add_executable(test_core tests/test_core.c)
  target_link_libraries(test_core pdkey_sim)
  target_include_directories(test_core PRIVATE ${MBEDTLS_DIR}/library)
  add_test(NAME test_core COMMAND test_core)

  install(TARGETS pdkey_core pdkey_crypto pdkey_sim ARCHIVE DESTINATION lib)
  install(FILES pdkey_core.h sim/pdkey_sim.h DESTINATION include)
  install(TARGETS test_core RUNTIME DESTINATION bin)
endif()
