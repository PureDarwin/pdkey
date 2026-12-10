# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
cmake_minimum_required(VERSION 3.13)

set(PICO_PLATFORM rp2350-arm-s CACHE STRING "")
set(PICO_BOARD pico2 CACHE STRING "")
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(pdkey_firmware C CXX ASM)
set(CMAKE_C_STANDARD 11)
pico_sdk_init()

set(PDKEY_CORE_EMBEDDED ON)
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../core ${CMAKE_BINARY_DIR}/core)

# Status LED: gpio (plain LED), ws2812 (RGB LED driven by PIO) or none.
set(PDKEY_LED gpio CACHE STRING "status LED type: gpio, ws2812 or none")
set(PDKEY_LED_PIN "" CACHE STRING "GPIO of the status LED (default: board LED for gpio)")

# Presence: button (BOOT press per key operation) or passphrase (headless:
# one key operation per UNLOCK). See PROTOCOL.md decision 36.
set(PDKEY_PRESENCE button CACHE STRING "presence mode: button or passphrase")

add_executable(pdkey main.c platform.c led.c usb_descriptors.c)
if(PDKEY_PRESENCE STREQUAL "passphrase")
  target_compile_definitions(pdkey PRIVATE PDKEY_PRESENCE_MODE=PDKEY_PRESENCE_PASSPHRASE)
elseif(PDKEY_PRESENCE STREQUAL "button")
  target_compile_definitions(pdkey PRIVATE PDKEY_PRESENCE_MODE=PDKEY_PRESENCE_BUTTON)
else()
  message(FATAL_ERROR "PDKEY_PRESENCE must be button or passphrase")
endif()
if(PDKEY_LED STREQUAL "ws2812")
  if(PDKEY_LED_PIN STREQUAL "")
    message(FATAL_ERROR "PDKEY_LED=ws2812 needs PDKEY_LED_PIN")
  endif()
  pico_generate_pio_header(pdkey ${CMAKE_CURRENT_SOURCE_DIR}/ws2812.pio)
  target_compile_definitions(pdkey PRIVATE PDKEY_LED_WS2812 PDKEY_LED_PIN=${PDKEY_LED_PIN})
  target_link_libraries(pdkey PRIVATE hardware_pio hardware_clocks)
elseif(PDKEY_LED STREQUAL "gpio")
  if(PDKEY_LED_PIN STREQUAL "")
    target_compile_definitions(pdkey PRIVATE PDKEY_LED_GPIO PDKEY_LED_PIN=PICO_DEFAULT_LED_PIN)
  else()
    target_compile_definitions(pdkey PRIVATE PDKEY_LED_GPIO PDKEY_LED_PIN=${PDKEY_LED_PIN})
  endif()
elseif(NOT PDKEY_LED STREQUAL "none")
  message(FATAL_ERROR "PDKEY_LED must be gpio, ws2812 or none")
endif()
target_include_directories(pdkey PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(pdkey PRIVATE -Wall -Wextra)
target_compile_definitions(pdkey PRIVATE PICO_STACK_SIZE=0x1000)
target_link_libraries(pdkey PRIVATE
  pdkey_core pico_stdlib pico_unique_id pico_rand
  hardware_flash hardware_sync tinyusb_device)
pico_enable_stdio_usb(pdkey 0)
pico_enable_stdio_uart(pdkey 0)
pico_add_extra_outputs(pdkey)
