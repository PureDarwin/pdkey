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

add_executable(pdkey main.c platform.c usb_descriptors.c)
target_include_directories(pdkey PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(pdkey PRIVATE -Wall -Wextra)
target_compile_definitions(pdkey PRIVATE PICO_STACK_SIZE=0x1000)
target_link_libraries(pdkey PRIVATE
  pdkey_core pico_stdlib pico_unique_id pico_rand
  hardware_flash hardware_sync tinyusb_device)
pico_enable_stdio_usb(pdkey 0)
pico_enable_stdio_uart(pdkey 0)
pico_add_extra_outputs(pdkey)
