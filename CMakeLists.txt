cmake_minimum_required(VERSION 3.13)
project(ipanon VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(IPANON_WERROR "Treat compiler warnings as errors" OFF)
option(IPANON_BUILD_TESTS "Build the test programs" ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

function(ipanon_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /wd4127)
    target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    if(IPANON_WERROR)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
      -Wmissing-prototypes -Wcast-qual -Wformat=2 -Wundef)
    if(IPANON_WERROR)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

# The library: AES-128 and Crypto-PAn, no dependencies.
add_library(ipanon STATIC src/aes128.c src/ipanon.c)
target_include_directories(ipanon
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>
  PRIVATE src)
ipanon_warnings(ipanon)

# Text scanning and policy, shared by the CLI and the tests.
add_library(ipanon_text STATIC src/addrtext.c src/policy.c)
target_include_directories(ipanon_text PUBLIC src)
target_link_libraries(ipanon_text PUBLIC ipanon)
ipanon_warnings(ipanon_text)

add_executable(ipanon-cli src/main.c)
set_target_properties(ipanon-cli PROPERTIES OUTPUT_NAME ipanon)
target_link_libraries(ipanon-cli PRIVATE ipanon_text)
ipanon_warnings(ipanon-cli)

include(GNUInstallDirs)
install(TARGETS ipanon ipanon-cli
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES include/ipanon.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

if(IPANON_BUILD_TESTS)
  enable_testing()

  add_executable(test_core tests/test_core.c)
  target_include_directories(test_core PRIVATE src)
  target_link_libraries(test_core PRIVATE ipanon)
  ipanon_warnings(test_core)
  add_test(NAME core COMMAND test_core)

  add_executable(test_text tests/test_text.c)
  target_link_libraries(test_text PRIVATE ipanon_text)
  ipanon_warnings(test_text)
  add_test(NAME text COMMAND test_text)

  if(NOT WIN32)
    add_test(NAME cli
      COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_test.sh
              $<TARGET_FILE:ipanon-cli> ${CMAKE_CURRENT_SOURCE_DIR}/examples/access.log)
  endif()
endif()
