AC_INIT([modbusgateway],[0.4.0],[mikael.brorsson@gmail.com])
AC_CONFIG_SRCDIR([src/main.c])
AM_INIT_AUTOMAKE([-Wall -Werror foreign subdir-objects])
AC_USE_SYSTEM_EXTENSIONS

AC_LANG([C])

AC_ARG_ENABLE([debug], [AS_HELP_STRING([--enable-debug],
                 [enable debug mode])],
                 [enable_debug=$enableval], [enable_debug=no])

AC_ARG_ENABLE([tests], [AS_HELP_STRING([--disable-tests],
                 [do not build the CUnit test suite])],
                 [enable_tests=$enableval], [enable_tests=yes])

AC_ARG_ENABLE([lua], [AS_HELP_STRING([--enable-lua],
                 [build Lua automation support])],
                 [enable_lua=$enableval], [enable_lua=no])

# Check for programs
AC_PROG_CC

if test "x$enable_debug" = "xyes"; then
  CFLAGS="$CFLAGS -g -DDEBUG"
fi

# Enable only compiler/linker hardening flags that this toolchain supports.
# User-provided flags and toolchain defaults are preserved; these probes are
# skipped when the corresponding option is already present or unsupported.
AC_DEFUN([OPENMMG_CHECK_COMPILE_FLAGS],
[
  case " $CFLAGS " in
    *" $2 "*)
      AC_MSG_CHECKING([whether C compiler accepts $3])
      AC_MSG_RESULT([already enabled])
      ;;
    *)
      openmmg_hardening_save_CFLAGS=$CFLAGS
      CFLAGS="$openmmg_hardening_save_CFLAGS $1"
      AC_MSG_CHECKING([whether C compiler accepts $3])
      AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[]], [[]])],
        [AC_MSG_RESULT([yes])],
        [AC_MSG_RESULT([no])
         CFLAGS=$openmmg_hardening_save_CFLAGS])
      ;;
  esac
])

OPENMMG_CHECK_COMPILE_FLAGS(
  [-fstack-protector-strong],
  [-fstack-protector-strong],
  [-fstack-protector-strong])

fortify_already_defined=no
AC_COMPILE_IFELSE(
  [AC_LANG_SOURCE([[
#ifndef _FORTIFY_SOURCE
#error _FORTIFY_SOURCE is not defined
#endif
]])],
  [fortify_already_defined=yes],
  [fortify_already_defined=no])

if test "x$fortify_already_defined" = "xno"; then
  AC_MSG_CHECKING([whether C compiler accepts -D_FORTIFY_SOURCE=2])
  hardening_fortify_save_CFLAGS=$CFLAGS
  CFLAGS="$CFLAGS -D_FORTIFY_SOURCE=2 -Werror"
  AC_COMPILE_IFELSE(
    [AC_LANG_PROGRAM([[#include <stdio.h>
#include <string.h>]],
      [[char buffer[16];
        snprintf(buffer, sizeof(buffer), "%s", "test");
        return buffer[0] == 't' ? 0 : 1;]])],
    [AC_MSG_RESULT([yes])
     CFLAGS="$hardening_fortify_save_CFLAGS -D_FORTIFY_SOURCE=2"],
    [AC_MSG_RESULT([no])
     CFLAGS=$hardening_fortify_save_CFLAGS])
else
  AC_MSG_CHECKING([whether C compiler accepts -D_FORTIFY_SOURCE=2])
  AC_MSG_RESULT([skipped, already defined])
fi

OPENMMG_CHECK_COMPILE_FLAGS(
  [-Wformat -Werror=format-security],
  [-Werror=format-security],
  [format-security warnings])

OPENMMG_CHECK_COMPILE_FLAGS(
  [-fstack-clash-protection],
  [-fstack-clash-protection],
  [-fstack-clash-protection])

AC_MSG_CHECKING([whether linker accepts -Wl,-z,relro,-z,now])
hardening_relro_save_LDFLAGS=$LDFLAGS
LDFLAGS="$LDFLAGS -Wl,-z,relro,-z,now"
AC_LINK_IFELSE([AC_LANG_PROGRAM([[]], [[]])],
  [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   LDFLAGS=$hardening_relro_save_LDFLAGS])

AC_MSG_CHECKING([whether C compiler and linker accept -fPIE -pie])
hardening_pie_save_CFLAGS=$CFLAGS
hardening_pie_save_LDFLAGS=$LDFLAGS
CFLAGS="$CFLAGS -fPIE"
LDFLAGS="$LDFLAGS -pie"
AC_LINK_IFELSE([AC_LANG_PROGRAM([[]], [[]])],
  [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   CFLAGS=$hardening_pie_save_CFLAGS
   LDFLAGS=$hardening_pie_save_LDFLAGS])

PKG_PROG_PKG_CONFIG
AM_CONDITIONAL([BUILD_TESTS], [test "x$enable_tests" = "xyes"])
AM_CONDITIONAL([BUILD_LUA], [test "x$enable_lua" = "xyes"])
if test "x$enable_tests" = "xyes"; then
  PKG_CHECK_MODULES([CUNIT], [cunit >= 2.1.3], dummy=yes,
    AC_MSG_ERROR("required CUnit >= 2.1.3"))
fi
if test "x$enable_lua" = "xyes"; then
  AC_MSG_CHECKING([for Lua 5.1 through 5.4 or LuaJIT])
  lua_pkg=""
  # OpenWrt's Lua 5.1 package installs lua.pc and LuaJIT installs luajit.pc;
  # desktop distributions usually use versioned lua5.x.pc modules.
  for candidate in lua5.4 lua-5.4 lua5.3 lua-5.3 lua5.2 lua-5.2 \
                   lua5.1 lua-5.1 lua luajit; do
    if $PKG_CONFIG --exists "$candidate"; then
      lua_pkg="$candidate"
      break
    fi
  done
  if test -z "$lua_pkg"; then
    AC_MSG_RESULT([not found])
    AC_MSG_FAILURE([Lua 5.1, 5.2, 5.3, 5.4, or LuaJIT is required with --enable-lua])
  fi
  LUA_CFLAGS=`$PKG_CONFIG --cflags "$lua_pkg"`
  LUA_LIBS=`$PKG_CONFIG --libs "$lua_pkg"`
  AC_DEFINE([HAVE_LUA_AUTOMATION], [1], [Define when Lua automation is enabled])
  AC_MSG_RESULT([$lua_pkg])
fi
AC_SUBST([LUA_CFLAGS])
AC_SUBST([LUA_LIBS])

# libmodbus
PKG_CHECK_MODULES([MODBUS], [libmodbus >= 3.1.4], dummy=yes,
  AC_MSG_ERROR("required libmodbus >= 3.1.4"))

modbus_save_CPPFLAGS=$CPPFLAGS
CPPFLAGS="$CPPFLAGS $MODBUS_CFLAGS"
AC_MSG_CHECKING([whether libmodbus RTU uses a flow-control argument])
AC_COMPILE_IFELSE(
  [AC_LANG_PROGRAM([[#include <modbus/modbus.h>]],
    [[modbus_new_rtu("/dev/null", 9600, 'N', 8, 1, 0);]])],
  [AC_DEFINE([HAVE_MODBUS_RTU_FLOW_CONTROL], [1],
    [Define when modbus_new_rtu accepts a flow-control argument])
   AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])])

modbus_save_CFLAGS=$CFLAGS
CFLAGS="$CFLAGS -Werror=incompatible-pointer-types"
AC_MSG_CHECKING([whether libmodbus register buffers use uint16_t])
AC_COMPILE_IFELSE(
  [AC_LANG_PROGRAM([[#include <stdint.h>
#include <modbus/modbus.h>]],
    [[uint16_t registers[1] = {0};
      modbus_read_registers(NULL, 0, 1, registers);]])],
  [AC_DEFINE([HAVE_MODBUS_UINT16_REGISTER_BUFFERS], [1],
    [Define when libmodbus register APIs use uint16_t buffers])
   AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])])
AC_MSG_CHECKING([whether libmodbus bit buffers use uint8_t])
AC_COMPILE_IFELSE(
  [AC_LANG_PROGRAM([[#include <stdint.h>
#include <modbus/modbus.h>]],
    [[uint8_t bits[1] = {0}; modbus_write_bits(NULL, 0, 1, bits);]])],
  [AC_DEFINE([HAVE_MODBUS_UINT8_BIT_BUFFERS], [1],
    [Define when libmodbus bit APIs use uint8_t buffers])
   AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])])
CFLAGS=$modbus_save_CFLAGS
CPPFLAGS=$modbus_save_CPPFLAGS

# libmosquitto
PKG_CHECK_MODULES([MOSQUITTO], [libmosquitto >= 1.6.0], dummy=yes,
  AC_MSG_ERROR("required libmosquitto >= 1.6.0"))

# Check for headers and thread library
AC_CHECK_HEADERS([pthread.h], dummy=yes,
  AC_MSG_ERROR("required header pthread.h not found"))
pthread_save_LIBS=$LIBS
AC_SEARCH_LIBS([pthread_create], [pthread], dummy=yes,
  AC_MSG_ERROR("required pthread library not found"))
PTHREAD_LIBS=$ac_cv_search_pthread_create
if test "x$PTHREAD_LIBS" = "xnone required"; then
  PTHREAD_LIBS=""
fi
LIBS=$pthread_save_LIBS
AC_SUBST([PTHREAD_LIBS])

AC_CONFIG_HEADERS([config.h])
AC_CONFIG_FILES([
  Makefile
  src/Makefile
  test/Makefile
])
AC_OUTPUT
