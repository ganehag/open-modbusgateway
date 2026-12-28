include $(TOPDIR)/rules.mk

PKG_NAME:=open-modbusgateway
PKG_VERSION:=0.4.0
PKG_RELEASE:=1
PKG_LICENSE:=GPLv3
PKG_LICENSE_FILES:=LICENSE
PKG_FIXUP:=autoreconf
PKG_CONFIG_DEPENDS:=CONFIG_OPEN_MODBUSGATEWAY_LUA

LUA_DEPENDS:=
LUA_BUILD_DEPENDS:=
LUA_CONFIGURE_ARGS:=
ifeq ($(CONFIG_OPEN_MODBUSGATEWAY_LUA),y)
ifneq ($(wildcard $(TOPDIR)/package/utils/lua/Makefile),)
LUA_DEPENDS:=+liblua
LUA_BUILD_DEPENDS:=liblua
LUA_CONFIGURE_ARGS:=--enable-lua
else ifneq ($(wildcard $(TOPDIR)/package/lang/luajit2/Makefile),)
LUA_DEPENDS:=+luajit2
LUA_BUILD_DEPENDS:=luajit2
LUA_CONFIGURE_ARGS:=--enable-lua
else ifneq ($(wildcard $(TOPDIR)/package/feeds/packages/lang/luajit/Makefile),)
LUA_DEPENDS:=+luajit
LUA_BUILD_DEPENDS:=luajit
LUA_CONFIGURE_ARGS:=--enable-lua
else
$(error CONFIG_OPEN_MODBUSGATEWAY_LUA is enabled but no supported Lua package was found (looked for liblua, luajit2, and luajit))
endif
endif

PKG_BUILD_DEPENDS:=libmodbus mosquitto $(LUA_BUILD_DEPENDS)

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.xz
PKG_SOURCE_PROTO:=git
PKG_SOURCE_SUBDIR:=$(PKG_NAME)-$(PKG_VERSION)
PKG_SOURCE_URL:=https://github.com/ganehag/open-modbusgateway.git
PKG_SOURCE_VERSION:=v$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/autotools.mk

CONFIGURE_ARGS += --disable-tests $(LUA_CONFIGURE_ARGS)

define Package/open-modbusgateway
	SECTION:=net
	CATEGORY:=Network
	TITLE:=Open Modbus Gateway
	DEPENDS:=+libmosquitto-ssl +libmodbus $(LUA_DEPENDS)
	MAINTAINER:=Mikael Ganehag Brorsson <mikael.brorsson@gmail.com>
endef

define Package/open-modbusgateway/config
	source "$(SOURCE)/Config.in"
endef

define Package/open-modbusgateway/description
	An Open Source MQTT to Modbus gateway. Not protocol-compatible with
	Teltonika's Modbus Gateway.
endef

define Package/open-modbusgateway/conffiles
/etc/config/openmmg
endef

define Package/open-modbusgateway/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/openwrt/openmmg.config $(1)/etc/config/openmmg
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/openwrt/openmmg.init $(1)/etc/init.d/openmmg
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/src/openmmg $(1)/usr/bin/openmmg
endef

$(eval $(call BuildPackage,open-modbusgateway))
