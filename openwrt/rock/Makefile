# OpenWrt 24.10 package (opkg/.ipk). 25.12 moved to apk and is not covered by
# this Makefile.
#
# Build inside a 24.10 SDK:
#   ./scripts/feeds update -a && ./scripts/feeds install golang
#   make package/rock/compile ROCK_SRC=/path/to/rock V=s
#
# The UI is a separate package (rock-ui) so 16 MB flash devices can install
# only the noui base binary.
#
# Supported targets: aarch64_generic / arm64 and x86_64. mips/mipsel are not
# buildable because modernc.org/sqlite (the pure-Go store) has no mips libc
# backend; CGO is unavailable in the normal OpenWrt Go package flow.

include $(TOPDIR)/rules.mk

PKG_NAME:=rock
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-only
PKG_MAINTAINER:=rock maintainers <rock-maintainers@example.invalid>

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

# Override when the package directory is copied into an SDK:
#   make package/rock/compile ROCK_SRC=/path/to/rock
ROCK_SRC ?= $(CURDIR)/../..

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

GO_PKG:=github.com/rockproxy/rock
GO_PKG_BUILD_PKG:=./cmd/rock
GO_PKG_TAGS:=noui
GO_PKG_LDFLAGS_X:=github.com/rockproxy/rock/internal/cli.Version=$(PKG_VERSION)

define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(ROCK_SRC)/. $(PKG_BUILD_DIR)/
	rm -rf $(PKG_BUILD_DIR)/.git $(PKG_BUILD_DIR)/bin $(PKG_BUILD_DIR)/build $(PKG_BUILD_DIR)/dist
endef

define Build/Compile
	$(call GoPackage/Build/Compile)
endef

define Package/rock
  SECTION:=net
  CATEGORY:=Network
  TITLE:=eBPF transparent traffic splitter
  URL:=https://github.com/rockproxy/rock
  DEPENDS:=+libc +tc-bpf +kmod-sched-core +kmod-veth +ca-bundle
endef

define Package/rock/description
 rock redirects traffic with tc/eBPF, splits it by destination IP, domain
 bitmap and port rules, and relays it through direct, SOCKS5 or Shadowsocks
 2022 outbounds. DNS interception, caching and request/response routing are
 included. This package is built with -tags noui; install rock-ui for the
 web console. It requires a kernel with BTF and BPF_SYSCALL enabled.
endef

define Package/rock/conffiles
/etc/rock/config.conf
/etc/sysctl.d/99-rock.conf
endef

define Package/rock/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/rock $(1)/usr/bin/rock
	$(INSTALL_DIR) $(1)/etc/rock
	$(INSTALL_DATA) ./files/config.conf $(1)/etc/rock/config.conf
	$(INSTALL_DIR) $(1)/etc/sysctl.d
	$(INSTALL_DATA) ./files/99-rock.conf $(1)/etc/sysctl.d/99-rock.conf
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/rock.init $(1)/etc/init.d/rock
endef

define Package/rock-ui
  SECTION:=net
  CATEGORY:=Network
  TITLE:=rock web console (static assets)
  URL:=https://github.com/rockproxy/rock
  DEPENDS:=rock
endef

define Package/rock-ui/description
 Static Vue 3 console for rock, served from /usr/share/rock/ui by the rock
 process (--ui-dir). Install this on devices with enough flash for the
 console assets.
endef

define Package/rock-ui/install
	$(INSTALL_DIR) $(1)/usr/share/rock/ui
	$(CP) $(PKG_BUILD_DIR)/web/assets/. $(1)/usr/share/rock/ui/
endef

$(eval $(call BuildPackage,rock))
$(eval $(call BuildPackage,rock-ui))
