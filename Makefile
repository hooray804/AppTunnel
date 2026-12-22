TARGET := iphone:clang:latest:17.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME ?= rootless

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = AppTunnel

# Single source of truth for the version: the Debian control file. The short
# commit is added when building from a git checkout (CI always is).
ATN_VERSION := $(shell awk '/^Version:/ {print $$2}' control)
ATN_COMMIT := $(shell git rev-parse --short=7 HEAD 2>/dev/null)
# Passed unquoted and stringified in ATNCore.mm, so no shell quoting is needed.
ATN_DEFINES = -DATN_VERSION_RAW=$(ATN_VERSION) -DATN_COMMIT_RAW=$(ATN_COMMIT)

AppTunnel_FILES = \
	src/ATNCore.mm \
	src/ATNDebugLog.mm \
	src/ATNUpdate.mm \
	src/ATNVersion.c \
	src/ATNLaunchGuard.c \
	src/ATNSocketHooks.mm \
	src/ATNSocketPolicy.c \
	src/ATNTriggerManager.mm \
	src/ATNVolumeSequence.c \
	src/ATNSettingsViewController.mm

AppTunnel_CFLAGS = -fobjc-arc -Wall -Wextra -Wno-unused-parameter -Isrc -Iengine/build $(ATN_DEFINES)
AppTunnel_CCFLAGS = -std=c++17 -fobjc-arc -Wall -Wextra -Wno-unused-parameter -Isrc -Iengine/build $(ATN_DEFINES)
AppTunnel_FRAMEWORKS = Foundation UIKit QuartzCore AVFoundation CFNetwork Network Security UniformTypeIdentifiers CoreFoundation
AppTunnel_LIBRARIES = resolv
AppTunnel_OBJ_FILES = engine/build/libapptunnel_engine.a
AppTunnel_LDFLAGS = -Wl,-install_name,@rpath/AppTunnel.dylib
AppTunnel_INSTALL_PATH = /Library/MobileSubstrate/DynamicLibraries

include $(THEOS_MAKE_PATH)/library.mk

after-stage::
	@mkdir -p "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries"
	@cp "$(THEOS_PROJECT_DIR)/AppTunnel.plist" "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries/AppTunnel.plist"
	@mkdir -p "$(THEOS_STAGING_DIR)/usr/share/doc/com.hooray804.apptunnel"
	@cp "$(THEOS_PROJECT_DIR)/LICENSE" "$(THEOS_PROJECT_DIR)/THIRD_PARTY_NOTICES.txt" "$(THEOS_STAGING_DIR)/usr/share/doc/com.hooray804.apptunnel/"
