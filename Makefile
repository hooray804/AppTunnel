TARGET := iphone:clang:latest:17.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME ?= rootless

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = AppTunnel

AppTunnel_FILES = \
	src/ATNCore.mm \
	src/ATNSocketHooks.mm \
	src/ATNSocketPolicy.c \
	src/ATNTriggerManager.mm \
	src/ATNVolumeSequence.c \
	src/ATNSettingsViewController.mm

AppTunnel_CFLAGS = -fobjc-arc -Wall -Wextra -Wno-unused-parameter -Isrc -Iengine/build
AppTunnel_CCFLAGS = -std=c++17 -fobjc-arc -Wall -Wextra -Wno-unused-parameter -Isrc -Iengine/build
AppTunnel_FRAMEWORKS = Foundation UIKit QuartzCore AVFoundation CFNetwork Network Security UniformTypeIdentifiers CoreFoundation
AppTunnel_LIBRARIES = resolv
AppTunnel_OBJ_FILES = engine/build/libapptunnel_engine.a
AppTunnel_LDFLAGS = -Wl,-install_name,@rpath/AppTunnel.dylib
AppTunnel_INSTALL_PATH = /Library/MobileSubstrate/DynamicLibraries

include $(THEOS_MAKE_PATH)/library.mk

after-stage::
	@mkdir -p "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries"
	@cp "$(THEOS_PROJECT_DIR)/AppTunnel.plist" "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries/AppTunnel.plist"
