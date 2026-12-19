TARGET := iphone:clang:latest:17.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = AppTunnel

AppTunnel_FILES = \
	src/ATNCore.mm \
	src/ATNTriggerManager.mm \
	src/ATNSettingsViewController.mm

AppTunnel_CFLAGS = -fobjc-arc -Wall -Wextra -Wno-unused-parameter -Isrc -Iengine/build
AppTunnel_CCFLAGS = -std=c++17 -fobjc-arc -Wall -Wextra -Wno-unused-parameter -Isrc -Iengine/build
AppTunnel_FRAMEWORKS = Foundation UIKit Network Security UniformTypeIdentifiers CoreFoundation
AppTunnel_LIBRARIES = resolv
AppTunnel_OBJ_FILES = engine/build/libapptunnel_engine.a
AppTunnel_LDFLAGS = -Wl,-install_name,@rpath/AppTunnel.dylib

include $(THEOS_MAKE_PATH)/library.mk
