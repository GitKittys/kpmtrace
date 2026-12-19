# kpm-trace-server —— NDK 交叉编译（普通 Linux ELF，不是 KPM）
#
# 用法:
#   make NDK=/path/to/android-ndk-r27
#   make HOST_TAG=linux-x86_64 NDK=/path/to/android-ndk-r27   # 非 Windows 宿主指定宿主 tag
#   make push                                                # adb push 到 /data/local/tmp

ifndef NDK
    $(error 请指定 NDK，例如: make NDK=/path/to/android-ndk-r27)
endif

# NDK prebuilt 目录按宿主平台命名：windows-x86_64 / linux-x86_64 / darwin-x86_64
HOST_TAG ?= windows-x86_64
TOOLCHAIN := $(NDK)/toolchains/llvm/prebuilt/$(HOST_TAG)
CC := $(TOOLCHAIN)/bin/aarch64-linux-android35-clang

CFLAGS := -O2 -Wall -static
LDFLAGS := -static

SRCS := main.c pairing.c trace_ipc.c
OBJS := $(SRCS:.c=.o)

all: kpm-trace-server

kpm-trace-server: $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

push: kpm-trace-server
	adb push kpm-trace-server /data/local/tmp/
	adb shell chmod +x /data/local/tmp/kpm-trace-server

.PHONY: clean
clean:
	rm -f kpm-trace-server *.o
