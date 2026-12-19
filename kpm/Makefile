# kpm-trace —— 内核模块 Makefile
#
# 交叉编译为 aarch64 可重定位 ELF (-r)，加载为 KernelPatch 模块 (.kpm)。
# 构建说明见 README.md。
#
# 用法:
#   make KP_DIR=/path/to/kernelpatch \
#        TARGET_COMPILE=/path/to/toolchain/bin/aarch64-none-elf-
#   make push                 # adb push 到 /sdcard/Download
#
# KP_DIR 指向一份 KernelPatch 源码 checkout（纯 ASCII 路径，中文/带空格路径 gcc
# 会报 "xxx.h: No such file"）。

ifeq ($(OS),Windows_NT)
    ifneq (,$(findstring sh,$(SHELL)))
        RM = rm -f
        SEP = /
        FIND_REMOVE = find . -name "*.o" -exec rm -f {} +
    else
        RM = del /Q
        SEP = \\
        FIND_REMOVE = for /r . %%x in (*.o) do del "%%x"
    endif
else
    RM = rm -f
    SEP = /
    FIND_REMOVE = find . -name "*.o" -exec rm -f {} +
endif

# 裸机交叉编译器前缀，按需覆盖：make TARGET_COMPILE=/path/to/aarch64-none-elf-
# （默认假设 aarch64-none-elf-gcc 已经在 PATH 里）
TARGET_COMPILE ?= aarch64-none-elf-

ifndef KP_DIR
    $(error 请指定 KP_DIR，例如: make KP_DIR=/path/to/kernelpatch)
endif

CC = $(TARGET_COMPILE)gcc
LD = $(TARGET_COMPILE)ld

KPM_CFLAGS := -O2
KPM_CFLAGS += -fno-stack-protector -fno-pic -fno-PIE
KPM_CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables
KPM_CFLAGS += -mgeneral-regs-only -mno-outline-atomics
KPM_CFLAGS += -Wall

INCLUDE_DIRS := . include patch/include linux/include \
                linux/arch/arm64/include linux/tools/arch/arm64/include

INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)$(SEP)kernel$(SEP)$(dir)) -I./src

# 源文件（新增 .c 记得加到这里）
SRCS += ./src/main.c
SRCS += ./src/trace_hook.c
SRCS += ./src/trace_session.c
SRCS += ./src/trace_binder.c
SRCS += ./src/trace_parcel.c
SRCS += ./src/trace_event.c
SRCS += ./src/trace_task.c
SRCS += ./src/trace_hwbp.c
SRCS += ./src/trace_ptrace.c
SRCS += ./src/trace_perf.c
SRCS += ./src/trace_syscall.c
SRCS += ./src/trace_swbp.c

OBJS := $(SRCS:.c=.o)

all: kpm-trace.kpm

push: kpm-trace.kpm
	adb push kpm-trace.kpm /sdcard/Download

kpm-trace.kpm: ${OBJS}
	${CC} -r -o $@ $^
	$(FIND_REMOVE)

%.o: %.c
	${CC} $(CFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

.PHONY: clean
clean:
	$(RM) *.kpm
	$(FIND_REMOVE)
