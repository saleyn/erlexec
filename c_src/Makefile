CURDIR		:= $(shell pwd)
BASEDIR		:= $(abspath $(dir $(CURDIR)))
PROJECT		?= erlexec
PROJECT		:= $(strip $(PROJECT))
CXX       ?= g++

ERL_CXXFLAGS ?= $(shell erl -noshell -noinput -eval 'io:format("-I~ts/erts-~ts/include -I~ts", [code:root_dir(), erlang:system_info(version), code:lib_dir(erl_interface, include)]), halt(0).')
ERL_LDFLAGS  ?= $(shell erl -noshell -noinput -eval 'io:format("-L~ts", [code:lib_dir(erl_interface, lib)]), halt(0).')

USE_POLL  ?= 1

UNAME_SYS := $(shell uname -s | tr 'A-Z' 'a-z')

# When cross-compiling, the target OS may differ from the build host OS. Derive
# TARGET_SYS from the cross compiler's target triplet if CROSS_COMPILE is set.
ifneq ($(CROSS_COMPILE),)
  TARGET_TRIPLET := $(shell $(CXX) -dumpmachine)
  ifneq ($(findstring linux,$(TARGET_TRIPLET)),)
    TARGET_SYS := linux
  else ifneq ($(findstring darwin,$(TARGET_TRIPLET)),)
    TARGET_SYS := darwin
  else ifneq ($(findstring freebsd,$(TARGET_TRIPLET)),)
    TARGET_SYS := freebsd
  else ifneq ($(findstring openbsd,$(TARGET_TRIPLET)),)
    TARGET_SYS := openbsd
  else
    TARGET_SYS := $(UNAME_SYS)
  endif
else
  TARGET_SYS := $(UNAME_SYS)
endif

# System type and C compiler/flags.

# For cross building using erlang:system_info() does not work as rebar runs
# using the build hosts Erlang runtime. If CROSS_COMPILE environment variable is
# defined we are most likely running in a cross environment. In this case use
# the architecture name reported by the C++ compiler.
ifeq ($(CROSS_COMPILE),)
  TARGET  := $(shell erl -noshell -noinput -eval 'io:format("~s\n", [erlang:system_info(system_architecture)]), halt(0).')
else
  TARGET  := $(shell $(CXX) -dumpmachine)
endif

# CPU target for the optimised NIF. -march=native is not used: a NIF built on a
# CI runner with AVX-512 can emit AVX-512 instructions, which crash (SIGILL) on
# CPUs without AVX-512. On x86-64 the default is the x86-64-v2 baseline
# (SSE4.2/POPCNT, no AVX), which runs on any x86-64 CPU from about 2009 on.
# Override with GLAZER_MARCH=... (e.g. -march=x86-64-v3 for AVX2 machines only).
MARCH ?= $(if $(filter x86_64 amd64,$(shell uname -m)),-march=x86-64-v2 -mtune=generic,)

CXXFLAGS  += -std=c++17 -finline-functions -Wall -DHAVE_PTRACE -MMD $(MARCH)

# I/O multiplexing. On Linux the default is epoll(7); USE_EPOLL=0 selects poll(2).
# Elsewhere the default is poll(2). USE_POLL=0 selects select(2). epoll is used only when
# USE_EPOLL is 1/true and the target is Linux.
ifeq ($(UNAME_SYS),linux)
  USE_EPOLL ?= 1
else
  USE_EPOLL ?= 0
endif
ifneq ($(and $(filter linux,$(UNAME_SYS)),$(filter 1 true,$(USE_EPOLL))),)
  CXXFLAGS += -DUSE_EPOLL=1
else
  CXXFLAGS += -DUSE_EPOLL=0
endif

# By default use poll(2). If USE_POLL=0 is defined, use select(2):
# Windows doesn't have poll(), so disable it on Windows (check for both mingw and windows)
ifeq ($(or $(findstring mingw,$(TARGET)),$(findstring windows,$(TARGET))),)
  ifneq ($(filter $(USE_POLL),0 1 true),)
    CXXFLAGS += -DUSE_POLL=$(USE_POLL)
  endif
else
  CXXFLAGS += -DUSE_POLL=0
endif

X64       := $(if $(findstring $(TARGET),x86_64),-m64)

# Set optimization flag
OPTIMIZE  ?= true
ifneq ($(filter $(OPTIMIZE),true 3),)
  CXXFLAGS += -O3 -DNDEBUG
else ifneq ($(filter $(OPTIMIZE),false 0),)
  CXXFLAGS += -O0 -g
else
  CXXFLAGS += -O$(OPTIMIZE) -g
endif

CXX_VSN_EXTRACTED := $(shell $(CXX) --version 2>/dev/null | sed -n '1s/^[^0-9]*\([0-9]\+\).*$$/\1/p')
CXX_VSN   := $(if $(CXX_VSN_EXTRACTED),$(CXX_VSN_EXTRACTED),0)
BASE_CXX  := $(notdir $(CXX))

ifeq ($(BASE_CXX),g++)
  ifeq ($(shell test $(CXX_VSN) -ge 13 && echo 1 || echo 0),1)
    C20_FEATURES=1
  endif
else ifeq ($(BASE_CXX),clang++)
  ifeq ($(shell test $(CXX_VSN) -ge 15 && echo 1 || echo 0),1)
    C20_FEATURES=1
  endif
endif

HAVE_FORMAT ?= $(C20_FEATURES)
HAVE_SRCLOC ?= $(C20_FEATURES)

ifeq ($(TARGET_SYS),linux)
  SYSROOT  := $(shell $(CXX) -print-sysroot)
  CXXFLAGS += -DHAVE_SETRESUID -DHAVE_PIPE2 -DHAVE_WAIT4 $(X64) $(MARCH)
  # Check for Linux capability API (Install package: libcap-devel)
  ifneq ($(wildcard $(SYSROOT)/usr/include/sys/capability.h),)
    CXXFLAGS += -DHAVE_CAP
    LDFLAGS  += -lcap
  endif
else ifeq ($(TARGET_SYS),darwin)
  CXXFLAGS += -DHAVE_SETREUID -DHAVE_WAIT4
  LDFLAGS  += -flat_namespace -undefined suppress $(X64)
else ifeq ($(TARGET_SYS),solaris)
  CXXFLAGS += -dhave_setreuid
  LDFLAGS  += -lrt $(x64)
else ifneq ($(filter $(TARGET_SYS),freebsd openbsd dragonfly),)
  CXXFLAGS += -DHAVE_SETRESUID -DHAVE_PIPE2 -DHAVE_WAIT4 $(X64)
  LDFLAGS  += $(X64)
else ifneq ($(findstring mingw,$(TARGET_SYS)),)
  # Windows/MSYS2 environment (MINGW64_NT-10.0-* becomes mingw64_nt-10.0-*)
  CXXFLAGS += -DHAVE_PIPE2 $(X64)
  LDFLAGS  += $(X64)
else
  $(error Architecture $(TARGET_SYS) not supported!)
endif

CXXFLAGS   += $(ADD_FLAGS) $(ERL_CXXFLAGS)
LDFLAGS    += $(ERL_LDFLAGS) -lei

SRC_DIR     = $(CURDIR)
EXE_OUTPUT ?= $(BASEDIR)/priv/exec-port
# Add .exe extension on Windows (check for both mingw and windows in TARGET)
ifneq ($(or $(findstring mingw,$(TARGET)),$(findstring windows,$(TARGET))),)
  EXE_OUTPUT := $(EXE_OUTPUT).exe
endif
EXE_DIR    := $(dir $(EXE_OUTPUT))

SOURCES    := $(wildcard *.c*)
# Object and dependency (.d) files go under _build, not into the source tree. rebar3 exports
# REBAR_BUILD_DIR (_build/<profile>) to hooks, so each profile gets its own objects. Make does not
# track compiler flags, so each optimisation level also gets its own directory; otherwise
# OPTIMIZE=0 would silently reuse -O3 objects.
OBJ_ROOT   := $(if $(REBAR_BUILD_DIR),$(REBAR_BUILD_DIR)/lib/$(PROJECT)/obj,$(BASEDIR)/_build/obj)
OPT_TAG    := $(if $(filter $(OPTIMIZE),true 3),O3,$(if $(filter $(OPTIMIZE),false 0),O0,O$(OPTIMIZE)))
OBJ_DIR    ?= $(OBJ_ROOT)/$(OPT_TAG)
OBJECTS     = $(addprefix $(OBJ_DIR)/,$(SOURCES:%.cpp=%.o))

COMPILE_CPP = $(cpp_verbose) $(CXX) $(CXXFLAGS) $(CPPFLAGS) -c

# Targets

.PHONY: all clean info download-attempt copy-priv

# The precompiled exec-port is downloaded only when erlexec is built as a
# dependency of another project (rebar3 sets REBAR_BARE_COMPILER_OUTPUT_DIR).
# REBUILD_ERLEXEC or SKIP_PRECOMPILED forces a local source build and never downloads.
#
# The Linux binaries are built against the glibc version in src/erlexec.app.src
# (precompiled_min_glibc). A host with an older glibc, or without glibc (musl),
# would fail at startup, so it builds from source instead of downloading.
PRECOMPILED_MIN_GLIBC ?= $(shell sed -n 's/.*{precompiled_min_glibc, *"\([0-9.]*\)".*/\1/p' $(BASEDIR)/src/erlexec.app.src)
ifeq ($(PRECOMPILED_MIN_GLIBC),)
  $(error precompiled_min_glibc not found in $(BASEDIR)/src/erlexec.app.src)
endif
ifeq ($(UNAME_SYS),linux)
  LOCAL_GLIBC_VERSION := $(shell getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $$2}')
  # Empty when glibc is absent, getconf/awk/sort -V are missing, or the version is older.
  LOCAL_GLIBC_OK      := $(shell [ -n "$(LOCAL_GLIBC_VERSION)" ] && printf '%s\n' '$(PRECOMPILED_MIN_GLIBC)' '$(LOCAL_GLIBC_VERSION)' | sort -VC && echo 1)
  ifeq ($(LOCAL_GLIBC_OK),)
    GLIBC_SKIP := 1
  endif
endif

DOWNLOAD_PRECOMPILED := $(if $(or $(REBUILD_ERLEXEC),$(SKIP_PRECOMPILED),$(GLIBC_SKIP)),,$(if $(REBAR_BARE_COMPILER_OUTPUT_DIR),1,))

all: $(if $(ERLEXEC_REBAR_COMPILE_INFO),info) download-attempt
	+@if [ -n "$(DOWNLOAD_PRECOMPILED)" ] && [ -f "$(EXE_OUTPUT)" ]; then \
	  echo "===> Using precompiled exec-port"; \
	else \
	  $(MAKE) $(EXE_OUTPUT) copy-priv; \
	fi

# When a download is requested, the old binary is removed first and the script
# writes $(EXE_OUTPUT) only if the download succeeds. A failed download leaves
# no binary, so all builds from source. make picks its targets before recipes
# run, so the decision is made in the all recipe rather than with a
# prerequisite.
download-attempt:
	@if [ -n "$(DOWNLOAD_PRECOMPILED)" ]; then \
	  rm -f "$(EXE_OUTPUT)"; \
	  $(CURDIR)/download-precompiled.sh || true; \
	elif [ -n "$(GLIBC_SKIP)" ] && [ -n "$(REBAR_BARE_COMPILER_OUTPUT_DIR)" ] && [ -z "$(REBUILD_ERLEXEC)$(SKIP_PRECOMPILED)" ]; then \
	  echo "===> Local libc is $(or $(LOCAL_GLIBC_VERSION),not glibc), older than glibc $(PRECOMPILED_MIN_GLIBC) or unsupported; building exec-port from source"; \
	fi

clean:
	rm -f $(EXE_OUTPUT)
	rm -rf $(OBJ_ROOT)

copy-priv:
	@if [ -f "$(EXE_OUTPUT)" ] && \
	    [ "$(EXE_OUTPUT)" != "$(BASEDIR)/priv/exec-port" ] && \
      [ "$(EXE_OUTPUT)" != "$(BASEDIR)/priv/exec-port.exe" ]; \
  then \
	  mkdir -p "$(BASEDIR)/priv/"; \
	  cp -v "$(EXE_OUTPUT)" "$(BASEDIR)/priv/"; \
	fi

info:
	@echo "SOURCES:    $(SOURCES)"
	@echo "OBJECTS:    $(OBJECTS)"
	@echo "TARGET:     $(TARGET)"
	@echo "TARGET_SYS: $(TARGET_SYS)"
	@echo "OUTPUT:     $(EXE_OUTPUT)"
	@echo "OUT_DIR:    $(EXE_DIR)"

$(EXE_OUTPUT): $(OBJECTS) $(EXE_DIR)
	mkdir -p "$(EXE_DIR)"
	$(CXX) $(OBJECTS) $(LDFLAGS) -o $@

$(EXE_DIR):
	mkdir -p $(BASEDIR)/priv/

$(OBJ_DIR)/%.o: %.cpp | $(OBJ_DIR)
	$(COMPILE_CPP) $(OUTPUT_OPTION) $<

$(OBJ_DIR):
	mkdir -p $@

.SUFFIXES:  # Delete default suffixes
.SUFFIXES: .cpp .o .hpp
