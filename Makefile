TOPDIR := $(realpath $(dir $(lastword $(MAKEFILE_LIST))))

# Default compiler flags
ifeq ($(origin CC),default)
CC = gcc
endif
CFLAGS ?= -Wall -O2
LDFLAGS ?= -flto=auto
LDLIBS := -lpthread
SOURCES := nat64.c addrmap.c dynamic.c tayga.c conffile.c log.c tun.c
IS_GCC = $(shell $(CC) --version 2>&1 | grep -qi "gcc" && echo 1)

#Default installation paths (may be overridden by environment variables)
prefix ?= /usr/local
exec_prefix ?= $(prefix)
sbindir ?= $(exec_prefix)/sbin
datarootdir ?= $(prefix)/share
mandir ?= $(datarootdir)/man
man5dir ?= $(mandir)/man5
man8dir ?= $(mandir)/man8
sysconfdir ?= /etc
servicedir ?= $(sysconfdir)/systemd/system
DESTDIR ?=

# External programs
GIT ?= git
INSTALL ?= install
IP ?= ip
SYSTEMCTL ?= /bin/systemctl
PANDOC ?= pandoc

INSTALL_DATA ?= $(INSTALL) -m 644
INSTALL_PROGRAM ?= $(INSTALL)

.PHONY: all
all: tayga

.PHONY: help
help:
	@echo 'Targets:'
	@echo 'all             - Compile tayga (produces ./tayga)'
	@echo 'static          - Compile tayga with static linkage (produces ./tayga)'
	@echo 'test            - Run the test suite'
	@echo 'integration     - Run integration tests. Requires root permissions'
	@echo 'man             - Generate man pages from markdown (requires pandoc)'
	@echo 'install         - Installs tayga and manpages'
	@echo 'clean           - Remove compiled files'
	@echo
	@echo 'Compilation Variables:'
	@echo 'WITH_EBPF	    - Compile with eBPF support (Linux only)'
	@echo 'WITH_MULTIQUEUE  - Compile with multi-queue support (Linux only)'
	@echo 'WITH_SEG_OFFLOAD - Compile with segmentation offload support (Linux only)'
	@echo 'WITH_URING       - Compile with io_uring support (Linux only)'
#TBD which optimizations we will support on BSD
	@echo
	@echo 'Installation Variables:'
	@echo 'LIVE            - Install on a live system (daemon-reload)'
	@echo 'WITH_SYSTEMD    - Install systemd scripts'
	@echo 'WITH_OPENRC     - Install OpenRC scripts and example config'

# ---------------------------------------------------------------------------
# Version information (version.h)
#
# Where the version comes from, in order of priority:
#   1. The `release` file. The release workflow commits it to the release tag
#      only (never to a branch), so it is part of GitHub's source tarball and
#      release builds never depend on git.
#   2. Git, when building from inside the tayga git checkout.
#   3. A version.h that already exists (e.g. hand-made for packaging).
# ---------------------------------------------------------------------------
RELEASE_FILE := $(TOPDIR)/release
REL_VERSION := $(shell sed -n 's/^RELEASE=//p' $(RELEASE_FILE) 2>/dev/null)
REL_COMMIT  := $(shell sed -n 's/^COMMIT=//p' $(RELEASE_FILE) 2>/dev/null)

ifneq ($(REL_VERSION),)
  VERSION_SRC := release
  TAYGA_VERSION := $(REL_VERSION)
  TAYGA_BRANCH  := release
  TAYGA_COMMIT  := $(REL_COMMIT)
else ifeq ($(TOPDIR),$(shell $(GIT) rev-parse --show-toplevel 2>/dev/null))
  VERSION_SRC := git
  TAYGA_VERSION = $(shell $(GIT) describe --tags --always --dirty)
  TAYGA_BRANCH  = $(shell $(GIT) describe --all --dirty)
  TAYGA_COMMIT  = $(shell $(GIT) rev-parse HEAD)
else
  VERSION_SRC := file
endif

define VERSION_HEADER
#ifndef __TAYGA_VERSION_H__
#define __TAYGA_VERSION_H__

#define TAYGA_VERSION "$(TAYGA_VERSION)"
#define TAYGA_BRANCH  "$(TAYGA_BRANCH)"
#define TAYGA_COMMIT  "$(TAYGA_COMMIT)"

#endif /* #ifndef __TAYGA_VERSION_H__ */
endef

# Expands to nothing; regenerates version.h unless we must use the existing one
define write-version-header
$(if $(filter file,$(VERSION_SRC)),\
  $(if $(wildcard version.h),,$(error No release file, not in a git checkout, and no version.h: cannot determine version)),\
  $(file > version.h,$(VERSION_HEADER)))
endef

# Compile Tayga
tayga: $(SOURCES)
	$(call write-version-header)
	$(CC) $(CFLAGS) -o tayga $(SOURCES) $(LDFLAGS) $(LDLIBS)

# Compile Tayga (statically link)
.PHONY: static
static: LDFLAGS += -static
static: tayga

# Compile Tayga with big-endian s390x for big-endian checksum test cases
# S390x was chosen as it is officially supported by Debian and is Big-Endian
taygabe: $(SOURCES)
	$(call write-version-header)
	s390x-linux-gnu-gcc $(CFLAGS) -o taygabe $(SOURCES) $(LDFLAGS) $(LDLIBS)

# Test suite compiles with -Werror to detect compiler warnings
.PHONY: test
test: unit_conffile unit_nat64
	./unit_conffile > test/unit_conffile.rpt
	./unit_nat64 -q -s 0xd069 -n 50000 > test/unit_nat64.rpt
ifeq ($(IS_GCC),1)
	gcov -b -c -f -g unit_conffile-conffile > conffile.gcov
	gcov -b -c -f -g unit_nat64-nat64 > nat64.gcov
endif

# these are only valid for GCC
TEST_CFLAGS := $(CFLAGS) -Werror -DCOVERAGE_TESTING -g
ifeq ($(IS_GCC),1)
TEST_CFLAGS += -coverage -fcondition-coverage -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
endif
TEST_FILES := test/unit.c
unit_conffile: $(TEST_FILES) test/unit_conffile.c conffile.c addrmap.c tayga.h list.h
	$(CC) $(TEST_CFLAGS) -I. -o unit_conffile $(TEST_FILES) test/unit_conffile.c conffile.c addrmap.c $(LDFLAGS)
unit_nat64: $(TEST_FILES) test/unit_nat64.c nat64.c addrmap.c tayga.h list.h conffile.c
	$(CC) $(TEST_CFLAGS) -I. -o unit_nat64 $(TEST_FILES) test/unit_nat64.c nat64.c addrmap.c conffile.c $(LDFLAGS)

.PHONY: integration
integration: tayga
	-$(IP) netns add tayga-test
	$(IP) netns exec tayga-test python3 test/mapfile.py
	$(IP) netns exec tayga-test python3 test/addressing.py
	$(IP) netns exec tayga-test python3 test/mapping.py
	$(IP) netns exec tayga-test python3 test/translate.py
	$(IP) netns exec tayga-test python3 test/segment.py
	$(IP) netns del tayga-test

# Generate man pages from markdown sources (requires pandoc)
# RELEASE comes from the release file generated by CI, or can be set manually
RELEASE ?= $(if $(REL_VERSION),$(REL_VERSION),dev)
MAN_DATE ?= $(shell date '+%B %Y')

.PHONY: man
man:
	$(PANDOC) -s -t man -M footer="TAYGA $(RELEASE)" -M date="$(MAN_DATE)" docs/man/tayga.8.md -o tayga.8
	$(PANDOC) -s -t man -M footer="TAYGA $(RELEASE)" -M date="$(MAN_DATE)" docs/man/tayga.conf.5.md -o tayga.conf.5

.PHONY: clean
clean:
	$(RM) tayga tayga-nat64.tar tayga-clat.tar tayga.tar
	$(RM) unit_conffile unit_nat64 *.gcda *.gcno *.gcov

# Install tayga and man pages
.PHONY: install
install: $(TARGET)
	-mkdir -p $(DESTDIR)$(sbindir) $(DESTDIR)$(man5dir) $(DESTDIR)$(man8dir)
	$(INSTALL_PROGRAM) tayga $(DESTDIR)$(sbindir)/tayga
	$(INSTALL_DATA) tayga.conf.5 $(DESTDIR)$(man5dir)
	$(INSTALL_DATA) tayga.8 $(DESTDIR)$(man8dir)
# Install systemd service file
ifdef WITH_SYSTEMD
	-mkdir -p $(DESTDIR)$(servicedir) $(DESTDIR)$(sysconfdir)/tayga
	$(INSTALL_DATA) scripts/tayga@.service $(DESTDIR)$(servicedir)/tayga@.service
	test -e $(DESTDIR)$(sysconfdir)/tayga/default.conf || $(INSTALL_DATA) tayga.conf.example $(DESTDIR)$(sysconfdir)/tayga/default.conf
ifdef LIVE
	if test -d "/run/systemd/system" && test -x "$(SYSTEMCTL)"; then $(SYSTEMCTL) daemon-reload; fi
else
	@echo "Run 'systemctl daemon-reload' to have systemd recognize the newly installed service"
endif
	@echo "Systemd service installed. To enable: systemctl enable tayga@default.service"
endif
# Install openrc init script
ifdef WITH_OPENRC
	@echo "Installing OpenRC unit and configurations"
	-mkdir -p $(DESTDIR)$(sysconfdir)/init.d $(DESTDIR)$(sysconfdir)/conf.d
	$(INSTALL_PROGRAM) scripts/tayga.initd $(DESTDIR)$(sysconfdir)/init.d/tayga
	$(INSTALL_DATA) scripts/tayga.confd $(DESTDIR)$(sysconfdir)/conf.d/tayga
	test -e $(DESTDIR)$(sysconfdir)/tayga.conf || $(INSTALL_DATA) tayga.conf.example $(DESTDIR)$(sysconfdir)/tayga.conf
endif


# Container images
# As these are multi-arch containers,
# the build env requires qemu-user-static
# These are not listed in help as they are intended
# only for use by the build github actions
container: tayga-clat.tar tayga-nat64.tar tayga.tar
.PHONY: container

# Registry and tags used when CONT_PUSH is set (each image is pushed once per tag)
CONT_REGISTRY ?= ghcr.io/apalrd
CONT_TAGS ?= latest

# Flags for Podman
PODMAN_FLAGS := --cgroup-manager=cgroupfs
ifdef CONT_ALL
#Option to build for all platforms
PODMAN_FLAGS += --all-platforms
endif

tayga.tar: scripts/launch.sh
	$(RM) $@
	podman manifest create tayga
	podman build $(PODMAN_FLAGS) . --manifest tayga
ifdef CONT_PUSH
	for t in $(CONT_TAGS); do podman manifest push --all tayga $(CONT_REGISTRY)/tayga:$$t || exit 1; done
endif
	podman save -o $@ tayga


tayga-clat.tar: scripts/launch-clat.sh
	$(RM) $@
	podman manifest create tayga-clat
	podman build $(PODMAN_FLAGS) . --manifest tayga-clat --target final-clat
ifdef CONT_PUSH
	for t in $(CONT_TAGS); do podman manifest push --all tayga-clat $(CONT_REGISTRY)/tayga-clat:$$t || exit 1; done
endif
	podman save -o $@ tayga-clat
	podman manifest rm tayga-clat

tayga-nat64.tar: scripts/launch-nat64.sh
	$(RM) $@
	podman manifest create tayga-nat64
	podman build $(PODMAN_FLAGS) . --manifest tayga-nat64 --target final-nat64
ifdef CONT_PUSH
	for t in $(CONT_TAGS); do podman manifest push --all tayga-nat64 $(CONT_REGISTRY)/tayga-nat64:$$t || exit 1; done
endif
	podman save -o $@ tayga-nat64
	podman manifest rm tayga-nat64