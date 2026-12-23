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
# Version information
#
# version.h is committed to the repository and holds the version of the
# latest release. The pre-release PR updates it, together with the man pages
# (`make man`). It is used as-is by builds without git, such as GitHub's
# source tarballs; git archive fills in its commit hash (see .gitattributes).
#
# Builds from inside the tayga git checkout pass the version from git to the
# compiler instead, overriding version.h. The build never writes version.h,
# so building does not modify the working tree.
# ---------------------------------------------------------------------------
FILE_VERSION := $(shell sed -n -E 's/.*define[[:space:]]+TAYGA_VERSION[[:space:]]+"([^"]*)".*/\1/p' $(TOPDIR)/version.h)

ifeq ($(TOPDIR),$(shell $(GIT) rev-parse --show-toplevel 2>/dev/null))
  # Keep only characters that are safe inside a C string and a shell word
  GIT_SAFE := tr -cd 'A-Za-z0-9._+/-'
  TAYGA_VERSION = $(shell $(GIT) describe --tags --always --dirty | $(GIT_SAFE))
  TAYGA_BRANCH  = $(shell $(GIT) describe --all --dirty | $(GIT_SAFE))
  TAYGA_COMMIT  = $(shell $(GIT) rev-parse HEAD | $(GIT_SAFE))
  VERSION_CFLAGS = -DTAYGA_VERSION='"$(TAYGA_VERSION)"' \
                   -DTAYGA_BRANCH='"$(TAYGA_BRANCH)"' \
                   -DTAYGA_COMMIT='"$(TAYGA_COMMIT)"'
else ifneq ($(shell grep -F '$$Format' $(TOPDIR)/version.h 2>/dev/null),)
  # A copy of the source that did not come from git archive: commit unknown
  VERSION_CFLAGS = -DTAYGA_COMMIT='""'
endif

# Compile Tayga
tayga: $(SOURCES)
	$(CC) $(CFLAGS) $(VERSION_CFLAGS) -o tayga $(SOURCES) $(LDFLAGS) $(LDLIBS)

# Compile Tayga (statically link)
.PHONY: static
static: LDFLAGS += -static
static: tayga

# Compile Tayga with big-endian s390x for big-endian checksum test cases
# S390x was chosen as it is officially supported by Debian and is Big-Endian
taygabe: $(SOURCES)
	s390x-linux-gnu-gcc $(CFLAGS) $(VERSION_CFLAGS) -o taygabe $(SOURCES) $(LDFLAGS) $(LDLIBS)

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
# RELEASE defaults to the version in version.h. Setting it manually
# (`make man RELEASE=x.y.z`, the pre-release step) also sets TAYGA_VERSION
# in version.h, so the man pages and version.h always agree.
RELEASE ?= $(FILE_VERSION)
MAN_DATE ?= $(shell date '+%B %Y')
MAN_PAGES := tayga.8 tayga.conf.5

.PHONY: man
man: export RELEASE := $(RELEASE)
man:
ifneq ($(origin RELEASE),file)
	@printf '%s\n' "$$RELEASE" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9._+-]*' \
	  || { echo "Invalid RELEASE '$$RELEASE'"; exit 1; }
	sed -E "s/^(#define[[:space:]]+TAYGA_VERSION[[:space:]]+)\"[^\"]*\"/\1\"$$RELEASE\"/" \
	  version.h > version.h.new
	mv version.h.new version.h
	@grep -qF "\"$$RELEASE\"" version.h \
	  || { echo "Could not set TAYGA_VERSION in version.h"; exit 1; }
endif
	for page in $(MAN_PAGES); do \
	  $(PANDOC) -s -t man -M footer="TAYGA $(RELEASE)" -M date="$(MAN_DATE)" \
	    docs/man/$$page.md -o $$page || exit 1; \
	done

# Check that the committed man pages match their markdown sources and carry
# RELEASE. Each page is regenerated with the date it already has; pandoc's
# "Automatically generated by Pandoc <version>" comment is ignored.
.PHONY: man-check
man-check:
	@fail=0; for page in $(MAN_PAGES); do \
	  date=$$(sed -n 's/^\.TH "[^"]*" "[^"]*" "\([^"]*\)".*/\1/p' $$page); \
	  if $(PANDOC) -s -t man -M footer="TAYGA $(RELEASE)" -M date="$$date" \
	      docs/man/$$page.md -o - \
	      | diff -u -I 'Automatically generated by Pandoc' $$page -; then \
	    echo "$$page is up to date"; \
	  else \
	    echo "$$page is out of date: run 'make man' (RELEASE=$(RELEASE))"; fail=1; \
	  fi; \
	done; exit $$fail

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