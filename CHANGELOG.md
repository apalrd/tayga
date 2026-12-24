# Changelog

Notable changes to this project will be documented in this file.

The format of this file is based on [Keep a Changelog][keepachangelog].

## [Unreleased]

### Added

- Added the option `flow-label none|3tuple|5tuple`.
  When enabled, IPv4 to IPv6 translation sets the IPv6 Flow Label to a
  keyed hash (HalfSipHash-1-3) of the IPv4 header, and of the ports or
  ICMP identifier for `5tuple`, as allowed by RFC7915-bis. The default,
  `none`, retains the previous behavior.
  
- Added the option `icmp-unmapped-src <ipv4-addr|self>`. It sets the
  IPv4 source address of translated ICMPv6 errors whose IPv6 source
  cannot be mapped to IPv4, such as errors from IPv6-only routers. Previously, Tayga would use 
  it's own address `ipv4-addr`. 
- Added the options `diffserv-4to6 copy|0-63` and `diffserv-6to4 copy|0-63`.
  When set to a value, translation in that direction sets the DSCP of the
  IPv4 TOS / IPv6 Traffic Class to that value, as allowed by RFC7915. The
  ECN bits are always copied. The default, `copy`, retains the previous
  behavior.
- Added the option `tun-backpressure`.
  When enabled, packets wait in the qdisc of the tun device when Tayga
  cannot keep up with a burst, instead of being dropped by the kernel.
  Requires Linux 7.4 or later.

### Changed

- Translated ICMPv6 errors from unmappable IPv6 sources now use
  `192.0.0.8` as the IPv4 source by default, per
  draft-ietf-v6ops-icmpext-xlat-v6only-source. Previously Tayga used
  its own `ipv4-addr`. Set `icmp-unmapped-src self` to keep the old
  behavior.
- ICMP Echo Replies sent by Tayga now reflect only the DSCP of the Echo
  Request, with the ECN bits set to zero.

## [0.9.7] - 2026-12-23

### Added

- Added the options `tun-up`, `tun-ip`, `tun-route`.
  When enabled, Tayga will bring up the tun device and configure its
  addresses and routes itself.
  Linux only.
- Support for tun multi-queue. This adds the option `workers <num>`;
  Tayga will spawn that many worker threads to process packets.
  The default is one worker per CPU core, up to 64.
  Linux only.
- Added support for reloadable map entries.
  The option `map-file <path>` configures the file path, which will be
  read on startup and upon receiving `SIGHUP`.
- The systemd service and the OpenRC init script support `reload`,
  which sends `SIGHUP` to Tayga.
- The `tayga-nat64` container accepts the `TAYGA_ADDR6` environment variable
  to set Tayga's IPv6 address.

### Changed

- `SIGHUP` now reloads the `map-file` and writes the dynamic map database
  to disk. Tayga keeps running; previously, `SIGHUP` made Tayga exit.
- On Linux, Tayga always opens its tun device in multi-queue mode.
  A persistent tun device that was created without multi-queue support,
  such as one created by `--mktun` in an earlier version, must be removed
  and created again.
- The `dynamic-pool` option rejects prefixes shorter than /8.
- The Tayga systemd service now uses a per-instance state directory
  (`/var/lib/tayga-<instance>`) instead of sharing `/var/lib/tayga`.
- Logging to the systemd journal no longer blocks.
  If journald stalls, Tayga drops log messages instead of stalling packet
  processing.
- Man pages are now generated from the Markdown sources in `docs/man`
  with pandoc (`make man`).
- The main configuration struct is now statically allocated.

### Fixed

- Fixed IPv4 UDP pseudo-checksum calculation.
- Fixed IP and ICMP echo checksum calculation on big-endian architectures.
- UDP translation now uses the UDP length when calculating a checksum and
  encodes a calculated or adjusted zero checksum as all ones, in both
  directions.
  In `calc` mode, Tayga drops first fragments and incomplete datagrams
  that lack a UDP checksum. It preserves the UDP header when an ICMP
  error quotes only part of the datagram.
- IPv6-to-IPv4 translation now clears the Don't Fragment bit only when the
  translated IPv4 packet is 1260 bytes or less, as required by RFC 7915.
- IPv4 packets with an unexpired Loose or Strict Source Route option are
  now dropped with an ICMPv4 Source Route Failed error, as required by
  RFC 7915.
- IPv6 packets with a Fragment header before other extension headers are
  now parsed correctly.
- The ICMPv6 Parameter Problem sent for a Routing Header with Segments Left
  now points to the Segments Left field. Previously the pointer was off
  by one byte, and nested Routing Headers could give the wrong pointer.
- ICMP errors quoting a truncated TCP header or a truncated fragment are
  now translated instead of dropped.
- Tayga no longer sends ICMPv4 errors in response to non-first fragments.
- Invalid prefix lengths in `map` entries are now rejected.
- Unused header fields in generated packets are now zeroed.
- Log messages written to stdout are flushed immediately, so they appear
  promptly when stdout is a pipe, such as under a service manager or in a
  container.
- Building outside of a Git checkout, such as from a release tarball, no
  longer overwrites `version.h` with empty version information.
- Fixed the `TAYGA_ADDR4` environment variable being ignored by the
  `tayga-nat64` container.

### Security

- When started with `--user` but not `--group`, Tayga previously kept the
  root group after dropping privileges.
  It now drops to the user's primary group.
- An ICMPv6 Parameter Problem message with a pointer value of 2^31 or more
  caused an out-of-bounds read during translation and likely crash.
  These messages are now dropped.
  ([GHSA-jw75-v248-rq8f][GHSA-jw75-v248-rq8f])
- An ICMPv6 Error containing an embedded packet containing a Routing Header
  with segments remaining would cause Tayga to improperly reply to this
  embedded packet, causing a potential infinite reply chain.
  Embedded packet errors are now ignored in this case.
  ([GHSA-gpxq-j6rf-wcw5][GHSA-gpxq-j6rf-wcw5])

## [0.9.6] - 2026-01-02

### Added

- Added the option `offlink-mtu <bytes>`.
  Tayga will fragment IPv4 packets that would be larger than this value when
  translating to IPv6, instead of using the fixed value 1280.
- The `log <events>` option now supports the `dyn` event.
- Tayga now emits a systemd readiness notification when startup is finished.
- Command-line option `--journal` configures Tayga to use the systemd
  journal for log messages.
  The options `--stdout` and `--syslog` are also added for completeness.
- Passing `-h` option will now trigger the help message.
- Added an OpenRC init script.
- Added a templated systemd service file.

### Changed

- Allow Tayga to configure an IPv6 address for itself from within the
  well-known translation prefix, as long as it was obtained by translating
  its IPv4 address using the translation prefix.
- The `CC`,`CFLAGS`,`LDFLAGS` makefile variables can now be overridden.
- `make install` now creates missing system directories.
- The `install` makefile target only creates files: the new `install-live`
  target will perform service manager reloading.

### Removed

- Removed the `strict-frag-hdr` option.

### Security

- Tayga will create its pidfile with the permissions `0644`.
  It would previously create a file that was world-writable.

## [0.9.5] - 2025-06-18

### Added

- Added the option `udp-cksum-mode (drop|calculate|forward)`.
  This configures Tayga's translation behavior for UDP packets with a checksum of 0.
- Added the option `log <events>`, with events `drop`, `reject`, `icmp` and `self`.
  Tayga will emit a log message when one of the configured events occurs.

### Changed

- IP/ICMP translation now uses named structs.

### Fixed

- Dynamic map serialization on systems with 32-bit `long` would truncate the time value.

## [0.9.4] - 2025-06-01

### Added

- The configuration file now accepts the option `wkpf-strict <option>`.
  When set to `no`, Tayga will not block the translation of
  IPv4 addresses in the RFC 1918 address space, even if the translation prefix
  is `64:ff9b::/96`.
- Tayga now includes container-based releases.
- Support for BSD systems in addition to Linux.
- Tayga will now check that the configured MTU is at least 1280.

### Fixed

- Tayga no longer drops ICMP error packets with type 4 (Parameter Problem)
  and code 0 (Erroneous Header Field Encountered).
  It now properly implements the RFC 7915 translation algorithm.
- Tayga now silently drops packets destined for invalid IPv4 ranges,
  instead of generating an ICMPv6 error.
- ICMPv6 packets with untranslatable source addresses are now unconditionally
  replaced with Tayga's own local IPv6 address.
  Previously this was only done for certain ICMPv6 messages.

### Security

- Tayga no longer translates packets destined to `0.0.0.0/8`.
- IPv4 packets with IPv6 option headers are no longer translated.

## [0.9.2] - 2025-04-25

### Added

- The `map <v4-addr> <v6-addr>` syntax was extended to `map <v4-cidr> <v6-cidr>`.
  This is described in RFC 7757 as Explicit Address Mapping.

### Fixed

- Checks for the well-known prefix `64:ff9b::/96` now properly compare
  the first 96 bytes instead of just the first 32 bytes.
  This had the unintended consequence of restricting the translation of
  the local-use translation prefix `64:ff9b:1::/96`.

[keepachangelog]: https://keepachangelog.com/en/1.1.0/
[GHSA-jw75-v248-rq8f]: https://github.com/apalrd/tayga/security/advisories/GHSA-jw75-v248-rq8f
[GHSA-gpxq-j6rf-wcw5]: https://github.com/apalrd/tayga/security/advisories/GHSA-gpxq-j6rf-wcw5
