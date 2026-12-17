# DarwinBoot

UEFI XNU loader with packed RAM disk, trustcache, and multi-bank memory window handoff.

- Boots `arm64` and `arm64e` `MH_EXECUTE` XNU kernels in both 16 KiB and 4 KiB CPU page modes with 16 KiB-aligned ADT, ramdisk, trustcache, and boot-args layout.
- Supports dynamic high-bank memory windows up to 16 GiB, `/chosen/darwinboot-memory-floor`, relocated HOB recovery, and outside-window memory adoption.

Build and interface details: [documentation](https://unixnu.com/drivers/darwin-boot). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
