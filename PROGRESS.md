# Cross Disk RS — Progress Log

- **Step 0 (Toolchain):** Installed Rust 1.100.1 (`x86_64-pc-windows-msvc`), `clippy`, LLVM 23.1.7 (`libclang`), Cygwin (`e2fsprogs 1.44.5`), and built `mkapfs.exe` + `apfsck.exe` from `apfsprogs`.
- **Step 1 (Workspace Scaffold):** Created 8-crate Cargo workspace at `d:\Git\Cross_Disk_RS\` with `+crt-static`, WinFsp delayload, `eframe` (glow), and `embed-manifest`.
- **Step 2 (crossdisk-core):** Implemented `Error`, `BlockDevice`, `WindowsDiskDevice` (sector-aligned RMW + volume lock/dismount), GPT/MBR/APM partition parsers, `probe`/`probe_detailed`, `list_physical_disks`, and `Filesystem` trait. 8/8 tests + clippy clean.
- **Step 3 (crossdisk-ext4 + testkit):** Implemented `crossdisk-testkit` and `crossdisk-ext4` (Ext2/3/4 RW, extent trees, indirect blocks, linear+HTree dirs, `metadata_csum`, JBD2 2-pass replay + ordered-mode journaled writes). 10/10 tests (`e2fsck -fn`) + clippy clean.
- **Step 4 (crossdisk-winfsp + crossdisk-cli):** Implemented Registry-resolved delayload `init_winfsp()`, `CrossDiskContext`, `MountHandle`, `crossdisk` CLI, and real WinFsp RW+RO mount integration test. Clippy clean.
- **Step 5 (crossdisk-hfs):** Implemented HFS+ & HFSX RW (FastUnicodeCompare & binary compare, NFD/NFC, catalog & extents-overflow B-trees, allocation bitmap, primary+alternate VH flush, JNLx replay) + `format_hfs`. 6/6 tests (`7z x` + invariant checker) + clippy clean.
- **Step 7 (crossdisk-app):** Implemented `eframe`/`egui` native desktop GUI (`CrossDiskRS.exe`) with WinFsp status check, UAC elevation banner + restart, disk/partition discovery, Win32 `GetOpenFileNameW` image picker, free drive letters, RW & experimental APFS RW toggles, encrypted APFS password modal, mounted list, and logs. Clippy clean.
- **Step 6 (crossdisk-apfs):** Starting APFS RO + AES-XTS + CoW RW implementation.
