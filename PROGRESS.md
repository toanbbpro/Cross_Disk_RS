# Cross Disk RS — Progress Log

- **Step 0 (Toolchain):** Installed Rust 1.100.1 (`x86_64-pc-windows-msvc`), `clippy`, LLVM 23.1.7 (`libclang`), Cygwin (`e2fsprogs 1.44.5`), and built `mkapfs.exe` + `apfsck.exe` from `apfsprogs`.
- **Step 1 (Workspace Scaffold):** Created 8-crate Cargo workspace at `d:\Git\Cross_Disk_RS\` with `+crt-static`, WinFsp delayload, `eframe` (glow), and `embed-manifest`.
- **Step 2 (crossdisk-core):** Implemented `Error`, `BlockDevice` (`MemBlockDevice`, `FileBlockDevice`, `WindowsDiskDevice`, `PartitionSlice`, `CachedDevice`, sector-aligned RMW + Win32 volume lock/dismount), GPT/MBR/APM partition parsers, `probe`/`probe_detailed`, `list_physical_disks`, and `Filesystem` trait. 8/8 tests + clippy clean.
- **Step 3 (crossdisk-ext4 + testkit):** Starting implementation.
