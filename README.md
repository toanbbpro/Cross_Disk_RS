# Cross Disk RS

Pure-Rust Windows filesystem driver and native desktop app (`egui`/`eframe`) for mounting **Linux Ext2/Ext3/Ext4**, **Apple HFS+/HFSX**, and **Apple APFS** disks and `.img` images as local Windows drive letters via **WinFsp**.

## Key Properties

- **Single runtime dependency:** [WinFsp](https://winfsp.dev/) (`winfsp-x64.dll`, resolved from `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir` and delay-loaded at startup).
- **Static CRT (`+crt-static`):** No VC++ Redistributable (`vcruntime140.dll`), no .NET runtime, no WSL2, no Node/Electron/WebView2.
- **Native GUI & CLI:**
  - `CrossDiskRS.exe` — Native Windows `eframe`/`egui` (`glow` OpenGL) desktop dashboard with UAC elevation support, physical disk & partition discovery (GPT / MBR / Apple Partition Map), `.img` picker, encrypted APFS password modal, **detached persistent mount workers** (closing the GUI keeps mounted drives running normally and reattaches on reopen), **in-app GitHub Release auto-updater** (SHA-256 verified MSI upgrade + automatic relaunch), and live status log.
  - `crossdisk.exe` — Command-line utility for probing, mounting, and inspecting disk images and physical partitions.
- **Professional Windows Installer (`.msi`):** Built via WiX v5 with GNU GPL v3.0 license acceptance, customizable installation directory, install progress UI, shortcuts, system `PATH` registration, and auto-launch option.

## Filesystem Support Matrix

| Filesystem | Read | Write | Crash Recovery / Journaling | Notes |
|---|---|---|---|---|
| **Ext4** | Yes | Yes | JBD2 2-pass replay (revoke + tag v1/v2/v3 + `0xC03B3998` escape) & ordered-mode chunked journaled transactions | Extent trees, HTree & linear dirs, `64bit`, `metadata_csum` (CRC32c) |
| **Ext3** | Yes | Yes | JBD2 2-pass replay & ordered-mode chunked journaled writes | Indirect/double/triple block mapping |
| **Ext2** | Yes | Opt-in (`--allow-unjournaled-rw`) | Unjournaled: defaults to Read-Only; ordered synchronous flush when opted in | Direct/indirect block mapping |
| **HFS+ / HFSX** | Yes | Journaled / Opt-in | `JNLx` WAL commit + replay before mount; primary + alternate VolumeHeader sync; unjournaled defaults to Read-Only unless `--allow-unjournaled-rw` | Case-insensitive (`FastUnicodeCompare`) & case-sensitive binary compare, NFD/NFC, >8 extents via Extents Overflow B-tree |
| **APFS (Unencrypted)** | Yes | Experimental (`--experimental-apfs-rw`) | CoW B-trees, CoW overwrite & extent refcnt tracking, CoW Spaceman ring, 4-step `NXSB` checkpoint barrier | Disabled by default; **container-wide hard Read-Only lock** if any Time Machine volume/store, snapshot, active reaper, pending free queue, encrypted, sealed, or Fusion volume exists |
| **APFS (Encrypted)** | Yes | Read-Only | Container checkpoint ring discovery | Password unlock via Apple `keys`/`recs` keybags (DER + PBKDF2-HMAC-SHA256 + RFC 3394 AES-KW + AES-XTS-128). Hardware-bound T2 / Apple Silicon volumes cannot be unlocked outside macOS |

> **Power-Loss & Hot-Unplug Safety:** RW physical disk & image I/O uses `FILE_FLAG_WRITE_THROUGH` + explicit `FlushFileBuffers` barriers, overlapping-volume `FSCTL_LOCK_VOLUME` / `FSCTL_DISMOUNT_VOLUME` locking on Windows, synchronous WinFsp `flush_and_purge_on_cleanup` on handle close, clean-idle unmounted marking (`HFS+`/`Ext4`), and a 1-second hardware disconnect watchdog that auto-detaches stale drive letters without flushing corrupted state when a USB drive is pulled without Unmount.

> **APFS compression:** Inline `com.apple.decmpfs` uncompressed (type 1) and zlib (type 3) files are decompressed transparently on read. LZVN/LZFSE/resource-fork compressed files are currently unsupported.

## Workspace Layout

```text
crates/
  crossdisk-core/      BlockDevice, WindowsDiskDevice (sector-aligned RMW + volume lock), GPT/MBR/APM, probe, VFS trait
  crossdisk-ext4/      Ext2/Ext3/Ext4 RW engine + JBD2 journal replay & ordered transactions
  crossdisk-hfs/       HFS+/HFSX RW engine + Extents Overflow B-tree + JNLx replay + mkfs helper
  crossdisk-apfs/      APFS RO + Apple keybag AES-XTS-128 unlock + experimental CoW RW engine
  crossdisk-winfsp/    WinFsp FileSystemContext bridge, Registry delayload loader, MountHandle
  crossdisk-cli/       `crossdisk.exe` CLI (list, probe, mount, ls, cat, cp-in)
  crossdisk-app/       `CrossDiskRS.exe` native eframe/egui GUI
  crossdisk-testkit/   External verification harness (mke2fs, e2fsck, debugfs, mkapfs, apfsck, 7z)
```

## CLI Usage

```powershell
# List WinFsp status, physical disks, and detected filesystems
.\dist\crossdisk.exe list

# Probe an image or partition
.\dist\crossdisk.exe probe --image .\disk.img
.\dist\crossdisk.exe probe --disk 1 --part 2

# Mount Read-Only on X:
.\dist\crossdisk.exe mount --image .\disk.img --drive X:

# Mount Read-Write on X: (Ext3/Ext4, journaled HFS+/HFSX)
.\dist\crossdisk.exe mount --image .\disk.img --drive X: --rw

# Mount unjournaled legacy filesystems (Ext2 / HFS+ without JNLx) Read-Write
.\dist\crossdisk.exe mount --image .\ext2.img --drive X: --rw --allow-unjournaled-rw

# Mount unencrypted APFS Read-Write (experimental; still hard-locked RO on Time Machine / snapshot containers)
.\dist\crossdisk.exe mount --image .\apfs.img --drive X: --rw --experimental-apfs-rw

# Mount password-encrypted APFS Read-Only (reads password from stdin)
"your-password" | .\dist\crossdisk.exe mount --image .\enc_apfs.img --drive X: --password-stdin

# Inspect or copy files directly without mounting a drive letter
.\dist\crossdisk.exe ls --image .\disk.img /
.\dist\crossdisk.exe cat --image .\disk.img /hello.txt
.\dist\crossdisk.exe cp-in --image .\disk.img .\local.bin /remote.bin
```

> Mounting raw physical disks (`\\.\PhysicalDriveN`) requires running as **Administrator**. Mounting `.img` files works without elevation.

## Building & Testing

```powershell
# Run full unit + integration test suite (requires WinFsp, Cygwin e2fsprogs + apfsprogs, and 7-Zip)
cargo test --workspace

# Lint all targets
cargo clippy --workspace --all-targets -- -D warnings

# Build LTO static-CRT release binaries
cargo build --release --workspace
```

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
