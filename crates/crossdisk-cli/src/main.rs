use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};
use crossdisk_core::{
    BlockDevice, CachedDevice, FileBlockDevice, Filesystem, FsKind, NodeId, NodeKind,
    OpenOptions, PartitionScheme, PartitionSlice, WindowsDiskDevice, list_physical_disks,
    parse_partitions, probe_detailed,
};
use crossdisk_winfsp::{
    check_apfs_container_protection, init_winfsp, mount, open_filesystem,
};

#[derive(Parser)]
#[command(name = "crossdisk", about = "Cross Disk RS — APFS / HFS+ / Ext2-4 CLI")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List physical disks, partitions, and detected filesystems.
    List,
    /// Probe an image file or physical disk partition.
    Probe {
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        disk: Option<u32>,
        #[arg(long)]
        part: Option<u32>,
    },
    /// Mount an image or disk partition as a Windows drive letter via WinFsp.
    Mount {
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        disk: Option<u32>,
        #[arg(long)]
        part: Option<u32>,
        #[arg(long)]
        drive: String,
        #[arg(long)]
        rw: bool,
        #[arg(long)]
        experimental_apfs_rw: bool,
        #[arg(long)]
        allow_unjournaled_rw: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// List a directory inside an image/partition without mounting WinFsp.
    Ls {
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        disk: Option<u32>,
        #[arg(long)]
        part: Option<u32>,
        #[arg(default_value = "/")]
        path: String,
    },
    /// Print a file from an image/partition to stdout.
    Cat {
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        disk: Option<u32>,
        #[arg(long)]
        part: Option<u32>,
        path: String,
    },
    /// Copy a host file into an image/partition (RW).
    CpIn {
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        disk: Option<u32>,
        #[arg(long)]
        part: Option<u32>,
        src: PathBuf,
        dst: String,
        #[arg(long)]
        experimental_apfs_rw: bool,
        #[arg(long)]
        allow_unjournaled_rw: bool,
    },
}

fn open_target_device(
    image: Option<&PathBuf>,
    disk: Option<u32>,
    part: Option<u32>,
    writable: bool,
) -> crossdisk_core::Result<Arc<dyn BlockDevice>> {
    let slice_bounds = if let (Some(d), Some(p_idx)) = (disk, part) {
        let ro_probe = WindowsDiskDevice::open(&d.to_string(), false)?;
        let parts = parse_partitions(&ro_probe)?;
        let found = parts
            .into_iter()
            .find(|p| p.index == p_idx)
            .ok_or(crossdisk_core::Error::NotFound)?;
        Some((found.start, found.len))
    } else {
        None
    };

    let base: Arc<dyn BlockDevice> = if let Some(img) = image {
        Arc::new(FileBlockDevice::open(img, writable)?)
    } else if let Some(d) = disk {
        let wd = WindowsDiskDevice::open_range(&d.to_string(), writable, slice_bounds)?;
        if writable && wd.has_volatile_write_cache() {
            eprintln!("Warning: disk {d} reports volatile write-caching enabled.");
        }
        Arc::new(wd)
    } else {
        return Err(crossdisk_core::Error::InvalidName);
    };

    let cached: Arc<dyn BlockDevice> = Arc::new(CachedDevice::new(base, 2048));
    if let Some((start, len)) = slice_bounds {
        Ok(Arc::new(PartitionSlice::new(cached, start, len)?))
    } else if let Some(p_idx) = part {
        let parts = parse_partitions(cached.as_ref())?;
        let found = parts
            .into_iter()
            .find(|p| p.index == p_idx)
            .ok_or(crossdisk_core::Error::NotFound)?;
        Ok(Arc::new(PartitionSlice::new(cached, found.start, found.len)?))
    } else {
        Ok(cached)
    }
}

fn resolve_fs_path(fs: &dyn Filesystem, path: &str) -> crossdisk_core::Result<NodeId> {
    let mut cur = fs.root();
    for comp in path.split(['/', '\\']).filter(|s| !s.is_empty()) {
        cur = fs.lookup(cur, comp)?;
    }
    Ok(cur)
}

fn read_password_stdin(flag: bool) -> Option<String> {
    if !flag {
        return None;
    }
    let mut s = String::new();
    let _ = io::stdin().read_to_string(&mut s);
    let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> crossdisk_core::Result<()> {
    match cli.command {
        Cmd::List => {
            match init_winfsp() {
                Ok(_) => println!("WinFsp: OK"),
                Err(e) => println!("WinFsp: {e}"),
            }
            let disks = list_physical_disks();
            if disks.is_empty() {
                println!("No physical disks accessible (run as Administrator for raw disk access).");
            }
            for d in disks {
                println!(
                    "Disk {} ({}) - {:.2} GiB, sector {} B - {}",
                    d.index,
                    d.path,
                    d.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    d.sector_size,
                    d.model
                );
                if let Ok(dev) = WindowsDiskDevice::open(&d.path, false) {
                    let parts = parse_partitions(&dev).unwrap_or_default();
                    if parts.is_empty() {
                        let p = probe_detailed(&dev);
                        if p.kind != FsKind::Unknown {
                            let tm = if p.kind == FsKind::Apfs {
                                check_apfs_container_protection(&dev)
                            } else {
                                None
                            };
                            println!(
                                "  Whole disk: {} | label={:?} | dirty={} | {}{}",
                                p.kind.as_str(),
                                p.label,
                                p.dirty_journal,
                                p.notes,
                                tm.map(|r| format!(" [RO PROTECTED: {r}]")).unwrap_or_default()
                            );
                        }
                    } else {
                        for part in parts {
                            let scheme = match part.scheme {
                                PartitionScheme::Gpt => "GPT",
                                PartitionScheme::Mbr => "MBR",
                                PartitionScheme::Apm => "APM",
                            };
                            if let Ok(slice) =
                                PartitionSlice::new(Arc::new(WindowsDiskDevice::open(&d.path, false)?), part.start, part.len)
                            {
                                let p = probe_detailed(&slice);
                                let tm = if p.kind == FsKind::Apfs {
                                    check_apfs_container_protection(&slice)
                                } else {
                                    None
                                };
                                println!(
                                    "  Part {} [{} {} '{}'] {:.2} MiB -> {} | label={:?} | dirty={} | {}{}",
                                    part.index,
                                    scheme,
                                    part.type_name,
                                    part.name,
                                    part.len as f64 / (1024.0 * 1024.0),
                                    p.kind.as_str(),
                                    p.label,
                                    p.dirty_journal,
                                    p.notes,
                                    tm.map(|r| format!(" [RO PROTECTED: {r}]")).unwrap_or_default()
                                );
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        Cmd::Probe { image, disk, part } => {
            let dev = open_target_device(image.as_ref(), disk, part, false)?;
            if part.is_none() {
                let parts = parse_partitions(dev.as_ref())?;
                if !parts.is_empty() {
                    for p in parts {
                        let slice = PartitionSlice::new(dev.clone(), p.start, p.len)?;
                        let info = probe_detailed(&slice);
                        let tm = if info.kind == FsKind::Apfs {
                            check_apfs_container_protection(&slice)
                        } else {
                            None
                        };
                        println!(
                            "Part {}: {} ({}) -> {} | label={:?} | dirty={} | {}{}",
                            p.index,
                            p.type_name,
                            p.name,
                            info.kind.as_str(),
                            info.label,
                            info.dirty_journal,
                            info.notes,
                            tm.map(|r| format!(" [RO PROTECTED: {r}]")).unwrap_or_default()
                        );
                    }
                    return Ok(());
                }
            }
            let info = probe_detailed(dev.as_ref());
            let tm = if info.kind == FsKind::Apfs {
                check_apfs_container_protection(dev.as_ref())
            } else {
                None
            };
            println!(
                "FS={} | label={:?} | dirty={} | encrypted={} | {}{}",
                info.kind.as_str(),
                info.label,
                info.dirty_journal,
                info.encrypted,
                info.notes,
                tm.map(|r| format!(" [RO PROTECTED: {r}]")).unwrap_or_default()
            );
            Ok(())
        }
        Cmd::Mount {
            image,
            disk,
            part,
            drive,
            rw,
            experimental_apfs_rw,
            allow_unjournaled_rw,
            password_stdin,
        } => {
            let password = read_password_stdin(password_stdin);
            let dev = open_target_device(image.as_ref(), disk, part, rw)?;
            let fs = open_filesystem(
                dev,
                None,
                &OpenOptions {
                    writable: rw,
                    password,
                    experimental_apfs_rw,
                    allow_unjournaled_rw,
                },
            )?;
            let vol = fs.volume();
            let handle = mount(fs, &drive)?;
            println!(
                "Mounted {} ({}) at {} [mode={}] — press Ctrl+C to unmount.",
                vol.label,
                vol.fs_name,
                handle.mount_point(),
                if vol.read_only { "RO" } else { "RW" }
            );
            if let Some(notes) = vol.notes {
                println!("Notes: {notes}");
            }

            let running = Arc::new(AtomicBool::new(true));
            install_ctrl_c_flag(running.clone());
            while running.load(Ordering::Acquire) {
                if handle.is_disconnected() {
                    eprintln!(
                        "Warning: Storage device for {} was unplugged! Auto-detaching mount...",
                        handle.mount_point()
                    );
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
            println!("Unmounting {}...", handle.mount_point());
            handle.unmount()?;
            println!("Unmounted cleanly.");
            Ok(())
        }
        Cmd::Ls {
            image,
            disk,
            part,
            path,
        } => {
            let dev = open_target_device(image.as_ref(), disk, part, false)?;
            let fs = open_filesystem(dev, None, &OpenOptions::default())?;
            let id = resolve_fs_path(fs.as_ref(), &path)?;
            for ent in fs.readdir(id)? {
                println!(
                    "{:?}\t{}\t{}",
                    ent.attr.kind, ent.attr.size, ent.name
                );
            }
            Ok(())
        }
        Cmd::Cat {
            image,
            disk,
            part,
            path,
        } => {
            let dev = open_target_device(image.as_ref(), disk, part, false)?;
            let fs = open_filesystem(dev, None, &OpenOptions::default())?;
            let id = resolve_fs_path(fs.as_ref(), &path)?;
            let attr = fs.getattr(id)?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut off = 0u64;
            let mut stdout = io::stdout().lock();
            use std::io::Write;
            while off < attr.size {
                let n = fs.read(id, off, &mut buf)?;
                if n == 0 {
                    break;
                }
                stdout.write_all(&buf[..n])?;
                off += n as u64;
            }
            Ok(())
        }
        Cmd::CpIn {
            image,
            disk,
            part,
            src,
            dst,
            experimental_apfs_rw,
            allow_unjournaled_rw,
        } => {
            let data = fs::read(&src)?;
            let dev = open_target_device(image.as_ref(), disk, part, true)?;
            let fs = open_filesystem(
                dev,
                None,
                &OpenOptions {
                    writable: true,
                    experimental_apfs_rw,
                    allow_unjournaled_rw,
                    ..Default::default()
                },
            )?;
            let comps: Vec<&str> = dst.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
            if comps.is_empty() {
                return Err(crossdisk_core::Error::InvalidName);
            }
            let mut parent = fs.root();
            for &dir in &comps[..comps.len() - 1] {
                parent = match fs.lookup(parent, dir) {
                    Ok(id) => id,
                    Err(crossdisk_core::Error::NotFound) => {
                        fs.create(parent, dir, NodeKind::Dir)?
                    }
                    Err(e) => return Err(e),
                };
            }
            let fname = comps.last().unwrap();
            let id = match fs.lookup(parent, fname) {
                Ok(existing) => {
                    fs.set_len(existing, 0)?;
                    existing
                }
                Err(crossdisk_core::Error::NotFound) => {
                    fs.create(parent, fname, NodeKind::File)?
                }
                Err(e) => return Err(e),
            };
            let mut off = 0usize;
            while off < data.len() {
                let n = fs.write(id, off as u64, &data[off..])?;
                if n == 0 {
                    break;
                }
                off += n;
            }
            fs.unmount()?;
            println!("Copied {} bytes -> {dst}", data.len());
            Ok(())
        }
    }
}

static CTRL_C_STOP: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

fn install_ctrl_c_flag(flag: Arc<AtomicBool>) {
    let _ = CTRL_C_STOP.set(flag);
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }
    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        if let Some(f) = CTRL_C_STOP.get() {
            f.store(false, Ordering::Release);
        }
        1
    }
    unsafe {
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}
