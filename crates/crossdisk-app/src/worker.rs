use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossdisk_core::{
    BlockDevice, CachedDevice, FileBlockDevice, FsKind, OpenOptions, PartitionSlice,
    WindowsDiskDevice,
};
use crossdisk_winfsp::{mount, open_filesystem};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};
use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
use windows_sys::Win32::UI::Shell::{
    SHCNE_DRIVEADD, SHCNE_DRIVEREMOVED, SHCNF_FLUSHNOWAIT, SHCNF_PATHW, SHChangeNotify,
};

#[derive(Clone, Debug)]
pub struct MountRequest {
    pub is_disk: bool,
    pub target: String,
    pub source_desc: String,
    pub part_offset: Option<u64>,
    pub part_len: u64,
    pub fs_kind: FsKind,
    pub drive: String,
    pub writable: bool,
    pub experimental_apfs_rw: bool,
    pub allow_unjournaled_rw: bool,
    pub password: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedMount {
    pub drive: String,
    pub fs_name: String,
    pub label: String,
    pub read_only: bool,
    pub volatile_cache: bool,
    pub source_desc: String,
    pub target_key: String,
    pub notes: String,
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

pub fn canonical_target_key(
    is_disk: bool,
    target: &str,
    part_offset: Option<u64>,
    part_len: u64,
) -> String {
    let off = part_offset.unwrap_or(0);
    if is_disk {
        format!("disk:{}:{off}:{part_len}", target.trim())
    } else {
        format!(
            "image:{}:{off}:{part_len}",
            target.trim().to_ascii_lowercase()
        )
    }
}

pub fn notify_shell_drive(drive: &str, added: bool) {
    let Some(ch) = drive_letter_tag(drive) else {
        return;
    };
    let root_w: Vec<u16> = format!("{ch}:\\\0").encode_utf16().collect();
    let event = if added {
        SHCNE_DRIVEADD
    } else {
        SHCNE_DRIVEREMOVED
    };
    unsafe {
        SHChangeNotify(
            event as i32,
            SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
            root_w.as_ptr().cast(),
            null(),
        );
    }
}

pub fn app_data_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("CrossDiskRS")
}

pub fn runtime_dir() -> PathBuf {
    app_data_root().join("runtime")
}

pub fn mounts_dir() -> PathBuf {
    app_data_root().join("mounts")
}

fn drive_letter_tag(drive: &str) -> Option<char> {
    drive
        .trim()
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| c.is_ascii_alphabetic())
}

pub fn mount_state_path(dir: &Path, drive: &str) -> PathBuf {
    let ch = drive_letter_tag(drive).unwrap_or('X');
    dir.join(format!("mount-{ch}.txt"))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn decode_hex_string(hex: &str) -> Result<String, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn from_hex_digit(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char: {}", b as char)),
    }
}

fn fs_kind_to_str(k: FsKind) -> &'static str {
    match k {
        FsKind::Ext4 => "ext4",
        FsKind::Ext3 => "ext3",
        FsKind::Ext2 => "ext2",
        FsKind::HfsPlus => "hfsplus",
        FsKind::Hfsx => "hfsx",
        FsKind::Apfs => "apfs",
        FsKind::Unknown => "unknown",
    }
}

fn fs_kind_from_str(s: &str) -> Option<FsKind> {
    match s {
        "ext4" => Some(FsKind::Ext4),
        "ext3" => Some(FsKind::Ext3),
        "ext2" => Some(FsKind::Ext2),
        "hfsplus" => Some(FsKind::HfsPlus),
        "hfsx" => Some(FsKind::Hfsx),
        "apfs" => Some(FsKind::Apfs),
        _ => None,
    }
}

pub fn serialize_mount_state(m: &ManagedMount) -> String {
    format!(
        "pid={}\nport={}\ntoken={}\ndrive={}\nfs_name={}\nlabel_hex={}\nread_only={}\nvolatile_cache={}\nsource_hex={}\ntarget_key_hex={}\nnotes_hex={}\n",
        m.pid,
        m.port,
        m.token,
        m.drive,
        encode_hex(m.fs_name.as_bytes()),
        encode_hex(m.label.as_bytes()),
        u8::from(m.read_only),
        u8::from(m.volatile_cache),
        encode_hex(m.source_desc.as_bytes()),
        encode_hex(m.target_key.as_bytes()),
        encode_hex(m.notes.as_bytes()),
    )
}

pub fn parse_mount_state(text: &str) -> Result<ManagedMount, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim(), v.trim());
        }
    }
    let get = |k: &str| map.get(k).copied().ok_or_else(|| format!("missing key {k}"));
    let pid = get("pid")?.parse::<u32>().map_err(|_| "bad pid".to_string())?;
    let port = get("port")?.parse::<u16>().map_err(|_| "bad port".to_string())?;
    let token = get("token")?.to_string();
    let drive = get("drive")?.to_string();
    let fs_raw = get("fs_name")?;
    let fs_name = decode_hex_string(fs_raw).unwrap_or_else(|_| fs_raw.to_string());
    let label = decode_hex_string(get("label_hex")?)?;
    let read_only = get("read_only")? == "1";
    let volatile_cache = map.get("volatile_cache").copied() == Some("1");
    let source_desc = decode_hex_string(get("source_hex")?)?;
    let target_key = decode_hex_string(map.get("target_key_hex").copied().unwrap_or(""))?;
    let notes = decode_hex_string(map.get("notes_hex").copied().unwrap_or(""))?;
    Ok(ManagedMount {
        drive,
        fs_name,
        label,
        read_only,
        volatile_cache,
        source_desc,
        target_key,
        notes,
        port,
        token,
        pid,
    })
}

fn save_mount_state_atomic(dir: &Path, m: &ManagedMount) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let path = mount_state_path(dir, &m.drive);
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serialize_mount_state(m))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)
}

/// Copies the GUI executable to `%LOCALAPPDATA%\CrossDiskRS\runtime\CrossDiskRS-worker-<ver>.exe`
/// so background mount workers never lock the Program Files binary during an MSI upgrade.
pub fn prepare_worker_exe() -> Result<PathBuf, String> {
    let cur_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let rdir = runtime_dir();
    fs::create_dir_all(&rdir).map_err(|e| format!("create runtime dir failed: {e}"))?;

    let target_name = format!("CrossDiskRS-worker-{}.exe", env!("CARGO_PKG_VERSION"));
    let target = rdir.join(&target_name);
    let src_len = fs::metadata(&cur_exe).map(|m| m.len()).unwrap_or(0);
    let dst_len = fs::metadata(&target).map(|m| m.len()).unwrap_or(u64::MAX);
    if !target.exists() || src_len != dst_len {
        let tmp = rdir.join(format!("{target_name}.{}.tmp", std::process::id()));
        fs::copy(&cur_exe, &tmp).map_err(|e| format!("stage worker binary failed: {e}"))?;
        let _ = fs::remove_file(&target);
        if fs::rename(&tmp, &target).is_err() && !target.exists() {
            fs::copy(&cur_exe, &target)
                .map_err(|e| format!("copy worker binary failed: {e}"))?;
            let _ = fs::remove_file(&tmp);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    if let Ok(entries) = fs::read_dir(&rdir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p != target
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.starts_with("CrossDiskRS-worker-")
                && name.ends_with(".exe")
            {
                let _ = fs::remove_file(&p);
            }
        }
    }

    Ok(target)
}

pub fn spawn_mount(req: &MountRequest) -> Result<ManagedMount, String> {
    let worker_exe = prepare_worker_exe()?;
    let mut cmd = Command::new(&worker_exe);
    cmd.arg("--mount-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn mount worker: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let pw_hex = req
            .password
            .as_deref()
            .map(|p| encode_hex(p.as_bytes()))
            .unwrap_or_default();
        let payload = format!(
            "kind={}\ntarget_hex={}\nsource_hex={}\nhas_part={}\npart_offset={}\npart_len={}\nfs_kind={}\ndrive={}\nwritable={}\nexperimental_apfs_rw={}\nallow_unjournaled_rw={}\npassword_hex={}\n",
            if req.is_disk { "disk" } else { "image" },
            encode_hex(req.target.as_bytes()),
            encode_hex(req.source_desc.as_bytes()),
            u8::from(req.part_offset.is_some()),
            req.part_offset.unwrap_or(0),
            req.part_len,
            fs_kind_to_str(req.fs_kind),
            req.drive,
            u8::from(req.writable),
            u8::from(req.experimental_apfs_rw),
            u8::from(req.allow_unjournaled_rw),
            pw_hex,
        );
        let _ = stdin.write_all(payload.as_bytes());
        let _ = stdin.flush();
    }

    let mut line = String::new();
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        reader
            .read_line(&mut line)
            .map_err(|e| format!("Worker communication error: {e}"))?;
    }
    let resp = line.trim();
    if let Some(msg) = resp.strip_prefix("ERR\t") {
        let _ = child.wait();
        return Err(msg.to_string());
    }
    if resp.strip_prefix("OK\t").is_none() {
        let _ = child.wait();
        return Err(if resp.is_empty() {
            "Mount worker exited unexpectedly without status".into()
        } else {
            format!("Unexpected worker response: {resp}")
        });
    }

    let state_path = mount_state_path(&mounts_dir(), &req.drive);
    let raw = fs::read_to_string(&state_path)
        .map_err(|e| format!("Mount succeeded but failed to read mount state: {e}"))?;
    parse_mount_state(&raw)
}

fn send_worker_command(port: u16, cmd: &str, timeout: Duration) -> Result<String, io::Error> {
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    stream.write_all(cmd.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut resp = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut resp)?;
    Ok(resp.trim().to_string())
}

pub fn discover_active_mounts() -> (Vec<ManagedMount>, Vec<String>) {
    let dir = mounts_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return (Vec::new(), Vec::new());
    };
    let mut alive = Vec::new();
    let mut dropped = Vec::new();
    for ent in entries.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("mount-") || !name.ends_with(".txt") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            let _ = fs::remove_file(&p);
            continue;
        };
        let Ok(m) = parse_mount_state(&raw) else {
            let _ = fs::remove_file(&p);
            continue;
        };
        match send_worker_command(
            m.port,
            &format!("PING {}", m.token),
            Duration::from_millis(400),
        ) {
            Ok(ref r) if r == "ALIVE" => alive.push(m),
            _ => {
                dropped.push(m.drive.clone());
                let _ = fs::remove_file(&p);
            }
        }
    }
    alive.sort_by(|a, b| a.drive.cmp(&b.drive));
    (alive, dropped)
}

pub fn request_unmount(m: &ManagedMount) -> Result<(), String> {
    let state_path = mount_state_path(&mounts_dir(), &m.drive);
    match send_worker_command(
        m.port,
        &format!("UNMOUNT {}", m.token),
        Duration::from_secs(15),
    ) {
        Ok(ref r) if r == "OK" => {
            let _ = fs::remove_file(&state_path);
            Ok(())
        }
        Ok(r) => {
            let msg = r.strip_prefix("ERR\t").unwrap_or(&r).to_string();
            Err(msg)
        }
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            let _ = fs::remove_file(&state_path);
            Ok(())
        }
        Err(e) => Err(format!("Failed to contact worker on {}: {e}", m.drive)),
    }
}

fn generate_worker_token(pid: u32, port: u16) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(pid.to_le_bytes());
    h.update(port.to_le_bytes());
    h.update(nanos.to_le_bytes());
    let digest = h.finalize();
    encode_hex(&digest[..16])
}

fn close_stdio_handles() {
    unsafe {
        for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = GetStdHandle(std_id);
            if !h.is_null() && h != (-1isize as *mut core::ffi::c_void) {
                SetStdHandle(std_id, null_mut());
                CloseHandle(h);
            }
        }
    }
}

fn emit_worker_error(msg: &str) -> ! {
    let clean = msg.replace(['\r', '\n', '\t'], " ");
    let mut out = io::stdout();
    let _ = writeln!(out, "ERR\t{clean}");
    let _ = out.flush();
    std::process::exit(1);
}

pub fn run_mount_worker() -> ! {
    let mut raw_req = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut raw_req) {
        emit_worker_error(&format!("stdin read failed: {e}"));
    }

    let mut kv = BTreeMap::new();
    for line in raw_req.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let req_get = |k: &str| {
        kv.get(k)
            .cloned()
            .ok_or_else(|| format!("missing worker field '{k}'"))
    };

    let kind = req_get("kind").unwrap_or_else(|e| emit_worker_error(&e));
    let target = req_get("target_hex")
        .and_then(|h| decode_hex_string(&h))
        .unwrap_or_else(|e| emit_worker_error(&e));
    let source_desc = req_get("source_hex")
        .and_then(|h| decode_hex_string(&h))
        .unwrap_or_else(|e| emit_worker_error(&e));
    let has_part = kv.get("has_part").map(String::as_str) == Some("1");
    let part_offset = kv
        .get("part_offset")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let part_len = kv
        .get("part_len")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let fs_kind = kv.get("fs_kind").and_then(|s| fs_kind_from_str(s));
    let drive = req_get("drive").unwrap_or_else(|e| emit_worker_error(&e));
    let writable = kv.get("writable").map(String::as_str) == Some("1");
    let experimental_apfs_rw = kv.get("experimental_apfs_rw").map(String::as_str) == Some("1");
    let allow_unjournaled_rw = kv.get("allow_unjournaled_rw").map(String::as_str) == Some("1");
    let password = kv
        .get("password_hex")
        .filter(|h| !h.is_empty())
        .and_then(|h| decode_hex_string(h).ok());

    let mut volatile_cache = false;
    let base: Arc<dyn BlockDevice> = if kind == "disk" {
        let range = has_part.then_some((part_offset, part_len));
        match WindowsDiskDevice::open_range(&target, writable, range) {
            Ok(d) => {
                volatile_cache = writable && d.has_volatile_write_cache();
                Arc::new(d)
            }
            Err(e) => emit_worker_error(&format!("Open disk failed: {e}")),
        }
    } else {
        match FileBlockDevice::open(Path::new(&target), writable) {
            Ok(d) => Arc::new(d),
            Err(e) => emit_worker_error(&format!("Open image failed: {e}")),
        }
    };

    let cached: Arc<dyn BlockDevice> = Arc::new(CachedDevice::new(base, 2048));
    let dev: Arc<dyn BlockDevice> = if has_part {
        match PartitionSlice::new(cached, part_offset, part_len) {
            Ok(s) => Arc::new(s),
            Err(e) => emit_worker_error(&format!("Partition slice failed: {e}")),
        }
    } else {
        cached
    };

    let fs = match open_filesystem(
        dev,
        fs_kind,
        &OpenOptions {
            writable,
            password,
            experimental_apfs_rw,
            allow_unjournaled_rw,
        },
    ) {
        Ok(fs) => fs,
        Err(e) => emit_worker_error(&format!("Mount open failed: {e}")),
    };

    let vol = fs.volume();
    let handle = match mount(fs, &drive) {
        Ok(h) => h,
        Err(e) => emit_worker_error(&format!("WinFsp mount failed on {drive}: {e}")),
    };
    notify_shell_drive(&drive, true);

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            let _ = handle.unmount();
            notify_shell_drive(&drive, false);
            emit_worker_error(&format!("Worker IPC bind failed: {e}"));
        }
    };
    let _ = listener.set_nonblocking(true);
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let pid = std::process::id();
    let token = generate_worker_token(pid, port);
    let target_key =
        canonical_target_key(kind == "disk", &target, has_part.then_some(part_offset), part_len);

    let state = ManagedMount {
        drive: drive.clone(),
        fs_name: vol.fs_name,
        label: vol.label,
        read_only: vol.read_only,
        volatile_cache,
        source_desc,
        target_key,
        notes: vol.notes.unwrap_or_default(),
        port,
        token: token.clone(),
        pid,
    };

    let mdir = mounts_dir();
    if let Err(e) = save_mount_state_atomic(&mdir, &state) {
        let _ = handle.unmount();
        notify_shell_drive(&drive, false);
        emit_worker_error(&format!("Write mount state failed: {e}"));
    }

    {
        let mut out = io::stdout();
        let _ = writeln!(out, "OK\t{port}");
        let _ = out.flush();
    }
    close_stdio_handles();

    let state_file = mount_state_path(&mdir, &drive);
    let mut handle = Some(handle);

    loop {
        while let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let mut cmd_line = String::new();
            if let Ok(cloned) = stream.try_clone()
                && BufReader::new(cloned).read_line(&mut cmd_line).is_ok()
            {
                let cmd = cmd_line.trim();
                if let Some(t) = cmd.strip_prefix("PING ") {
                    if t == token {
                        let status = if handle.as_ref().is_some_and(|h| h.is_disconnected()) {
                            "DISCONNECTED\n"
                        } else {
                            "ALIVE\n"
                        };
                        let _ = stream.write_all(status.as_bytes());
                    }
                } else if let Some(t) = cmd.strip_prefix("UNMOUNT ")
                    && t == token
                {
                    let _ = fs::remove_file(&state_file);
                    let res = handle.take().map(|h| h.unmount()).unwrap_or(Ok(()));
                    notify_shell_drive(&drive, false);
                    match res {
                        Ok(()) => {
                            let _ = stream.write_all(b"OK\n");
                        }
                        Err(e) => {
                            let _ = stream.write_all(
                                format!("ERR\t{}\n", e.to_string().replace('\n', " ")).as_bytes(),
                            );
                        }
                    }
                    let _ = stream.flush();
                    std::process::exit(0);
                }
            }
        }

        if handle.as_ref().is_some_and(|h| h.is_disconnected()) {
            let _ = fs::remove_file(&state_file);
            if let Some(h) = handle.take() {
                let _ = h.unmount();
            }
            notify_shell_drive(&drive, false);
            std::process::exit(0);
        }

        thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_mount_state_roundtrip() {
        let orig = ManagedMount {
            drive: "X:".into(),
            fs_name: "Ext4".into(),
            label: "Mac & Linux = Test\nLine2".into(),
            read_only: false,
            volatile_cache: true,
            source_desc: "Disk 1 (GPT #2)".into(),
            target_key: canonical_target_key(true, "1", Some(537_919_488), 500_000_000_000),
            notes: "Note with = and \n newline".into(),
            port: 54321,
            token: "0123456789abcdef0123456789abcdef".into(),
            pid: 9876,
        };
        let encoded = serialize_mount_state(&orig);
        let decoded = parse_mount_state(&encoded).unwrap();
        assert_eq!(decoded, orig);
    }
}
