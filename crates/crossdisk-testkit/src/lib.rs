use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct TempWorkDir {
    pub path: PathBuf,
}

impl TempWorkDir {
    pub fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = env::temp_dir().join(format!("crossdisk_test_{prefix}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    pub fn create_zero_image(&self, name: &str, size_bytes: u64) -> PathBuf {
        let p = self.file(name);
        let f = File::create(&p).expect("create temp image");
        f.set_len(size_bytes).expect("set_len temp image");
        p
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn skip_external() -> bool {
    env::var("CROSSDISK_SKIP_EXTERNAL").ok().as_deref() == Some("1")
}

pub fn cygwin_bin_dir() -> PathBuf {
    env::var_os("CROSSDISK_CYGWIN_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\toanb\cygwin64\bin"))
}

pub fn cygwin_sbin_dir() -> PathBuf {
    env::var_os("CROSSDISK_CYGWIN_SBIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\toanb\cygwin64\usr\sbin"))
}

pub fn cygwin_tool(name: &str) -> PathBuf {
    let exe_name = if name.ends_with(".exe") {
        name.to_string()
    } else {
        format!("{name}.exe")
    };
    let sbin = cygwin_sbin_dir().join(&exe_name);
    if sbin.exists() {
        return sbin;
    }
    let bin = cygwin_bin_dir().join(&exe_name);
    if bin.exists() {
        return bin;
    }
    panic!(
        "Required Cygwin tool '{exe_name}' not found in {} or {}. Set CROSSDISK_SKIP_EXTERNAL=1 to skip.",
        sbin.display(),
        bin.display()
    );
}

pub fn seven_zip_exe() -> PathBuf {
    let p = PathBuf::from(r"C:\Program Files\7-Zip\7z.exe");
    if p.exists() {
        return p;
    }
    panic!(
        "Required 7-Zip not found at {}. Set CROSSDISK_SKIP_EXTERNAL=1 to skip.",
        p.display()
    );
}

/// Convert Windows `D:\foo\bar` -> `/cygdrive/d/foo/bar` for Cygwin tools.
pub fn to_cyg_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        return to_cyg_path(Path::new(rest));
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let tail = &s[2..];
        format!("/cygdrive/{drive}{tail}")
    } else {
        s
    }
}

pub fn run_cygwin_tool(tool: &str, args: &[&str]) -> Output {
    let exe = cygwin_tool(tool);
    let bin = cygwin_bin_dir();
    let old_path = env::var_os("PATH").unwrap_or_default();
    let mut new_path = bin.as_os_str().to_os_string();
    new_path.push(";");
    new_path.push(old_path);
    Command::new(&exe)
        .args(args)
        .env("PATH", new_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", exe.display()))
}

pub fn mke2fs(
    img: &Path,
    fs_type: &str,
    block_size: u32,
    extra_opts: &[&str],
    populate_dir: Option<&Path>,
) {
    let img_s = to_cyg_path(img);
    let bs_s = block_size.to_string();
    let pop_s = populate_dir.map(to_cyg_path);
    let mut args = vec![
        "-t",
        fs_type,
        "-b",
        &bs_s,
        "-F",
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
    ];
    args.extend_from_slice(extra_opts);
    if let Some(ref d) = pop_s {
        args.push("-d");
        args.push(d.as_str());
    }
    args.push(img_s.as_str());
    let out = run_cygwin_tool("mke2fs", &args);
    assert!(
        out.status.success(),
        "mke2fs failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn e2fsck(img: &Path, flags: &str) -> Output {
    let img_s = to_cyg_path(img);
    run_cygwin_tool("e2fsck", &[flags, img_s.as_str()])
}

pub fn assert_e2fsck_clean(img: &Path) {
    let out = e2fsck(img, "-fn");
    assert!(
        out.status.success(),
        "e2fsck -fn failed on {} (code {:?}):\nstdout: {}\nstderr: {}",
        img.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn debugfs_cat(img: &Path, fs_path: &str) -> Vec<u8> {
    let img_s = to_cyg_path(img);
    let cmd = format!("cat {fs_path}");
    let out = run_cygwin_tool("debugfs", &["-R", &cmd, img_s.as_str()]);
    assert!(
        out.status.success(),
        "debugfs cat {fs_path} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

pub fn mkapfs(img: &Path, label: &str) {
    let img_s = to_cyg_path(img);
    let out = run_cygwin_tool(
        "mkapfs",
        &[
            "-L",
            label,
            "-U",
            "11111111-1111-4111-8111-111111111111",
            "-u",
            "22222222-2222-4222-8222-222222222222",
            img_s.as_str(),
        ],
    );
    assert!(
        out.status.success(),
        "mkapfs failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn assert_apfsck_clean(img: &Path) {
    let img_s = to_cyg_path(img);
    let out = run_cygwin_tool("apfsck", &[img_s.as_str()]);
    assert!(
        out.status.success(),
        "apfsck failed on {} (code {:?}):\nstdout: {}\nstderr: {}",
        img.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn seven_zip_extract(img: &Path, out_dir: &Path) {
    let exe = seven_zip_exe();
    let out_flag = format!("-o{}", out_dir.display());
    let out = Command::new(&exe)
        .args(["x", "-y", &out_flag, &img.to_string_lossy()])
        .output()
        .unwrap_or_else(|e| panic!("failed to run 7z: {e}"));
    assert!(
        out.status.success(),
        "7z extract failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testkit_external_tools_smoke() {
        if skip_external() {
            return;
        }
        let tmp = TempWorkDir::new("kit");
        let ext = tmp.create_zero_image("t.ext4.img", 32 * 1024 * 1024);
        mke2fs(&ext, "ext4", 4096, &[], None);
        assert_e2fsck_clean(&ext);

        let apfs = tmp.create_zero_image("t.apfs.img", 32 * 1024 * 1024);
        mkapfs(&apfs, "KitAPFS");
        assert_apfsck_clean(&apfs);
    }
}
