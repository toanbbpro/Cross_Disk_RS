use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetTimeouts,
};
use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};

use crate::worker::encode_hex;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_RELEASE_API_URL: &str =
    "https://api.github.com/repos/toanbbpro/Cross_Disk_RS/releases/latest";
const OLE_MSI_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAssetInfo {
    pub tag: String,
    pub version: String,
    pub msi_name: String,
    pub msi_url: String,
    pub msi_size: u64,
    pub msi_sha256: Option<String>,
    pub sha256_url: Option<String>,
    pub html_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate,
    Available(ReleaseAssetInfo),
}

pub fn parse_semver(s: &str) -> Option<(u32, u32, u32)> {
    let clean = s.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(c), Some(n)) => n > c,
        _ => false,
    }
}

pub fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim().trim_start_matches('*').trim();
        if rest.eq_ignore_ascii_case(filename)
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

// --- Minimal JSON parser for GitHub Releases API ---

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn field(&self, key: &str) -> Option<&JsonVal> {
        let Self::Obj(pairs) = self else {
            return None;
        };
        pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        let b = self.peek().ok_or("unexpected EOF in JSON")?;
        match b {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => Err(format!("unexpected JSON token '{}'", b as char)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected JSON string".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or("unterminated JSON escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or("truncated \\u escape")?;
                        let hex_s = std::str::from_utf8(hex).map_err(|_| "bad \\u")?;
                        let cp = u32::from_str_radix(hex_s, 16).map_err(|_| "bad \\u hex")?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
            } else {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                out.push_str(s);
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("0");
        Ok(JsonVal::Num(s.parse::<u64>().unwrap_or(0)))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut pairs = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(pairs));
        }
        loop {
            let k = self.parse_str()?;
            if self.peek() != Some(b':') {
                return Err("expected ':' in JSON object".into());
            }
            self.pos += 1;
            let v = self.parse_val()?;
            pairs.push((k, v));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(pairs));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }
}

pub fn parse_release_json(json: &str) -> Result<Option<ReleaseAssetInfo>, String> {
    let root = JsonParser::new(json).parse_val()?;
    if root.field("draft").and_then(JsonVal::as_bool) == Some(true)
        || root.field("prerelease").and_then(JsonVal::as_bool) == Some(true)
    {
        return Ok(None);
    }
    let tag = root
        .field("tag_name")
        .and_then(JsonVal::as_str)
        .ok_or("release JSON missing tag_name")?
        .to_string();
    let html_url = root
        .field("html_url")
        .and_then(JsonVal::as_str)
        .unwrap_or("https://github.com/toanbbpro/Cross_Disk_RS/releases")
        .to_string();

    let Some(JsonVal::Arr(assets)) = root.field("assets") else {
        return Ok(None);
    };

    let mut msi: Option<(String, String, u64, Option<String>)> = None;
    let mut sha_url: Option<String> = None;
    for asset in assets {
        let Some(name) = asset.field("name").and_then(JsonVal::as_str) else {
            continue;
        };
        let Some(url) = asset
            .field("browser_download_url")
            .and_then(JsonVal::as_str)
        else {
            continue;
        };
        let size = asset.field("size").and_then(JsonVal::as_u64).unwrap_or(0);
        if name.to_ascii_lowercase().ends_with(".msi") && msi.is_none() {
            let digest_sha = asset
                .field("digest")
                .and_then(JsonVal::as_str)
                .and_then(|d| d.strip_prefix("sha256:"))
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|h| h.to_ascii_lowercase());
            msi = Some((name.to_string(), url.to_string(), size, digest_sha));
        } else if name.eq_ignore_ascii_case("SHA256SUMS.txt") {
            sha_url = Some(url.to_string());
        }
    }

    let Some((msi_name, msi_url, msi_size, msi_sha256)) = msi else {
        return Ok(None);
    };

    let version = tag.trim_start_matches(['v', 'V']).to_string();
    Ok(Some(ReleaseAssetInfo {
        tag,
        version,
        msi_name,
        msi_url,
        msi_size,
        msi_sha256,
        sha256_url: sha_url,
        html_url,
    }))
}

// --- WinHTTP client ---

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("Unsupported URL scheme: {url}"));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed_port = p
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in URL: {url}"))?;
        (h.to_string(), parsed_port)
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err(format!("Missing host in URL: {url}"));
    }
    Ok(ParsedUrl {
        https,
        host,
        port,
        path: path.to_string(),
    })
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn winhttp_stream_url(
    url: &str,
    headers: Option<&str>,
    mut on_chunk: impl FnMut(&[u8], u64) -> Result<(), String>,
) -> Result<(), String> {
    let parsed = parse_url(url)?;
    let agent_w = to_wide_nul(&format!("CrossDiskRS/{CURRENT_VERSION}"));
    let session = unsafe {
        WinHttpOpen(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    };
    if session.is_null() {
        return Err(format!(
            "WinHttpOpen failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let session = WinHttpHandle(session);
    unsafe {
        WinHttpSetTimeouts(session.0, 10_000, 15_000, 30_000, 60_000);
    }

    let host_w = to_wide_nul(&parsed.host);
    let conn = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) };
    if conn.is_null() {
        return Err(format!(
            "WinHttpConnect failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let conn = WinHttpHandle(conn);

    let verb_w = to_wide_nul("GET");
    let path_w = to_wide_nul(&parsed.path);
    let flags = if parsed.https { WINHTTP_FLAG_SECURE } else { 0 };
    let req = unsafe {
        WinHttpOpenRequest(
            conn.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            flags,
        )
    };
    if req.is_null() {
        return Err(format!(
            "WinHttpOpenRequest failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let req = WinHttpHandle(req);

    let hdrs_w = headers.map(to_wide_nul);
    let hdr_ptr = hdrs_w.as_ref().map_or(null(), |v| v.as_ptr());
    let hdr_len = hdrs_w
        .as_ref()
        .map_or(0, |v| (v.len().saturating_sub(1)) as u32);

    let sent = unsafe { WinHttpSendRequest(req.0, hdr_ptr, hdr_len, null(), 0, 0, 0) };
    if sent == 0 {
        return Err(format!(
            "HTTP request failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { WinHttpReceiveResponse(req.0, null_mut()) } == 0 {
        return Err(format!(
            "HTTP response failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut status: u32 = 0;
    let mut status_sz = std::mem::size_of::<u32>() as u32;
    if unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut status_sz,
            null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "HTTP status query failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} from {url}"));
    }

    let mut content_len: u32 = 0;
    let mut len_sz = std::mem::size_of::<u32>() as u32;
    let total_len = if unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut content_len as *mut u32).cast(),
            &mut len_sz,
            null_mut(),
        )
    } != 0
    {
        content_len as u64
    } else {
        0
    };

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                req.0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut read_bytes,
            )
        };
        if ok == 0 {
            return Err(format!(
                "HTTP download interrupted: {}",
                std::io::Error::last_os_error()
            ));
        }
        if read_bytes == 0 {
            break;
        }
        on_chunk(&buf[..read_bytes as usize], total_len)?;
    }
    Ok(())
}

fn http_get_bytes(url: &str, headers: Option<&str>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    winhttp_stream_url(url, headers, |chunk, _| {
        if out.len() + chunk.len() > 8 * 1024 * 1024 {
            return Err("Response exceeded 8 MiB limit".into());
        }
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
}

pub fn check_for_updates() -> Result<UpdateCheckOutcome, String> {
    let api_url = std::env::var("CROSSDISK_UPDATE_API_URL")
        .unwrap_or_else(|_| DEFAULT_RELEASE_API_URL.to_string());
    let body = http_get_bytes(
        &api_url,
        Some("Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n"),
    )?;
    let text = String::from_utf8(body).map_err(|_| "Non-UTF8 release metadata".to_string())?;
    let Some(rel) = parse_release_json(&text)? else {
        return Ok(UpdateCheckOutcome::UpToDate);
    };
    if is_newer_version(CURRENT_VERSION, &rel.tag) {
        Ok(UpdateCheckOutcome::Available(rel))
    } else {
        Ok(UpdateCheckOutcome::UpToDate)
    }
}

pub fn download_update_msi(
    rel: &ReleaseAssetInfo,
    progress: Arc<(AtomicU64, AtomicU64)>,
) -> Result<PathBuf, String> {
    let expected_sha = if let Some(s) = &rel.msi_sha256 {
        Some(s.clone())
    } else if let Some(sha_url) = &rel.sha256_url {
        let bytes = http_get_bytes(sha_url, None)?;
        let txt = String::from_utf8_lossy(&bytes);
        parse_sha256sums(&txt, &rel.msi_name)
    } else {
        None
    };

    let update_dir = std::env::temp_dir().join("CrossDiskRS-update");
    fs::create_dir_all(&update_dir)
        .map_err(|e| format!("Failed to create update dir: {e}"))?;

    let final_path = update_dir.join(&rel.msi_name);
    let part_path = update_dir.join(format!("{}.part", rel.msi_name));
    let _ = fs::remove_file(&part_path);

    let mut file =
        File::create(&part_path).map_err(|e| format!("Failed to create temp MSI: {e}"))?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut header = [0u8; 8];
    let mut header_len = 0usize;

    progress.0.store(0, Ordering::Release);
    progress.1.store(rel.msi_size, Ordering::Release);

    let dl_res = winhttp_stream_url(&rel.msi_url, None, |chunk, content_len| {
        if content_len > 0 {
            progress.1.store(content_len, Ordering::Release);
        }
        if header_len < 8 {
            let take = (8 - header_len).min(chunk.len());
            header[header_len..header_len + take].copy_from_slice(&chunk[..take]);
            header_len += take;
        }
        file.write_all(chunk)
            .map_err(|e| format!("Write MSI failed: {e}"))?;
        hasher.update(chunk);
        downloaded += chunk.len() as u64;
        progress.0.store(downloaded, Ordering::Release);
        Ok(())
    });

    if let Err(e) = dl_res {
        drop(file);
        let _ = fs::remove_file(&part_path);
        return Err(e);
    }
    file.sync_all()
        .map_err(|e| format!("Flush MSI failed: {e}"))?;
    drop(file);

    if header_len < 8 || header != OLE_MSI_MAGIC {
        let _ = fs::remove_file(&part_path);
        return Err("Downloaded file is not a valid Windows Installer (.msi)".into());
    }
    if rel.msi_size > 0 && downloaded != rel.msi_size {
        let _ = fs::remove_file(&part_path);
        return Err(format!(
            "Downloaded MSI size mismatch: got {downloaded}, expected {}",
            rel.msi_size
        ));
    }

    let got_sha = encode_hex(&hasher.finalize());
    if let Some(exp) = expected_sha
        && got_sha != exp
    {
        let _ = fs::remove_file(&part_path);
        return Err(format!(
            "SHA-256 verification failed for {}: expected {exp}, got {got_sha}",
            rel.msi_name
        ));
    }

    let _ = fs::remove_file(&final_path);
    fs::rename(&part_path, &final_path).map_err(|e| format!("Finalize MSI failed: {e}"))?;
    Ok(final_path)
}

const APPLY_UPDATE_PS1: &str = r#"param(
    [int]$OldPid,
    [string]$MsiPath,
    [string]$FallbackExe,
    [int]$WasElevated
)

$ErrorActionPreference = "SilentlyContinue"
for ($i = 0; $i -lt 80; $i++) {
    if (-not (Get-Process -Id $OldPid -ErrorAction SilentlyContinue)) {
        break
    }
    Start-Sleep -Milliseconds 250
}

$logPath = Join-Path ([System.IO.Path]::GetDirectoryName($MsiPath)) "install.log"
$args = @("/i", "`"$MsiPath`"", "/passive", "/norestart", "/L*v", "`"$logPath`"")
try {
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $args -Verb RunAs -Wait -PassThru
    if ($proc -and $proc.ExitCode -eq 0) {
        Remove-Item -Force $MsiPath -ErrorAction SilentlyContinue
    }
} catch {
}

$targetExe = $null
try {
    $reg = Get-ItemProperty -Path "HKLM:\Software\CrossDiskRS" -Name "InstallDir" -ErrorAction SilentlyContinue
    if ($reg -and $reg.InstallDir) {
        $cand = Join-Path $reg.InstallDir "CrossDiskRS.exe"
        if (Test-Path $cand) { $targetExe = $cand }
    }
} catch {}

if (-not $targetExe) {
    $pf = Join-Path $env:ProgramFiles "Cross Disk RS\CrossDiskRS.exe"
    if (Test-Path $pf) { $targetExe = $pf }
}
if (-not $targetExe -and (Test-Path $FallbackExe)) {
    $targetExe = $FallbackExe
}

if ($targetExe) {
    if ($WasElevated -eq 1) {
        try {
            Start-Process -FilePath $targetExe -Verb RunAs
            exit 0
        } catch {}
    }
    Start-Process -FilePath $targetExe
}
"#;

pub fn spawn_msi_updater_and_exit(msi_path: &Path, was_elevated: bool) -> Result<(), String> {
    let update_dir = msi_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::temp_dir().join("CrossDiskRS-update"));
    fs::create_dir_all(&update_dir).map_err(|e| format!("Update dir error: {e}"))?;

    let script_path = update_dir.join("apply-update.ps1");
    fs::write(&script_path, APPLY_UPDATE_PS1)
        .map_err(|e| format!("Write updater script failed: {e}"))?;

    let fallback_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("CrossDiskRS.exe"));
    let pid_str = std::process::id().to_string();
    let elev_str = if was_elevated { "1" } else { "0" };

    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .args(["-OldPid", &pid_str, "-MsiPath"])
        .arg(msi_path)
        .args(["-FallbackExe"])
        .arg(&fallback_exe)
        .args(["-WasElevated", elev_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map_err(|e| format!("Failed to start updater helper: {e}"))?;

    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn semver_comparison_cases() {
        assert!(is_newer_version("1.0.1", "v1.0.2"));
        assert!(is_newer_version("1.0.1", "v1.1.0"));
        assert!(is_newer_version("1.0.1", "v2.0.0"));
        assert!(!is_newer_version("1.0.1", "v1.0.1"));
        assert!(!is_newer_version("1.0.1", "v1.0.0"));
        assert!(!is_newer_version("1.0.1", "not-a-version"));
    }

    #[test]
    fn parses_github_release_json_and_sha256sums() {
        let json = r#"{
            "tag_name": "v1.2.0",
            "html_url": "https://github.com/toanbbpro/Cross_Disk_RS/releases/tag/v1.2.0",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "CrossDiskRS-v1.2.0-portable-windows-x64.zip",
                    "size": 1234,
                    "uploader": { "login": "github-actions[bot]" },
                    "browser_download_url": "https://example.invalid/app.zip"
                },
                {
                    "name": "CrossDiskRS-v1.2.0-x64.msi",
                    "size": 4567890,
                    "digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "browser_download_url": "https://example.invalid/CrossDiskRS-v1.2.0-x64.msi"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 256,
                    "browser_download_url": "https://example.invalid/SHA256SUMS.txt"
                }
            ]
        }"#;
        let info = parse_release_json(json).unwrap().unwrap();
        assert_eq!(info.tag, "v1.2.0");
        assert_eq!(info.version, "1.2.0");
        assert_eq!(info.msi_name, "CrossDiskRS-v1.2.0-x64.msi");
        assert_eq!(info.msi_size, 4_567_890);
        assert_eq!(
            info.msi_sha256.as_deref(),
            Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        );
        assert_eq!(
            info.sha256_url.as_deref(),
            Some("https://example.invalid/SHA256SUMS.txt")
        );

        let sha = parse_sha256sums(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.zip\n\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *CrossDiskRS-v1.2.0-x64.msi\n",
            "CrossDiskRS-v1.2.0-x64.msi",
        );
        assert_eq!(
            sha.as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn winhttp_mock_server_verified_msi_download_and_tamper_rejection() {
        let mut fake_msi = Vec::with_capacity(4096);
        fake_msi.extend_from_slice(&OLE_MSI_MAGIC);
        fake_msi.resize(4096, 0x5A);

        let mut h = Sha256::new();
        h.update(&fake_msi);
        let good_sha = encode_hex(&h.finalize());
        let bad_sha = "f".repeat(64);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let msi_bytes = fake_msi.clone();
        let msi_name = format!("CrossDiskRS-test-{port}.msi");
        let sha_good_body = format!("{good_sha}  {msi_name}\n");
        let sha_bad_body = format!("{bad_sha}  {msi_name}\n");

        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/sha-good" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        sha_good_body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes());
                    let _ = sock.write_all(sha_good_body.as_bytes());
                } else if path == "/sha-bad" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        sha_bad_body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes());
                    let _ = sock.write_all(sha_bad_body.as_bytes());
                } else if path == "/app.msi" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        msi_bytes.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes());
                    let _ = sock.write_all(&msi_bytes);
                }
            }
        });

        let rel_good = ReleaseAssetInfo {
            tag: "v9.9.9".into(),
            version: "9.9.9".into(),
            msi_name: msi_name.clone(),
            msi_url: format!("http://127.0.0.1:{port}/app.msi"),
            msi_size: fake_msi.len() as u64,
            msi_sha256: None,
            sha256_url: Some(format!("http://127.0.0.1:{port}/sha-good")),
            html_url: "http://127.0.0.1/".into(),
        };
        let prog = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
        let path = download_update_msi(&rel_good, prog.clone()).unwrap();
        assert_eq!(fs::read(&path).unwrap(), fake_msi);
        assert_eq!(prog.0.load(Ordering::Acquire), fake_msi.len() as u64);
        let _ = fs::remove_file(&path);

        let mut rel_bad = rel_good;
        rel_bad.sha256_url = Some(format!("http://127.0.0.1:{port}/sha-bad"));
        let err = download_update_msi(&rel_bad, prog).unwrap_err();
        assert!(err.contains("SHA-256 verification failed"), "got: {err}");

        srv.join().unwrap();
    }
}
