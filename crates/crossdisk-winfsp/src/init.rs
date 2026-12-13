use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use crossdisk_core::{Error, Result};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::Foundation::CloseHandle;

pub const WINFSP_MISSING_MSG: &str =
    "WinFsp is not installed — get it from https://winfsp.dev";

pub fn init_winfsp() -> Result<winfsp::FspInit> {
    if let Ok(token) = winfsp::winfsp_init() {
        return Ok(token);
    }
    if let Some(dll_path) = find_winfsp_dll() {
        let wide: Vec<u16> = OsStr::new(&dll_path).encode_wide().chain(Some(0)).collect();
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if !h.is_null()
            && let Ok(token) = winfsp::winfsp_init()
        {
            return Ok(token);
        }
    }
    Err(Error::Unsupported(WINFSP_MISSING_MSG.to_string()))
}

pub fn find_winfsp_dll() -> Option<PathBuf> {
    let dll_name = if cfg!(target_arch = "x86_64") {
        "winfsp-x64.dll"
    } else if cfg!(target_arch = "x86") {
        "winfsp-x86.dll"
    } else {
        "winfsp-a64.dll"
    };

    for subkey in [r"SOFTWARE\WOW6432Node\WinFsp", r"SOFTWARE\WinFsp"] {
        if let Some(dir) = read_install_dir(subkey) {
            let candidate = PathBuf::from(dir).join("bin").join(dll_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    for fallback_dir in [
        r"C:\Program Files (x86)\WinFsp\bin",
        r"C:\Program Files\WinFsp\bin",
    ] {
        let candidate = PathBuf::from(fallback_dir).join(dll_name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn read_install_dir(subkey: &str) -> Option<String> {
    let key_w: Vec<u16> = OsStr::new(subkey).encode_wide().chain(Some(0)).collect();
    let val_w: Vec<u16> = OsStr::new("InstallDir").encode_wide().chain(Some(0)).collect();
    let mut buf = [0u16; 512];
    let mut bytes = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            val_w.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 || bytes < 2 {
        return None;
    }
    let u16_len = (bytes as usize) / 2;
    let trimmed = buf[..u16_len]
        .iter()
        .copied()
        .take_while(|&c| c != 0)
        .collect::<Vec<u16>>();
    Some(String::from_utf16_lossy(&trimmed))
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elev).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        let _ = null::<u8>();
        ok != 0 && elev.TokenIsElevated != 0
    }
}
