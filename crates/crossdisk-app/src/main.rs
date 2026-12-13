#![windows_subsystem = "windows"]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::Arc;

use crossdisk_core::{
    BlockDevice, CachedDevice, FileBlockDevice, FsKind, OpenOptions, PartitionScheme,
    PartitionSlice, WindowsDiskDevice, list_physical_disks, parse_partitions, probe_detailed,
};
use crossdisk_winfsp::{
    MountHandle, WINFSP_MISSING_MSG, check_apfs_container_protection, init_winfsp,
    is_process_elevated, mount, open_filesystem,
};
use eframe::egui;
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Cross Disk RS",
        options,
        Box::new(|_cc| Ok(Box::new(CrossDiskApp::new()))),
    )
}

#[derive(Clone)]
enum TargetSource {
    PhysicalDisk(u32),
    ImageFile(PathBuf),
}

#[derive(Clone)]
struct DiscoveredTarget {
    source: TargetSource,
    source_label: String,
    part_index: Option<u32>,
    part_offset: u64,
    part_len: u64,
    scheme_label: String,
    part_name: String,
    fs_kind: FsKind,
    vol_label: String,
    dirty_journal: bool,
    encrypted: bool,
    read_only_protected: bool,
    unjournaled: bool,
    notes: String,
}

struct ActiveMount {
    drive: String,
    fs_name: String,
    label: String,
    read_only: bool,
    source_desc: String,
    handle: Option<MountHandle>,
}

struct PasswordModal {
    target_idx: usize,
    drive: String,
    password: String,
}

struct CrossDiskApp {
    winfsp_ok: bool,
    elevated: bool,
    targets: Vec<DiscoveredTarget>,
    selected_target: Option<usize>,
    image_path_input: String,
    free_drives: Vec<String>,
    selected_drive: String,
    mount_rw: bool,
    experimental_apfs_rw: bool,
    allow_unjournaled_rw: bool,
    active_mounts: Vec<ActiveMount>,
    password_modal: Option<PasswordModal>,
    logs: Vec<String>,
}

impl CrossDiskApp {
    fn new() -> Self {
        let winfsp_ok = init_winfsp().is_ok();
        let elevated = is_process_elevated();
        let free_drives = list_free_drive_letters();
        let selected_drive = free_drives.last().cloned().unwrap_or_else(|| "Z:".into());
        let mut app = Self {
            winfsp_ok,
            elevated,
            targets: Vec::new(),
            selected_target: None,
            image_path_input: String::new(),
            free_drives,
            selected_drive,
            mount_rw: true,
            experimental_apfs_rw: false,
            allow_unjournaled_rw: false,
            active_mounts: Vec::new(),
            password_modal: None,
            logs: Vec::new(),
        };
        if !winfsp_ok {
            app.log(WINFSP_MISSING_MSG);
        } else {
            app.log("WinFsp initialized.");
        }
        app.refresh_all();
        app
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 200 {
            self.logs.drain(0..self.logs.len() - 200);
        }
    }

    fn refresh_drives(&mut self) {
        self.free_drives = list_free_drive_letters();
        if !self.free_drives.contains(&self.selected_drive) {
            self.selected_drive = self
                .free_drives
                .last()
                .cloned()
                .unwrap_or_else(|| "Z:".into());
        }
    }

    fn refresh_all(&mut self) {
        self.refresh_drives();
        self.targets.clear();
        self.selected_target = None;

        for disk in list_physical_disks() {
            let Ok(dev) = WindowsDiskDevice::open(&disk.path, false) else {
                continue;
            };
            let dev_arc: Arc<dyn BlockDevice> = Arc::new(dev);
            let source_label = format!("Disk {} — {}", disk.index, disk.model);
            self.scan_device(
                TargetSource::PhysicalDisk(disk.index),
                &source_label,
                dev_arc,
            );
        }

        if !self.image_path_input.trim().is_empty() {
            let p = PathBuf::from(self.image_path_input.trim());
            if p.exists() {
                self.probe_image(p);
            }
        }
        if !self.targets.is_empty() && self.selected_target.is_none() {
            self.selected_target = Some(0);
        }
    }

    fn probe_image(&mut self, path: PathBuf) {
        match FileBlockDevice::open(&path, false) {
            Ok(dev) => {
                let label = format!(
                    "Image: {}",
                    path.file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.display().to_string())
                );
                self.scan_device(TargetSource::ImageFile(path), &label, Arc::new(dev));
            }
            Err(e) => self.log(format!("Failed to open image {}: {e}", path.display())),
        }
    }

    fn scan_device(&mut self, source: TargetSource, source_label: &str, dev: Arc<dyn BlockDevice>) {
        let parts = parse_partitions(dev.as_ref()).unwrap_or_default();
        if parts.is_empty() {
            let mut info = probe_detailed(dev.as_ref());
            if info.kind == FsKind::Apfs
                && let Some(reason) = check_apfs_container_protection(dev.as_ref())
            {
                info.read_only_protected = true;
                info.notes = format!("[TIME MACHINE / SNAPSHOT — RO PROTECTED] {reason}");
            }
            self.targets.push(DiscoveredTarget {
                source,
                source_label: source_label.to_string(),
                part_index: None,
                part_offset: 0,
                part_len: dev.len(),
                scheme_label: "Whole".into(),
                part_name: "-".into(),
                fs_kind: info.kind,
                vol_label: info.label.unwrap_or_default(),
                dirty_journal: info.dirty_journal,
                encrypted: info.encrypted,
                read_only_protected: info.read_only_protected,
                unjournaled: info.unjournaled,
                notes: info.notes,
            });
            return;
        }

        for part in parts {
            let Ok(slice) = PartitionSlice::new(dev.clone(), part.start, part.len) else {
                continue;
            };
            let mut info = probe_detailed(&slice);
            if info.kind == FsKind::Apfs
                && let Some(reason) = check_apfs_container_protection(&slice)
            {
                info.read_only_protected = true;
                info.notes = format!("[TIME MACHINE / SNAPSHOT — RO PROTECTED] {reason}");
            }
            let scheme_label = match part.scheme {
                PartitionScheme::Gpt => format!("GPT #{}", part.index),
                PartitionScheme::Mbr => format!("MBR #{}", part.index),
                PartitionScheme::Apm => format!("APM #{}", part.index),
            };
            self.targets.push(DiscoveredTarget {
                source: source.clone(),
                source_label: source_label.to_string(),
                part_index: Some(part.index),
                part_offset: part.start,
                part_len: part.len,
                scheme_label,
                part_name: if part.name.is_empty() {
                    part.type_name
                } else {
                    part.name
                },
                fs_kind: info.kind,
                vol_label: info.label.unwrap_or_default(),
                dirty_journal: info.dirty_journal,
                encrypted: info.encrypted,
                read_only_protected: info.read_only_protected,
                unjournaled: info.unjournaled,
                notes: info.notes,
            });
        }
    }

    fn try_mount_selected(&mut self, password: Option<String>) {
        let Some(idx) = self.selected_target else {
            return;
        };
        let Some(target) = self.targets.get(idx).cloned() else {
            return;
        };
        if !self.winfsp_ok {
            self.log(WINFSP_MISSING_MSG);
            return;
        }
        if target.encrypted && password.is_none() {
            self.password_modal = Some(PasswordModal {
                target_idx: idx,
                drive: self.selected_drive.clone(),
                password: String::new(),
            });
            return;
        }
        let drive = self.selected_drive.clone();
        let writable = if target.read_only_protected {
            if self.mount_rw && target.fs_kind == FsKind::Apfs && self.experimental_apfs_rw {
                self.log("Protected Read-Only: APFS container holds Time Machine / snapshots.");
            }
            false
        } else if target.unjournaled && !self.allow_unjournaled_rw {
            false
        } else {
            match target.fs_kind {
                FsKind::Apfs => self.mount_rw && self.experimental_apfs_rw,
                _ => self.mount_rw,
            }
        };

        let mut volatile_cache_warn = false;
        let base_res: crossdisk_core::Result<Arc<dyn BlockDevice>> = match &target.source {
            TargetSource::PhysicalDisk(disk_idx) => {
                let range = target.part_index.map(|_| (target.part_offset, target.part_len));
                WindowsDiskDevice::open_range(&disk_idx.to_string(), writable, range).map(|d| {
                    if writable && d.has_volatile_write_cache() {
                        volatile_cache_warn = true;
                    }
                    Arc::new(d) as Arc<dyn BlockDevice>
                })
            }
            TargetSource::ImageFile(p) => {
                FileBlockDevice::open(p, writable).map(|d| Arc::new(d) as Arc<dyn BlockDevice>)
            }
        };
        if volatile_cache_warn {
            self.log(
                "Warning: target disk reports volatile write-caching enabled; always wait for Explorer copy to finish.",
            );
        }
        let base = match base_res {
            Ok(b) => b,
            Err(e) => {
                self.log(format!("Open device failed: {e}"));
                return;
            }
        };
        let cached: Arc<dyn BlockDevice> = Arc::new(CachedDevice::new(base, 256));
        let dev: Arc<dyn BlockDevice> = if target.part_index.is_some() {
            match PartitionSlice::new(cached, target.part_offset, target.part_len) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    self.log(format!("Partition slice failed: {e}"));
                    return;
                }
            }
        } else {
            cached
        };

        let fs = match open_filesystem(
            dev,
            Some(target.fs_kind),
            &OpenOptions {
                writable,
                password,
                experimental_apfs_rw: self.experimental_apfs_rw,
                allow_unjournaled_rw: self.allow_unjournaled_rw,
            },
        ) {
            Ok(fs) => fs,
            Err(e) => {
                self.log(format!("Mount open failed: {e}"));
                return;
            }
        };

        let vol = fs.volume();
        match mount(fs, &drive) {
            Ok(handle) => {
                self.log(format!(
                    "Mounted {} ({}) at {drive} [{}]",
                    vol.label,
                    vol.fs_name,
                    if vol.read_only { "RO" } else { "RW" }
                ));
                if let Some(n) = &vol.notes {
                    self.log(format!("  Note: {n}"));
                }
                self.active_mounts.push(ActiveMount {
                    drive,
                    fs_name: vol.fs_name,
                    label: vol.label,
                    read_only: vol.read_only,
                    source_desc: format!("{} ({})", target.source_label, target.scheme_label),
                    handle: Some(handle),
                });
                self.refresh_drives();
            }
            Err(e) => {
                self.log(format!("WinFsp mount failed on {drive}: {e}"));
            }
        }
    }

    fn unmount_at(&mut self, index: usize) {
        if index >= self.active_mounts.len() {
            return;
        }
        let mut item = self.active_mounts.remove(index);
        if let Some(handle) = item.handle.take() {
            match handle.unmount() {
                Ok(()) => self.log(format!("Unmounted {} cleanly.", item.drive)),
                Err(e) => self.log(format!("Unmount error on {}: {e}", item.drive)),
            }
        }
        self.refresh_drives();
    }

    fn unmount_all(&mut self) {
        while !self.active_mounts.is_empty() {
            self.unmount_at(0);
        }
    }
}

impl eframe::App for CrossDiskApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let mut disconnected_indices = Vec::new();
        for (i, m) in self.active_mounts.iter().enumerate() {
            if m.handle.as_ref().is_some_and(|h| h.is_disconnected()) {
                disconnected_indices.push(i);
            }
        }
        for i in disconnected_indices.into_iter().rev() {
            let mut item = self.active_mounts.remove(i);
            let drive = item.drive.clone();
            if let Some(handle) = item.handle.take() {
                let _ = handle.unmount();
            }
            self.log(format!(
                "Warning: Device for {drive} was unplugged without Unmount — I/O locked and {drive} detached safely."
            ));
            self.refresh_drives();
        }
        if !self.active_mounts.is_empty() {
            ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
        }

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Cross Disk RS — APFS / HFS+ / Ext2-4 Mounter");
            ui.add_space(4.0);

            if !self.winfsp_ok {
                egui::Frame::NONE
                    .fill(egui::Color32::from_rgb(120, 30, 30))
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.colored_label(egui::Color32::WHITE, WINFSP_MISSING_MSG);
                    });
                ui.add_space(4.0);
            }

            if !self.elevated {
                egui::Frame::NONE
                    .fill(egui::Color32::from_rgb(95, 70, 20))
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.colored_label(
                                egui::Color32::WHITE,
                                "Not running as Administrator: physical raw disks are hidden (image files still work).",
                            );
                            if ui.button("Restart as administrator").clicked() {
                                restart_elevated();
                            }
                        });
                    });
                ui.add_space(4.0);
            }

            ui.horizontal(|ui| {
                ui.label("Image file:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.image_path_input)
                        .desired_width(420.0)
                        .hint_text("Path to .img / .dmg raw partition image"),
                );
                if ui.button("Open image...").clicked()
                    && let Some(p) = pick_image_dialog()
                {
                    self.image_path_input = p.display().to_string();
                    self.refresh_all();
                }
                if ui.button("Refresh").clicked() {
                    self.refresh_all();
                }
            });

            ui.separator();
            ui.label(egui::RichText::new("Detected Disks & Partitions").strong());

            egui::ScrollArea::vertical()
                .id_salt("targets_scroll")
                .max_height(210.0)
                .show(ui, |ui| {
                    egui::Grid::new("targets_grid")
                        .striped(true)
                        .min_col_width(70.0)
                        .show(ui, |ui| {
                            ui.strong("Source");
                            ui.strong("Part");
                            ui.strong("Size");
                            ui.strong("FS");
                            ui.strong("Label / Name");
                            ui.strong("Status / Notes");
                            ui.end_row();

                            for (i, t) in self.targets.iter().enumerate() {
                                let selected = self.selected_target == Some(i);
                                if ui.selectable_label(selected, &t.source_label).clicked() {
                                    self.selected_target = Some(i);
                                }
                                ui.label(&t.scheme_label);
                                ui.label(format_size(t.part_len));
                                ui.label(t.fs_kind.as_str());
                                let name_display = if !t.vol_label.is_empty() {
                                    t.vol_label.clone()
                                } else {
                                    t.part_name.clone()
                                };
                                ui.label(name_display);
                                let mut flags = Vec::new();
                                if t.read_only_protected {
                                    flags.push("RO PROTECTED (TM/SNAP)");
                                }
                                if t.unjournaled {
                                    flags.push("UNJOURNALED");
                                }
                                if t.dirty_journal {
                                    flags.push("DIRTY JOURNAL");
                                }
                                if t.encrypted {
                                    flags.push("ENCRYPTED");
                                }
                                let status = if flags.is_empty() {
                                    t.notes.clone()
                                } else {
                                    format!("{} — {}", flags.join(", "), t.notes)
                                };
                                ui.label(status);
                                ui.end_row();
                            }
                        });
                });

            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Drive:");
                egui::ComboBox::from_id_salt("drive_combo")
                    .selected_text(&self.selected_drive)
                    .show_ui(ui, |ui| {
                        for d in &self.free_drives {
                            ui.selectable_value(&mut self.selected_drive, d.clone(), d);
                        }
                    });
                ui.checkbox(&mut self.mount_rw, "Read-Write (Journaled Ext/HFS+)");
                ui.checkbox(&mut self.experimental_apfs_rw, "Experimental APFS RW");
                ui.checkbox(
                    &mut self.allow_unjournaled_rw,
                    "Allow legacy unjournaled RW (Ext2 / HFS+ no-journal)",
                );

                let can_mount = self.winfsp_ok
                    && self
                        .selected_target
                        .and_then(|i| self.targets.get(i))
                        .is_some_and(|t| t.fs_kind != FsKind::Unknown);
                if ui
                    .add_enabled(can_mount, egui::Button::new("Mount Selected"))
                    .clicked()
                {
                    self.try_mount_selected(None);
                }
            });

            ui.separator();
            ui.label(egui::RichText::new("Mounted Drives").strong());
            let mut unmount_idx = None;
            egui::Grid::new("mounted_grid")
                .striped(true)
                .min_col_width(80.0)
                .show(ui, |ui| {
                    for (i, m) in self.active_mounts.iter().enumerate() {
                        ui.strong(&m.drive);
                        ui.label(&m.fs_name);
                        ui.label(&m.label);
                        ui.label(if m.read_only { "RO" } else { "RW" });
                        ui.label(&m.source_desc);
                        if ui.button("Unmount").clicked() {
                            unmount_idx = Some(i);
                        }
                        ui.end_row();
                    }
                });
            if let Some(i) = unmount_idx {
                self.unmount_at(i);
            }

            ui.separator();
            ui.label(egui::RichText::new("Log").strong());
            egui::ScrollArea::vertical()
                .id_salt("log_scroll")
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.logs {
                        ui.monospace(line);
                    }
                });
        });

        let mut modal_action = None;
        if let Some(modal) = &mut self.password_modal {
            egui::Window::new("APFS Encrypted Volume Password")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.label(format!("Enter password to mount onto {}:", modal.drive));
                    ui.add(egui::TextEdit::singleline(&mut modal.password).password(true));
                    ui.horizontal(|ui| {
                        if ui.button("Unlock & Mount").clicked() {
                            modal_action = Some(Some(modal.password.clone()));
                        }
                        if ui.button("Cancel").clicked() {
                            modal_action = Some(None);
                        }
                    });
                });
        }
        if let Some(act) = modal_action
            && let Some(modal) = self.password_modal.take()
            && let Some(pw) = act
        {
            self.selected_target = Some(modal.target_idx);
            self.selected_drive = modal.drive;
            self.try_mount_selected(Some(pw));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.unmount_all();
    }
}

fn list_free_drive_letters() -> Vec<String> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 3..26u32 {
        // D:..Z:
        if (mask & (1 << i)) == 0 {
            let ch = (b'A' + i as u8) as char;
            out.push(format!("{ch}:"));
        }
    }
    out
}

fn format_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= GIB as u64 {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}

fn pick_image_dialog() -> Option<PathBuf> {
    let mut buf = vec![0u16; 1024];
    let filter: Vec<u16> = "Disk Images (*.img;*.dmg;*.raw)\0*.img;*.dmg;*.raw\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
}

fn restart_elevated() {
    let mut exe = vec![0u16; 1024];
    let len = unsafe { GetModuleFileNameW(null_mut(), exe.as_mut_ptr(), exe.len() as u32) };
    if len == 0 {
        return;
    }
    let verb: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();
    let h = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (h as isize) > 32 {
        std::process::exit(0);
    }
}
