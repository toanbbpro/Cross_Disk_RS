#![windows_subsystem = "windows"]

mod updater;
mod worker;

use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossdisk_core::{
    BlockDevice, FileBlockDevice, FsKind, PartitionScheme, PartitionSlice, WindowsDiskDevice,
    list_physical_disks, parse_partitions, probe_detailed,
};
use crossdisk_winfsp::{
    WINFSP_MISSING_MSG, check_apfs_container_protection, init_winfsp, is_process_elevated,
};
use eframe::egui;
use updater::{CURRENT_VERSION, ReleaseAssetInfo, UpdateCheckOutcome};
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use worker::{ManagedMount, MountRequest};

const HOMEPAGE_URL: &str = "https://toanbbpro.github.io/Cross_Disk_RS/";
const AUTHOR_NAME: &str = "toanbbpro";
const AUTHOR_URL: &str = "https://github.com/toanbbpro";
const LICENSE_NAME: &str = "GNU GPL v3.0 (GPL-3.0-only)";
const LICENSE_URL: &str = "https://github.com/toanbbpro/Cross_Disk_RS/blob/master/LICENSE";

const BG_WINDOW: egui::Color32 = egui::Color32::from_rgb(18, 22, 31);
const BG_TOPBAR: egui::Color32 = egui::Color32::from_rgb(12, 15, 22);
const BG_CARD: egui::Color32 = egui::Color32::from_rgb(25, 31, 42);
const BG_CARD_HEADER: egui::Color32 = egui::Color32::from_rgb(19, 25, 36);
const BG_CONTROL: egui::Color32 = egui::Color32::from_rgb(21, 26, 36);
const BG_INPUT: egui::Color32 = egui::Color32::from_rgb(13, 17, 25);
const BORDER_SUBTLE: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);
const BORDER_WIDGET: egui::Color32 = egui::Color32::from_rgb(51, 65, 85);
const TEXT_PRIMARY: egui::Color32 = egui::Color32::from_rgb(226, 232, 240);
const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184);
const TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(100, 116, 139);
const ACCENT_ORANGE: egui::Color32 = egui::Color32::from_rgb(226, 98, 42);
const ACCENT_BLUE_SEL: egui::Color32 = egui::Color32::from_rgb(27, 70, 116);
const ACCENT_HOVER: egui::Color32 = egui::Color32::from_rgb(34, 43, 59);
const ACCENT_FS_GREEN: egui::Color32 = egui::Color32::from_rgb(110, 231, 183);
const ACCENT_MOUNT_SKY: egui::Color32 = egui::Color32::from_rgb(186, 230, 253);

#[derive(Clone)]
enum TargetSourceTag {
    PhysicalDisk(u32),
    ImageFile(PathBuf),
}

fn main() -> eframe::Result {
    if std::env::args().nth(1).as_deref() == Some("--mount-worker") {
        worker::run_mount_worker();
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 700.0])
            .with_min_inner_size([780.0, 540.0])
            .with_icon(Arc::new(build_app_icon())),
        ..Default::default()
    };
    eframe::run_native(
        &format!("Cross Disk RS v{CURRENT_VERSION}"),
        options,
        Box::new(|cc| {
            configure_theme(&cc.egui_ctx);
            Ok(Box::new(CrossDiskApp::new()))
        }),
    )
}

fn configure_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_WINDOW;
    visuals.window_fill = BG_CARD;
    visuals.window_stroke = egui::Stroke::new(1.0, BORDER_WIDGET);
    visuals.window_corner_radius = egui::CornerRadius::same(10);
    visuals.menu_corner_radius = egui::CornerRadius::same(8);
    visuals.faint_bg_color = BG_CARD_HEADER;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.hyperlink_color = egui::Color32::from_rgb(96, 165, 250);
    visuals.selection.bg_fill = ACCENT_BLUE_SEL;
    visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(30, 41, 59);
    visuals.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(30, 41, 59);
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, BORDER_WIDGET);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(41, 55, 78);
    visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(41, 55, 78);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(71, 85, 105));
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);

    visuals.widgets.active.bg_fill = ACCENT_BLUE_SEL;
    visuals.widgets.active.weak_bg_fill = ACCENT_BLUE_SEL;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(56, 189, 248));
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);

    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.visuals = visuals;
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    });
}

#[derive(Clone)]
struct DiscoveredTarget {
    source: TargetSourceTag,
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

impl DiscoveredTarget {
    fn source_desc_label(&self) -> String {
        format!("{} ({})", self.source_label, self.scheme_label)
    }

    fn target_key(&self) -> String {
        let (is_disk, target_str) = match &self.source {
            TargetSourceTag::PhysicalDisk(disk_idx) => (true, disk_idx.to_string()),
            TargetSourceTag::ImageFile(p) => (false, p.display().to_string()),
        };
        worker::canonical_target_key(
            is_disk,
            &target_str,
            self.part_index.map(|_| self.part_offset),
            self.part_len,
        )
    }
}

struct PasswordModal {
    target_idx: usize,
    drive: String,
    password: String,
}

#[derive(Clone)]
enum UpdateUiState {
    Checking,
    UpToDate,
    Available(ReleaseAssetInfo),
    Downloading {
        release: ReleaseAssetInfo,
        progress: Arc<(AtomicU64, AtomicU64)>,
    },
    ReadyToInstall(PathBuf),
    Installing,
    Error(String),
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
    open_after_mount: bool,
    active_mounts: Vec<ManagedMount>,
    last_mount_poll: Instant,
    password_modal: Option<PasswordModal>,
    update_state: Arc<Mutex<UpdateUiState>>,
    update_popup_dismissed: bool,
    admin_popup_dismissed: bool,
    about_open: bool,
    collapsed_disks: HashSet<String>,
    logs: Vec<String>,
}

impl CrossDiskApp {
    fn new() -> Self {
        let winfsp_ok = init_winfsp().is_ok();
        let elevated = is_process_elevated();
        let free_drives = list_free_drive_letters();
        let selected_drive = free_drives.last().cloned().unwrap_or_else(|| "Z:".into());
        let update_state = Arc::new(Mutex::new(UpdateUiState::Checking));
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
            open_after_mount: true,
            active_mounts: Vec::new(),
            last_mount_poll: Instant::now(),
            password_modal: None,
            update_state,
            update_popup_dismissed: false,
            admin_popup_dismissed: false,
            about_open: false,
            collapsed_disks: HashSet::new(),
            logs: Vec::new(),
        };
        if !winfsp_ok {
            app.log(WINFSP_MISSING_MSG);
        } else {
            app.log(format!(
                "WinFsp initialized (Cross Disk RS v{CURRENT_VERSION})."
            ));
        }
        app.sync_mounts(false);
        if !app.active_mounts.is_empty() {
            app.log(format!(
                "Reattached {} active background mount(s).",
                app.active_mounts.len()
            ));
        }
        app.refresh_all();
        app.start_update_check();
        app
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 200 {
            self.logs.drain(0..self.logs.len() - 200);
        }
    }

    fn start_update_check(&mut self) {
        self.update_popup_dismissed = false;
        *self.update_state.lock().unwrap() = UpdateUiState::Checking;
        let state = self.update_state.clone();
        std::thread::spawn(move || {
            let next = match updater::check_for_updates() {
                Ok(UpdateCheckOutcome::Available(rel)) => UpdateUiState::Available(rel),
                Ok(UpdateCheckOutcome::UpToDate) => UpdateUiState::UpToDate,
                Err(e) => UpdateUiState::Error(e),
            };
            *state.lock().unwrap() = next;
        });
    }

    fn start_update_download(&self, release: ReleaseAssetInfo) {
        let progress = Arc::new((AtomicU64::new(0), AtomicU64::new(release.msi_size)));
        *self.update_state.lock().unwrap() = UpdateUiState::Downloading {
            release: release.clone(),
            progress: progress.clone(),
        };
        let state = self.update_state.clone();
        std::thread::spawn(move || {
            let next = match updater::download_update_msi(&release, progress) {
                Ok(path) => UpdateUiState::ReadyToInstall(path),
                Err(e) => UpdateUiState::Error(e),
            };
            *state.lock().unwrap() = next;
        });
    }

    fn sync_mounts(&mut self, log_drops: bool) {
        let prev_drives: Vec<String> = self
            .active_mounts
            .iter()
            .map(|m| m.drive.clone())
            .collect();
        let (alive, dropped) = worker::discover_active_mounts();
        let mut changed = prev_drives.len() != alive.len();
        if log_drops {
            for d in &dropped {
                if prev_drives.contains(d) {
                    self.log(format!(
                        "Notice: Mount {d} detached (unplugged or closed externally)."
                    ));
                    changed = true;
                }
            }
        }
        self.active_mounts = alive;
        self.last_mount_poll = Instant::now();
        if changed {
            self.refresh_drives();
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

    fn mounted_info_for(&self, target: &DiscoveredTarget) -> Option<(&str, bool)> {
        let key = target.target_key();
        let fallback_desc = target.source_desc_label();
        self.active_mounts
            .iter()
            .find(|m| {
                (!m.target_key.is_empty() && m.target_key == key)
                    || (m.target_key.is_empty() && m.source_desc == fallback_desc)
            })
            .map(|m| (m.drive.as_str(), m.read_only))
    }

    fn mounted_drive_for(&self, target: &DiscoveredTarget) -> Option<&str> {
        self.mounted_info_for(target).map(|(drive, _)| drive)
    }

    fn refresh_all(&mut self) {
        self.sync_mounts(false);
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
                TargetSourceTag::PhysicalDisk(disk.index),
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
        self.selected_target = self
            .targets
            .iter()
            .position(|t| t.fs_kind != FsKind::Unknown && self.mounted_drive_for(t).is_none())
            .or_else(|| self.targets.iter().position(|t| t.fs_kind != FsKind::Unknown));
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
                self.scan_device(TargetSourceTag::ImageFile(path), &label, Arc::new(dev));
            }
            Err(e) => self.log(format!("Failed to open image {}: {e}", path.display())),
        }
    }

    fn scan_device(&mut self, source: TargetSourceTag, source_label: &str, dev: Arc<dyn BlockDevice>) {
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
        if target.fs_kind == FsKind::Unknown {
            return;
        }
        if let Some(existing) = self.mounted_drive_for(&target).map(str::to_string) {
            self.log(format!(
                "Already mounted: {} is already mounted at {existing}.",
                target.source_desc_label()
            ));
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
                FsKind::Apfs => self.experimental_apfs_rw,
                _ => self.mount_rw,
            }
        };

        let (is_disk, target_str) = match &target.source {
            TargetSourceTag::PhysicalDisk(disk_idx) => (true, disk_idx.to_string()),
            TargetSourceTag::ImageFile(p) => (false, p.display().to_string()),
        };

        let req = MountRequest {
            is_disk,
            target: target_str,
            source_desc: format!("{} ({})", target.source_label, target.scheme_label),
            part_offset: target.part_index.map(|_| target.part_offset),
            part_len: target.part_len,
            fs_kind: target.fs_kind,
            drive: drive.clone(),
            writable,
            experimental_apfs_rw: self.experimental_apfs_rw,
            allow_unjournaled_rw: self.allow_unjournaled_rw,
            password,
        };

        match worker::spawn_mount(&req) {
            Ok(mounted) => {
                if mounted.volatile_cache {
                    self.log(
                        "Warning: target disk reports volatile write-caching enabled; always wait for Explorer copy to finish.",
                    );
                }
                self.log(format!(
                    "Mounted {} ({}) at {} [{}] (detached worker PID {})",
                    mounted.label,
                    mounted.fs_name,
                    mounted.drive,
                    if mounted.read_only { "RO" } else { "RW" },
                    mounted.pid
                ));
                if !mounted.notes.is_empty() {
                    self.log(format!("  Note: {}", mounted.notes));
                }
                let mounted_drive = mounted.drive.clone();
                self.active_mounts.push(mounted);
                self.refresh_drives();
                if self.open_after_mount {
                    std::thread::spawn(move || {
                        let root = format!("{mounted_drive}\\");
                        for _ in 0..20 {
                            if std::path::Path::new(&root).exists() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        open_url_in_browser(&root);
                    });
                }
            }
            Err(e) => {
                self.log(format!("Mount failed on {drive}: {e}"));
            }
        }
    }

    fn unmount_at(&mut self, index: usize) {
        if index >= self.active_mounts.len() {
            return;
        }
        let item = self.active_mounts.remove(index);
        match worker::request_unmount(&item) {
            Ok(()) => self.log(format!("Unmounted {} cleanly.", item.drive)),
            Err(e) => {
                self.log(format!("Unmount error on {}: {e}", item.drive));
                self.sync_mounts(false);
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
        if self.last_mount_poll.elapsed() >= Duration::from_millis(1500) {
            self.sync_mounts(true);
        }
        if !self.active_mounts.is_empty() {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }

        let upd = self.update_state.lock().unwrap().clone();
        match &upd {
            UpdateUiState::Checking | UpdateUiState::Downloading { .. } => {
                ui.ctx().request_repaint_after(Duration::from_millis(200));
            }
            UpdateUiState::ReadyToInstall(msi_path) => {
                let p = msi_path.clone();
                *self.update_state.lock().unwrap() = UpdateUiState::Installing;
                self.log("Launching MSI installer and restarting Cross Disk RS...");
                if let Err(e) = updater::spawn_msi_updater_and_exit(&p, self.elevated) {
                    self.log(format!("Auto-update failed: {e}"));
                    *self.update_state.lock().unwrap() = UpdateUiState::Error(e);
                }
            }
            _ => {}
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG_WINDOW))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;

                // Full-width top header bar matching web showcase
                let top_bar = egui::Frame::NONE
                    .fill(BG_TOPBAR)
                    .inner_margin(egui::Margin::symmetric(16, 10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            // Miniature brand concentric disk badge
                            let (icon_rect, _) = ui.allocate_exact_size(
                                egui::vec2(18.0, 18.0),
                                egui::Sense::hover(),
                            );
                            let center = icon_rect.center();
                            ui.painter().circle_filled(
                                center,
                                8.5,
                                egui::Color32::from_rgb(36, 48, 68),
                            );
                            ui.painter().circle_filled(center, 6.5, ACCENT_ORANGE);
                            ui.painter().circle_filled(
                                center,
                                2.4,
                                egui::Color32::from_rgb(24, 30, 42),
                            );

                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Cross Disk RS v{CURRENT_VERSION} — APFS / HFS+ / Ext2-4 Mounter"
                                ))
                                .color(egui::Color32::WHITE)
                                .strong()
                                .size(15.0),
                            );

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("About").clicked() {
                                        self.about_open = true;
                                    }
                                    let busy = matches!(
                                        upd,
                                        UpdateUiState::Checking
                                            | UpdateUiState::Downloading { .. }
                                            | UpdateUiState::Installing
                                    );
                                    if ui
                                        .add_enabled(!busy, egui::Button::new("Check for Updates"))
                                        .clicked()
                                    {
                                        self.start_update_check();
                                    }
                                    match &upd {
                                        UpdateUiState::Checking => {
                                            ui.spinner();
                                            ui.label(
                                                egui::RichText::new("Checking...")
                                                    .color(TEXT_MUTED)
                                                    .size(12.0),
                                            );
                                        }
                                        UpdateUiState::UpToDate => {
                                            ui.label(
                                                egui::RichText::new("Up to date")
                                                    .color(TEXT_DIM)
                                                    .size(12.0),
                                            );
                                        }
                                        UpdateUiState::Error(e) => {
                                            ui.colored_label(
                                                egui::Color32::from_rgb(245, 158, 11),
                                                format!("Update error: {e}"),
                                            );
                                        }
                                        UpdateUiState::Available(rel)
                                            if self.update_popup_dismissed =>
                                        {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new(format!(
                                                            "Update v{}",
                                                            rel.version
                                                        ))
                                                        .color(egui::Color32::WHITE),
                                                    )
                                                    .fill(ACCENT_BLUE_SEL),
                                                )
                                                .clicked()
                                            {
                                                self.update_popup_dismissed = false;
                                            }
                                        }
                                        _ => {}
                                    }
                                    if !self.elevated
                                        && self.admin_popup_dismissed
                                        && ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("Run as Admin")
                                                        .color(egui::Color32::WHITE),
                                                )
                                                .fill(egui::Color32::from_rgb(180, 102, 24)),
                                            )
                                            .clicked()
                                    {
                                        self.admin_popup_dismissed = false;
                                    }
                                },
                            );
                        });
                    });
                ui.painter().hline(
                    top_bar.response.rect.x_range(),
                    top_bar.response.rect.bottom(),
                    egui::Stroke::new(1.0, BORDER_SUBTLE),
                );

                // Padded main content area
                egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;

                        if !self.winfsp_ok {
                            egui::Frame::NONE
                                .fill(egui::Color32::from_rgb(90, 24, 30))
                                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(185, 58, 65)))
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(12, 8))
                                .show(ui, |ui| {
                                    ui.colored_label(egui::Color32::WHITE, WINFSP_MISSING_MSG);
                                });
                        }

                        // Detected Disks section bar
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Detected Disks & Partitions")
                                    .color(TEXT_PRIMARY)
                                    .strong()
                                    .size(13.5),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("Refresh").clicked() {
                                        self.refresh_all();
                                    }
                                    if self.winfsp_ok {
                                        ui.label(
                                            egui::RichText::new("● WinFsp Ready")
                                                .color(ACCENT_FS_GREEN)
                                                .size(12.0),
                                        );
                                    }
                                },
                            );
                        });

                        let targets_height = (ui.available_height() * 0.50).clamp(240.0, 480.0);
                        egui::ScrollArea::vertical()
                            .id_salt("targets_scroll")
                            .min_scrolled_height(targets_height)
                            .max_height(targets_height)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
                                for (i, t) in self.targets.iter().enumerate() {
                                    if let Some(g) =
                                        groups.iter_mut().find(|(lbl, _)| lbl == &t.source_label)
                                    {
                                        g.1.push(i);
                                    } else {
                                        groups.push((t.source_label.clone(), vec![i]));
                                    }
                                }

                                if groups.is_empty() {
                                    egui::Frame::NONE
                                        .fill(BG_CARD)
                                        .stroke(egui::Stroke::new(1.0, BORDER_SUBTLE))
                                        .corner_radius(egui::CornerRadius::same(8))
                                        .inner_margin(egui::Margin::symmetric(14, 14))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(
                                                    "No disks or images loaded yet.",
                                                )
                                                .color(TEXT_MUTED),
                                            );
                                        });
                                }

                                for (g_idx, (group_label, indices)) in
                                    groups.into_iter().enumerate()
                                {
                                    let supported_cnt = indices
                                        .iter()
                                        .filter(|&&i| self.targets[i].fs_kind != FsKind::Unknown)
                                        .count();
                                    let is_collapsed =
                                        self.collapsed_disks.contains(&group_label);

                                    // Disk header strip above its rounded table card
                                    let hdr_bar_w = ui.available_width().max(560.0);
                                    let (disk_hdr_rect, disk_hdr_resp) = ui.allocate_exact_size(
                                        egui::vec2(hdr_bar_w, 24.0),
                                        egui::Sense::click(),
                                    );
                                    if disk_hdr_resp.hovered() {
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if disk_hdr_resp.clicked() {
                                        if is_collapsed {
                                            self.collapsed_disks.remove(&group_label);
                                        } else {
                                            self.collapsed_disks.insert(group_label.clone());
                                        }
                                    }

                                    let mut disk_hdr_ui = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(disk_hdr_rect)
                                            .layout(egui::Layout::left_to_right(
                                                egui::Align::Center,
                                            )),
                                    );
                                    disk_hdr_ui.spacing_mut().item_spacing.x = 6.0;
                                    disk_hdr_ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(if is_collapsed {
                                                "▶"
                                            } else {
                                                "▼"
                                            })
                                            .color(TEXT_MUTED)
                                            .size(10.5),
                                        )
                                        .selectable(false)
                                        .sense(egui::Sense::hover()),
                                    );
                                    let (drive_icon_r, _) = disk_hdr_ui.allocate_exact_size(
                                        egui::vec2(14.0, 12.0),
                                        egui::Sense::hover(),
                                    );
                                    disk_hdr_ui.painter().rect_filled(
                                        drive_icon_r,
                                        2.5,
                                        if supported_cnt > 0 {
                                            ACCENT_ORANGE
                                        } else {
                                            TEXT_DIM
                                        },
                                    );
                                    disk_hdr_ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "{group_label}  ({supported_cnt}/{} supported)",
                                                indices.len()
                                            ))
                                            .color(if supported_cnt > 0 {
                                                TEXT_PRIMARY
                                            } else {
                                                TEXT_MUTED
                                            })
                                            .strong()
                                            .size(12.5),
                                        )
                                        .selectable(false)
                                        .sense(egui::Sense::hover()),
                                    );

                                    if !is_collapsed {
                                        egui::Frame::NONE
                                            .fill(BG_CARD)
                                            .stroke(egui::Stroke::new(1.0, BORDER_SUBTLE))
                                            .corner_radius(egui::CornerRadius::same(8))
                                            .inner_margin(egui::Margin::same(1))
                                            .show(ui, |ui| {
                                                ui.push_id(("disk_card", g_idx), |ui| {
                                                    ui.spacing_mut().item_spacing.y = 0.0;

                                                    const COL_PART: f32 = 76.0;
                                                    const COL_SIZE: f32 = 88.0;
                                                    const COL_FS: f32 = 74.0;
                                                    const COL_NAME: f32 = 228.0;
                                                    const COL_GAP: f32 = 8.0;
                                                    const HDR_H: f32 = 28.0;
                                                    const ROW_H: f32 = 28.0;

                                                    let draw_cell =
                                                        |ui: &mut egui::Ui,
                                                         w: f32,
                                                         text: egui::RichText| {
                                                            ui.allocate_ui_with_layout(
                                                                egui::vec2(w, 20.0),
                                                                egui::Layout::left_to_right(
                                                                    egui::Align::Center,
                                                                ),
                                                                |ui| {
                                                                    ui.set_min_width(w);
                                                                    ui.set_max_width(w);
                                                                    ui.add(
                                                                        egui::Label::new(text)
                                                                            .truncate()
                                                                            .selectable(false)
                                                                            .sense(
                                                                                egui::Sense::hover(
                                                                                ),
                                                                            ),
                                                                    );
                                                                },
                                                            );
                                                        };

                                                    // Card Header Row
                                                    let header_w = ui.available_width().max(560.0);
                                                    let (hdr_rect, _) = ui.allocate_exact_size(
                                                        egui::vec2(header_w, HDR_H),
                                                        egui::Sense::hover(),
                                                    );
                                                    ui.painter().rect_filled(
                                                        hdr_rect,
                                                        egui::CornerRadius {
                                                            nw: 7,
                                                            ne: 7,
                                                            sw: 0,
                                                            se: 0,
                                                        },
                                                        BG_CARD_HEADER,
                                                    );
                                                    ui.painter().hline(
                                                        hdr_rect.x_range(),
                                                        hdr_rect.bottom(),
                                                        egui::Stroke::new(1.0, BORDER_SUBTLE),
                                                    );

                                                    let hdr_inner =
                                                        hdr_rect.shrink2(egui::vec2(12.0, 0.0));
                                                    let mut hdr_ui = ui.new_child(
                                                        egui::UiBuilder::new()
                                                            .max_rect(hdr_inner)
                                                            .layout(egui::Layout::left_to_right(
                                                                egui::Align::Center,
                                                            )),
                                                    );
                                                    hdr_ui.spacing_mut().item_spacing.x = COL_GAP;
                                                    let hdr_txt = |s: &str| {
                                                        egui::RichText::new(s)
                                                            .color(TEXT_MUTED)
                                                            .strong()
                                                            .size(11.5)
                                                    };
                                                    draw_cell(&mut hdr_ui, COL_PART, hdr_txt("Part"));
                                                    draw_cell(&mut hdr_ui, COL_SIZE, hdr_txt("Size"));
                                                    draw_cell(&mut hdr_ui, COL_FS, hdr_txt("FS"));
                                                    draw_cell(
                                                        &mut hdr_ui,
                                                        COL_NAME,
                                                        hdr_txt("Label / Name"),
                                                    );
                                                    hdr_ui.add(
                                                        egui::Label::new(hdr_txt("Status / Notes"))
                                                            .truncate()
                                                            .selectable(false)
                                                            .sense(egui::Sense::hover()),
                                                    );

                                                    let total_rows = indices.len();
                                                    for (row_idx, i) in
                                                        indices.into_iter().enumerate()
                                                    {
                                                        let t = &self.targets[i];
                                                        let recognized =
                                                            t.fs_kind != FsKind::Unknown;
                                                        let mounted_info = self
                                                            .mounted_info_for(t)
                                                            .map(|(d, ro)| (d.to_string(), ro));
                                                        let name_display = if !t.vol_label.is_empty()
                                                        {
                                                            t.vol_label.clone()
                                                        } else {
                                                            t.part_name.clone()
                                                        };

                                                        let row_w = ui.available_width().max(560.0);
                                                        let sense = if recognized {
                                                            egui::Sense::click()
                                                        } else {
                                                            egui::Sense::hover()
                                                        };
                                                        let (row_rect, row_resp) =
                                                            ui.allocate_exact_size(
                                                                egui::vec2(row_w, ROW_H),
                                                                sense,
                                                            );
                                                        if recognized {
                                                            if row_resp.clicked() {
                                                                self.selected_target = Some(i);
                                                            }
                                                            if row_resp.hovered() {
                                                                ui.ctx().set_cursor_icon(
                                                                    egui::CursorIcon::PointingHand,
                                                                );
                                                            }
                                                        }

                                                        let is_last = row_idx + 1 == total_rows;
                                                        let row_cr = if is_last {
                                                            egui::CornerRadius {
                                                                nw: 0,
                                                                ne: 0,
                                                                sw: 7,
                                                                se: 7,
                                                            }
                                                        } else {
                                                            egui::CornerRadius::ZERO
                                                        };

                                                        let selected_now = recognized
                                                            && self.selected_target == Some(i);
                                                        if selected_now {
                                                            ui.painter().rect_filled(
                                                                row_rect,
                                                                row_cr,
                                                                ACCENT_BLUE_SEL,
                                                            );
                                                        } else if recognized && row_resp.hovered() {
                                                            ui.painter().rect_filled(
                                                                row_rect,
                                                                row_cr,
                                                                ACCENT_HOVER,
                                                            );
                                                        }

                                                        if row_idx > 0 && !selected_now {
                                                            ui.painter().hline(
                                                                row_rect.x_range(),
                                                                row_rect.top(),
                                                                egui::Stroke::new(
                                                                    1.0,
                                                                    BORDER_SUBTLE,
                                                                ),
                                                            );
                                                        }

                                                        let row_inner =
                                                            row_rect.shrink2(egui::vec2(12.0, 0.0));
                                                        let mut row_ui = ui.new_child(
                                                            egui::UiBuilder::new()
                                                                .max_rect(row_inner)
                                                                .layout(
                                                                    egui::Layout::left_to_right(
                                                                        egui::Align::Center,
                                                                    ),
                                                                ),
                                                        );
                                                        row_ui.spacing_mut().item_spacing.x =
                                                            COL_GAP;

                                                        let style_text = |s: &str| -> egui::RichText {
                                                            let rt = egui::RichText::new(s);
                                                            if selected_now {
                                                                rt.color(egui::Color32::WHITE)
                                                                    .strong()
                                                            } else if !recognized {
                                                                rt.color(TEXT_DIM)
                                                            } else {
                                                                rt.color(TEXT_PRIMARY)
                                                            }
                                                        };

                                                        draw_cell(
                                                            &mut row_ui,
                                                            COL_PART,
                                                            style_text(&t.scheme_label),
                                                        );
                                                        draw_cell(
                                                            &mut row_ui,
                                                            COL_SIZE,
                                                            style_text(&format_size(t.part_len)),
                                                        );
                                                        let fs_rt = if recognized {
                                                            egui::RichText::new(t.fs_kind.as_str())
                                                                .color(ACCENT_FS_GREEN)
                                                                .strong()
                                                        } else {
                                                            egui::RichText::new("-").color(TEXT_DIM)
                                                        };
                                                        draw_cell(&mut row_ui, COL_FS, fs_rt);
                                                        draw_cell(
                                                            &mut row_ui,
                                                            COL_NAME,
                                                            style_text(&name_display),
                                                        );

                                                        if !recognized {
                                                            row_ui.add(
                                                                egui::Label::new(
                                                                    egui::RichText::new(&t.notes)
                                                                        .color(TEXT_DIM),
                                                                )
                                                                .truncate()
                                                                .selectable(false)
                                                                .sense(egui::Sense::hover()),
                                                            );
                                                        } else {
                                                            let mut flags = Vec::new();
                                                            if let Some((d, ro)) = &mounted_info {
                                                                let mode =
                                                                    if *ro { "RO" } else { "RW" };
                                                                flags.push(format!(
                                                                    "Mounted at {d} ({mode})"
                                                                ));
                                                            }
                                                            if t.read_only_protected {
                                                                flags.push(
                                                                    "RO PROTECTED (TM/SNAP)".into(),
                                                                );
                                                            }
                                                            if t.unjournaled {
                                                                flags.push("UNJOURNALED".into());
                                                            }
                                                            if t.dirty_journal {
                                                                flags.push("DIRTY JOURNAL".into());
                                                            }
                                                            if t.encrypted {
                                                                flags.push("ENCRYPTED".into());
                                                            }
                                                            let status = if mounted_info.is_some() {
                                                                flags.join(" — ")
                                                            } else if flags.is_empty() {
                                                                t.notes.clone()
                                                            } else {
                                                                format!(
                                                                    "{} — {}",
                                                                    flags.join(", "),
                                                                    t.notes
                                                                )
                                                            };
                                                            let status_rt = if selected_now {
                                                                egui::RichText::new(status).color(
                                                                    if mounted_info.is_some() {
                                                                        ACCENT_MOUNT_SKY
                                                                    } else {
                                                                        TEXT_PRIMARY
                                                                    },
                                                                )
                                                            } else if mounted_info.is_some() {
                                                                egui::RichText::new(status)
                                                                    .color(ACCENT_FS_GREEN)
                                                            } else {
                                                                egui::RichText::new(status)
                                                                    .color(TEXT_MUTED)
                                                            };
                                                            row_ui.add(
                                                                egui::Label::new(status_rt)
                                                                    .truncate()
                                                                    .selectable(false)
                                                                    .sense(egui::Sense::hover()),
                                                            );
                                                        }
                                                    }
                                                });
                                            });
                                    }
                                    ui.add_space(6.0);
                                }
                            });

                        // Mount Action Bar Card
                        egui::Frame::NONE
                            .fill(BG_CONTROL)
                            .stroke(egui::Stroke::new(1.0, BORDER_SUBTLE))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(egui::RichText::new("Drive:").color(TEXT_MUTED));
                                    egui::ComboBox::from_id_salt("drive_combo")
                                        .selected_text(&self.selected_drive)
                                        .show_ui(ui, |ui| {
                                            for d in &self.free_drives {
                                                ui.selectable_value(
                                                    &mut self.selected_drive,
                                                    d.clone(),
                                                    d,
                                                );
                                            }
                                        });

                                    let selected_target =
                                        self.selected_target.and_then(|i| self.targets.get(i));
                                    if let Some(t) = selected_target {
                                        match t.fs_kind {
                                            FsKind::Apfs => {
                                                if t.read_only_protected {
                                                    ui.colored_label(
                                                        egui::Color32::from_rgb(245, 158, 11),
                                                        "Read-Only (Time Machine / Snapshot protected)",
                                                    );
                                                } else if t.encrypted {
                                                    ui.label(
                                                        egui::RichText::new(
                                                            "Read-Only (Encrypted APFS)",
                                                        )
                                                        .color(TEXT_MUTED),
                                                    );
                                                } else {
                                                    ui.checkbox(
                                                        &mut self.experimental_apfs_rw,
                                                        "Experimental APFS RW",
                                                    );
                                                }
                                            }
                                            FsKind::Unknown => {}
                                            _ => {
                                                ui.checkbox(&mut self.mount_rw, "Read-Write");
                                                if t.unjournaled && self.mount_rw {
                                                    ui.checkbox(
                                                        &mut self.allow_unjournaled_rw,
                                                        "Allow unjournaled RW (power-loss risk)",
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    ui.checkbox(&mut self.open_after_mount, "Open in Explorer");

                                    let already_mounted = selected_target
                                        .and_then(|t| self.mounted_drive_for(t))
                                        .map(str::to_string);
                                    let can_mount = self.winfsp_ok
                                        && already_mounted.is_none()
                                        && selected_target
                                            .is_some_and(|t| t.fs_kind != FsKind::Unknown);
                                    let btn_label = match &already_mounted {
                                        Some(d) => format!("Already Mounted ({d})"),
                                        None => "Mount Selected".into(),
                                    };
                                    let mount_btn = if can_mount {
                                        egui::Button::new(
                                            egui::RichText::new(btn_label)
                                                .color(egui::Color32::WHITE)
                                                .strong(),
                                        )
                                        .fill(ACCENT_ORANGE)
                                    } else {
                                        egui::Button::new(btn_label)
                                    };
                                    if ui.add_enabled(can_mount, mount_btn).clicked() {
                                        self.try_mount_selected(None);
                                    }
                                });
                            });

                        // Mounted Drives Card
                        let mut unmount_idx = None;
                        egui::Frame::NONE
                            .fill(BG_CONTROL)
                            .stroke(egui::Stroke::new(1.0, BORDER_SUBTLE))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new("Mounted Drives")
                                            .color(TEXT_PRIMARY)
                                            .strong(),
                                    );
                                    ui.label(
                                        egui::RichText::new(
                                            "(drives stay mounted if you close app window)",
                                        )
                                        .color(TEXT_DIM)
                                        .size(12.0),
                                    );
                                    if !self.active_mounts.is_empty() {
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.button("Unmount All").clicked() {
                                                    self.unmount_all();
                                                }
                                            },
                                        );
                                    }
                                });
                                if !self.active_mounts.is_empty() {
                                    ui.add_space(4.0);
                                    egui::Grid::new("mounted_grid")
                                        .striped(true)
                                        .min_col_width(70.0)
                                        .show(ui, |ui| {
                                            for (i, m) in self.active_mounts.iter().enumerate() {
                                                ui.label(
                                                    egui::RichText::new(&m.drive)
                                                        .color(ACCENT_MOUNT_SKY)
                                                        .strong(),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&m.fs_name)
                                                        .color(ACCENT_FS_GREEN),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&m.label)
                                                        .color(TEXT_PRIMARY),
                                                );
                                                ui.label(
                                                    egui::RichText::new(if m.read_only {
                                                        "RO"
                                                    } else {
                                                        "RW"
                                                    })
                                                    .color(TEXT_MUTED),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&m.source_desc)
                                                        .color(TEXT_MUTED),
                                                );
                                                ui.horizontal(|ui| {
                                                    if ui.button("Open").clicked() {
                                                        open_url_in_browser(&format!(
                                                            "{}\\",
                                                            m.drive
                                                        ));
                                                    }
                                                    if ui.button("Unmount").clicked() {
                                                        unmount_idx = Some(i);
                                                    }
                                                });
                                                ui.end_row();
                                            }
                                        });
                                }
                            });
                        if let Some(i) = unmount_idx {
                            self.unmount_at(i);
                        }

                        // Image File Bar Card
                        egui::Frame::NONE
                            .fill(BG_CONTROL)
                            .stroke(egui::Stroke::new(1.0, BORDER_SUBTLE))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(egui::RichText::new("Image file:").color(TEXT_MUTED));
                                    let reserve_w = if self.image_path_input.trim().is_empty() {
                                        185.0
                                    } else {
                                        245.0
                                    };
                                    let input_w = (ui.available_width() - reserve_w).max(160.0);
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.image_path_input)
                                            .desired_width(input_w)
                                            .hint_text("Path to .img / .dmg raw partition image"),
                                    );
                                    if ui.button("Open image...").clicked()
                                        && let Some(p) = pick_image_dialog()
                                    {
                                        self.image_path_input = p.display().to_string();
                                        self.refresh_all();
                                    }
                                    if !self.image_path_input.trim().is_empty()
                                        && ui.button("Load").clicked()
                                    {
                                        self.refresh_all();
                                    }
                                });
                            });

                        // Collapsible Log Section
                        egui::CollapsingHeader::new(
                            egui::RichText::new(format!("Log ({})", self.logs.len()))
                                .color(TEXT_MUTED)
                                .strong(),
                        )
                        .id_salt("log_section")
                        .default_open(false)
                        .show(ui, |ui| {
                            egui::Frame::NONE
                                .fill(BG_INPUT)
                                .stroke(egui::Stroke::new(1.0, BORDER_SUBTLE))
                                .corner_radius(egui::CornerRadius::same(6))
                                .inner_margin(egui::Margin::same(8))
                                .show(ui, |ui| {
                                    egui::ScrollArea::vertical()
                                        .id_salt("log_scroll")
                                        .max_height(100.0)
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            for line in &self.logs {
                                                ui.monospace(line);
                                            }
                                        });
                                });
                        });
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

        let admin_popup_showing = !self.elevated && !self.admin_popup_dismissed;
        if admin_popup_showing {
            let mut open = true;
            let mut dismiss = false;
            egui::Window::new("Administrator Privileges Required")
                .open(&mut open)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .default_width(430.0)
                .show(ui.ctx(), |ui| {
                    ui.label(
                        egui::RichText::new("Cross Disk RS is not running as Administrator.")
                            .strong()
                            .size(15.0),
                    );
                    ui.add_space(6.0);
                    ui.label("Why Administrator privileges are needed:");
                    ui.label(
                        "• Windows restricts raw access to physical disks and partitions (\\\\.\\PhysicalDrive*).",
                    );
                    ui.label(
                        "• Without Admin rights, physical Ext2/3/4, APFS, and HFS+ drives/partitions cannot be detected or mounted.",
                    );
                    ui.label(
                        "• Without Admin rights, only .img / .dmg disk image files can be opened.",
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("Restart as Administrator")
                                        .color(egui::Color32::WHITE),
                                )
                                .fill(egui::Color32::from_rgb(175, 110, 24)),
                            )
                            .clicked()
                        {
                            restart_elevated();
                        }
                        if ui.button("Continue Without Admin (Images Only)").clicked() {
                            dismiss = true;
                        }
                    });
                });
            if !open || dismiss {
                self.admin_popup_dismissed = true;
            }
        }

        match &upd {
            UpdateUiState::Available(rel)
                if !self.update_popup_dismissed && !admin_popup_showing =>
            {
                let mut open = true;
                let mut start_download = false;
                let mut dismiss = false;
                let size_mib = if rel.msi_size > 0 {
                    format!(" ({:.1} MiB)", rel.msi_size as f64 / (1024.0 * 1024.0))
                } else {
                    String::new()
                };
                egui::Window::new("Update Available")
                    .open(&mut open)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .default_width(390.0)
                    .show(ui.ctx(), |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "Cross Disk RS v{} is available!{size_mib}",
                                rel.version
                            ))
                            .strong()
                            .size(15.0),
                        );
                        ui.add_space(4.0);
                        ui.weak(format!("Current version: v{CURRENT_VERSION}"));
                        ui.label("Mounted drives stay active during the upgrade.");
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Update & Restart Now")
                                            .color(egui::Color32::WHITE),
                                    )
                                    .fill(egui::Color32::from_rgb(28, 96, 168)),
                                )
                                .clicked()
                            {
                                start_download = true;
                            }
                            if ui.button("Release Notes").clicked() {
                                open_url_in_browser(&rel.html_url);
                            }
                            if ui.button("Later").clicked() {
                                dismiss = true;
                            }
                        });
                    });
                if start_download {
                    self.start_update_download(rel.clone());
                } else if !open || dismiss {
                    self.update_popup_dismissed = true;
                }
            }
            UpdateUiState::Downloading { release, progress } => {
                let done = progress.0.load(Ordering::Acquire);
                let total = progress.1.load(Ordering::Acquire);
                let frac = if total > 0 {
                    (done as f32 / total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                egui::Window::new("Downloading Update")
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .default_width(390.0)
                    .show(ui.ctx(), |ui| {
                        ui.label(format!(
                            "Downloading {} ({:.2} / {:.2} MiB)...",
                            release.msi_name,
                            done as f64 / (1024.0 * 1024.0),
                            total as f64 / (1024.0 * 1024.0)
                        ));
                        ui.add_space(6.0);
                        ui.add(egui::ProgressBar::new(frac).show_percentage());
                    });
            }
            UpdateUiState::Installing => {
                egui::Window::new("Installing Update")
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .default_width(340.0)
                    .show(ui.ctx(), |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Launching installer and restarting Cross Disk RS...");
                        });
                    });
            }
            _ => {}
        }

        if self.about_open {
            let mut open = true;
            let mut close_clicked = false;
            egui::Window::new("About Cross Disk RS")
                .open(&mut open)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .collapsible(false)
                .resizable(false)
                .default_width(400.0)
                .show(ui.ctx(), |ui| {
                    ui.label(egui::RichText::new("Cross Disk RS").strong().size(16.0));
                    ui.label(
                        "Pure-Rust APFS / HFS+ / Ext2-4 driver & mounter for Windows (via WinFsp).",
                    );
                    ui.add_space(8.0);
                    egui::Grid::new("about_info_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Version:");
                            ui.label(format!("v{CURRENT_VERSION}"));
                            ui.end_row();

                            ui.strong("Author:");
                            if ui
                                .link(AUTHOR_NAME)
                                .on_hover_text(AUTHOR_URL)
                                .clicked()
                            {
                                open_url_in_browser(AUTHOR_URL);
                            }
                            ui.end_row();

                            ui.strong("Homepage:");
                            if ui
                                .link(HOMEPAGE_URL)
                                .on_hover_text("Open project website in browser")
                                .clicked()
                            {
                                open_url_in_browser(HOMEPAGE_URL);
                            }
                            ui.end_row();

                            ui.strong("License:");
                            if ui
                                .link(LICENSE_NAME)
                                .on_hover_text(LICENSE_URL)
                                .clicked()
                            {
                                open_url_in_browser(LICENSE_URL);
                            }
                            ui.end_row();
                        });
                    ui.add_space(10.0);
                    ui.vertical_centered(|ui| {
                        if ui
                            .add(egui::Button::new("Close").min_size(egui::vec2(96.0, 26.0)))
                            .clicked()
                        {
                            close_clicked = true;
                        }
                    });
                });
            if !open || close_clicked {
                self.about_open = false;
            }
        }
    }
}

fn build_app_icon() -> egui::IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let center = (size as f32 - 1.0) * 0.5;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let i = (y * size + x) * 4;
            if dist <= 14.5 {
                let (r, g, b) = if dist <= 4.0 {
                    (24, 30, 42)
                } else if dist <= 11.2 {
                    (226, 98, 42)
                } else {
                    (36, 48, 68)
                };
                rgba[i] = r;
                rgba[i + 1] = g;
                rgba[i + 2] = b;
                rgba[i + 3] = 255;
            }
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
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
    let filter: Vec<u16> =
        "Disk Images (*.img;*.dmg;*.raw)\0*.img;*.dmg;*.raw\0All Files (*.*)\0*.*\0\0"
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

fn open_url_in_browser(url: &str) {
    let verb: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
    let target: Vec<u16> = OsStr::new(url).encode_wide().chain(Some(0)).collect();
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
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
