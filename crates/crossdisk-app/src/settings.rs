use std::fs;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    En,
    Vi,
}

impl Language {
    pub fn code(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Vi => "vi",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "vi" | "vn" | "vi-vn" => Language::Vi,
            _ => Language::En,
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Language::En => Language::Vi,
            Language::Vi => Language::En,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl ThemeMode {
    pub fn code(self) -> &'static str {
        match self {
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "light" => ThemeMode::Light,
            _ => ThemeMode::Dark,
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSettings {
    pub lang: Language,
    pub theme: ThemeMode,
    pub guide_seen: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            lang: Language::En,
            theme: ThemeMode::Dark,
            guide_seen: false,
        }
    }
}

impl AppSettings {
    fn config_path() -> Option<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))?;
        Some(base.join("CrossDiskRS").join("settings.ini"))
    }

    pub fn load() -> Self {
        let mut settings = Self::default();
        let Some(path) = Self::config_path() else {
            return settings;
        };
        let Ok(content) = fs::read_to_string(path) else {
            return settings;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "lang" => settings.lang = Language::from_code(v),
                    "theme" => settings.theme = ThemeMode::from_code(v),
                    "guide_seen" => {
                        settings.guide_seen = matches!(
                            v.trim().to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes"
                        );
                    }
                    _ => {}
                }
            }
        }
        settings
    }

    pub fn save(&self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "lang={}\ntheme={}\nguide_seen={}\n",
            self.lang.code(),
            self.theme.code(),
            if self.guide_seen { 1 } else { 0 }
        );
        let _ = fs::write(path, body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_and_theme_roundtrip() {
        assert_eq!(Language::from_code("vi"), Language::Vi);
        assert_eq!(Language::from_code("en"), Language::En);
        assert_eq!(Language::En.toggle(), Language::Vi);
        assert_eq!(ThemeMode::from_code("light"), ThemeMode::Light);
        assert_eq!(ThemeMode::from_code("dark"), ThemeMode::Dark);
        assert_eq!(ThemeMode::Dark.toggle(), ThemeMode::Light);
    }
}
