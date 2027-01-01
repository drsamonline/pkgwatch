use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    All,
    X64,
    X86,
}

impl Arch {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "default" | "" => Ok(Self::All),
            "x64" | "64" | "amd64" => Ok(Self::X64),
            "x86" | "32" | "win32" => Ok(Self::X86),
            other => Err(format!(
                "Invalid architecture '{other}'. Expected: default, all, x64, or x86."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::X64 => "x64",
            Self::X86 => "x86",
        }
    }

    /// Architecture flag passed to winget; `None` means use winget's default.
    pub fn winget_architecture(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::X64 => Some("x64"),
            Self::X86 => Some("x86"),
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    Json,
    Csv,
    Md,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            "md" | "markdown" => Ok(Self::Md),
            other => Err(format!(
                "Invalid export format '{other}'. Expected: json, csv, or md."
            )),
        }
    }

    pub fn from_path(path: &Path) -> Self {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("csv") => Self::Csv,
            Some("md") | Some("markdown") => Self::Md,
            _ => Self::Json,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Md => "md",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEntry {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub arch: String,
    pub scope: String,
    pub install_date: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub registry_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateEntry {
    pub name: String,
    pub id: String,
    pub installed_version: String,
    pub available_version: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    pub winget_available: bool,
    pub winget_version: Option<String>,
    pub updates: Vec<UpdateEntry>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionPlan {
    pub action: String,
    pub target: String,
    pub silent: bool,
    pub command: String,
    pub args: Vec<String>,
    pub executed: bool,
    pub exit_code: Option<i32>,
    pub output: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogApp {
    pub name: String,
    pub id: String,
    pub category: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchEntry {
    pub name: String,
    pub id: String,
    pub version: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupDepsReport {
    pub winget_already_installed: bool,
    pub winget_available: bool,
    pub winget_version: Option<String>,
    pub installer_path: String,
    pub action_taken: String,
    pub executed: bool,
    pub exit_code: Option<i32>,
    pub message: String,
}

pub fn sort_and_dedup_packages(mut items: Vec<PackageEntry>) -> Vec<PackageEntry> {
    items.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.arch.cmp(&b.arch))
            .then_with(|| a.scope.cmp(&b.scope))
    });
    items.dedup_by(|a, b| {
        a.name.eq_ignore_ascii_case(&b.name)
            && a.version == b.version
            && a.arch == b.arch
            && a.scope == b.scope
    });
    items
}

pub fn filter_packages<'a>(
    items: &'a [PackageEntry],
    filter: Option<&str>,
    arch: Arch,
) -> Vec<&'a PackageEntry> {
    let needle = filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    items
        .iter()
        .filter(|pkg| {
            let arch_ok = match arch {
                Arch::All => true,
                Arch::X64 => pkg.arch.eq_ignore_ascii_case("x64"),
                Arch::X86 => pkg.arch.eq_ignore_ascii_case("x86"),
            };
            if !arch_ok {
                return false;
            }
            if let Some(ref q) = needle {
                pkg.name.to_ascii_lowercase().contains(q)
                    || pkg.publisher.to_ascii_lowercase().contains(q)
            } else {
                true
            }
        })
        .collect()
}

fn escape_csv(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        let escaped = value.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
    }
}

fn escape_md(value: &str) -> String {
    value
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

pub fn export_packages(items: &[&PackageEntry], format: ExportFormat) -> Result<String, String> {
    match format {
        ExportFormat::Json => {
            serde_json::to_string_pretty(items).map_err(|e| format!("JSON serialize error: {e}"))
        }
        ExportFormat::Csv => {
            let mut out = String::from(
                "name,version,publisher,arch,scope,install_date,install_location,quiet_uninstall_string\n",
            );
            for p in items {
                let row = [
                    escape_csv(&p.name),
                    escape_csv(&p.version),
                    escape_csv(&p.publisher),
                    escape_csv(&p.arch),
                    escape_csv(&p.scope),
                    escape_csv(&p.install_date),
                    escape_csv(&p.install_location),
                    escape_csv(&p.quiet_uninstall_string),
                ]
                .join(",");
                out.push_str(&row);
                out.push('\n');
            }
            Ok(out)
        }
        ExportFormat::Md => {
            let mut out = String::from(
                "| Name | Version | Publisher | Arch | Scope |\n| --- | --- | --- | --- | --- |\n",
            );
            for p in items {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    escape_md(&p.name),
                    escape_md(&p.version),
                    escape_md(&p.publisher),
                    escape_md(&p.arch),
                    escape_md(&p.scope),
                ));
            }
            Ok(out)
        }
    }
}

pub fn compute_inventory_digest(items: &[PackageEntry]) -> (String, u32) {
    let mut sha = Sha256::new();
    let mut crc = Crc32Hasher::new();

    for item in items {
        let line = format!(
            "{}|{}|{}|{}|{}\n",
            item.name, item.version, item.publisher, item.arch, item.scope
        );
        let bytes = line.as_bytes();
        sha.update(bytes);
        crc.update(bytes);
    }

    let hash = sha.finalize();
    let mut hex = String::with_capacity(64);
    for b in hash {
        hex.push_str(&format!("{b:02x}"));
    }
    (hex, crc.finalize())
}

pub fn parse_winget_upgrade_output(raw: &str) -> Vec<UpdateEntry> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut sep_idx = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.len() >= 10 && trimmed.chars().all(|c| c == '-') {
            sep_idx = Some(idx);
            break;
        }
    }

    let Some(sep) = sep_idx else {
        return Vec::new();
    };
    if sep == 0 {
        return Vec::new();
    }

    let header = lines[sep - 1];
    let col_id = header.find("Id");
    let col_ver = header.find("Version");
    let col_avail = header.find("Available");
    let col_src = header.find("Source");

    let mut updates = Vec::new();
    for line in &lines[sep + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.ends_with("upgrades available.")
            || trimmed.ends_with("upgrade available.")
            || trimmed.starts_with("The following packages")
        {
            continue;
        }

        if let (Some(i_id), Some(i_ver), Some(i_avail)) = (col_id, col_ver, col_avail) {
            let slice_str = |start: usize, end: Option<usize>| -> String {
                let bytes = line.as_bytes();
                if start >= bytes.len() {
                    return String::new();
                }
                let e = end.unwrap_or(bytes.len()).min(bytes.len());
                if e <= start {
                    return String::new();
                }
                String::from_utf8_lossy(&bytes[start..e]).trim().to_string()
            };

            let name = slice_str(0, Some(i_id));
            let id = slice_str(i_id, Some(i_ver));
            let installed_version = slice_str(i_ver, Some(i_avail));
            let available_version = slice_str(i_avail, col_src);
            let source = col_src
                .map(|s| slice_str(s, None))
                .unwrap_or_else(|| "winget".to_string());

            if !name.is_empty() && !id.is_empty() && !available_version.is_empty() {
                updates.push(UpdateEntry {
                    name,
                    id,
                    installed_version,
                    available_version,
                    source,
                });
                continue;
            }
        }

        // Fallback whitespace parsing if column offsets did not align
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 4 {
            let source = if parts.len() >= 5 {
                parts[parts.len() - 1].to_string()
            } else {
                "winget".to_string()
            };
            let avail_idx = if parts.len() >= 5 {
                parts.len() - 2
            } else {
                parts.len() - 1
            };
            let ver_idx = avail_idx - 1;
            let id_idx = ver_idx - 1;
            let name = parts[..id_idx].join(" ");
            updates.push(UpdateEntry {
                name,
                id: parts[id_idx].to_string(),
                installed_version: parts[ver_idx].to_string(),
                available_version: parts[avail_idx].to_string(),
                source,
            });
        }
    }

    updates
}

pub fn split_command_line(cmd: &str) -> (String, Vec<String>) {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return (String::new(), Vec::new());
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in trimmed.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    if tokens.is_empty() {
        (String::new(), Vec::new())
    } else {
        let exe = tokens.remove(0);
        (exe, tokens)
    }
}

pub fn build_install_command(id: &str, silent: bool) -> (String, Vec<String>) {
    let mut args = vec![
        "install".to_string(),
        "--id".to_string(),
        id.to_string(),
        "-e".to_string(),
        "--accept-package-agreements".to_string(),
        "--accept-source-agreements".to_string(),
    ];
    if silent {
        args.push("--silent".to_string());
    }
    ("winget".to_string(), args)
}

/// Builds a winget install command with an optional architecture selector.
pub fn build_install_command_for_arch(
    id: &str,
    silent: bool,
    arch: Arch,
) -> (String, Vec<String>) {
    let (cmd, mut args) = build_install_command(id, silent);
    if let Some(a) = arch.winget_architecture() {
        args.push("--architecture".to_string());
        args.push(a.to_string());
    }
    (cmd, args)
}

pub fn build_uninstall_plan(
    pkg: &PackageEntry,
    silent: bool,
) -> Result<(String, Vec<String>), String> {
    let raw = if silent && !pkg.quiet_uninstall_string.trim().is_empty() {
        pkg.quiet_uninstall_string.trim()
    } else if !pkg.uninstall_string.trim().is_empty() {
        pkg.uninstall_string.trim()
    } else {
        return Err(format!(
            "Package '{}' does not expose an uninstall command in the registry.",
            pkg.name
        ));
    };

    let (exe, mut args) = split_command_line(raw);
    if exe.is_empty() {
        return Err(format!(
            "Package '{}' has an empty uninstall command.",
            pkg.name
        ));
    }

    if silent && pkg.quiet_uninstall_string.trim().is_empty() {
        let lower_exe = exe.to_ascii_lowercase();
        if (lower_exe.ends_with("msiexec.exe") || lower_exe == "msiexec")
            && !args.iter().any(|a| a.to_ascii_lowercase().starts_with("/q"))
        {
            args.push("/qn".to_string());
            args.push("/norestart".to_string());
        }
    }

    Ok((exe, args))
}

pub fn built_in_catalog() -> Vec<CatalogApp> {
    let entries: &[(&str, &str, &str, &str)] = &[
        // Browsers
        ("Mozilla Firefox", "Mozilla.Firefox", "Browsers", "Fast, privacy-focused web browser"),
        ("Google Chrome", "Google.Chrome", "Browsers", "Popular Chromium-based web browser"),
        ("Brave Browser", "Brave.Brave", "Browsers", "Privacy browser with built-in ad blocker"),
        ("Vivaldi", "Vivaldi.Vivaldi", "Browsers", "Highly customizable power-user browser"),
        ("LibreWolf", "LibreWolf.LibreWolf", "Browsers", "Hardened Firefox fork focused on privacy"),
        // Dev Tools
        ("Git", "Git.Git", "Dev Tools", "Distributed version control system"),
        ("Visual Studio Code", "Microsoft.VisualStudioCode", "Dev Tools", "Extensible source code editor"),
        ("Python 3.12", "Python.Python.3.12", "Dev Tools", "Python programming language runtime"),
        ("Node.js LTS", "OpenJS.NodeJS.LTS", "Dev Tools", "JavaScript runtime built on V8"),
        ("Windows Terminal", "Microsoft.WindowsTerminal", "Dev Tools", "Modern tabbed terminal for Windows"),
        ("PowerShell 7", "Microsoft.PowerShell", "Dev Tools", "Cross-platform automation shell"),
        ("Notepad++", "Notepad++.Notepad++", "Dev Tools", "Lightweight source code & text editor"),
        ("WinSCP", "WinSCP.WinSCP", "Dev Tools", "SFTP, FTP, WebDAV, and SCP client"),
        // Media
        ("VLC media player", "VideoLAN.VLC", "Media", "Versatile open-source media player"),
        ("GIMP", "GIMP.GIMP", "Media", "GNU Image Manipulation Program"),
        ("OBS Studio", "OBSProject.OBSStudio", "Media", "Video recording and live streaming"),
        ("Audacity", "Audacity.Audacity", "Media", "Multi-track audio editor and recorder"),
        ("ShareX", "ShareX.ShareX", "Media", "Screen capture, file sharing, and productivity"),
        ("IrfanView", "IrfanSkiljan.IrfanView", "Media", "Fast compact image viewer and converter"),
        // Utilities
        ("7-Zip", "7zip.7zip", "Utilities", "High-compression file archiver"),
        ("Everything", "voidtools.Everything", "Utilities", "Instant local file name search engine"),
        ("Microsoft PowerToys", "Microsoft.PowerToys", "Utilities", "Windows power-user utilities suite"),
        ("Sysinternals Suite", "Microsoft.Sysinternals.Suite", "Utilities", "Advanced Windows system diagnostics"),
        ("WizTree", "AntibodySoftware.WizTree", "Utilities", "High-speed disk space analyzer"),
        ("Rufus", "Rufus.Rufus", "Utilities", "Bootable USB drive creator"),
        ("KeePassXC", "KeePassXCTeam.KeePassXC", "Utilities", "Offline cross-platform password manager"),
        // Runtimes
        (".NET Desktop Runtime 8", "Microsoft.DotNet.DesktopRuntime.8", "Runtimes", "Microsoft .NET 8 desktop runtime"),
        ("VC++ 2015-2022 Redist (x64)", "Microsoft.VCRedist.2015+.x64", "Runtimes", "Visual C++ 64-bit runtime libraries"),
        ("Eclipse Temurin JDK 21", "EclipseAdoptium.Temurin.21.JDK", "Runtimes", "OpenJDK 21 LTS Java development kit"),
        ("DirectX End-User Runtime", "Microsoft.DirectX", "Runtimes", "Legacy DirectX runtime components"),
    ];

    entries
        .iter()
        .map(|(name, id, cat, desc)| CatalogApp {
            name: (*name).to_string(),
            id: (*id).to_string(),
            category: (*cat).to_string(),
            description: (*desc).to_string(),
        })
        .collect()
}

pub fn filter_catalog(category: Option<&str>, query: Option<&str>) -> Vec<CatalogApp> {
    filter_catalog_with(&[], category, query)
}

/// Merges custom catalog entries with the built-in catalog (custom entries win on ID clash).
pub fn merge_catalog(custom: &[CatalogApp]) -> Vec<CatalogApp> {
    let mut merged: Vec<CatalogApp> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for app in custom {
        let id = app.id.trim();
        if id.is_empty() || seen.iter().any(|s| s.eq_ignore_ascii_case(id)) {
            continue;
        }
        seen.push(id.to_string());
        merged.push(app.clone());
    }
    for app in built_in_catalog() {
        if seen.iter().any(|s| s.eq_ignore_ascii_case(&app.id)) {
            continue;
        }
        seen.push(app.id.clone());
        merged.push(app);
    }
    merged
}

/// Filters the merged built-in + custom catalog by category and search query.
pub fn filter_catalog_with(
    custom: &[CatalogApp],
    category: Option<&str>,
    query: Option<&str>,
) -> Vec<CatalogApp> {
    let cat_needle = category
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(|s| s.to_ascii_lowercase());
    let q_needle = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    merge_catalog(custom)
        .into_iter()
        .filter(|app| {
            let cat_ok = cat_needle
                .as_ref()
                .is_none_or(|c| app.category.to_ascii_lowercase().contains(c));
            let q_ok = q_needle.as_ref().is_none_or(|q| {
                app.name.to_ascii_lowercase().contains(q)
                    || app.id.to_ascii_lowercase().contains(q)
                    || app.description.to_ascii_lowercase().contains(q)
            });
            cat_ok && q_ok
        })
        .collect()
}

/// Sanitizes and validates one custom catalog entry.
pub fn sanitize_catalog_app(app: &CatalogApp) -> Option<CatalogApp> {
    let id: String = app
        .id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        .collect();
    if id.is_empty() || id.len() > 200 {
        return None;
    }
    let name: String = app.name.trim().chars().take(120).collect();
    let category_raw: String = app.category.trim().chars().take(60).collect();
    let description: String = app.description.trim().chars().take(240).collect();
    Some(CatalogApp {
        name: if name.is_empty() {
            id.clone()
        } else {
            name
        },
        id,
        category: if category_raw.is_empty() {
            "Custom".to_string()
        } else {
            category_raw
        },
        description,
    })
}

/// Parses a JSON catalog file (array of apps, or `{ "apps": [...] }`).
pub fn parse_catalog_import(raw: &str) -> Result<Vec<CatalogApp>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid catalog JSON: {e}"))?;
    let arr = match val {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(obj) => obj
            .get("apps")
            .or_else(|| obj.get("catalog"))
            .and_then(|v| v.as_array())
            .cloned()
            .ok_or_else(|| "Catalog JSON object must contain an 'apps' array.".to_string())?,
        _ => return Err("Catalog JSON must be an array of app objects.".to_string()),
    };
    let mut out: Vec<CatalogApp> = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        if out.len() >= 500 {
            return Err("Catalog import is limited to 500 custom entries.".to_string());
        }
        let obj = item
            .as_object()
            .ok_or_else(|| format!("Catalog entry #{} is not an object.", idx + 1))?;
        let get = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
                    return s.to_string();
                }
            }
            String::new()
        };
        let raw_id = get(&["id", "winget_id", "package_id"]);
        let trimmed_id = raw_id.trim();
        if trimmed_id.is_empty()
            || trimmed_id.len() > 200
            || !trimmed_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        {
            return Err(format!(
                "Catalog entry #{} has an empty or invalid 'id' (allowed: letters, digits, '.', '-', '_', '+').",
                idx + 1
            ));
        }
        let raw_app = CatalogApp {
            id: raw_id,
            name: get(&["name", "label", "title"]),
            category: get(&["category", "group"]),
            description: get(&["description", "desc"]),
        };
        let Some(app) = sanitize_catalog_app(&raw_app) else {
            return Err(format!(
                "Catalog entry #{} has an empty or invalid 'id'.",
                idx + 1
            ));
        };
        if !out
            .iter()
            .any(|existing| existing.id.eq_ignore_ascii_case(&app.id))
        {
            out.push(app);
        }
    }
    Ok(out)
}

fn catalog_csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Formats the merged catalog as JSON, CSV or Markdown.
pub fn format_catalog_export(
    apps: &[CatalogApp],
    format: ExportFormat,
) -> Result<String, String> {
    match format {
        ExportFormat::Json => serde_json::to_string_pretty(apps)
            .map_err(|e| format!("Failed to serialize catalog: {e}")),
        ExportFormat::Csv => {
            let mut out = String::from("name,id,category,description\r\n");
            for app in apps {
                let row = [
                    catalog_csv_field(&app.name),
                    catalog_csv_field(&app.id),
                    catalog_csv_field(&app.category),
                    catalog_csv_field(&app.description),
                ];
                out.push_str(&row.join(","));
                out.push_str("\r\n");
            }
            Ok(out)
        }
        ExportFormat::Md => {
            let mut out = format!("# App Catalog\n\nTotal entries: {}\n\n", apps.len());
            out.push_str("| Name | Winget ID | Category | Description |\n");
            out.push_str("| --- | --- | --- | --- |\n");
            for app in apps {
                let clean = |s: &str| s.replace('|', "\\|").replace(['\r', '\n'], " ");
                out.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    clean(&app.name),
                    clean(&app.id),
                    clean(&app.category),
                    clean(&app.description)
                ));
            }
            Ok(out)
        }
    }
}

pub fn parse_winget_search_output(raw: &str) -> Vec<SearchEntry> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut sep_idx = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.len() >= 10 && trimmed.chars().all(|c| c == '-') {
            sep_idx = Some(idx);
            break;
        }
    }

    let Some(sep) = sep_idx else {
        return Vec::new();
    };
    if sep == 0 {
        return Vec::new();
    }

    let header = lines[sep - 1];
    let col_id = header.find("Id");
    let col_ver = header.find("Version");
    let col_match = header.find("Match");
    let col_src = header.find("Source");

    let mut results = Vec::new();
    for line in &lines[sep + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let (Some(i_id), Some(i_ver)) = (col_id, col_ver) {
            let slice_str = |start: usize, end: Option<usize>| -> String {
                let bytes = line.as_bytes();
                if start >= bytes.len() {
                    return String::new();
                }
                let e = end.unwrap_or(bytes.len()).min(bytes.len());
                if e <= start {
                    return String::new();
                }
                String::from_utf8_lossy(&bytes[start..e]).trim().to_string()
            };

            let ver_end = col_match.or(col_src);
            let name = slice_str(0, Some(i_id));
            let id = slice_str(i_id, Some(i_ver));
            let version = slice_str(i_ver, ver_end);
            let source = col_src
                .map(|s| slice_str(s, None))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "winget".to_string());

            if !name.is_empty() && !id.is_empty() {
                results.push(SearchEntry {
                    name,
                    id,
                    version,
                    source,
                });
                continue;
            }
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3 {
            let source = if parts.len() >= 4 {
                parts[parts.len() - 1].to_string()
            } else {
                "winget".to_string()
            };
            let ver_idx = if parts.len() >= 4 {
                parts.len() - 2
            } else {
                parts.len() - 1
            };
            let id_idx = ver_idx - 1;
            let name = parts[..id_idx].join(" ");
            results.push(SearchEntry {
                name,
                id: parts[id_idx].to_string(),
                version: parts[ver_idx].to_string(),
                source,
            });
        }
    }

    results
}

pub fn build_update_command(id: &str, silent: bool) -> (String, Vec<String>) {
    let mut args = vec![
        "upgrade".to_string(),
        "--id".to_string(),
        id.to_string(),
        "-e".to_string(),
        "--accept-package-agreements".to_string(),
        "--accept-source-agreements".to_string(),
    ];
    if silent {
        args.push("--silent".to_string());
    }
    ("winget".to_string(), args)
}

pub fn build_update_all_command(silent: bool) -> (String, Vec<String>) {
    let mut args = vec![
        "upgrade".to_string(),
        "--all".to_string(),
        "--include-unknown".to_string(),
        "--accept-package-agreements".to_string(),
        "--accept-source-agreements".to_string(),
    ];
    if silent {
        args.push("--silent".to_string());
    }
    ("winget".to_string(), args)
}

pub fn build_download_command(id: &str, cache_dir: &Path) -> (String, Vec<String>) {
    build_download_command_for_arch(id, cache_dir, Arch::All)
}

/// Builds a winget download command with an optional architecture selector.
pub fn build_download_command_for_arch(
    id: &str,
    cache_dir: &Path,
    arch: Arch,
) -> (String, Vec<String>) {
    let mut args = vec![
        "download".to_string(),
        "--id".to_string(),
        id.to_string(),
        "-e".to_string(),
        "-d".to_string(),
        cache_dir.display().to_string(),
        "--accept-package-agreements".to_string(),
        "--accept-source-agreements".to_string(),
    ];
    if let Some(a) = arch.winget_architecture() {
        args.push("--architecture".to_string());
        args.push(a.to_string());
    }
    ("winget".to_string(), args)
}

pub fn build_winget_uninstall_command(target: &str, silent: bool) -> (String, Vec<String>) {
    let mut args = vec!["uninstall".to_string()];
    if target.contains('.') && !target.contains(' ') {
        args.push("--id".to_string());
        args.push(target.to_string());
        args.push("-e".to_string());
    } else {
        args.push("--name".to_string());
        args.push(target.to_string());
    }
    args.push("--accept-source-agreements".to_string());
    if silent {
        args.push("--silent".to_string());
    }
    ("winget".to_string(), args)
}

pub fn build_schedule_command(mode: &str, exe_path: &str) -> Result<(String, Vec<String>), String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "daily" => Ok((
            "schtasks.exe".to_string(),
            vec![
                "/Create".to_string(),
                "/TN".to_string(),
                "PkgWatchAutoUpdate".to_string(),
                "/TR".to_string(),
                format!("\"{exe_path}\" update-all"),
                "/SC".to_string(),
                "DAILY".to_string(),
                "/ST".to_string(),
                "03:00".to_string(),
                "/F".to_string(),
            ],
        )),
        "weekly" => Ok((
            "schtasks.exe".to_string(),
            vec![
                "/Create".to_string(),
                "/TN".to_string(),
                "PkgWatchAutoUpdate".to_string(),
                "/TR".to_string(),
                format!("\"{exe_path}\" update-all"),
                "/SC".to_string(),
                "WEEKLY".to_string(),
                "/D".to_string(),
                "SUN".to_string(),
                "/ST".to_string(),
                "03:00".to_string(),
                "/F".to_string(),
            ],
        )),
        "off" | "disable" | "remove" => Ok((
            "schtasks.exe".to_string(),
            vec![
                "/Delete".to_string(),
                "/TN".to_string(),
                "PkgWatchAutoUpdate".to_string(),
                "/F".to_string(),
            ],
        )),
        other => Err(format!(
            "Invalid schedule mode '{other}'. Expected: daily, weekly, or off."
        )),
    }
}

pub fn build_restore_point_command(description: &str) -> (String, Vec<String>) {
    let safe_desc = description.replace('\'', "''");
    let script = format!(
        "Checkpoint-Computer -Description '{safe_desc}' -RestorePointType 'MODIFY_SETTINGS'"
    );
    (
        "powershell.exe".to_string(),
        vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            script,
        ],
    )
}

pub fn build_ensure_winget_command(msix_path: &Path) -> (String, Vec<String>) {
    let safe_path = msix_path.display().to_string().replace('\'', "''");
    let script = format!(
        "$ProgressPreference = 'SilentlyContinue'; \
         Invoke-WebRequest -Uri 'https://aka.ms/getwinget' -OutFile '{safe_path}' -UseBasicParsing; \
         Add-AppxPackage -Path '{safe_path}'"
    );
    (
        "powershell.exe".to_string(),
        vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            script,
        ],
    )
}

pub fn filter_excluded_updates<'a>(
    updates: &'a [UpdateEntry],
    excluded_ids: &[String],
) -> (Vec<&'a UpdateEntry>, Vec<&'a UpdateEntry>) {
    let mut to_update = Vec::new();
    let mut skipped = Vec::new();
    for entry in updates {
        if excluded_ids
            .iter()
            .any(|ex| ex.eq_ignore_ascii_case(entry.id.trim()))
        {
            skipped.push(entry);
        } else {
            to_update.push(entry);
        }
    }
    (to_update, skipped)
}

pub fn infer_process_names_for_package(id_or_name: &str) -> Vec<String> {
    let key = id_or_name.trim().to_ascii_lowercase();
    let known: &[(&str, &[&str])] = &[
        ("mozilla.firefox", &["firefox"]),
        ("google.chrome", &["chrome"]),
        ("brave.brave", &["brave"]),
        ("vivaldi.vivaldi", &["vivaldi"]),
        ("librewolf.librewolf", &["librewolf"]),
        ("microsoft.visualstudiocode", &["Code"]),
        ("notepad++.notepad++", &["notepad++"]),
        ("videolan.vlc", &["vlc"]),
        ("7zip.7zip", &["7zFM", "7zG"]),
        ("git.git", &["git", "git-bash"]),
        ("obsproject.obsstudio", &["obs64", "obs32"]),
        ("discord.discord", &["Discord"]),
        ("spotify.spotify", &["Spotify"]),
        ("zoom.zoom", &["Zoom"]),
        ("valve.steam", &["steam"]),
        ("voidtools.everything", &["Everything"]),
        ("microsoft.powertoys", &["PowerToys"]),
        ("sharex.sharex", &["ShareX"]),
        ("audacity.audacity", &["Audacity"]),
        ("gimp.gimp", &["gimp-2.10", "gimp"]),
        ("irfanskiljan.irfanview", &["i_view64", "i_view32"]),
        ("winscp.winscp", &["WinSCP"]),
        ("keepassxcteam.keepassxc", &["KeePassXC"]),
    ];

    for (pkg_id, procs) in known {
        if key == *pkg_id {
            return procs.iter().map(|s| (*s).to_string()).collect();
        }
    }

    let tail = id_or_name
        .trim()
        .rsplit('.')
        .next()
        .unwrap_or(id_or_name)
        .trim()
        .trim_end_matches(".exe");
    let sanitized: String = tail
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '+')
        .collect();
    if sanitized.is_empty() {
        Vec::new()
    } else {
        vec![sanitized]
    }
}

pub fn build_close_running_command(process_names: &[String]) -> (String, Vec<String>) {
    let mut names = Vec::new();
    for raw in process_names {
        let clean = raw.trim().trim_end_matches(".exe").replace('\'', "''");
        if !clean.is_empty()
            && !names
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&clean))
        {
            names.push(clean);
        }
    }
    let quoted_list = names
        .iter()
        .map(|n| format!("'{n}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "Get-Process -Name {quoted_list} -ErrorAction SilentlyContinue | Stop-Process -Force"
    );
    (
        "powershell.exe".to_string(),
        vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            script,
        ],
    )
}

/// Validates custom catalog entries: trims fields, drops invalid items, dedups by ID.
pub fn sanitize_custom_catalog(items: &[CatalogApp]) -> Vec<CatalogApp> {
    let mut out: Vec<CatalogApp> = Vec::new();
    for item in items {
        let Some(app) = sanitize_catalog_app(item) else {
            continue;
        };
        if out
            .iter()
            .any(|existing| existing.id.eq_ignore_ascii_case(&app.id))
        {
            continue;
        }
        out.push(app);
        if out.len() >= 500 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packages() -> Vec<PackageEntry> {
        vec![
            PackageEntry {
                name: "7-Zip 24.08 (x64)".into(),
                version: "24.08".into(),
                publisher: "Igor Pavlov".into(),
                arch: "x64".into(),
                scope: "machine".into(),
                install_date: "20250101".into(),
                install_location: r"C:\Program Files\7-Zip".into(),
                uninstall_string: r"C:\Program Files\7-Zip\Uninstall.exe".into(),
                quiet_uninstall_string: r#""C:\Program Files\7-Zip\Uninstall.exe" /S"#.into(),
                registry_key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\7-Zip"
                    .into(),
            },
            PackageEntry {
                name: "Legacy Tool".into(),
                version: "1.2.3".into(),
                publisher: "Acme Corp".into(),
                arch: "x86".into(),
                scope: "user".into(),
                install_date: "".into(),
                install_location: "".into(),
                uninstall_string: "MsiExec.exe /X{11111111-2222-3333-4444-555555555555}".into(),
                quiet_uninstall_string: "".into(),
                registry_key: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Legacy"
                    .into(),
            },
        ]
    }

    #[test]
    fn test_filter_by_name_publisher_and_arch() {
        let items = sample_packages();
        assert_eq!(filter_packages(&items, None, Arch::All).len(), 2);
        assert_eq!(filter_packages(&items, Some("pavlov"), Arch::All).len(), 1);
        assert_eq!(filter_packages(&items, None, Arch::X86).len(), 1);
        assert_eq!(filter_packages(&items, Some("7-zip"), Arch::X86).len(), 0);
    }

    #[test]
    fn test_export_formats() {
        let items = sample_packages();
        let refs: Vec<&PackageEntry> = items.iter().collect();

        let json = export_packages(&refs, ExportFormat::Json).unwrap();
        assert!(json.contains("7-Zip 24.08 (x64)"));

        let csv = export_packages(&refs, ExportFormat::Csv).unwrap();
        assert!(csv.starts_with("name,version,publisher,"));
        assert!(csv.contains("Igor Pavlov"));

        let md = export_packages(&refs, ExportFormat::Md).unwrap();
        assert!(md.contains("| Name | Version | Publisher | Arch | Scope |"));
        assert!(md.contains("| Legacy Tool | 1.2.3 | Acme Corp | x86 | user |"));
    }

    #[test]
    fn test_parse_winget_upgrade_output() {
        let raw = "\
Name               Id                     Version  Available Source
-------------------------------------------------------------------
Git                Git.Git                2.45.0   2.47.1    winget
Microsoft VS Code  Microsoft.VisualStudio 1.90.0   1.95.0    winget
2 upgrades available.
";
        let parsed = parse_winget_upgrade_output(raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "Git.Git");
        assert_eq!(parsed[0].available_version, "2.47.1");
        assert_eq!(parsed[1].name, "Microsoft VS Code");
    }

    #[test]
    fn test_command_building() {
        let (exe, args) = build_install_command("Git.Git", true);
        assert_eq!(exe, "winget");
        assert!(args.contains(&"--silent".to_string()));

        let items = sample_packages();
        let (u_exe, u_args) = build_uninstall_plan(&items[0], true).unwrap();
        assert_eq!(u_exe, r"C:\Program Files\7-Zip\Uninstall.exe");
        assert_eq!(u_args, vec!["/S".to_string()]);

        let (m_exe, m_args) = build_uninstall_plan(&items[1], true).unwrap();
        assert_eq!(m_exe, "MsiExec.exe");
        assert!(m_args.contains(&"/qn".to_string()));
    }

    #[test]
    fn test_digest_deterministic() {
        let items = sample_packages();
        let (h1, c1) = compute_inventory_digest(&items);
        let (h2, c2) = compute_inventory_digest(&items);
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_eq!(c1, c2);
    }

    #[test]
    fn test_catalog_and_search_parser() {
        let all = built_in_catalog();
        assert!(all.len() >= 25);
        let browsers = filter_catalog(Some("Browsers"), None);
        assert!(browsers.len() >= 4);
        let git = filter_catalog(None, Some("Git.Git"));
        assert_eq!(git.len(), 1);

        let raw_search = "\
Name               Id                      Version Source
---------------------------------------------------------
Mozilla Firefox    Mozilla.Firefox         134.0   winget
7-Zip              7zip.7zip               24.08   winget
";
        let parsed = parse_winget_search_output(raw_search);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "Mozilla.Firefox");
        assert_eq!(parsed[1].version, "24.08");
    }

    #[test]
    fn test_new_command_builders() {
        let (exe, args) = build_update_command("Git.Git", true);
        assert_eq!(exe, "winget");
        assert!(args.contains(&"upgrade".to_string()));
        assert!(args.contains(&"--silent".to_string()));

        let (_, all_args) = build_update_all_command(true);
        assert!(all_args.contains(&"--all".to_string()));
        assert!(all_args.contains(&"--include-unknown".to_string()));

        let (_, dl_args) = build_download_command("7zip.7zip", Path::new(r"C:\cache"));
        assert!(dl_args.contains(&"download".to_string()));
        assert!(dl_args.contains(&r"C:\cache".to_string()));

        let (sch_exe, sch_args) = build_schedule_command("daily", r"C:\pkgwatch.exe").unwrap();
        assert_eq!(sch_exe, "schtasks.exe");
        assert!(sch_args.contains(&"DAILY".to_string()));
        assert!(build_schedule_command("hourly", r"C:\pkgwatch.exe").is_err());

        let (rp_exe, rp_args) = build_restore_point_command("Before update");
        assert_eq!(rp_exe, "powershell.exe");
        assert!(rp_args.iter().any(|a| a.contains("Checkpoint-Computer")));

        let (ew_exe, ew_args) =
            build_ensure_winget_command(Path::new(r"C:\tools\Microsoft.DesktopAppInstaller.msixbundle"));
        assert_eq!(ew_exe, "powershell.exe");
        assert!(ew_args.iter().any(|a| a.contains("https://aka.ms/getwinget")));
        assert!(ew_args.iter().any(|a| a.contains("Add-AppxPackage")));
    }

    #[test]
    fn test_exclude_filter_and_close_running_builders() {
        let updates = vec![
            UpdateEntry {
                name: "Git".into(),
                id: "Git.Git".into(),
                installed_version: "2.45.0".into(),
                available_version: "2.47.1".into(),
                source: "winget".into(),
            },
            UpdateEntry {
                name: "Mozilla Firefox".into(),
                id: "Mozilla.Firefox".into(),
                installed_version: "133.0".into(),
                available_version: "134.0".into(),
                source: "winget".into(),
            },
        ];
        let excluded = vec!["git.git".to_string()];
        let (to_update, skipped) = filter_excluded_updates(&updates, &excluded);
        assert_eq!(to_update.len(), 1);
        assert_eq!(to_update[0].id, "Mozilla.Firefox");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].id, "Git.Git");

        let procs = infer_process_names_for_package("Microsoft.VisualStudioCode");
        assert_eq!(procs, vec!["Code"]);
        let fallback = infer_process_names_for_package("Acme.MyTool");
        assert_eq!(fallback, vec!["MyTool"]);

        let (cmd, args) = build_close_running_command(&["firefox".into(), "Code".into()]);
        assert_eq!(cmd, "powershell.exe");
        assert!(args.iter().any(|a| a.contains("Stop-Process -Force")));
        assert!(args.iter().any(|a| a.contains("'firefox','Code'")));
    }
}
