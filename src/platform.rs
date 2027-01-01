use crate::core::{
    build_close_running_command, build_ensure_winget_command, build_restore_point_command,
    build_schedule_command, build_uninstall_plan, build_update_all_command, build_update_command,
    build_winget_uninstall_command, filter_excluded_updates, parse_winget_search_output,
    parse_winget_upgrade_output, sort_and_dedup_packages, ActionPlan, PackageEntry, SearchEntry,
    SetupDepsReport, UpdateReport,
};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_SZ,
};

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

fn query_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wname = to_wide(value_name);
    let mut val_type: u32 = 0;
    let mut data_len: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    if status != ERROR_SUCCESS || data_len == 0 {
        return None;
    }
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return None;
    }

    let mut buf = vec![0u8; data_len as usize];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut data_len,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let u16_slice: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = from_wide_slice(&u16_slice);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn query_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wname = to_wide(value_name);
    let mut val_type: u32 = 0;
    let mut data = [0u8; 4];
    let mut data_len: u32 = 4;

    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            data.as_mut_ptr(),
            &mut data_len,
        )
    };
    if status == ERROR_SUCCESS && val_type == REG_DWORD && data_len == 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

fn scan_uninstall_hive(
    root: HKEY,
    root_label: &str,
    subkey_path: &str,
    sam_extra: u32,
    default_arch: &str,
    scope: &str,
    out: &mut Vec<PackageEntry>,
) {
    let wpath = to_wide(subkey_path);
    let mut parent_hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            root,
            wpath.as_ptr(),
            0,
            KEY_READ | sam_extra,
            &mut parent_hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return;
    }
    let _parent_guard = RegKeyGuard(parent_hkey);

    let mut index: u32 = 0;
    loop {
        let mut name_buf = [0u16; 512];
        let mut name_len: u32 = name_buf.len() as u32;
        let enum_status = unsafe {
            RegEnumKeyExW(
                parent_hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if enum_status == ERROR_NO_MORE_ITEMS {
            break;
        }
        index += 1;
        if enum_status != ERROR_SUCCESS || name_len == 0 {
            continue;
        }

        let subkey_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let mut wsub = Vec::with_capacity(name_len as usize + 1);
        wsub.extend_from_slice(&name_buf[..name_len as usize]);
        wsub.push(0);

        let mut item_hkey: HKEY = std::ptr::null_mut();
        let open_status = unsafe {
            RegOpenKeyExW(
                parent_hkey,
                wsub.as_ptr(),
                0,
                KEY_READ | sam_extra,
                &mut item_hkey,
            )
        };
        if open_status != ERROR_SUCCESS {
            continue;
        }
        let _item_guard = RegKeyGuard(item_hkey);

        if query_reg_dword(item_hkey, "SystemComponent") == Some(1) {
            continue;
        }
        if query_reg_string(item_hkey, "ParentKeyName").is_some() {
            continue;
        }
        if let Some(release_type) = query_reg_string(item_hkey, "ReleaseType") {
            let rt = release_type.to_ascii_lowercase();
            if rt == "update" || rt == "hotfix" || rt == "security update" {
                continue;
            }
        }

        let Some(display_name) = query_reg_string(item_hkey, "DisplayName") else {
            continue;
        };

        let install_location = query_reg_string(item_hkey, "InstallLocation").unwrap_or_default();
        let arch = if scope == "user" && install_location.to_ascii_lowercase().contains("(x86)") {
            "x86".to_string()
        } else {
            default_arch.to_string()
        };

        out.push(PackageEntry {
            name: display_name,
            version: query_reg_string(item_hkey, "DisplayVersion").unwrap_or_default(),
            publisher: query_reg_string(item_hkey, "Publisher").unwrap_or_default(),
            arch,
            scope: scope.to_string(),
            install_date: query_reg_string(item_hkey, "InstallDate").unwrap_or_default(),
            install_location,
            uninstall_string: query_reg_string(item_hkey, "UninstallString").unwrap_or_default(),
            quiet_uninstall_string: query_reg_string(item_hkey, "QuietUninstallString")
                .unwrap_or_default(),
            registry_key: format!(r"{root_label}\{subkey_path}\{subkey_name}"),
        });
    }
}

pub fn scan_installed_packages() -> Result<Vec<PackageEntry>, String> {
    let mut items = Vec::new();

    scan_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        KEY_WOW64_64KEY,
        "x64",
        "machine",
        &mut items,
    );
    scan_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        KEY_WOW64_32KEY,
        "x86",
        "machine",
        &mut items,
    );
    scan_uninstall_hive(
        HKEY_CURRENT_USER,
        "HKCU",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        0,
        "x64",
        "user",
        &mut items,
    );

    Ok(sort_and_dedup_packages(items))
}

pub fn winget_version() -> Option<String> {
    let ver_out = Command::new("winget")
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match ver_out {
        Ok(out) if out.status.success() => {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if v.is_empty() {
                None
            } else {
                Some(v)
            }
        }
        _ => None,
    }
}

pub fn default_tools_dir() -> Result<PathBuf, String> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| "APPDATA environment variable is not set.".to_string())?;
    Ok(PathBuf::from(appdata).join("pkgwatch").join("tools"))
}

pub fn default_cache_dir() -> Result<PathBuf, String> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| "APPDATA environment variable is not set.".to_string())?;
    Ok(PathBuf::from(appdata).join("pkgwatch").join("cache"))
}

pub fn ensure_winget(dry_run: bool) -> Result<SetupDepsReport, String> {
    let tools_dir = default_tools_dir()?;
    let msix_path = tools_dir.join("Microsoft.DesktopAppInstaller.msixbundle");

    if let Some(ver) = winget_version() {
        return Ok(SetupDepsReport {
            winget_already_installed: true,
            winget_available: true,
            winget_version: Some(ver.clone()),
            installer_path: msix_path.display().to_string(),
            action_taken: "none".to_string(),
            executed: false,
            exit_code: Some(0),
            message: format!("winget is already installed ({ver})."),
        });
    }

    let (cmd, args) = build_ensure_winget_command(&msix_path);
    if dry_run {
        return Ok(SetupDepsReport {
            winget_already_installed: false,
            winget_available: false,
            winget_version: None,
            installer_path: msix_path.display().to_string(),
            action_taken: format!("{cmd} {}", args.join(" ")),
            executed: false,
            exit_code: None,
            message: "Dry-run mode: winget missing; download and Add-AppxPackage command prepared."
                .to_string(),
        });
    }

    fs::create_dir_all(&tools_dir)
        .map_err(|e| format!("Failed to create tools directory '{}': {e}", tools_dir.display()))?;

    let plan = execute_or_dry_run("setup-deps", "winget", true, cmd, args, false);
    let post_ver = winget_version();
    let avail = post_ver.is_some();
    let msg = if let Some(ref v) = post_ver {
        format!("Successfully installed winget ({v}).")
    } else if plan.output.is_empty() {
        "Attempted to install Microsoft App Installer; winget still not detected on PATH."
            .to_string()
    } else {
        format!("App Installer setup finished: {}", plan.output)
    };

    Ok(SetupDepsReport {
        winget_already_installed: false,
        winget_available: avail,
        winget_version: post_ver,
        installer_path: msix_path.display().to_string(),
        action_taken: "download_and_add_appx".to_string(),
        executed: plan.executed,
        exit_code: plan.exit_code,
        message: msg,
    })
}

pub fn check_winget_updates() -> UpdateReport {
    let Some(winget_version) = winget_version() else {
        return UpdateReport {
            winget_available: false,
            winget_version: None,
            updates: Vec::new(),
            message: "winget is not installed or not available on PATH. Run 'pkgwatch setup-deps' or click 'Auto-Setup Winget'.".to_string(),
        };
    };

    let up_out = Command::new("winget")
        .args([
            "upgrade",
            "--include-unknown",
            "--accept-source-agreements",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match up_out {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let updates = parse_winget_upgrade_output(&stdout);
            let message = if updates.is_empty() {
                "All checked winget packages are up to date (or no upgrades reported)."
                    .to_string()
            } else {
                format!("Found {} available package update(s).", updates.len())
            };
            UpdateReport {
                winget_available: true,
                winget_version: Some(winget_version),
                updates,
                message,
            }
        }
        Err(e) => UpdateReport {
            winget_available: false,
            winget_version: Some(winget_version),
            updates: Vec::new(),
            message: format!("Failed to invoke winget upgrade: {e}"),
        },
    }
}

pub fn search_winget_packages(query: &str) -> Result<Vec<SearchEntry>, String> {
    if winget_version().is_none() {
        return Err(
            "winget is not available. Run 'pkgwatch setup-deps' to install it.".to_string(),
        );
    }
    let out = Command::new("winget")
        .args(["search", query, "--accept-source-agreements"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to run winget search: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_winget_search_output(&stdout))
}

pub fn run_install(id: &str, silent: bool, dry_run: bool) -> ActionPlan {
    run_install_arch(id, silent, dry_run, crate::core::Arch::All)
}

/// Installs a package with an optional architecture preference.
pub fn run_install_arch(
    id: &str,
    silent: bool,
    dry_run: bool,
    arch: crate::core::Arch,
) -> ActionPlan {
    let (cmd, args) = crate::core::build_install_command_for_arch(id, silent, arch);
    execute_or_dry_run("install", id, silent, cmd, args, dry_run)
}

pub fn run_update(id: &str, silent: bool, dry_run: bool) -> ActionPlan {
    let (cmd, args) = build_update_command(id, silent);
    execute_or_dry_run("update", id, silent, cmd, args, dry_run)
}

pub fn run_update_all(silent: bool, dry_run: bool, excluded_ids: &[String]) -> ActionPlan {
    if excluded_ids.is_empty() {
        let (cmd, args) = build_update_all_command(silent);
        return execute_or_dry_run("update-all", "all", silent, cmd, args, dry_run);
    }

    let report = check_winget_updates();
    if !report.winget_available {
        return ActionPlan {
            action: "update-all".to_string(),
            target: "all".to_string(),
            silent,
            command: "winget".to_string(),
            args: Vec::new(),
            executed: false,
            exit_code: None,
            output: report.message,
        };
    }

    let (to_update, skipped) = filter_excluded_updates(&report.updates, excluded_ids);
    let skipped_ids: Vec<String> = skipped.iter().map(|u| u.id.clone()).collect();

    if to_update.is_empty() {
        let msg = if skipped_ids.is_empty() {
            "All checked winget packages are up to date.".to_string()
        } else {
            format!(
                "No non-excluded updates available (skipped {} excluded: {}).",
                skipped_ids.len(),
                skipped_ids.join(", ")
            )
        };
        return ActionPlan {
            action: "update-all".to_string(),
            target: "all".to_string(),
            silent,
            command: "winget".to_string(),
            args: Vec::new(),
            executed: false,
            exit_code: Some(0),
            output: msg,
        };
    }

    if dry_run {
        let planned: Vec<String> = to_update.iter().map(|u| u.id.clone()).collect();
        let mut msg = format!(
            "Dry-run mode: would update {} package(s): {}",
            planned.len(),
            planned.join(", ")
        );
        if !skipped_ids.is_empty() {
            msg.push_str(&format!(
                "; skipped {} excluded: {}",
                skipped_ids.len(),
                skipped_ids.join(", ")
            ));
        }
        return ActionPlan {
            action: "update-all".to_string(),
            target: "all".to_string(),
            silent,
            command: "winget".to_string(),
            args: vec!["upgrade".to_string(), "--id".to_string(), planned.join(",")],
            executed: false,
            exit_code: None,
            output: msg,
        };
    }

    let mut outputs = Vec::new();
    if !skipped_ids.is_empty() {
        outputs.push(format!(
            "Skipped {} excluded package(s): {}",
            skipped_ids.len(),
            skipped_ids.join(", ")
        ));
    }
    let mut overall_code = Some(0);
    for entry in &to_update {
        let plan = run_update(&entry.id, silent, false);
        if plan.exit_code != Some(0) {
            overall_code = plan.exit_code.or(Some(1));
        }
        outputs.push(format!(
            "[{}] exit={:?}: {}",
            entry.id, plan.exit_code, plan.output
        ));
    }

    ActionPlan {
        action: "update-all".to_string(),
        target: "all".to_string(),
        silent,
        command: "winget".to_string(),
        args: to_update.iter().map(|u| u.id.clone()).collect(),
        executed: true,
        exit_code: overall_code,
        output: outputs.join("\n"),
    }
}

pub fn run_close_running(process_names: &[String], target: &str, dry_run: bool) -> ActionPlan {
    if process_names.is_empty() {
        return ActionPlan {
            action: "close-running".to_string(),
            target: target.to_string(),
            silent: true,
            command: "powershell.exe".to_string(),
            args: Vec::new(),
            executed: false,
            exit_code: Some(0),
            output: "No target process names identified to close.".to_string(),
        };
    }
    let (cmd, args) = build_close_running_command(process_names);
    execute_or_dry_run("close-running", target, true, cmd, args, dry_run)
}

pub fn run_download(
    id: &str,
    cache_dir: Option<PathBuf>,
    dry_run: bool,
) -> Result<ActionPlan, String> {
    run_download_arch(id, cache_dir, dry_run, crate::core::Arch::All)
}

/// Downloads an installer with an optional architecture preference.
pub fn run_download_arch(
    id: &str,
    cache_dir: Option<PathBuf>,
    dry_run: bool,
    arch: crate::core::Arch,
) -> Result<ActionPlan, String> {
    let dir = match cache_dir {
        Some(d) => d,
        None => default_cache_dir()?,
    };
    if !dry_run {
        fs::create_dir_all(&dir).map_err(|e| {
            format!(
                "Failed to create cache directory '{}': {e}",
                dir.display()
            )
        })?;
    }
    let (cmd, args) = crate::core::build_download_command_for_arch(id, &dir, arch);
    Ok(execute_or_dry_run("download", id, true, cmd, args, dry_run))
}

/// Plans or runs a system shutdown after a successful update (`shutdown /s /t 0`).
pub fn initiate_shutdown(dry_run: bool) -> ActionPlan {
    execute_or_dry_run(
        "shutdown",
        "host",
        true,
        "shutdown".to_string(),
        vec!["/s".to_string(), "/t".to_string(), "0".to_string()],
        dry_run,
    )
}

pub fn run_uninstall(
    pkg: &PackageEntry,
    silent: bool,
    dry_run: bool,
) -> Result<ActionPlan, String> {
    let (cmd, args) = build_uninstall_plan(pkg, silent)?;
    Ok(execute_or_dry_run(
        "uninstall",
        &pkg.name,
        silent,
        cmd,
        args,
        dry_run,
    ))
}

pub fn run_winget_uninstall(target: &str, silent: bool, dry_run: bool) -> ActionPlan {
    let (cmd, args) = build_winget_uninstall_command(target, silent);
    execute_or_dry_run("uninstall", target, silent, cmd, args, dry_run)
}

pub fn run_schedule(mode: &str, dry_run: bool) -> Result<ActionPlan, String> {
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "pkgwatch.exe".to_string());
    let (cmd, args) = build_schedule_command(mode, &exe_path)?;
    Ok(execute_or_dry_run(
        "schedule",
        mode,
        true,
        cmd,
        args,
        dry_run,
    ))
}

pub fn run_restore_point(description: &str, dry_run: bool) -> ActionPlan {
    let (cmd, args) = build_restore_point_command(description);
    execute_or_dry_run(
        "restore-point",
        description,
        true,
        cmd,
        args,
        dry_run,
    )
}

fn execute_or_dry_run(
    action: &str,
    target: &str,
    silent: bool,
    command: String,
    args: Vec<String>,
    dry_run: bool,
) -> ActionPlan {
    if dry_run {
        return ActionPlan {
            action: action.to_string(),
            target: target.to_string(),
            silent,
            command,
            args,
            executed: false,
            exit_code: None,
            output: "Dry-run mode: command prepared without execution.".to_string(),
        };
    }

    match Command::new(&command)
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.trim().is_empty() {
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(err.trim());
            }
            ActionPlan {
                action: action.to_string(),
                target: target.to_string(),
                silent,
                command,
                args,
                executed: true,
                exit_code: out.status.code(),
                output: combined.trim().to_string(),
            }
        }
        Err(e) => ActionPlan {
            action: action.to_string(),
            target: target.to_string(),
            silent,
            command,
            args,
            executed: false,
            exit_code: None,
            output: format!("Failed to execute command: {e}"),
        },
    }
}
