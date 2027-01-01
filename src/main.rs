use pkgwatch::core::{
    compute_inventory_digest, export_packages, filter_excluded_updates, filter_packages,
    infer_process_names_for_package, ActionPlan, Arch, ExportFormat,
};
use pkgwatch::{core, platform, state};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize)]
struct CheckReport {
    status: &'static str,
    version: &'static str,
    installed_count: usize,
    x64_count: usize,
    x86_count: usize,
    winget_available: bool,
    winget_version: Option<String>,
    inventory_sha256: String,
    inventory_crc32: u32,
}

#[derive(Serialize)]
struct SelftestReport {
    status: &'static str,
    checks_passed: usize,
    registry_entries_found: usize,
    details: Vec<String>,
}

fn print_usage() {
    println!(
        "pkgwatch {VERSION} - Windows software inventory, patch manager & silent installer\n\n\
USAGE:\n  \
  pkgwatch [--json] <COMMAND> [OPTIONS]\n  \
  pkgwatch [--json] --version | --check | --selftest\n\n\
COMMANDS:\n  \
  setup-deps [--dry-run]                          Check/install winget via App Installer\n  \
  list [--filter <text>] [--arch all|x64|x86]     Scan Windows Uninstall registry keys\n  \
  updates                                         Check available updates via winget\n  \
  update <id> [--silent] [--close-running] [--restore-point] [--shutdown] [--dry-run]\n                                                  Update a single package via winget\n  \
  update-all [--silent] [--close-running] [--restore-point] [--shutdown] [--dry-run]\n                                                  Update all non-excluded outdated packages\n  \
  exclude-add <id>                                Exclude package ID from update-all\n  \
  exclude-remove <id>                             Remove package ID from exclude list\n  \
  exclude-list                                    List excluded package IDs\n  \
  catalog [--category <cat>] [--filter <text>]    List built-in + custom curated app catalog\n  \
  catalog-export <file> [--format json|csv|md]    Export the merged app catalog\n  \
  catalog-import <file>                           Import custom apps into state.json\n  \
  catalog-remove <id>                             Remove a custom catalog entry from state.json\n  \
  search <query>                                  Search packages via winget\n  \
  install <id> [--silent] [--arch x86|x64|default] [--dry-run]\n                                                  Install package via winget\n  \
  download <id> [--dir <path>] [--arch x86|x64|default] [--dry-run]\n                                                  Download installer to local cache\n  \
  uninstall <name> [--silent] [--dry-run]         Uninstall via registry or winget\n  \
  schedule <daily|weekly|off> [--dry-run]         Configure scheduled auto-updates\n  \
  restore-point [--description <text>] [--dry-run] Create a Windows System Restore Point\n  \
  export <file> [--format json|csv|md]            Export inventory to JSON, CSV, or Markdown\n\n\
FLAGS:\n  \
  --json       Emit structured JSON output\n  \
  --version    Print version information\n  \
  --check      Run non-destructive inventory & winget health check\n  \
  --selftest   Run built-in self-test suite (never writes state)\n  \
  -h, --help   Show this help message"
    );
}

fn run_check(json_out: bool) -> Result<(), String> {
    let items = platform::scan_installed_packages()?;
    let x64_count = items
        .iter()
        .filter(|p| p.arch.eq_ignore_ascii_case("x64"))
        .count();
    let x86_count = items
        .iter()
        .filter(|p| p.arch.eq_ignore_ascii_case("x86"))
        .count();
    let (sha256, crc32) = compute_inventory_digest(&items);
    let winget = platform::check_winget_updates();

    let report = CheckReport {
        status: "ok",
        version: VERSION,
        installed_count: items.len(),
        x64_count,
        x86_count,
        winget_available: winget.winget_available,
        winget_version: winget.winget_version,
        inventory_sha256: sha256,
        inventory_crc32: crc32,
    };

    if json_out {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "pkgwatch {VERSION} check: OK\n  \
             Installed packages : {} (x64: {}, x86: {})\n  \
             winget available   : {} ({})\n  \
             Inventory SHA-256  : {}\n  \
             Inventory CRC32    : {:08x}",
            report.installed_count,
            report.x64_count,
            report.x86_count,
            report.winget_available,
            report.winget_version.as_deref().unwrap_or("unavailable"),
            report.inventory_sha256,
            report.inventory_crc32
        );
    }
    Ok(())
}

fn run_selftest(json_out: bool) -> Result<(), String> {
    let mut details = Vec::new();

    // 1. Registry scan
    let items = platform::scan_installed_packages()?;
    details.push(format!("registry_scan: {} entries", items.len()));

    // 2. Filtering & export
    let filtered = filter_packages(&items, None, Arch::All);
    let json_exp = export_packages(&filtered, ExportFormat::Json)?;
    let csv_exp = export_packages(&filtered, ExportFormat::Csv)?;
    let md_exp = export_packages(&filtered, ExportFormat::Md)?;
    if csv_exp.is_empty() || md_exp.is_empty() || json_exp.is_empty() {
        return Err("Export produced empty output".to_string());
    }
    details.push("export_formats: json/csv/md ok".to_string());

    // 3. Winget parser
    let sample_winget = "\
Name    Id          Version Available Source
--------------------------------------------
Git     Git.Git     2.45.0  2.47.1    winget
";
    let parsed = core::parse_winget_upgrade_output(sample_winget);
    if parsed.len() != 1 || parsed[0].id != "Git.Git" {
        return Err("parse_winget_upgrade_output failed".to_string());
    }
    details.push("winget_parser: ok".to_string());

    // 4. Built-in catalog & search parser
    let cat = core::built_in_catalog();
    if cat.len() < 25 {
        return Err("built_in_catalog returned fewer than 25 apps".to_string());
    }
    let sample_search = "\
Name    Id          Version Source
----------------------------------
7-Zip   7zip.7zip   24.08   winget
";
    let search_parsed = core::parse_winget_search_output(sample_search);
    if search_parsed.len() != 1 || search_parsed[0].id != "7zip.7zip" {
        return Err("parse_winget_search_output failed".to_string());
    }
    details.push(format!("catalog_and_search: {} apps ok", cat.len()));

    // 5. Digest & state sanitize + no-write guard
    let (sha, crc) = compute_inventory_digest(&items);
    if sha.len() != 64 || (items.is_empty() && crc != 0) {
        return Err("compute_inventory_digest failed".to_string());
    }
    let mut st = state::AppState {
        last_arch: "invalid".to_string(),
        ..state::AppState::default()
    };
    st.sanitize();
    if st.last_arch != "all" {
        return Err("AppState::sanitize failed".to_string());
    }
    state::save_state(&st, true)?;
    details.push("state_sanitize_and_guard: ok".to_string());

    // 6. Custom catalog import/export + arch + shutdown plan
    let imported = core::parse_catalog_import(
        r#"[{"name":"Example App","id":"Example.App","category":"Custom","description":"demo"}]"#,
    )?;
    if imported.len() != 1 || imported[0].id != "Example.App" {
        return Err("parse_catalog_import failed".to_string());
    }
    let (added, updated) = st.upsert_catalog(imported.clone());
    if added != 1 || updated != 0 || st.custom_catalog.len() != 1 {
        return Err("upsert_catalog failed".to_string());
    }
    let merged = core::merge_catalog(&st.custom_catalog);
    let filtered_cat = core::filter_catalog_with(&st.custom_catalog, Some("Custom"), Some("example"));
    if merged.len() <= cat.len() || filtered_cat.len() != 1 {
        return Err("merge/filter custom catalog failed".to_string());
    }
    if core::format_catalog_export(&merged, ExportFormat::Csv)?.is_empty()
        || core::format_catalog_export(&merged, ExportFormat::Md)?.is_empty()
        || core::format_catalog_export(&merged, ExportFormat::Json)?.is_empty()
    {
        return Err("format_catalog_export produced empty output".to_string());
    }
    let (_, arch_args) = core::build_install_command_for_arch("Git.Git", true, Arch::X64);
    if !arch_args.windows(2).any(|w| w[0] == "--architecture" && w[1] == "x64") {
        return Err("build_install_command_for_arch failed".to_string());
    }
    let (_, def_args) = core::build_install_command_for_arch("Git.Git", false, Arch::All);
    if def_args.iter().any(|a| a == "--architecture") {
        return Err("default arch should not pass --architecture".to_string());
    }
    let sd = platform::initiate_shutdown(true);
    if sd.command != "shutdown" || !sd.args.contains(&"/s".to_string()) || sd.executed {
        return Err("initiate_shutdown dry-run failed".to_string());
    }
    let (_, dl_arch) = core::build_download_command_for_arch("7zip.7zip", std::path::Path::new(r"C:\cache"), Arch::X86);
    if !dl_arch.windows(2).any(|w| w[0] == "--architecture" && w[1] == "x86") {
        return Err("build_download_command_for_arch failed".to_string());
    }
    if core::parse_catalog_import(r#"[{"name":"Bad App","id":"bad id"}]"#).is_ok() {
        return Err("parse_catalog_import accepted an invalid id".to_string());
    }
    let mut rem_state = state::AppState::default();
    let _ = rem_state.upsert_catalog(imported.clone());
    if !rem_state.remove_catalog("example.app") || !rem_state.custom_catalog.is_empty() {
        return Err("remove_catalog failed".to_string());
    }
    details.push("catalog_custom_arch_shutdown: ok".to_string());

    let report = SelftestReport {
        status: "pass",
        checks_passed: details.len(),
        registry_entries_found: items.len(),
        details,
    };

    if json_out {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "pkgwatch {VERSION} selftest: PASS ({} checks, {} registry entries)",
            report.checks_passed, report.registry_entries_found
        );
        for d in &report.details {
            println!("  - {d}");
        }
    }
    Ok(())
}

fn cmd_list(args: &[String], json_out: bool) -> Result<(), String> {
    let mut filter: Option<String> = None;
    let mut arch = Arch::All;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--filter" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--filter requires a value".to_string())?;
                filter = Some(val.clone());
            }
            "--arch" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--arch requires a value".to_string())?;
                arch = Arch::parse(val)?;
            }
            other => return Err(format!("Unknown option for 'list': {other}")),
        }
        i += 1;
    }

    let items = platform::scan_installed_packages()?;
    let matched = filter_packages(&items, filter.as_deref(), arch);
    let (sha, crc) = compute_inventory_digest(&items);

    let mut st = state::load_state();
    st.last_filter = filter.clone().unwrap_or_default();
    st.last_arch = arch.as_str().to_string();
    st.last_scan_count = matched.len();
    st.last_inventory_sha256 = sha;
    st.last_inventory_crc32 = crc;
    let _ = state::save_state(&st, false);

    if json_out {
        let s = serde_json::to_string_pretty(&matched)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "{:<44} {:<18} {:<24} {:<5} Scope",
            "Name", "Version", "Publisher", "Arch"
        );
        println!("{}", "-".repeat(104));
        for p in &matched {
            let name = if p.name.chars().count() > 42 {
                format!("{}...", p.name.chars().take(39).collect::<String>())
            } else {
                p.name.clone()
            };
            let ver = if p.version.chars().count() > 16 {
                format!("{}...", p.version.chars().take(13).collect::<String>())
            } else {
                p.version.clone()
            };
            let pub_str = if p.publisher.chars().count() > 22 {
                format!("{}...", p.publisher.chars().take(19).collect::<String>())
            } else {
                p.publisher.clone()
            };
            println!(
                "{:<44} {:<18} {:<24} {:<5} {}",
                name, ver, pub_str, p.arch, p.scope
            );
        }
        println!("\nTotal: {} package(s)", matched.len());
    }
    Ok(())
}

fn cmd_updates(args: &[String], json_out: bool) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("Unexpected argument for 'updates': {}", args[0]));
    }
    let report = platform::check_winget_updates();

    let mut st = state::load_state();
    st.last_update_count = report.updates.len();
    let _ = state::save_state(&st, false);

    if json_out {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!("{}", report.message);
        if let Some(v) = &report.winget_version {
            println!("winget version: {v}");
        }
        if !report.updates.is_empty() {
            println!(
                "\n{:<34} {:<30} {:<14} {:<14} Source",
                "Name", "Id", "Installed", "Available"
            );
            println!("{}", "-".repeat(104));
            for u in &report.updates {
                println!(
                    "{:<34} {:<30} {:<14} {:<14} {}",
                    u.name, u.id, u.installed_version, u.available_version, u.source
                );
            }
        }
    }
    Ok(())
}

fn cmd_export(args: &[String], json_out: bool) -> Result<(), String> {
    let mut file_arg: Option<PathBuf> = None;
    let mut format_arg: Option<ExportFormat> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--format requires a value".to_string())?;
                format_arg = Some(ExportFormat::parse(val)?);
            }
            arg if arg.starts_with('-') => {
                return Err(format!("Unknown option for 'export': {arg}"));
            }
            path_str => {
                if file_arg.is_some() {
                    return Err(format!("Unexpected extra argument: {path_str}"));
                }
                file_arg = Some(PathBuf::from(path_str));
            }
        }
        i += 1;
    }

    let path = file_arg.ok_or_else(|| "export requires <file> path".to_string())?;
    let format = format_arg.unwrap_or_else(|| ExportFormat::from_path(&path));

    let items = platform::scan_installed_packages()?;
    let refs: Vec<&core::PackageEntry> = items.iter().collect();
    let content = export_packages(&refs, format)?;
    fs::write(&path, &content).map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;

    let mut st = state::load_state();
    st.last_export_format = format.as_str().to_string();
    st.last_scan_count = items.len();
    let _ = state::save_state(&st, false);

    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "status": "ok",
                "file": path.display().to_string(),
                "format": format.as_str(),
                "count": items.len()
            })
        );
    } else {
        println!(
            "Exported {} package(s) as {} to {}",
            items.len(),
            format.as_str(),
            path.display()
        );
    }
    Ok(())
}

fn cmd_install(args: &[String], json_out: bool) -> Result<(), String> {
    let mut id: Option<String> = None;
    let mut silent = false;
    let mut dry_run = false;
    let mut arch = Arch::All;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--silent" => silent = true,
            "--dry-run" => dry_run = true,
            "--arch" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--arch requires x86|x64|default".to_string())?;
                arch = Arch::parse(val)?;
            }
            a if a.starts_with('-') => return Err(format!("Unknown option for 'install': {a}")),
            val => {
                if id.is_some() {
                    return Err(format!("Unexpected extra argument: {val}"));
                }
                id = Some(val.to_string());
            }
        }
        i += 1;
    }

    let pkg_id = id.ok_or_else(|| "install requires <id>".to_string())?;
    let plan = platform::run_install_arch(
        &pkg_id,
        silent,
        dry_run || state::is_test_mode(),
        arch,
    );

    if json_out {
        let s = serde_json::to_string_pretty(&plan)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "Install '{}' (silent={}, executed={}): {} {}",
            plan.target,
            plan.silent,
            plan.executed,
            plan.command,
            plan.args.join(" ")
        );
        if !plan.output.is_empty() {
            println!("{}", plan.output);
        }
    }
    Ok(())
}

fn print_action_plan(label: &str, plan: &ActionPlan, json_out: bool) -> Result<(), String> {
    if json_out {
        let s = serde_json::to_string_pretty(plan)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "{label} '{}' (silent={}, executed={}): {} {}",
            plan.target,
            plan.silent,
            plan.executed,
            plan.command,
            plan.args.join(" ")
        );
        if !plan.output.is_empty() {
            println!("{}", plan.output);
        }
    }
    Ok(())
}

fn cmd_setup_deps(args: &[String], json_out: bool) -> Result<(), String> {
    let mut dry_run = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown option for 'setup-deps': {other}")),
        }
    }
    let report = platform::ensure_winget(dry_run || state::is_test_mode())?;
    if json_out {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "winget available : {}\n\
             winget version   : {}\n\
             action taken     : {}\n\
             installer path   : {}\n\
             message          : {}",
            report.winget_available,
            report.winget_version.as_deref().unwrap_or("unavailable"),
            report.action_taken,
            report.installer_path,
            report.message
        );
    }
    Ok(())
}

fn emit_update_bundle(
    label: &str,
    rp_plan: Option<ActionPlan>,
    cr_plan: Option<ActionPlan>,
    update_plan: ActionPlan,
    shutdown_plan: Option<ActionPlan>,
    json_out: bool,
) -> Result<(), String> {
    if json_out {
        if rp_plan.is_none() && cr_plan.is_none() && shutdown_plan.is_none() {
            return print_action_plan(label, &update_plan, true);
        }
        let bundle = serde_json::json!({
            "restore_point": rp_plan,
            "close_running": cr_plan,
            "update": update_plan,
            "shutdown": shutdown_plan,
        });
        let s = serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
        return Ok(());
    }
    if let Some(ref rp) = rp_plan {
        print_action_plan("Restore Point", rp, false)?;
    }
    if let Some(ref cr) = cr_plan {
        print_action_plan("Close Running", cr, false)?;
    }
    print_action_plan(label, &update_plan, false)?;
    if let Some(ref sd) = shutdown_plan {
        print_action_plan("Shutdown", sd, false)?;
    }
    Ok(())
}

fn cmd_update(args: &[String], json_out: bool) -> Result<(), String> {
    let mut id: Option<String> = None;
    let mut silent = true;
    let mut dry_run = false;
    let mut close_running = false;
    let mut restore_point = false;
    let mut shutdown = false;

    for arg in args {
        match arg.as_str() {
            "--silent" => silent = true,
            "--no-silent" => silent = false,
            "--close-running" => close_running = true,
            "--restore-point" => restore_point = true,
            "--shutdown" => shutdown = true,
            "--dry-run" => dry_run = true,
            a if a.starts_with('-') => return Err(format!("Unknown option for 'update': {a}")),
            val => {
                if id.is_some() {
                    return Err(format!("Unexpected extra argument: {val}"));
                }
                id = Some(val.to_string());
            }
        }
    }
    let pkg_id = id.ok_or_else(|| "update requires <id>".to_string())?;
    let effective_dry_run = dry_run || state::is_test_mode();

    let rp_plan = if restore_point {
        let rp = platform::run_restore_point(
            &format!("pkgwatch pre-update ({pkg_id})"),
            effective_dry_run,
        );
        if !effective_dry_run && rp.exit_code != Some(0) {
            return Err(format!("Pre-update restore point failed: {}", rp.output));
        }
        Some(rp)
    } else {
        None
    };

    let cr_plan = if close_running {
        let procs = infer_process_names_for_package(&pkg_id);
        Some(platform::run_close_running(
            &procs,
            &pkg_id,
            effective_dry_run,
        ))
    } else {
        None
    };

    let plan = platform::run_update(&pkg_id, silent, effective_dry_run);
    let shutdown_plan = if shutdown
        && (effective_dry_run || (plan.executed && plan.exit_code == Some(0)))
    {
        Some(platform::initiate_shutdown(effective_dry_run))
    } else {
        None
    };
    emit_update_bundle("Update", rp_plan, cr_plan, plan, shutdown_plan, json_out)
}

fn cmd_update_all(args: &[String], json_out: bool) -> Result<(), String> {
    let mut silent = true;
    let mut dry_run = false;
    let mut close_running = false;
    let mut restore_point = false;
    let mut shutdown = false;
    for arg in args {
        match arg.as_str() {
            "--silent" => silent = true,
            "--no-silent" => silent = false,
            "--close-running" => close_running = true,
            "--restore-point" => restore_point = true,
            "--shutdown" => shutdown = true,
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown option for 'update-all': {other}")),
        }
    }
    let effective_dry_run = dry_run || state::is_test_mode();
    let st = state::load_state();

    let rp_plan = if restore_point {
        let rp = platform::run_restore_point("pkgwatch pre-update (all)", effective_dry_run);
        if !effective_dry_run && rp.exit_code != Some(0) {
            return Err(format!("Pre-update restore point failed: {}", rp.output));
        }
        Some(rp)
    } else {
        None
    };

    let cr_plan = if close_running {
        let report = platform::check_winget_updates();
        let (to_update, _) = filter_excluded_updates(&report.updates, &st.excluded_ids);
        let mut procs = Vec::new();
        for u in to_update {
            for p in infer_process_names_for_package(&u.id) {
                if !procs.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&p)) {
                    procs.push(p);
                }
            }
        }
        Some(platform::run_close_running(
            &procs,
            "all",
            effective_dry_run,
        ))
    } else {
        None
    };

    let plan = platform::run_update_all(silent, effective_dry_run, &st.excluded_ids);
    let shutdown_plan = if shutdown
        && (effective_dry_run || (plan.executed && plan.exit_code == Some(0)))
    {
        Some(platform::initiate_shutdown(effective_dry_run))
    } else {
        None
    };
    emit_update_bundle("Update All", rp_plan, cr_plan, plan, shutdown_plan, json_out)
}

fn cmd_exclude_add(args: &[String], json_out: bool) -> Result<(), String> {
    if args.len() != 1 {
        return Err("exclude-add requires exactly one <id> argument".to_string());
    }
    let id = args[0].trim().to_string();
    if id.is_empty() {
        return Err("exclude-add requires a non-empty <id>".to_string());
    }
    let mut st = state::load_state();
    let added = st.add_excluded(&id);
    state::save_state(&st, false)?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "ok",
                "action": "exclude-add",
                "id": id,
                "added": added,
                "excluded_ids": st.excluded_ids,
            }))
            .map_err(|e| format!("JSON serialize error: {e}"))?
        );
    } else if added {
        println!("Added '{id}' to exclude list.");
    } else {
        println!("'{id}' is already in the exclude list.");
    }
    Ok(())
}

fn cmd_exclude_remove(args: &[String], json_out: bool) -> Result<(), String> {
    if args.len() != 1 {
        return Err("exclude-remove requires exactly one <id> argument".to_string());
    }
    let id = args[0].trim().to_string();
    if id.is_empty() {
        return Err("exclude-remove requires a non-empty <id>".to_string());
    }
    let mut st = state::load_state();
    let removed = st.remove_excluded(&id);
    state::save_state(&st, false)?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "ok",
                "action": "exclude-remove",
                "id": id,
                "removed": removed,
                "excluded_ids": st.excluded_ids,
            }))
            .map_err(|e| format!("JSON serialize error: {e}"))?
        );
    } else if removed {
        println!("Removed '{id}' from exclude list.");
    } else {
        println!("'{id}' was not in the exclude list.");
    }
    Ok(())
}

fn cmd_exclude_list(args: &[String], json_out: bool) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!(
            "Unexpected argument for 'exclude-list': {}",
            args[0]
        ));
    }
    let st = state::load_state();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "ok",
                "excluded_ids": st.excluded_ids,
            }))
            .map_err(|e| format!("JSON serialize error: {e}"))?
        );
    } else if st.excluded_ids.is_empty() {
        println!("No excluded packages.");
    } else {
        for id in &st.excluded_ids {
            println!("{id}");
        }
    }
    Ok(())
}

fn cmd_catalog(args: &[String], json_out: bool) -> Result<(), String> {
    let mut category: Option<String> = None;
    let mut filter: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--category" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--category requires a value".to_string())?;
                category = Some(val.clone());
            }
            "--filter" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--filter requires a value".to_string())?;
                filter = Some(val.clone());
            }
            other => return Err(format!("Unknown option for 'catalog': {other}")),
        }
        i += 1;
    }

    let st = state::load_state();
    let apps = core::filter_catalog_with(&st.custom_catalog, category.as_deref(), filter.as_deref());
    if json_out {
        let s = serde_json::to_string_pretty(&apps)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else {
        println!(
            "{:<12} {:<28} {:<34} Description",
            "Category", "Name", "Winget ID"
        );
        println!("{}", "-".repeat(104));
        for app in &apps {
            println!(
                "{:<12} {:<28} {:<34} {}",
                app.category, app.name, app.id, app.description
            );
        }
        println!("\nTotal: {} catalog app(s)", apps.len());
    }
    Ok(())
}

fn cmd_catalog_export(args: &[String], json_out: bool) -> Result<(), String> {
    let mut file: Option<PathBuf> = None;
    let mut format: Option<ExportFormat> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--format requires json|csv|md".to_string())?;
                format = Some(ExportFormat::parse(val)?);
            }
            a if a.starts_with('-') => {
                return Err(format!("Unknown option for 'catalog-export': {a}"))
            }
            val => {
                if file.is_some() {
                    return Err(format!("Unexpected extra argument: {val}"));
                }
                file = Some(PathBuf::from(val));
            }
        }
        i += 1;
    }
    let path = file.ok_or_else(|| "catalog-export requires <file>".to_string())?;
    let fmt = format.unwrap_or_else(|| ExportFormat::from_path(&path));
    let st = state::load_state();
    let apps = core::merge_catalog(&st.custom_catalog);
    let body = core::format_catalog_export(&apps, fmt)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create export folder: {e}"))?;
        }
    }
    fs::write(&path, body.as_bytes())
        .map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;
    let mut st2 = st;
    st2.last_export_format = fmt.as_str().to_string();
    let _ = state::save_state(&st2, false);
    if json_out {
        let payload = serde_json::json!({
            "status": "ok",
            "action": "catalog-export",
            "path": path.display().to_string(),
            "format": fmt.as_str(),
            "count": apps.len(),
            "custom_count": st2.custom_catalog.len(),
            "bytes": body.len(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("JSON serialize error: {e}"))?
        );
    } else {
        println!(
            "Exported {} catalog app(s) ({} custom) -> {} ({})",
            apps.len(),
            st2.custom_catalog.len(),
            path.display(),
            fmt.as_str()
        );
    }
    Ok(())
}

fn cmd_catalog_import(args: &[String], json_out: bool) -> Result<(), String> {
    if args.len() != 1 {
        return Err("catalog-import requires exactly one <file> argument".to_string());
    }
    let path = PathBuf::from(&args[0]);
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let apps = core::parse_catalog_import(&raw)?;
    let imported = apps.len();
    let mut st = state::load_state();
    let (added, updated) = st.upsert_catalog(apps);
    state::save_state(&st, false)?;
    if json_out {
        let payload = serde_json::json!({
            "status": "ok",
            "action": "catalog-import",
            "path": path.display().to_string(),
            "imported": imported,
            "added": added,
            "updated": updated,
            "custom_count": st.custom_catalog.len(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("JSON serialize error: {e}"))?
        );
    } else {
        println!(
            "Imported {imported} catalog entr{} from {} (added {added}, updated {updated}; {} custom total)",
            if imported == 1 { "y" } else { "ies" },
            path.display(),
            st.custom_catalog.len()
        );
    }
    Ok(())
}

fn cmd_catalog_remove(args: &[String], json_out: bool) -> Result<(), String> {
    if args.len() != 1 {
        return Err("catalog-remove requires exactly one <id> argument".to_string());
    }
    let id = args[0].trim().to_string();
    if id.is_empty() {
        return Err("catalog-remove requires a non-empty <id>".to_string());
    }
    let mut st = state::load_state();
    let removed = st.remove_catalog(&id);
    state::save_state(&st, false)?;
    if json_out {
        let payload = serde_json::json!({
            "status": "ok",
            "action": "catalog-remove",
            "id": id,
            "removed": removed,
            "custom_count": st.custom_catalog.len(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("JSON serialize error: {e}"))?
        );
    } else if removed {
        println!(
            "Removed custom catalog entry '{id}' ({} custom total)",
            st.custom_catalog.len()
        );
    } else {
        println!("'{}' was not a custom catalog entry.", id);
    }
    Ok(())
}

fn cmd_search(args: &[String], json_out: bool) -> Result<(), String> {
    if args.is_empty() {
        return Err("search requires <query>".to_string());
    }
    let query = args.join(" ");
    let results = platform::search_winget_packages(&query)?;
    if json_out {
        let s = serde_json::to_string_pretty(&results)
            .map_err(|e| format!("JSON serialize error: {e}"))?;
        println!("{s}");
    } else if results.is_empty() {
        println!("No winget packages found matching '{query}'.");
    } else {
        println!(
            "{:<36} {:<36} {:<16} Source",
            "Name", "Id", "Version"
        );
        println!("{}", "-".repeat(98));
        for r in &results {
            println!(
                "{:<36} {:<36} {:<16} {}",
                r.name, r.id, r.version, r.source
            );
        }
        println!("\nTotal: {} result(s)", results.len());
    }
    Ok(())
}

fn cmd_download(args: &[String], json_out: bool) -> Result<(), String> {
    let mut id: Option<String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut arch = Arch::All;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--dir requires a path".to_string())?;
                dir = Some(PathBuf::from(val));
            }
            "--arch" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--arch requires x86|x64|default".to_string())?;
                arch = Arch::parse(val)?;
            }
            "--dry-run" => dry_run = true,
            a if a.starts_with('-') => return Err(format!("Unknown option for 'download': {a}")),
            val => {
                if id.is_some() {
                    return Err(format!("Unexpected extra argument: {val}"));
                }
                id = Some(val.to_string());
            }
        }
        i += 1;
    }
    let pkg_id = id.ok_or_else(|| "download requires <id>".to_string())?;
    let plan = platform::run_download_arch(
        &pkg_id,
        dir,
        dry_run || state::is_test_mode(),
        arch,
    )?;
    print_action_plan("Download", &plan, json_out)
}

fn cmd_schedule(args: &[String], json_out: bool) -> Result<(), String> {
    let mut mode: Option<String> = None;
    let mut dry_run = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            a if a.starts_with('-') => return Err(format!("Unknown option for 'schedule': {a}")),
            val => {
                if mode.is_some() {
                    return Err(format!("Unexpected extra argument: {val}"));
                }
                mode = Some(val.to_string());
            }
        }
    }
    let m = mode.ok_or_else(|| "schedule requires <daily|weekly|off>".to_string())?;
    let plan = platform::run_schedule(&m, dry_run || state::is_test_mode())?;
    print_action_plan("Schedule", &plan, json_out)
}

fn cmd_restore_point(args: &[String], json_out: bool) -> Result<(), String> {
    let mut desc = "pkgwatch pre-update restore point".to_string();
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--description" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--description requires a value".to_string())?;
                desc = val.clone();
            }
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown option for 'restore-point': {other}")),
        }
        i += 1;
    }
    let plan = platform::run_restore_point(&desc, dry_run || state::is_test_mode());
    print_action_plan("Restore Point", &plan, json_out)
}

fn cmd_uninstall(args: &[String], json_out: bool) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut silent = false;
    let mut dry_run = false;

    for arg in args {
        match arg.as_str() {
            "--silent" => silent = true,
            "--dry-run" => dry_run = true,
            a if a.starts_with('-') => return Err(format!("Unknown option for 'uninstall': {a}")),
            val => {
                if name.is_some() {
                    return Err(format!("Unexpected extra argument: {val}"));
                }
                name = Some(val.to_string());
            }
        }
    }

    let target_name = name.ok_or_else(|| "uninstall requires <name>".to_string())?;
    let items = platform::scan_installed_packages()?;
    let needle = target_name.to_ascii_lowercase();
    let pkg = items
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&target_name))
        .or_else(|| {
            items
                .iter()
                .find(|p| p.name.to_ascii_lowercase().contains(&needle))
        });

    let effective_dry_run = dry_run || state::is_test_mode();
    let plan = if let Some(entry) = pkg {
        match platform::run_uninstall(entry, silent, effective_dry_run) {
            Ok(p) => p,
            Err(_) => platform::run_winget_uninstall(&target_name, silent, effective_dry_run),
        }
    } else {
        platform::run_winget_uninstall(&target_name, silent, effective_dry_run)
    };

    print_action_plan("Uninstall", &plan, json_out)
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_usage();
        return Ok(());
    }

    let mut json_out = false;
    let mut positional = Vec::new();
    for arg in raw_args {
        if arg == "--json" {
            json_out = true;
        } else {
            positional.push(arg);
        }
    }

    if positional.is_empty() {
        print_usage();
        return Ok(());
    }

    match positional[0].as_str() {
        "--version" | "-V" => {
            if json_out {
                println!(r#"{{"name":"pkgwatch","version":"{VERSION}"}}"#);
            } else {
                println!("pkgwatch {VERSION}");
            }
            Ok(())
        }
        "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        "--check" => run_check(json_out),
        "--selftest" => run_selftest(json_out),
        "setup-deps" => cmd_setup_deps(&positional[1..], json_out),
        "list" => cmd_list(&positional[1..], json_out),
        "updates" => cmd_updates(&positional[1..], json_out),
        "update" => cmd_update(&positional[1..], json_out),
        "update-all" => cmd_update_all(&positional[1..], json_out),
        "exclude-add" => cmd_exclude_add(&positional[1..], json_out),
        "exclude-remove" => cmd_exclude_remove(&positional[1..], json_out),
        "exclude-list" => cmd_exclude_list(&positional[1..], json_out),
        "catalog" => cmd_catalog(&positional[1..], json_out),
        "catalog-export" => cmd_catalog_export(&positional[1..], json_out),
        "catalog-import" => cmd_catalog_import(&positional[1..], json_out),
        "catalog-remove" => cmd_catalog_remove(&positional[1..], json_out),
        "search" => cmd_search(&positional[1..], json_out),
        "export" => cmd_export(&positional[1..], json_out),
        "install" => cmd_install(&positional[1..], json_out),
        "download" => cmd_download(&positional[1..], json_out),
        "uninstall" => cmd_uninstall(&positional[1..], json_out),
        "schedule" => cmd_schedule(&positional[1..], json_out),
        "restore-point" => cmd_restore_point(&positional[1..], json_out),
        other => Err(format!(
            "Unknown command or flag '{other}'. Run 'pkgwatch --help' for usage."
        )),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        process::exit(1);
    }
}
