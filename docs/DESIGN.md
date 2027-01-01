# pkgwatch Architecture & Design

## Overview

`pkgwatch` is structured into separated layers:

1. **Domain Layer (`src/core.rs`)**
   - Data models (`PackageEntry`, `UpdateEntry`, `UpdateReport`, `ActionPlan`, `Arch`, `ExportFormat`, `CatalogApp`).
   - Filtering, sorting/deduplication, JSON/CSV/Markdown export.
   - `winget` parser; architecture-aware command builders (`build_install_command_for_arch`, `build_download_command_for_arch`, `winget_architecture`; `Arch::parse` accepts `default`).
   - Catalog helpers: `merge_catalog`, `filter_catalog_with`, `sanitize_catalog_app`, `parse_catalog_import` (array or `{apps:[...]}`; rejects IDs with characters outside letters, digits, `.`, `-`, `_`, `+`), `format_catalog_export`.
   - Inventory digests with SHA-256 and CRC32.

2. **Platform Layer (`src/platform.rs`)**
   - Win32 Registry enumeration of HKLM (64-bit/WOW6432Node) and HKCU Uninstall keys.
   - `winget` execution: `run_install_arch`, `run_download_arch`, update/uninstall wrappers, dry-run support.
   - `initiate_shutdown(dry_run)` post-process helper, called only after a successful or dry-run update action.

3. **State Layer (`src/state.rs`)**
   - `%APPDATA%\pkgwatch\state.json` with `#[serde(default)]`, `sanitize()`, atomic `.json.tmp` + rename, `.json.bad` recovery.
   - Includes `custom_catalog: Vec<CatalogApp>` with sanitize, `upsert_catalog` returning `(added, updated)`, and `remove_catalog` removing an entry by case-insensitive ID.
   - No writes when `PKGWATCH_TEST_MODE=1`, `GUI_TEST_MODE=1`, or `--selftest` is active.

4. **Presentation Layer (`src/main.rs` & `src/gui.rs`)**
   - `src/main.rs`: CLI parser, `--check`, `--selftest`, `--version`, `--json`, inventory/update/export/install/download/uninstall, `catalog`, `catalog-export`, `catalog-import`, `catalog-remove`, `--arch`, `--shutdown`.
   - `src/gui.rs`: Win32 FFI GUI using the shared library.
