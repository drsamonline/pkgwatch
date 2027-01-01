# pkgwatch Verification Report

## Build & Quality Gates

| Check | Command | Result |
| --- | --- | --- |
| Unit Tests | `cargo test` | PASS (11 tests, 0 failed) |
| Release Clippy | `cargo clippy --all-targets --release -- -D warnings` | PASS (0 warnings) |
| Release Build | `cargo build --release` | PASS (`pkgwatch.exe`: 436,736 bytes; `pkgwatch-gui.exe`: 388,096 bytes) |

## Runtime Smoke & Functional Checks

- `pkgwatch.exe --version`: `pkgwatch 1.0.0` (exit 0)
- `pkgwatch.exe --check`: `pkgwatch 1.0.0 check: OK`
  - `Installed packages : 54 (x64: 32, x86: 22)`
  - `winget available   : true (v1.30.310)`
  - `Inventory SHA-256  : 104eb0642825e45e9ed62a75f15e460f08b7fad0f2fc482671bb91602302574c`
  - `Inventory CRC32    : 2c7db147`
- `pkgwatch.exe --selftest`: `PASS (6 checks, 54 registry entries)`
  - `registry_scan`, `export_formats`, `winget_parser`, `catalog_and_search`, `state_sanitize_and_guard`, `catalog_custom_arch_shutdown`
- Custom catalog: `catalog-import`/`catalog` merge/`catalog-export csv` verified; custom entries persisted in state.
- Review-pass checks: `catalog-import` of `Demo.App` showed it in `catalog`; `catalog-remove demo.app` removed it (0 custom); a second removal printed that it was not a custom entry; importing `{"id":"bad id"}` exited 1 with the allowed-ID error. Selftest also checks invalid-ID rejection and `remove_catalog`.
- Architecture: `install --arch x64 --dry-run` and `download --arch x86 --dry-run` verified.
- Shutdown: `update --shutdown --dry-run` verified.
- `PKGWATCH_TEST_MODE=1 GUI_TEST_MODE=1 pkgwatch-gui.exe`: `PKGWATCH_GUI_EXIT=0`, temp APPDATA absent.
- GUI visual test (isolated temp APPDATA): main window opened; Scan Installed showed 54 packages; Catalog showed 30 built-in apps with clean text after fixing the read-only result box background (previously old scan text stayed under the catalog text). Busy pill label changed from `UPDATING` to `WORKING` after seeing `UPDATING` during a scan.

## Clean-Room Scan

- Regex scan across `src/`, `docs/`, `*.md`, `Cargo.toml`: 0 hits.

## Not Executed

- Real shutdown (`--shutdown` without `--dry-run`) was not executed.
- GUI actions that need winget/network or change the system (Check Updates, Update All, Install, Download Cache, Schedule, Auto-Setup Winget, Uninstall, Export) were not run; Scan Installed and Catalog are read-only and were tested visually.
