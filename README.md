# pkgwatch

<!-- visual:start -->
<p align="center">
  <img src="assets/readme/card.svg" alt="pkgwatch: Installed software inventory, winget update check and silent install/uninstall wrapper" width="100%">
</p>
<!-- visual:end -->

**Tests:** 11 passed — `cargo test`, run in CI.


**Page:** https://drsamonline.github.io/pkgwatch/


[![licence](https://img.shields.io/badge/licence-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE) [![language](https://img.shields.io/badge/language-rust-orange)](#build) [![platform](https://img.shields.io/badge/platform-windows%2010%20%2F%2011-lightgrey)](#build)

`pkgwatch` is a standalone, native 64-bit Windows utility for scanning installed software, checking available package updates via `winget`, exporting software inventories, managing custom catalogs, and wrapping silent install/uninstall workflows.

It ships as two native executables:
- `pkgwatch.exe`: CLI with optional `--json` output.
- `pkgwatch-gui.exe`: Pure Win32 FFI desktop GUI (`#![windows_subsystem = "windows"]`).

## Features

- **Registry Inventory Scan**: Enumerates HKLM (64-bit and WOW6432Node) and HKCU Uninstall keys.
- **Filtering & Architecture**: Filter by name/publisher substring and architecture (`all`, `x64`, `x86`); `install`/`download` accept `--arch x86|x64|default`.
- **Export Formats**: Export inventory to JSON, CSV, or Markdown (`json`, `csv`, `md`).
- **Custom Catalog**: `catalog-export <file> [--format json|csv|md]`, `catalog-import <file>`, `catalog-remove <id>`, and `catalog` merges built-in and custom entries saved in state. Imported IDs must contain only letters, digits, `.`, `-`, `_` or `+`.
- **Update Checks & Silent Wrappers**: Query `winget upgrade`; run/dry-run `winget install --silent` or `QuietUninstallString`; `--close-running`, `--restore-point`, and `--shutdown` (update/update-all, only after a successful or dry-run action).
- **Atomic State Persistence**: Stores preferences, inventory digests, exclude list and custom catalog in `%APPDATA%\pkgwatch\state.json` using atomic `.tmp` + rename writes and `.json.bad` recovery. Never writes state in `PKGWATCH_TEST_MODE=1`, `GUI_TEST_MODE=1`, or `--selftest`.

## CLI Usage

```powershell
pkgwatch --version
pkgwatch --check [--json]
pkgwatch --selftest [--json]
pkgwatch list [--filter <text>] [--arch all|x64|x86] [--json]
pkgwatch updates [--json]
pkgwatch export <file> [--format json|csv|md]
pkgwatch catalog [--json]
pkgwatch catalog-export <file> [--format json|csv|md]
pkgwatch catalog-import <file>
pkgwatch catalog-remove <id>
pkgwatch install <id> [--arch x86|x64|default] [--silent] [--dry-run] [--json]
pkgwatch download <id> [--arch x86|x64|default] [--dry-run]
pkgwatch update <id> [--shutdown] [--dry-run]
pkgwatch update-all [--shutdown] [--dry-run]
pkgwatch uninstall <name> [--silent] [--dry-run] [--json]
```

## Build

```powershell
cargo test
cargo clippy --all-targets --release -- -D warnings
cargo build --release
```

## License

Licensed under the PolyForm Noncommercial License 1.0.0. See [LICENSE](LICENSE).

---

## Support

**Sponsor:** [GitHub Sponsors](https://github.com/sponsors/drsamonline) · [Ko-fi](https://ko-fi.com/matneo) · [PayPal](https://paypal.me/drsohilmomin?locale.x=en_GB&country.x=IN) · [books](https://www.amazon.com/stores/author/B08ZT331LY/allbooks) · UPI `drsohilboi@ybl` — free, offline, no account

Nothing is gated behind it: no accounts, no tracking.
