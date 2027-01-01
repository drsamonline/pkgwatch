# pkgwatch Implementation Plan

1. **Project Scaffolding & Build Profile**: release profile, `LICENSE`, `.gitignore`, `windows-sys` features.
2. **Core Domain & Unit Tests**: models, exporters, winget parser, command builders, digests.
3. **Win32 Registry & Process Integration**: Uninstall registry enumeration, winget execution with dry-run.
4. **Atomic State Persistence**: `state.json`, sanitize, test-mode no-write guards.
5. **CLI & Pure Win32 GUI**: all flags/subcommands and test-mode exit.
6. **Gap Implementation (1.0.0)**:
   - Custom catalog: `catalog-export`, `catalog-import`, merged `catalog`; entries stored in state.
   - Architecture option `--arch x86|x64|default` for `install` and `download`.
   - `--shutdown` for `update` and `update-all`.
   - Version `1.0.0`; selftest extended with `catalog_custom_arch_shutdown`.
7. **Review & Enhancement Pass (2026-12-25)**:
   - `parse_catalog_import` rejects invalid IDs instead of silently stripping characters.
   - Add `catalog-remove <id>` command and `AppState::remove_catalog`; selftest covers invalid-ID rejection and removal.
8. **Verification & Documentation**: tests, clippy, release build, CLI checks, GUI test-mode guard, clean-room scan, docs update.
