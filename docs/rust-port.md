# PC Shield in Rust: design and plan

## What and why

Move PC Shield from Python (pywebview + PyInstaller) to Rust. The app should open faster, spend less time
waiting on PowerShell, and stop being a self-unpacking exe, which antivirus tools often distrust.
Every tab, theme and button stays the same.

**Must keep:** `PCShield.exe` as the only file; `C:\ProgramData\PCShield` (settings, reports, VPN configs) and its
JSON format; task names; the protected copy in Program Files; every admin-rights protection in the README.

**Not in scope:** new features, a new look, code signing.

## Approaches considered

| | Trade-off |
|---|---|
| **Tauri, same web UI (picked)** | Same look at once, small exe, one well-tested UI file. Memory stays about the same because WebView2 stays. |
| Native Rust UI (egui, Slint) | Lower memory, but every screen is redrawn from scratch and the look changes. |
| Keep Python, tune it | Least work, but keeps the unpack-on-start exe. |

## How it fits together

- `engine/`: all logic, no window code. `api::call(method, args, host)` is the one entry point the UI uses.
- `engine/src/win/`: everything that touches Windows. `real.rs` on Windows; `fake.rs` elsewhere, so the logic tests
  run on any OS (same idea as `tests/fakewin.py`).
- `app/`: Tauri window, tray, dialogs, title bar, single instance, `--scan`, `--selftest`.
- `web/`: unchanged apart from `bridge.js`, which points the existing `window.pywebview.api` calls at Rust.

**Rule for PowerShell:** things PC Shield *reads* use Windows directly (WMI, Task Scheduler, WinVerifyTrust, RAS,
registry). Things it *changes* in Defender or Task Scheduler keep the PowerShell commands that already work.

The Python version stays in the repo until the Rust one has been tried on a real PC, then it gets deleted.

## Bugs in the Python version to fix, not copy

1. Quitting mid-scan left Defender in report-only mode until the next launch.
2. After a crash, Defender stayed in report-only mode if Windows had reused the old process ID.
3. If Defender's settings couldn't be read before a scan, the user's own actions were reset afterwards.
4. Elevated PowerShell loaded modules from the user's Documents folder and honoured the user's `COR_PROFILER`,
   `PSModulePath` and `WEBVIEW2_*` variables, so a normal program could run code as admin.
5. A Defender-excluded folder counted as trusted if its first 8 programs were signed; the 9th was never checked.
6. The shredder's "blocked folder" check could be passed with a short name (`C:\PROGRA~1`) or through a junction.
7. Cancelling an uninstaller still marked the program as fixed in the report.
8. Settings and reports weren't written atomically, and the app and a scheduled scan could overwrite each other's settings.
9. The password check showed nothing at all when it failed.
10. Two quick clicks could start the shredder twice.
11. Resetting the hosts file twice overwrote the only backup of the original.
12. Text passed to PowerShell only escaped straight quotes. PowerShell also ends a string at curly ones, so a file
    name with a curly quote in it could run commands as admin.

## Plan

Each step ends with its tests passing and a commit.

- [ ] 1. `engine`: paths, settings, log, process runner, `win` layer with the fake; tests for settings and tools-by-full-path.
- [ ] 2. `engine`: system, trust, privacy, startup; port their tests from `tests/test_backend.py`, plus bugs 5 and 7.
- [ ] 3. `engine`: scanner, reports, schedules; port tests, plus bugs 1, 2, 3, 8, 11.
- [ ] 4. `engine`: shredder, VPN, identity, install, updater, themes; port tests, plus bugs 6 and 10.
- [ ] 5. `engine`: `api::call`; test that every `api.*` name in `web/app.js` is handled.
- [ ] 6. `win/real.rs`; `engine/tests/windows.rs` ports `tests/test_windows.py` and compares native answers with PowerShell's.
- [ ] 7. `app`: Tauri shell and `bridge.js`; `--selftest` opens the real window and calls the API from the page.
- [ ] 8. `build.bat`, GitHub workflow, README; run on GitHub's Windows machine.
- [ ] 9. Full bug check.

## Watch for

- Settings or reports written by 1.3 must load; ones Rust writes must still load in 1.3.
- Windows in another language; names with quotes, `%`, or non-English letters.
- Defender turned off or replaced by another antivirus.
- No internet.
- An old Python copy still running when the new one starts.
