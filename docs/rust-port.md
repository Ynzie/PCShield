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
- `web/`: same files. The app adds a small bridge that points the existing `window.pywebview.api` calls at Rust.

**Rule for PowerShell:** things PC Shield *reads* use Windows directly (WMI, Task Scheduler, WinVerifyTrust, RAS,
registry). Things it *changes* in Defender or Task Scheduler keep the PowerShell commands that already work.

The Python version was deleted once the Rust one had been tried on a real PC. It's in the git history (1.3.0).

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

13. A scheduled scan could be set for 99:99.
14. The power plan was read by its translated name, so it was wrong on non-English Windows.
15. VPN configs saved with a byte-order mark failed to import. A tunnel that only half started was left behind.
16. One damaged report could break the whole Reports list.
17. Startup-folder items with spaces in their path were read wrong.
18. The hosts check took "reset.com" for "eset.com", and only looked at the first name on each line.
19. A sign-in backdoor that swaps in Windows' own `cmd.exe` counted as trusted because Microsoft signed it.
20. An unreadable reply from the breach service was shown as "no breaches".
21. If restoring a quarantined threat failed, the threat stayed allowed.
22. A wrong PC clock could stop update checks. An update started from the Downloads copy restarted the old one.
23. OneDrive files were deleted by the shredder without being overwritten.
24. Commands started in the current folder, where a planted program could be picked up instead.
25. After a PC restart mid-scan, Defender stayed in report-only mode until someone opened PC Shield.
26. Webcam & mic page got stuck loading if Windows' log couldn't be read; failed VPN removals and wipes said nothing.

Found in the final bug check. Also in the Python version unless marked (new):

27. If putting Defender back failed and another scan started, "report only" was saved as the user's own setting for good.
28. Defender also stayed in report-only mode after signing out or a normal shut-down mid-scan, and if the settings file
    was lost mid-scan. It's now also put back by a Windows task that checks every half hour while a scan's hold exists.
29. A program could plant settings or reports before PC Shield's first start: they could make Defender allow threats,
    hide findings, or write to the registry as admin when "Restore default" was clicked. Undo steps now come from PC
    Shield's own list, and an import from 1.2 no longer takes over the ignore and trust lists.
30. If the data folder couldn't be locked, PC Shield carried on using it. It now stops and says so.
31. Cancel did nothing if clicked while Defender was still starting, and the button stayed off.
32. A scheduled scan that started while PC Shield was quarantining something lost "ask me first" halfway.
33. Uninstallers registered without quotes never opened, but the page said they had.
34. A settings file that couldn't be read for a moment was replaced by an empty one.
35. A backdoor using a renamed copy of `cmd.exe` counted as trusted.
36. A failed free-space wipe said "Finished".
37. A scan could start while Defender was restarting after an update: Defender didn't scan, and the report showed a
    raw error.
38. A WebView2 runtime registered by one of the user's own programs could be loaded with admin rights.
39. `MpCmdRun.exe` could be planted on PCs with Defender removed. Its Microsoft signature is now checked.
40. (new) The protected copy went to a different folder than 1.3 used, which would have left a stale copy behind.
41. (new) A download that stalled hung the update until PC Shield was restarted.
42. (new) No message if the window couldn't be created.
43. (new) Startup items could hide by using odd names; registry text with leftovers after its end was read wrong.
44. (new) The title bar turned light when a Windows setting changed.
45. (new) Removing a VPN that wasn't running left its service behind.
46. (new) A finished scan could delete another scan's "running" mark.
47. (new) "Microsoft Edge can't read and write to its data directory": the web view runs with the user's normal rights
    even when PC Shield is admin, but its folder was admin-only. GitHub's machine has no such split, so it only
    showed on a real PC. It now gets its own new folder at each start.
48. "Ask me before removing anything" never worked. Tested with a harmless test virus on Windows: Defender acts about 25
    seconds after a detection using the settings of that moment, so it quarantined everything once the scan had put its
    settings back, and it ignores "no action" for a single threat. The report-only switch is gone (and bugs 1-3 with
    it); the report now waits for Defender and shows the outcome.
49. The Quarantine button rescanned in report-only mode and checked straight away, so it reported a failure.
50. The dashboard counted everything Defender calls "active", which stays on after a file is deleted or allowed, and
    pointed to a report that didn't list it. It also only updated when the tab was reopened.
51. (new) A threat that had been running counted as active for good, because its process number was never checked.

Known and left alone: the shredder refuses Microsoft Store app shortcuts (`WindowsApps\python.exe`) with an error.

## Plan

Each step ends with its tests passing and a commit.

- [x] 1. `engine`: paths, settings, log, process runner, `win` layer with the fake; tests for settings and tools-by-full-path.
- [x] 2. `engine`: system, trust, privacy, startup; port their tests from `tests/test_backend.py`, plus bugs 5 and 7.
- [x] 3. `engine`: scanner, reports, schedules; port tests, plus bugs 1, 2, 3, 8, 11.
- [x] 4. `engine`: shredder, VPN, identity, install, updater, themes; port tests, plus bugs 6 and 10.
- [x] 5. `engine`: `api::call`; test that every `api.*` name in `web/app.js` is handled.
- [x] 6. `win/real.rs`; `engine/tests/windows.rs` ports `tests/test_windows.py` and compares native answers with PowerShell's.
- [x] 7. `app`: Tauri shell and the bridge; `--selftest` opens the real window and calls the API from the page.
- [x] 8. `build.bat`, GitHub workflow, README; run on GitHub's Windows machine.
- [x] 9. Full bug check.

## Watch for

- Settings or reports written by 1.3 must load; ones Rust writes must still load in 1.3.
- Windows in another language; names with quotes, `%`, or non-English letters.
- Defender turned off or replaced by another antivirus.
- No internet.
- An old Python copy still running when the new one starts.
