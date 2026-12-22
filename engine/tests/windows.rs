//! Checks on a real Windows PC, as administrator (GitHub's build machine). They change PC Shield's own data folder
//! and create test tasks, so don't run them on a PC where PC Shield is in use.
//!     cargo test -p pcshield-engine --test windows
#![cfg(windows)]
use pcshield_engine::util::*;
use pcshield_engine::win::{self, DriveKind, Hive, RegVal};
use pcshield_engine::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// These share one PC: one at a time.
fn pc() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    lock(&ONE)
}
fn ps_text(script: &str) -> String {
    let r = ps(script);
    assert_eq!(r.code, 0, "{script}\n{}", r.err);
    r.out.trim().to_string()
}
fn ps_json(script: &str) -> Vec<Value> {
    let t = ps_text(&format!("ConvertTo-Json -Compress -Depth 4 -InputObject @({script})"));
    serde_json::from_str(&t).unwrap_or_else(|e| panic!("{e}: {t}"))
}
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pcshield-{name}-{}", random_hex(4)));
    std::fs::create_dir_all(&d).unwrap();
    d
}
/// Native calls exist to be quick.
fn quick<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let r = f();
    println!("{what}: {:?}", t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(5), "{what} took {:?}", t.elapsed());
    r
}

#[test]
fn runs_as_admin() {
    assert!(win::is_admin(), "the other tests need an administrator");
}

#[test]
fn folders_ignore_the_environment() {
    if std::env::var("PCSHIELD_CHILD").is_ok() {
        let p = win::discover_paths();
        println!("GOT|{}|{}|{}|", p.program_files, p.program_data, p.powershell());
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "folders_ignore_the_environment", "--nocapture"])
        .envs([("PCSHIELD_CHILD", "1"), ("ProgramFiles", r"C:\evil"), ("ProgramData", r"C:\evil")])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout).to_string();
    let got: Vec<&str> = out.split('|').collect();
    assert_eq!((got[1], got[2]), (r"C:\Program Files", r"C:\ProgramData"), "{out}");
    assert!(win::is_file(got[3]), "{out}");
}

#[test]
fn tools_exist_at_full_paths() {
    for t in ["icacls", "cmd", "schtasks", "cipher", "rasdial"] {
        assert!(win::is_file(&sys_exe(t)), "{t}");
    }
    let mp = scanner::mpcmdrun();
    assert!(win::is_file(&mp), "{mp}");
}

#[test]
fn commands_run_time_out_and_report() {
    let r = run("cmd", &["/c", "echo hi& echo no 1>&2& exit 3"], Duration::from_secs(20));
    assert_eq!((r.code, r.out.trim(), r.err.trim()), (3, "hi", "no"));
    let t = Instant::now();
    let r = run("cmd", &["/c", "ping -n 30 127.0.0.1"], Duration::from_secs(1));
    assert_eq!(r.code, TIMED_OUT);
    assert!(t.elapsed() < Duration::from_secs(10));
    assert_eq!(ps_text("'\u{fc}\u{2713} ' + 'it''s'"), "\u{fc}\u{2713} it's", "text must survive the trip");
    let odd = "a'b\u{2019}; 'x' \"q\" $env:TEMP `n";
    assert_eq!(ps_text(&format!("[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes({}))", ps_quote(odd))),
        ps_text("[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(\"a'b$([char]0x2019); 'x' `\"q`\" `$env:TEMP ``n\"))"));
}

#[test]
fn registry_roundtrip() {
    let path = format!(r"Software\PCShieldTest\{}", random_hex(4));
    for v in [RegVal::Dword(7), RegVal::Qword(1 << 40), RegVal::str("h\u{e9}llo"), RegVal::Bytes(vec![2, 0, 0, 0])] {
        win::reg_set(Hive::HKCU, &path, "v", &v).unwrap();
        assert_eq!(win::reg_get(Hive::HKCU, &path, "v"), Some(v));
    }
    assert_eq!(win::reg_subkeys(Hive::HKCU, r"Software\PCShieldTest").len(), 1);
    assert_eq!(win::reg_values(Hive::HKCU, &path).len(), 1);
    win::reg_delete(Hive::HKCU, &path, "v").unwrap();
    win::reg_delete(Hive::HKCU, &path, "v").unwrap(); // already gone is fine
    win::reg_delete(Hive::HKCU, &format!("{path}\\nope"), "v").unwrap();
    assert_eq!(win::reg_get(Hive::HKCU, &path, "v"), None);
    ps("Remove-Item HKCU:\\Software\\PCShieldTest -Recurse");
}

#[test]
fn odd_registry_values_are_not_skipped() {
    let _pc = pc();
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::System::Registry::*;
    let path = format!(r"Software\PCShieldTest\{}", random_hex(4));
    win::reg_set(Hive::HKCU, &path, "plain", &RegVal::str("a")).unwrap();
    unsafe {
        let mut k = HKEY::default();
        assert!(RegOpenKeyExW(HKEY_CURRENT_USER, &HSTRING::from(&path), None, KEY_SET_VALUE, &mut k).is_ok());
        let name = [b'x' as u16, 0xD800, 0]; // not proper text
        let utf16 = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert!(RegSetValueExW(k, PCWSTR(name.as_ptr()), None, REG_SZ, Some(&utf16("hidden\0"))).is_ok());
        assert!(RegSetValueExW(k, &HSTRING::from("junk"), None, REG_SZ, Some(&utf16("explorer.exe\0junk\0"))).is_ok());
        assert!(RegSetValueExW(k, &HSTRING::from("big"), None, REG_SZ, Some(&utf16(&"b".repeat(9000)))).is_ok());
        let _ = RegCloseKey(k);
    }
    let v = win::reg_values(Hive::HKCU, &path);
    let has = |t: &str| v.iter().any(|x| x.1.to_string() == t);
    assert!(v.len() == 4 && has("a") && has("hidden") && has("explorer.exe") && has(&"b".repeat(9000)), "{v:?}");
    ps("Remove-Item HKCU:\\Software\\PCShieldTest -Recurse");
}

#[test]
fn signatures_match_powershell() {
    let sys = paths::get().system32;
    let mut files: Vec<String> = ["notepad.exe", "cmd.exe", "kernel32.dll", "curl.exe", "drivers\\etc\\hosts"]
        .iter().map(|f| format!("{sys}\\{f}")).collect();
    files.push(paths::get().powershell());
    files.push(format!("{}\\explorer.exe", paths::get().windows));
    files.push(text(&std::env::current_exe().unwrap())); // unsigned
    files.push(scanner::mpcmdrun());
    // programs signed the ordinary way, if this PC has them
    for f in [r"C:\Program Files\Git\cmd\git.exe", r"C:\Program Files\nodejs\node.exe", r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"] {
        if win::is_file(f) {
            files.push(f.into());
        }
    }
    // a signed program with one changed byte
    let dir = scratch("sig");
    if let Some(src) = files.iter().find(|f| f.ends_with("msedge.exe") || f.ends_with("node.exe")) {
        let mut b = std::fs::read(src).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        let bad = dir.join("changed.exe");
        std::fs::write(&bad, b).unwrap();
        files.push(text(&bad));
    }
    let ours = quick("signatures", || win::signatures(&files));
    let list = files.iter().map(|f| ps_quote(f)).collect::<Vec<_>>().join(",");
    let theirs = ps_json(&format!("{list} | ForEach-Object {{ $s=Get-AuthenticodeSignature -LiteralPath $_; [pscustomobject]@{{ \
        p=$_; s=[string]$s.Status; w= if ($s.SignerCertificate) {{ $s.SignerCertificate.GetNameInfo('SimpleName',$false) }} else {{ '' }} }} }}"));
    assert_eq!(theirs.len(), files.len());
    let mut wrong = vec![];
    for t in &theirs {
        let (status, who) = &ours[&s(t, "p").to_lowercase()];
        println!("{}: {status} / {who}", s(t, "p"));
        let same = status == s(t, "s") || (status == "NotSigned" && s(t, "s") == "UnknownError"); // not a program at all
        if !same || (status == "Valid" && who != s(t, "w")) {
            wrong.push(format!("{}: ours {status}/{who}, PowerShell {}/{}", s(t, "p"), s(t, "s"), s(t, "w")));
        }
    }
    let _ = std::fs::remove_dir_all(dir);
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(ours.values().filter(|v| v.0 == "Valid").count() >= 5, "{ours:?}");
}

#[test]
fn wmi_answers() {
    let os = quick("wmi", || win::wmi(r"root\cimv2", "SELECT * FROM Win32_OperatingSystem").unwrap());
    assert!(os[0]["Caption"].as_str().unwrap().contains("Windows"));
    assert!(cim_time(&os[0]["LastBootUpTime"]).is_some());
    assert!(win::wmi(r"root\cimv2", "SELECT * FROM Win32_NoSuchThing").is_err());
    let parts = win::wmi(r"root\Microsoft\Windows\Storage", "SELECT DriveLetter, DiskNumber FROM MSFT_Partition").unwrap();
    println!("partitions: {parts:?}");
    println!("media: {:?}", system::drive_media());
    assert!(system::drive_media().contains_key(&'C'));
}

#[test]
fn defender_settings_match_powershell() {
    let ours = win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").unwrap().remove(0);
    let theirs = &ps_json("Get-MpPreference | Select-Object LowThreatDefaultAction,SevereThreatDefaultAction,ExclusionPath,DisableRealtimeMonitoring")[0];
    for k in ["LowThreatDefaultAction", "SevereThreatDefaultAction"] {
        assert_eq!(num(&ours[k]), num(&theirs[k]), "{k}");
    }
    assert_eq!(strings(&ours["ExclusionPath"]), strings(&theirs["ExclusionPath"]));
    println!("status: {}", system::protection_status());
    scanner::defender_detections(None).unwrap();
}

/// Not a check by itself: the next one runs it as a separate process.
#[test]
#[ignore]
fn helper_holds_and_dies() {
    let h = scanner::hold_actions("all");
    println!("helper: {:?}", h.as_ref().map(|h| (h.ok, &h.err)));
    std::mem::forget(h);
    std::process::exit(7);
}

#[test]
fn review_mode_holds_and_restores_defender() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let read = || {
        let r = win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").unwrap().remove(0);
        ["Low", "Moderate", "High", "Severe"].map(|l| num(&r[&format!("{l}ThreatDefaultAction")]))
    };
    // the task that puts Defender back if the PC restarts mid-scan
    let task = || ps_text("(Get-ScheduledTask -TaskName 'PC Shield Restore Defender' -ErrorAction SilentlyContinue).Principal.UserId");
    ps("Set-MpPreference -LowThreatDefaultAction Quarantine");
    let before = read();
    let h = scanner::hold_actions("all").unwrap();
    println!("before {before:?}, held {:?}, ok {} {}", read(), h.ok, h.err);
    if h.ok {
        assert_eq!(read(), [9; 4]);
    }
    assert_eq!(task(), "SYSTEM");
    // while we're running, the task leaves the hold alone
    let run_task = || {
        ps("Start-ScheduledTask -TaskName 'PC Shield Restore Defender'; Start-Sleep 2; \
            while ((Get-ScheduledTask -TaskName 'PC Shield Restore Defender' -ErrorAction SilentlyContinue).State -eq 'Running') { Start-Sleep 1 }")
    };
    run_task();
    if h.ok {
        assert_eq!(read(), [9; 4], "the task ended a hold that's in use");
    }
    drop(h);
    assert_eq!(read(), before);
    assert_eq!(task(), "");
    // a process that dies mid-scan: the task alone puts Defender back, then removes itself
    let me = std::env::current_exe().unwrap();
    let died = std::process::Command::new(me).args(["--exact", "helper_holds_and_dies", "--ignored"]).status().unwrap();
    assert_eq!(died.code(), Some(7));
    println!("after dying: {:?}", read());
    assert_eq!(task(), "SYSTEM");
    run_task();
    assert_eq!(read(), before);
    assert_eq!(task(), "");
    scanner::recover();
    assert_eq!(read(), before);
    assert!(settings::get("defender_hold").is_null());
    ps("Remove-MpPreference -LowThreatDefaultAction");
}

#[test]
fn data_folder_is_locked_and_planted_files_are_dropped() {
    let _pc = pc();
    let p = paths::get();
    let _ = std::fs::remove_dir_all(&p.data);
    std::fs::create_dir_all(p.reports()).unwrap();
    std::fs::write(p.settings(), r#"{"theme": "kaleb"}"#).unwrap();
    std::fs::write(p.data.join("evil.dll"), "x").unwrap();
    assert!(!win::acl_locked(&p.data).unwrap());
    quick("locking", || install::secure_data_dir().unwrap());
    assert!(win::acl_locked(&p.data).unwrap());
    assert_eq!(settings::get("theme"), "kaleb", "settings weren't carried over");
    assert!(!p.data.join("evil.dll").exists());
    let left = std::fs::read_dir(&p.program_data).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("PCShield.untrusted"));
    assert!(!left, "moved-aside folder left behind");
    let users_on = |d: &Path| ps_text(&format!("(Get-Acl -LiteralPath {}).Access | Where-Object {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value \
        -eq 'S-1-5-32-545' }} | ForEach-Object {{ [string]$_.FileSystemRights }}", ps_quote(&text(d))));
    assert_eq!(users_on(&p.vpn()), "", "Users can read VPN keys");
    let users = users_on(&p.data);
    assert!(users.contains("Read") && !["Write", "Modify", "Full"].iter().any(|w| users.contains(w)), "{users}");
    install::secure_data_dir().unwrap(); // already locked: nothing moves
    assert_eq!(settings::get("theme"), "kaleb");
}

#[test]
fn planted_junction_is_moved_aside_not_followed() {
    let _pc = pc();
    let data = paths::get().data;
    let _ = std::fs::remove_dir_all(&data);
    let target = scratch("junction");
    std::fs::write(target.join("victim.txt"), "keep").unwrap();
    let sddl = || ps_text(&format!("(Get-Acl -LiteralPath {}).Sddl", ps_quote(&text(&target))));
    let before = sddl();
    assert_eq!(run("cmd", &["/c", "mklink", "/J", &text(&data), &text(&target)], Duration::from_secs(20)).code, 0);
    assert!(win::is_link(&data));
    install::secure_data_dir().unwrap();
    assert!(!win::is_link(&data) && win::acl_locked(&data).unwrap());
    assert_eq!(std::fs::read_to_string(target.join("victim.txt")).unwrap(), "keep");
    assert_eq!(sddl(), before, "the junction target's permissions were changed");
    let _ = std::fs::remove_dir_all(target);
}

#[test]
fn acl_check_matches_powershell() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let p = paths::get();
    let write = 0x500D_0156u64;
    for d in [p.data.clone(), p.vpn(), p.program_data.clone().into(), p.windows.clone().into(), std::env::temp_dir()] {
        let ours = quick("acl", || win::acl_locked(&d).unwrap());
        let theirs = ps_text(&format!("$a=Get-Acl -LiteralPath {}; $sid=[Security.Principal.SecurityIdentifier]; $o=$a.GetOwner($sid).Value; \
            $ok=($o -in 'S-1-5-32-544','S-1-5-18') -and $a.AreAccessRulesProtected; foreach ($r in $a.GetAccessRules($true,$true,$sid)) {{ \
            if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin 'S-1-5-32-544','S-1-5-18' -and \
            ([long]$r.FileSystemRights -band {write})) {{ $ok=$false }} }}; $ok", ps_quote(&text(&d))));
        assert_eq!(ours, theirs == "True", "{}", d.display());
    }
}

#[test]
fn schedule_is_created_read_back_and_removed() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let had_exe = paths::get().install_exe.exists();
    let r = scanner::set_schedule("deep", true, "weekly", "WED", "03:15").unwrap();
    assert_eq!(r["ok"], true, "{r}");
    let g = quick("schedules", scanner::get_schedules);
    println!("{g}");
    let d = &g["deep"];
    assert_eq!((&d["Start"], &d["Weekly"], &d["Days"], &d["Enabled"]), (&json!("03:15"), &json!(true), &json!(8), &json!(true)));
    let next = ps_text("(Get-ScheduledTask -TaskName 'PC Shield Deep Scan' | Get-ScheduledTaskInfo).NextRunTime.ToString('yyyy-MM-dd HH:mm')");
    assert_eq!(d["Next"], json!(next));
    assert_eq!(d["Last"], "", "never ran");
    let t = win::task("PC Shield Deep Scan").unwrap();
    assert!(same_path(&t.execute, &text(&paths::get().install_exe)), "{t:?}");
    assert_eq!(ps_text("(Get-ScheduledTask -TaskName 'PC Shield Deep Scan').Principal.RunLevel"), "Highest");
    assert!(!install::task_moved("PC Shield Deep Scan"));
    // daily replaces weekly
    scanner::set_schedule("deep", true, "daily", "WED", "23:59").unwrap();
    assert_eq!(scanner::get_schedules()["deep"]["Weekly"], false);
    assert_eq!(scanner::set_schedule("deep", false, "", "", "").unwrap()["ok"], true);
    assert!(scanner::get_schedules()["deep"].is_null());
    if !had_exe {
        let _ = std::fs::remove_dir_all(paths::get().install_dir());
    }
}

#[test]
fn start_with_windows_and_shortcuts() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let r = autostart::set_enabled(true).unwrap();
    assert_eq!(r, json!({"ok": true, "enabled": true}));
    assert_eq!(ps_text("$t=Get-ScheduledTask -TaskName 'PC Shield'; \"$($t.Triggers[0].Delay) $($t.Settings.Priority) $($t.Actions[0].Arguments) $($t.Settings.ExecutionTimeLimit)\""),
        "PT30S 4 --startup PT0S");
    assert_eq!(autostart::set_enabled(false).unwrap(), json!({"ok": true, "enabled": false}));
    let r = themes::create_shortcuts().unwrap();
    assert_eq!((&r["desktop"], &r["start"], &r["moved"]), (&json!(true), &json!(true), &json!(false)));
    let lnk = format!("{}\\PC Shield.lnk", paths::get().desktop);
    assert!(same_path(&win::resolve_lnk(&lnk).unwrap(), &sys_exe("schtasks")));
    let l = ps_text(&format!("$l=(New-Object -ComObject WScript.Shell).CreateShortcut({}); \"$($l.Arguments)|$($l.IconLocation)|$($l.WindowStyle)\"", ps_quote(&lnk)));
    assert_eq!(l, format!("/run /tn \"PC Shield Launcher\"|{},0|7", text(&paths::get().icons().join("kara.ico"))));
    themes::set_theme("james").unwrap();
    assert!(ps_text(&format!("(New-Object -ComObject WScript.Shell).CreateShortcut({}).IconLocation", ps_quote(&lnk))).ends_with("james.ico,0"));
    settings::save("theme", Value::Null).unwrap();
    for f in [lnk, format!("{}\\PC Shield.lnk", paths::get().start_menu)] {
        let _ = std::fs::remove_file(f);
    }
    install::remove_task("PC Shield Launcher").unwrap();
}

#[test]
fn old_tasks_move_and_keep_admin_rights() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let cmd = sys_exe("cmd");
    ps_text(&format!("$u=[Security.Principal.WindowsIdentity]::GetCurrent().Name; $a=New-ScheduledTaskAction -Execute {} -Argument '--scan quick'; \
        $p=New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest; \
        Register-ScheduledTask -TaskName 'PC Shield Quick Scan' -Action $a -Principal $p -Force | Out-Null", ps_quote(&cmd)));
    assert!(install::task_moved("PC Shield Quick Scan"));
    assert_eq!(install::retarget_tasks().unwrap(), ["PC Shield Quick Scan"]);
    let got = ps_text("$t=Get-ScheduledTask -TaskName 'PC Shield Quick Scan'; $t.Actions[0].Execute; $t.Actions[0].Arguments; $t.Principal.RunLevel");
    let want = [text(&paths::get().install_exe), "--scan quick".into(), "Highest".into()];
    assert_eq!(got.lines().map(str::trim).collect::<Vec<_>>(), want);
    install::remove_task("PC Shield Quick Scan").unwrap();
}

#[test]
fn per_user_uninstaller_runs_without_admin_and_cleans_up() {
    let out = std::env::temp_dir().join(format!("pcshield-user-{}.txt", random_hex(4)));
    let ran = system::run_as_user(&format!("whoami /groups > \"{}\"", out.display()), Duration::from_secs(20));
    println!("ran: {ran:?}");
    let left = ps_text("@(Get-ScheduledTask -TaskName 'PC Shield Uninstall *' -ErrorAction SilentlyContinue).Count");
    assert_eq!(left, "0");
    if let Ok(t) = std::fs::read_to_string(&out) {
        println!("{t}"); // the build machine has no desktop session, so it may not run there
    }
    let _ = std::fs::remove_file(out);
}

#[test]
fn processes_drives_memory() {
    let me = std::process::id();
    let all = quick("processes", win::processes);
    let mine = all.iter().find(|p| p.pid == me).unwrap();
    assert!(same_path(mine.exe.as_ref().unwrap(), &text(&std::env::current_exe().unwrap())));
    let started = win::process_started(me).unwrap();
    assert!((0.0..600.0).contains(&(epoch() - started)), "{started}");
    let mut c = std::process::Command::new(sys_exe("cmd")).args(["/c", "exit"]).spawn().unwrap();
    c.wait().unwrap();
    assert_eq!(win::process_started(c.id()), None, "a finished process isn't running");
    assert!(win::process_read_bytes(me).unwrap() > 0);
    let mp = all.iter().find(|p| p.name.eq_ignore_ascii_case("MsMpEng.exe")).map(|p| win::process_read_bytes(p.pid));
    println!("Defender's read counter: {mp:?}");
    let s = win::sample_processes(Duration::from_millis(500));
    let cpu: f64 = s.iter().map(|p| p.cpu).sum();
    assert!(s.len() > 20 && (0.0..=105.0).contains(&cpu) && s.iter().any(|p| p.mem > 1 << 20), "{cpu}");
    let d = win::drives();
    let c = d.iter().find(|d| d.letter == 'C').unwrap();
    assert!(c.kind == DriveKind::Fixed && c.total > c.free && c.used == c.total - c.free);
    assert!(win::memory().total > 1 << 30 && win::uptime().as_secs() > 10);
    assert!(win::service_running("Schedule") && !win::service_running("NoSuchService"));
}

#[test]
fn store_apps_match_powershell() {
    let ours = quick("store apps", win::store_apps);
    let theirs = ps_text("@(Get-AppxPackage | Where-Object { -not $_.IsFramework }).Count");
    println!("ours {}, PowerShell {theirs}", ours.len());
    assert_eq!(ours.is_empty(), theirs == "0");
}

#[test]
fn windows_vpns_are_listed() {
    let name = format!("PCS Test {}", random_hex(2));
    ps_text(&format!("Add-VpnConnection -Name '{name}' -ServerAddress 'vpn.example.com' -TunnelType Ikev2 -Force"));
    let v = win::vpn_connections();
    ps(&format!("Remove-VpnConnection -Name '{name}' -Force"));
    println!("{v:?}");
    let mine = v.iter().find(|v| v.name == name).expect("missing");
    assert_eq!((mine.server.as_str(), mine.connected), ("vpn.example.com", false));
}

#[test]
fn shredder_handles_junctions_and_locked_files() {
    let d = scratch("shred");
    let (outside, victim) = (d.join("outside"), d.join("victim"));
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(outside.join("keep.txt"), "keep").unwrap();
    std::fs::write(victim.join("a.txt"), "secret").unwrap();
    std::fs::write(victim.join("busy.txt"), "busy").unwrap();
    run("cmd", &["/c", "mklink", "/J", &text(&victim.join("j")), &text(&outside)], Duration::from_secs(20));
    assert!(win::is_link(&victim.join("j")));
    let held = win::open_locked(&victim.join("busy.txt")).unwrap();
    assert_eq!(shredder::start(vec![text(&victim)], 1, false)["ok"], true);
    while shredder::state().running {
        std::thread::sleep(Duration::from_millis(50));
    }
    let st = shredder::state();
    assert_eq!(std::fs::read_to_string(outside.join("keep.txt")).unwrap(), "keep");
    assert!(st.errors.len() == 1 && st.errors[0].contains("busy.txt"), "{:?}", st.errors);
    assert!(!victim.join("a.txt").exists() && !victim.join("j").exists() && victim.join("busy.txt").exists());
    drop(held);
    // the same system folder by its short name, and through a junction
    let sys = paths::get().windows;
    run("cmd", &["/c", "mklink", "/J", &text(&d.join("w")), &sys], Duration::from_secs(20));
    assert!(shredder::blocked(&text(&d.join("w").join("notepad.exe"))).is_some());
    assert!(shredder::blocked(r"C:\PROGRA~1").is_some());
    let _ = std::fs::remove_dir(d.join("w"));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn running_exe_can_be_replaced() {
    let d = scratch("swap");
    let exe = d.join("PCShield.exe");
    std::fs::copy(sys_exe("ping"), &exe).unwrap();
    let mut c = std::process::Command::new(&exe).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    install::replace_file(&mut &b"new"[..], &exe).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"new");
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn https_works_and_http_is_refused() {
    let r = net::get("https://github.com/robots.txt", "*/*", Duration::from_secs(20)).unwrap();
    assert_eq!(r.status, 200);
    assert!(r.text().unwrap().len() > 100);
    assert!(net::get("http://github.com/", "*/*", Duration::from_secs(20)).is_err());
    assert!(net::get("https://self-signed.badssl.com/", "*/*", Duration::from_secs(20)).is_err());
}

#[test]
fn every_page_answers() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    println!("startup: {} items", quick("startup", system::startup_entries).len());
    let d = system::diagnostics();
    println!("health: {d}");
    assert!(d["info"].as_array().unwrap().len() > 6);
    println!("bloat: {}", system::bloat_scan(true).as_array().unwrap().len());
    println!("tampering: {:#?}", scanner::check_pums());
    println!("privacy: {}", privacy::toggles());
    println!("remote: {}", privacy::remote_access());
    println!("vpn: {}", vpn::status());
    privacy::device_usage("webcam").unwrap();
}

/// On a small virtual disk, so it takes seconds.
#[test]
fn free_space_wipe_reports_success_and_failure() {
    let _pc = pc();
    let dir = scratch("wipe");
    let vhd = text(&dir.join("small.vhd"));
    let disk = |what: &str| {
        let f = dir.join("dp.txt");
        std::fs::write(&f, format!("select vdisk file=\"{vhd}\"\r\n{what}\r\n")).unwrap();
        run("diskpart", &["/s", &text(&f)], std::time::Duration::from_secs(120))
    };
    let f = dir.join("make.txt");
    std::fs::write(&f, format!("create vdisk file=\"{vhd}\" maximum=40\r\nattach vdisk\r\ncreate partition primary\r\nformat fs=ntfs quick\r\nassign letter=W\r\n")).unwrap();
    let made = run("diskpart", &["/s", &text(&f)], std::time::Duration::from_secs(120));
    assert_eq!(made.code, 0, "{}", made.out);
    let good = shredder::wipe_free_space("W");
    while serde_json::to_value(shredder::wipe_state()).unwrap()["running"] == true {
        std::thread::sleep(Duration::from_millis(200));
    }
    let after = serde_json::to_value(shredder::wipe_state()).unwrap();
    // the drive is pulled out: diskpart can need a second try while Windows still has it open
    for _ in 0..10 {
        let r = disk("detach vdisk");
        if !win::exists("W:\\") {
            break;
        }
        println!("{} {}", r.code, r.out);
        std::thread::sleep(Duration::from_secs(1));
    }
    if win::exists("W:\\") {
        run("mountvol", &["W:", "/P"], Duration::from_secs(60));
    }
    assert!(!win::exists("W:\\"), "the test disk didn't go away");
    let gone = shredder::wipe_free_space("W");
    let _ = std::fs::remove_dir_all(dir);
    println!("{after}\n{gone}");
    assert_eq!(good["ok"], true);
    assert!(after["wipe_error"].is_null(), "{after}");
    assert_eq!(gone["ok"], false);
}

#[test]
fn protected_copy_is_where_older_versions_put_it() {
    assert!(text(&paths::get().install_exe).ends_with(r"Program Files\PC Shield\PCShield.exe"));
}

/// The web view runs without admin rights, but GitHub's machine has no such split. So try it as a separate ordinary user.
#[test]
fn ordinary_user_can_run_the_web_view_in_its_folder_only() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let data = paths::get().data;
    std::fs::create_dir_all(data.join("webview")).unwrap(); // left by 2.0.0's first build
    let dir = install::webview_dir().unwrap();
    assert!(!data.join("webview").exists());
    let edge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
    let out = PathBuf::from(r"C:\Users\Public\pcshield-webview-test.txt");
    let _ = std::fs::remove_file(&out);
    let user = format!("pcs{}", random_hex(3));
    let inner = format!(
        "$r=@(); foreach ($d in {dir},{data},{vpn}) {{ try {{ [IO.File]::WriteAllText((Join-Path $d 'try.txt'),'x'); $r+='yes' }} catch {{ $r+='no' }} }}; \
         $p=Start-Process {edge} -ArgumentList '--headless=new','--disable-gpu','--no-first-run','--user-data-dir={raw}','--dump-dom','about:blank' -PassThru; \
         if (-not $p.WaitForExit(40000)) {{ $p.Kill() }}; $r+=[string](Test-Path (Join-Path {dir} 'Local State')); \
         [IO.File]::WriteAllText({out}, ($r -join ' '))",
        dir = ps_quote(&text(&dir)), data = ps_quote(&text(&data)), vpn = ps_quote(&text(&paths::get().vpn())),
        edge = ps_quote(edge), raw = text(&dir), out = ps_quote(&text(&out)),
    );
    let file = out.with_extension("ps1");
    std::fs::write(&file, inner).unwrap();
    let r = ps(&format!(
        "$ErrorActionPreference='Stop'; $pw=ConvertTo-SecureString ('Aa1!'+[guid]::NewGuid()) -AsPlainText -Force; \
         New-LocalUser {user} -Password $pw | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member {user}; \
         try {{ $c=New-Object Management.Automation.PSCredential {user},$pw; \
         Start-Process {shell} -Credential $c -LoadUserProfile -WorkingDirectory 'C:\\' -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',{file} }} \
         finally {{ Remove-LocalUser {user} }}",
        shell = ps_quote(&paths::get().powershell()),
        file = ps_quote(&text(&file)),
    ));
    let said = std::fs::read_to_string(&out).unwrap_or_default();
    println!("{said} {}", r.err);
    let _ = (std::fs::remove_file(&out), std::fs::remove_file(&file));
    let next = install::webview_dir().unwrap();
    assert!(next != dir && !dir.exists(), "old folder left behind");
    let _ = std::fs::remove_dir_all(next);
    // can write: its own folder yes, PC Shield's data no, VPN keys no; and the browser started
    assert_eq!(said, "yes no no True");
}

/// Everything Defender says about its threats, for the log.
fn threat_state(when: &str) {
    println!("== {when}");
    for t in win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpThreat").unwrap() {
        println!("threat {} active={} executed={} {}", num(&t["ThreatID"]), t["IsActive"], t["DidThreatExecute"], json!(t.get("Resources")));
    }
    for d in win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpThreatDetection").unwrap() {
        println!("  detection {} status={} action={} ok={} exec={} first={} changed={} fixed={} {}", num(&d["ThreatID"]), d["ThreatStatusID"],
            d["CleaningActionID"], d["ActionSuccess"], d["CurrentThreatExecutionStatusID"], d["InitialDetectionTime"],
            d["LastThreatStatusChangeTime"], d["RemediationTime"], json!(d.get("Resources")));
    }
    println!("  dashboard says {}", system::protection_status()["active_threats"]);
}

/// The industry's harmless test virus goes through everything a user can do with a finding.
#[test]
fn a_real_detection_from_scan_to_quarantine() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    // GitHub's image leaves whole drives out of Defender's scans
    let left_out = strings(&win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").unwrap().remove(0)["ExclusionPath"]);
    for p in &left_out {
        ps(&format!("Remove-MpPreference -ExclusionPath {}", ps_quote(p)));
    }
    // backwards, so this file isn't a "virus" itself
    let eicar: String = r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X".chars().rev().collect();
    let dir = scratch("threat");
    let folder = text(&dir);
    let plant = |name: &str| {
        let f = dir.join(name);
        if let Err(e) = std::fs::write(&f, &eicar) {
            println!("couldn't write {name}: {e}");
        }
        f
    };
    let scan = || {
        let r = scanner::run_scan("custom", Some(&folder)).unwrap();
        println!("report: {} {} | {}", r["summary"], r["engine_note"],
            json!(r["detections"].as_array().unwrap().iter().filter(|d| d["category"] == "threat").collect::<Vec<_>>()));
        r
    };
    let act = |r: &Value, action: &str| {
        let ids: Vec<Value> = r["detections"].as_array().unwrap().iter().filter(|d| d["category"] == "threat")
            .map(|d| json!({"id": d["id"], "action": action})).collect();
        println!("{action}: {}", scanner::apply_actions(s(r, "id"), &ids).unwrap()["results"]);
    };
    println!("realtime: {}", system::protection_status()["realtime"]);
    threat_state("before");
    let first = plant("a.txt");
    let r = scan();
    threat_state("found, nothing done");
    act(&r, "skip");
    let _ = std::fs::remove_file(&first);
    threat_state("deleted by hand");
    scan();
    threat_state("deleted by hand, scanned again");
    let second = plant("b.txt");
    let r = scan();
    threat_state("second file found");
    act(&r, "fix");
    threat_state("quarantined");
    println!("file still there: {}", second.exists());
    scan();
    threat_state("quarantined, scanned again");
    let third = plant("c.txt");
    let r = scan();
    act(&r, "exclude");
    threat_state("excluded");
    scan();
    threat_state("excluded, scanned again");
    let _ = std::fs::remove_file(&third);
    scanner::remove_exclusion("threat|2147519003").unwrap();
    for p in &left_out {
        ps(&format!("Add-MpPreference -ExclusionPath {}", ps_quote(p)));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

struct Exp { dir: PathBuf, eicar: String, pua: String, t: Instant }
const EID: i64 = 2147519003;
impl Exp {
    fn new() -> Self {
        install::secure_data_dir().unwrap();
        for p in strings(&win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").unwrap().remove(0)["ExclusionPath"]) {
            ps(&format!("Remove-MpPreference -ExclusionPath {}", ps_quote(&p)));
        }
        Exp {
            dir: PathBuf::from(r"C:\Users\Public").join(format!("pcs-exp-{}", random_hex(3))),
            eicar: r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X".chars().rev().collect(),
            pua: r"L*M*$!TSET-TCEJBO-DETNAWNU-YLLAITNETOP-RACIE/[5ZP*N5<D):D)+]5X".chars().rev().collect(),
            t: Instant::now(),
        }
    }
    fn say(&self, m: impl std::fmt::Display) { println!("[{:6.1}] {m}", self.t.elapsed().as_secs_f32()); }
    fn ps(&self, w: &str, c: &str) { let r = ps(c); self.say(format!("{w}: code {} {}", r.code, r.err.lines().next().unwrap_or(""))); }
    fn file(&self, n: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(&self.dir).unwrap();
        let f = self.dir.join(n);
        let r = std::fs::write(&f, body);
        self.say(format!("wrote {n}: {r:?}"));
        f
    }
    fn scan(&self, f: &Path) { self.ps("scan", &format!("Start-MpScan -ScanType CustomScan -ScanPath {}", ps_quote(&text(f)))); }
    fn id(&self, id: i64, a: &str) { self.ps(&format!("{id}={a}"), &format!("Add-MpPreference -ThreatIDDefaultAction_Ids {id} -ThreatIDDefaultAction_Actions {a}")); }
    fn noid(&self, id: i64) { self.ps("clear id", &format!("Remove-MpPreference -ThreatIDDefaultAction_Ids {id}")); }
    fn hold(&self) -> Option<scanner::Held> { let h = scanner::hold_actions("all"); self.say(format!("HOLD {:?}", h.as_ref().map(|h| h.ok))); h }
    fn free(&self, h: Option<scanner::Held>) { drop(h); self.say("RELEASED"); }
    fn wait(&self, fs: &[&PathBuf], secs: u64) {
        let there = || fs.iter().map(|f| f.symlink_metadata().is_ok()).collect::<Vec<_>>();
        let mut last = there();
        self.say(format!("there {last:?}"));
        for _ in 0..secs * 2 {
            std::thread::sleep(Duration::from_millis(500));
            if there() != last { last = there(); self.say(format!("there {last:?}")); }
        }
        self.say(format!("after {secs}s"));
        for t in win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpThreat").unwrap() {
            println!("     threat {} {} sev={} active={}", num(&t["ThreatID"]), t["ThreatName"], num(&t["SeverityID"]), t["IsActive"]);
        }
        for d in win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpThreatDetection").unwrap() {
            println!("     det {} st={} act={} first={} fixed={} {}", num(&d["ThreatID"]), d["ThreatStatusID"], d["CleaningActionID"],
                d["InitialDetectionTime"], d["RemediationTime"], json!(d.get("Resources")));
        }
    }
}

impl Exp {
    fn prefs(&self) { self.say(format!("prefs {}", ps_text("$p=Get-MpPreference; \"ids=[$($p.ThreatIDDefaultAction_Ids)] acts=[$($p.ThreatIDDefaultAction_Actions)] sev=$($p.SevereThreatDefaultAction)\""))); }
}

#[test]
fn zy1_leave_alone_by_id() {
    let _pc = pc();
    let x = Exp::new();
    let f = x.file("1.txt", &x.eicar);
    let h = x.hold(); x.scan(&f); x.id(EID, "NoAction"); x.free(h); x.prefs(); x.wait(&[&f], 50);
    println!("-- now quarantine, no scan");
    x.id(EID, "Quarantine"); x.prefs(); x.wait(&[&f], 40);
    if f.exists() { println!("-- with a scan"); x.scan(&f); x.wait(&[&f], 40); }
}

#[test]
fn zy2_taking_an_id_off() {
    let _pc = pc();
    let x = Exp::new();
    x.id(EID, "NoAction"); x.prefs(); x.id(EID, "Allow"); x.prefs(); x.id(5, "Quarantine"); x.prefs();
    x.noid(EID); x.prefs();
    x.ps("remove ids+actions", &format!("Remove-MpPreference -ThreatIDDefaultAction_Ids {EID} -ThreatIDDefaultAction_Actions Allow")); x.prefs();
    x.ps("remove 5 with a different action", "Remove-MpPreference -ThreatIDDefaultAction_Ids 5 -ThreatIDDefaultAction_Actions Allow"); x.prefs();
    x.id(EID, "Allow"); x.id(5, "Quarantine");
    x.ps("set to just the rest", "Set-MpPreference -ThreatIDDefaultAction_Ids 5 -ThreatIDDefaultAction_Actions Quarantine"); x.prefs();
    println!("{}", ps_text("(Get-Command Remove-MpPreference).Parameters.Keys | Where-Object { $_ -like 'Threat*' }"));
    println!("{}", ps("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Threats\\ThreatIDDefaultAction' | Out-String").out);
    println!("-- quarantine, then restore, then stop allowing");
    let f = x.file("1.txt", &x.eicar);
    x.id(EID, "Quarantine"); x.scan(&f); x.wait(&[&f], 30);
    x.id(EID, "Allow"); x.prefs();
    let r = run(&scanner::mpcmdrun(), &["-Restore", "-Name", "Virus:DOS/EICAR_Test_File"], Duration::from_secs(60));
    x.say(format!("restore {} {} {}", r.code, r.out.trim(), r.err.trim())); x.wait(&[&f], 25);
    x.ps("stop allowing", &format!("Remove-MpPreference -ThreatIDDefaultAction_Ids {EID} -ThreatIDDefaultAction_Actions Allow")); x.prefs();
    x.scan(&f); x.wait(&[&f], 30);
}

#[test]
fn zy3_realtime_leave_alone() {
    let _pc = pc();
    let x = Exp::new();
    x.ps("realtime on", "Set-MpPreference -DisableRealtimeMonitoring $false; Start-Sleep 5");
    let h = x.hold();
    let f = x.file("1.txt", &x.eicar);
    x.scan(&f); x.id(EID, "NoAction"); x.free(h); x.prefs(); x.wait(&[&f], 45);
    x.say(format!("reading it: {:?}", std::fs::read(&f).map(|b| b.len())));
    let g = x.file("copy.txt", &x.eicar);
    x.say(format!("reading a new copy: {:?}", std::fs::read(&g).map(|b| b.len())));
    x.wait(&[&f, &g], 25);
    println!("-- quarantine");
    x.id(EID, "Quarantine"); x.scan(&f); x.wait(&[&f, &g], 40);
    x.ps("realtime off", "Set-MpPreference -DisableRealtimeMonitoring $true");
}
