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

/// What an older version leaves behind when it dies mid-scan.
#[test]
fn defender_left_report_only_by_an_older_version_is_put_back() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let read = || {
        let r = win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").unwrap().remove(0);
        ["Low", "Moderate", "High", "Severe"].map(|l| num(&r[&format!("{l}ThreatDefaultAction")]))
    };
    let task = "PC Shield Restore Defender";
    ps_text("Set-MpPreference -LowThreatDefaultAction NoAction -ModerateThreatDefaultAction NoAction \
        -HighThreatDefaultAction NoAction -SevereThreatDefaultAction NoAction");
    ps_text(&format!("Register-ScheduledTask -TaskName '{task}' -Action (New-ScheduledTaskAction -Execute cmd) | Out-Null"));
    settings::save("defender_hold", json!({"pid": 999_999, "ctime": 1.0, "hold": ["Low", "Moderate", "High", "Severe"],
        "prev": {"LowThreatDefaultAction": 2, "ModerateThreatDefaultAction": 0, "HighThreatDefaultAction": 0,
            "SevereThreatDefaultAction": 0}})).unwrap();
    scanner::recover();
    assert_eq!(read(), [2, 0, 0, 0]);
    assert!(settings::get("defender_hold").is_null());
    assert_eq!(ps_text(&format!("(Get-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue).TaskName")), "");
    ps("Remove-MpPreference -LowThreatDefaultAction");
}

/// Everything Defender says about its threats, for the log.
fn threat_state(when: &str) {
    println!("== {when}");
    for t in win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpThreat").unwrap() {
        println!("threat {} active={}", num(&t["ThreatID"]), t["IsActive"]);
    }
    for d in win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpThreatDetection").unwrap() {
        println!("  detection {} status={} first={} fixed={} {}", num(&d["ThreatID"]), d["ThreatStatusID"],
            d["InitialDetectionTime"], d["RemediationTime"], json!(d.get("Resources")));
    }
}

/// The industry's harmless test virus goes through everything a user can do with a finding.
#[test]
fn a_real_threat_from_scan_to_quarantine_and_back() {
    let _pc = pc();
    install::secure_data_dir().unwrap();
    // GitHub's image leaves whole drives out of Defender's scans
    let left_out = strings(&win::wmi(system::DEFENDER, "SELECT * FROM MSFT_MpPreference").unwrap().remove(0)["ExclusionPath"]);
    for p in &left_out {
        ps(&format!("Remove-MpPreference -ExclusionPath {}", ps_quote(p)));
    }
    // backwards, so this file isn't a "virus" itself
    let eicar: String = r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X".chars().rev().collect();
    let dir = PathBuf::from(r"C:\Users\Public").join(format!("pcshield-threat-{}", random_hex(4)));
    std::fs::create_dir_all(&dir).unwrap();
    let threats = |r: &Value| -> Vec<Value> {
        r["detections"].as_array().unwrap().iter().filter(|d| d["category"] == "threat").cloned().collect()
    };
    let scan = |state: &str| {
        let r = scanner::run_scan("custom", Some(&text(&dir))).unwrap();
        threat_state(&format!("scanned in {} s, expecting {state}: {}", r["duration"], json!(threats(&r))));
        r
    };
    let act = |r: &Value, action: &str| {
        let ids: Vec<Value> = threats(r).iter().map(|d| json!({"id": d["id"], "action": action})).collect();
        let done = scanner::apply_actions(s(r, "id"), &ids).unwrap()["results"].clone();
        threat_state(&format!("{action}: {done}"));
        assert_eq!(done[0]["ok"], true, "{action}");
    };
    let count = || system::protection_status()["threats"].as_array().unwrap().len();

    let file = dir.join("a.txt");
    std::fs::write(&file, &eicar).unwrap();
    let mut r = scan("quarantined");
    if file.exists() {
        // once, right after a definitions update, Defender gave up on it: the report must say so, not "quarantined"
        assert_eq!(threats(&r).first().map_or(json!("found"), |t| t["state"].clone()), "found");
        assert_eq!(count(), threats(&r).len());
        r = scan("quarantined, second try");
    }
    assert_eq!((threats(&r)[0]["state"].clone(), file.exists(), count()), (json!("quarantined"), false, 0));
    act(&r, "restore");
    std::thread::sleep(Duration::from_secs(10));
    threat_state("a while after restoring");
    assert!(file.exists(), "Defender took it away again");
    let r = scan("nothing: it's allowed now");
    assert!(threats(&r).iter().all(|t| t["state"] != "found") && file.exists() && count() == 0);
    // excluded, and taken off the list again: Defender must catch it once more
    let id = "threat|2147519003";
    scanner::save_report(&json!({"id": "t-ex", "detections": [{"id": id, "category": "threat", "name": "test", "state": "found",
        "location": text(&file), "fix": {"action": "remove_threat", "threat_id": "2147519003"}}]})).unwrap();
    act(&scanner::get_report("t-ex").unwrap(), "exclude");
    scan("nothing: it's excluded");
    assert!(file.exists() && count() == 0);
    scanner::remove_exclusion(id).unwrap();
    let left = &ps_json("Get-MpPreference | Select-Object ThreatIDDefaultAction_Ids,ThreatIDDefaultAction_Actions,ExclusionPath")[0];
    println!("after taking it off the list: {left}");
    // a finding Defender hasn't dealt with: the user clicks Quarantine. (A new file: it remembers the old one as allowed.)
    let file = dir.join("b.txt");
    std::fs::write(&file, &eicar).unwrap();
    ps_text("Set-MpPreference -SevereThreatDefaultAction NoAction");
    for i in 0..8 {
        // Defender takes a moment to notice changed exclusions
        ps_text(&format!("Start-MpScan -ScanType CustomScan -ScanPath {}", ps_quote(&text(&dir))));
        threat_state(&format!("no longer excluded, scan {i}"));
        if count() > 0 {
            break;
        }
        std::thread::sleep(Duration::from_secs(4));
    }
    assert_eq!(count(), 1, "still allowed?");
    ps_text("Remove-MpPreference -SevereThreatDefaultAction");
    let mut r = scanner::get_report("t-ex").unwrap();
    r["detections"] = json!(scanner::open_threats().unwrap());
    scanner::save_report(&r).unwrap();
    act(&r, "fix");
    assert_eq!((file.exists(), count()), (false, 0));
    let _ = std::fs::remove_dir_all(&dir);
    for p in &left_out {
        ps(&format!("Add-MpPreference -ExclusionPath {}", ps_quote(p)));
    }
}

// ---------------------------------------------------------------- PC Cleaner
fn sddl(p: &Path) -> String {
    ps_text(&format!("(Get-Acl -LiteralPath {}).Sddl", ps_quote(&text(p))))
}
/// Who may do what, however they came to have it.
fn rights(p: &Path) -> Vec<String> {
    let t = ps_text(&format!("(Get-Acl -LiteralPath {}).Access | % {{ \"$($_.IdentityReference)|$($_.FileSystemRights)|$($_.AccessControlType)\" }}",
        ps_quote(&text(p))));
    let mut v: Vec<String> = t.lines().map(|l| l.trim().to_string()).collect();
    v.sort();
    v.dedup();
    v
}

#[test]
fn a_real_folder_moves_with_its_permissions_and_comes_back() {
    use cleaner::mover;
    let _pc = pc();
    install::secure_data_dir().unwrap();
    let _ = std::fs::remove_file(paths::get().data.join("moves.json"));
    let me = paths::get().program_files;
    let g = Path::new(&me).join("PCS Tést [1] 100%");
    let shelf_root = scratch("move").canonicalize().unwrap();
    let shelf_root = PathBuf::from(text(&shelf_root).trim_start_matches(r"\\?\"));
    let deep = g.join("a".repeat(100)).join("b".repeat(100)).join("c".repeat(60));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("far.txt"), "far").unwrap();
    std::fs::write(g.join("big.bin"), vec![7u8; 5_000_000]).unwrap();
    std::fs::write(g.join("big.bin:Zone.Identifier"), "[ZoneTransfer]\r\nZoneId=3").unwrap();
    std::fs::write(g.join("private.txt"), "mine").unwrap();
    std::fs::write(g.join("ro.txt"), "ro").unwrap();
    run("icacls", &[&text(&g.join("private.txt")), "/inheritance:r", "/grant:r", "*S-1-5-18:F", "/grant:r", "*S-1-5-32-544:F"], Duration::from_secs(20));
    run("attrib", &["+r", "+h", &text(&g.join("ro.txt"))], Duration::from_secs(20));
    std::fs::copy(sys_exe("ping"), g.join("ping.exe")).unwrap();
    let (all, private) = (rights(&g), sddl(&g.join("private.txt")));
    let inner = rights(&g.join("big.bin"));

    let model = shelf_root.join("model dir");
    install::admin_dir(&model).unwrap_or_else(|e| panic!("{e}: {}", sddl(&model)));
    println!("shelf: {}", sddl(&model));

    // in use: nothing may change
    let held = win::open_locked(&g.join("big.bin")).unwrap();
    assert!(mover::move_out(&g, &shelf_root, 1).is_err());
    drop(held);
    let mut c = std::process::Command::new(g.join("ping.exe")).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    let e = format!("{:#}", mover::move_out(&g, &shelf_root, 1).unwrap_err());
    c.kill().unwrap();
    c.wait().unwrap();
    assert!(e.contains("ping.exe is running"), "{e}");
    assert!(!win::is_link(&g) && mover::load().unwrap().is_empty());

    // whoami prints the account's name; a missing file or a broken path would give an error code instead
    std::fs::copy(sys_exe("whoami"), g.join("whoami.exe")).unwrap();
    let start = || {
        let r = win::run(&text(&g.join("whoami.exe")), &[], Duration::from_secs(20));
        (r.code, r.out, r.err)
    };
    let was = start();
    assert!(was.0 == 0 && was.1.contains('\\'), "before the move: {was:?}");
    let note = mover::move_out(&g, &shelf_root, 1).unwrap();
    assert_eq!(note, None);
    let shelf = shelf_root.join(mover::SHELF);
    let to = shelf.join("PCS Tést [1] 100%");
    assert!(win::is_link(&g) && !win::is_link(&to) && win::acl_locked(&shelf).unwrap());
    assert_eq!(std::fs::read(g.join("big.bin")).unwrap().len(), 5_000_000);
    assert!(std::fs::read_to_string(g.join("big.bin:Zone.Identifier")).unwrap().contains("ZoneId=3"), "still marked as downloaded");
    assert_eq!(std::fs::read_to_string(g.join(deep.strip_prefix(&g).unwrap()).join("far.txt")).unwrap(), "far");
    assert_eq!(rights(&to), all, "a normal program must not get to change it now");
    assert_eq!(rights(&to.join("big.bin")), inner);
    assert_eq!(sddl(&to.join("private.txt")), private);
    assert!(run("attrib", &[&text(&to.join("ro.txt"))], Duration::from_secs(20)).out.contains('R'));
    assert_eq!(start(), was, "programs start through the link just like before");
    let left: Vec<_> = std::fs::read_dir(&me).unwrap().flatten().map(|e| text(&e.path())).filter(|p| p.contains("pcshield-")).collect();
    assert!(left.is_empty(), "{left:?}");

    let m = mover::load().unwrap().remove(0);
    assert_eq!(mover::move_back(&m).unwrap(), None);
    assert!(!win::is_link(&g) && !to.exists() && mover::load().unwrap().is_empty());
    assert_eq!((rights(&g), sddl(&g.join("private.txt"))), (all, private));
    assert_eq!(std::fs::read(g.join("big.bin")).unwrap().len(), 5_000_000);

    // one file on its own
    let f = g.join("big.bin");
    mover::move_out(&f, &shelf_root, 1).unwrap();
    assert!(win::is_link(&f) && std::fs::read(&f).unwrap().len() == 5_000_000);
    assert_eq!(rights(&shelf.join("big.bin")), inner);
    mover::move_back(&mover::load().unwrap()[0]).unwrap();
    assert!(!win::is_link(&f) && f.exists());
    std::fs::remove_dir_all(&g).unwrap();
    std::fs::remove_dir_all(&shelf_root).unwrap();
}

#[test]
fn recycling_is_real_and_can_be_undone() {
    let d = PathBuf::from(format!(r"C:\pcshield-bin-{}", random_hex(4)));
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::write(d.join("sub").join("x.txt"), vec![1u8; 200_000]).unwrap();
    let before = win::recycle_bin(r"C:\").expect("C: has a Recycle Bin");
    assert!(before.limit > 100 << 20, "{before:?}");
    // in use: stays, whole
    let held = win::open_locked(&d.join("sub").join("x.txt")).unwrap();
    assert!(win::recycle(&d).is_err() && d.join("sub").join("x.txt").exists());
    drop(held);
    win::recycle(&d).unwrap();
    let after = win::recycle_bin(r"C:\").unwrap();
    println!("{before:?} -> {after:?}");
    assert!(!d.exists() && after.used >= before.used + 200_000);
}

#[test]
fn a_held_folder_stays_put() {
    let d = scratch("hold");
    let inner = d.join("in");
    std::fs::create_dir(&inner).unwrap();
    std::fs::write(inner.join("a"), "a").unwrap();
    let h = win::hold_dir(&inner).unwrap();
    assert!(std::fs::rename(&inner, d.join("moved")).is_err() && std::fs::rename(&d, d.with_extension("x")).is_err());
    std::fs::rename(inner.join("a"), inner.join("b")).unwrap(); // what's in it can still be dealt with
    std::fs::remove_file(inner.join("b")).unwrap();
    drop(h);
    assert_eq!(win::file_system(r"C:\").as_deref(), Some("NTFS"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn checking_real_user_folders() {
    let _pc = pc();
    assert_eq!(cleaner::check_root(Path::new(r"C:\Users"), "C", 0), "");
    let s = cleaner::state();
    println!("{} items, small {}, junk {:?}", s.items.len(), human(s.small), s.junk);
    assert!(s.checked.is_some() && s.small > 0);
    assert!(s.items.iter().all(|i| !i.path.to_lowercase().contains(r"\appdata\") || !i.verdict.recycle));
}

/// The whole of C:, the way the page asks for it. Looks only. Takes minutes, so only when asked:
///     cargo test -p pcshield-engine --test windows checking_a_real_drive -- --ignored --nocapture
#[test]
#[ignore]
fn checking_a_real_drive() {
    let _pc = pc();
    let t = Instant::now();
    assert_eq!(cleaner::check("C")["ok"], true);
    while cleaner::state().running {
        std::thread::sleep(Duration::from_millis(200));
    }
    let s = cleaner::state();
    println!("checked C: in {:?}, {} unread, small {}", t.elapsed(), s.unread, human(s.small));
    for i in &s.items {
        println!("{:>9} {:7} {}{} {} | {} | {}", human(i.size), i.verdict.group, if i.verdict.recycle { "R" } else { "-" },
            if i.verdict.movable { "M" } else { "-" }, i.path, i.verdict.about, i.verdict.no_move);
    }
    assert!(s.checked.is_some() && s.message.is_empty(), "{}", s.message);
    let win_dir = s.items.iter().find(|i| i.path.eq_ignore_ascii_case(r"C:\Windows")).expect("Windows is listed");
    assert!(win_dir.verdict.group == "leave" && win_dir.size > 5 << 30);
    for i in &s.items {
        let p = i.path.to_lowercase();
        if p.starts_with(r"c:\windows") || p.starts_with(r"c:\programdata") || p.ends_with(".sys") {
            assert!(!i.verdict.recycle && !i.verdict.movable, "{}", i.path);
        }
        assert!(!(i.verdict.recycle && p.starts_with(r"c:\program files")), "{}", i.path);
    }
}
