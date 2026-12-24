//! Logic tests with a fake Windows behind them (runs on Linux/macOS). `cargo test -p pcshield-engine`
#![cfg(not(windows))]
use pcshield_engine::util::*;
use pcshield_engine::win::fake::{world, Pc};
use pcshield_engine::win::{Drive, DriveKind, Hive, Memory, Proc, RasVpn, RegVal, TaskInfo};
use pcshield_engine::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

fn out(code: i32, o: &str, e: &str) -> Output {
    Output { code, out: o.into(), err: e.into() }
}
fn wait_until(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn ids(v: &[Value]) -> Vec<&str> {
    v.iter().map(|d| s(d, "id")).collect()
}
fn sign(path: &str, status: &str, who: &str) {
    world().sigs.insert(path.to_lowercase(), (status.into(), who.into()));
}
fn install_program(pc: &Pc, hive: Hive, key: &str, name: &str, uninstall: &str) {
    let k = format!("{UNINSTALL}\\{key}");
    pc.reg(hive, &k, "DisplayName", RegVal::str(name));
    pc.reg(hive, &k, "UninstallString", RegVal::str(uninstall));
}
fn defender(pc: &Pc) {
    pc.wmi("MSFT_MpPreference", json!([{"LowThreatDefaultAction": 0}]));
}
fn hold() -> Value {
    settings::get("defender_hold")
}

// ================================================================ helpers
#[test]
fn tools_run_by_full_path_and_scripts_load_only_windows_modules() {
    let pc = Pc::new();
    run("icacls", &["x"], Duration::from_secs(1));
    ps("Get-Date");
    assert_eq!(pc.ran("icacls"), [r"C:\Windows\System32\icacls.exe x"]);
    let cmd = &pc.ran("Get-Date")[0];
    assert!(cmd.starts_with(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe "), "{cmd}");
    let set = cmd.find("$env:PSModulePath=").expect("module path is set");
    assert!(set < cmd.find("Get-Date").unwrap() && !cmd[..set].contains(';'), "must be the first thing: {cmd}");
    assert!(!cmd.contains("Documents"));
    assert_eq!(sys_exe(r"C:\x\wireguard.exe"), r"C:\x\wireguard.exe");
}

#[test]
fn quotes_cannot_end_a_powershell_string() {
    assert_eq!(ps_quote("it's"), "'it''s'");
    for q in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
        assert_eq!(ps_quote(&format!("a{q}; calc")), format!("'a{q}{q}; calc'"));
    }
}

#[test]
fn environment_names_expand() {
    let _pc = Pc::new();
    world().env.insert("ProgramFiles".into(), r"C:\Program Files".into());
    assert_eq!(expand_env(r"%programfiles%\x 100% %nope%"), r"C:\Program Files\x 100% %nope%");
}

#[test]
fn settings_survive_parallel_writers_and_keep_1_3_data() {
    let _pc = Pc::new();
    std::fs::write(paths::get().settings(), r#"{"theme": "james", "close_to_tray": false}"#).unwrap();
    std::thread::scope(|sc| {
        for i in 0..20 {
            sc.spawn(move || settings::save(&format!("k{i}"), json!(i)).unwrap());
        }
    });
    let all = settings::load();
    assert_eq!(all["theme"], "james");
    assert!((0..20).all(|i| all[&format!("k{i}")] == json!(i)));
    let left: Vec<_> = std::fs::read_dir(paths::get().data).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(!left.iter().any(|n| n.to_string_lossy().ends_with(".tmp")), "{left:?}");
}

// ================================================================ programs, startup, health
#[test]
fn exe_from_command_cases() {
    let _pc = Pc::new();
    let f = system::exe_from_command;
    assert_eq!(f(r#""C:\Program Files\Discord\Update.exe" --processStart Discord.exe"#), r"C:\Program Files\Discord\Update.exe");
    assert_eq!(f(r"C:\Program Files\Foo\foo.exe -silent"), r"C:\Program Files\Foo\foo.exe");
    assert_eq!(f(r"rundll32.exe C:\x.dll,Run"), "rundll32.exe");
    assert_eq!(f(r"C:\İstanbul\Ünal.EXE /x"), r"C:\İstanbul\Ünal.EXE");
    assert_eq!(f(""), "");
}

#[test]
fn suspicious_startup_arguments() {
    let f = system::suspicious_args;
    assert!(f("powershell.exe -w hidden -c iex(...)"));
    assert!(f("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUA"));
    assert!(f("mshta.exe https://evil.example/x.hta"));
    assert!(!f(r#""C:\Program Files\Steam\steam.exe" -silent"#));
    assert!(!f(r"C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL"));
}

#[test]
fn startup_entries_and_switch() {
    let pc = Pc::new();
    let discord = r"C:\Users\sam\AppData\Local\Discord\Update.exe";
    let upd = r"C:\Users\sam\AppData\Roaming\upd\upd.exe";
    pc.reg(Hive::HKCU, RUN, "Discord", RegVal::Str(format!("\"{discord}\" --processStart Discord.exe")));
    pc.reg(Hive::HKCU, RUN, "Updater", RegVal::Str(format!("{upd} /silent")));
    pc.reg(Hive::HKCU, RUN, "Evil", RegVal::str("powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUA"));
    pc.reg(Hive::HKCU, RUN, "Gone", RegVal::str(r"C:\Program Files\Gone\gone.exe"));
    let psh = r"C:\Windows\System32\powershell.exe";
    world().files.extend([discord, upd, psh].map(String::from));
    sign(discord, "Valid", "Discord Inc.");
    sign(psh, "Valid", "Microsoft Windows");
    let get = |n: &str| system::startup_entries().into_iter().find(|i| i.name == n).unwrap();
    assert!(get("Discord").signature == "Valid" && !get("Discord").suspicious);
    assert!(get("Updater").suspicious);
    assert_eq!(get("Evil").exe, psh);
    assert!(get("Evil").suspicious, "hidden encoded PowerShell must be flagged even though it's signed");
    assert_eq!(get("Gone").signature, "Missing");
    // same switch as Task Manager
    system::set_startup(&get("Updater").id, false).unwrap();
    assert!(!get("Updater").enabled && !get("Updater").suspicious);
    system::set_startup(&get("Updater").id, true).unwrap();
    assert!(get("Updater").enabled);
    assert!(system::set_startup(r"HKLM|..\..\Run|x", false).is_err());
}

#[test]
fn health_reads_disk_and_memory_problems() {
    let pc = Pc::new();
    pc.wmi("FROM MSFT_Partition", json!([{"DriveLetter": 67, "DiskNumber": 0}, {"DriveLetter": 0, "DiskNumber": 0}]));
    pc.wmi("FROM MSFT_PhysicalDisk", json!([
        {"DeviceId": "0", "FriendlyName": "ST1000DM010", "Size": "1000204886016", "MediaType": 3, "BusType": 11, "HealthStatus": 0},
        {"DeviceId": "1", "FriendlyName": "Samsung 970", "Size": "500107862016", "MediaType": 4, "BusType": 17, "HealthStatus": 0}]));
    pc.wmi("Win32_PhysicalMemory", json!([
        {"Capacity": "8589934592", "Speed": 3200, "ConfiguredClockSpeed": 2133},
        {"Capacity": "8589934592", "Speed": 3200, "ConfiguredClockSpeed": 2133}]));
    world().memory = Memory { total: 8 << 30, percent: 91.0 };
    world().drives = vec![Drive { letter: 'C', kind: DriveKind::Fixed, used: 95, total: 100, free: 5 }];
    let d = system::diagnostics();
    let titles: Vec<&str> = d["flags"].as_array().unwrap().iter().map(|f| s(f, "title")).collect();
    for t in ["Windows is on a hard drive (HDD)", "RAM below rated speed", "Under 16 GB of RAM", "Memory nearly full", "C: drive almost full"] {
        assert!(titles.contains(&t), "{t} missing: {titles:?}");
    }
    assert!(!titles.iter().any(|t| t.starts_with("Disk health")), "healthy disks must not raise an alarm");
    let row = |k: &str| d["info"].as_array().unwrap().iter().find(|r| r[0] == k).map(|r| r[1].as_str().unwrap().to_string());
    assert_eq!(row("Disk 0 (Windows)").unwrap(), "ST1000DM010 - HDD, SATA, 931.5 GB, Healthy");
    assert_eq!(row("RAM sticks").unwrap(), "2 x 8.0 GB at 2133 MT/s (rated 3200)");
}

#[test]
fn health_page_works_when_windows_answers_nothing() {
    let _pc = Pc::new();
    world().wmi_down = true;
    assert!(system::diagnostics()["info"].as_array().unwrap().len() > 5);
    let p = system::protection_status();
    assert_eq!((&p["realtime"], &p["others"]), (&json!(false), &json!([])));
}

#[test]
fn protection_status_reads_defender() {
    let pc = Pc::new();
    pc.wmi("AntiVirusProduct", json!([{"displayName": "Windows Defender", "productState": 397568},
        {"displayName": "Norton 360", "productState": 266240}]));
    pc.wmi("MSFT_MpComputerStatus", json!([{"AMRunningMode": "Normal", "RealTimeProtectionEnabled": true,
        "AntivirusEnabled": true, "IsTamperProtected": true, "AntivirusSignatureLastUpdated": "20261118100000.000000+000",
        "AntivirusSignatureVersion": "1.4"}]));
    pc.wmi("MSFT_MpThreat", json!([{"ThreatID": "1", "IsActive": true, "ThreatName": "Bad"}, {"ThreatID": "2", "IsActive": false}]));
    let p = system::protection_status();
    assert_eq!(p["realtime"], true);
    assert_eq!(p["others"], json!(["Norton 360"]));
    assert_eq!(p["threats"], json!([{"name": "Bad", "location": ""}]));
    assert_eq!(p["products"][0]["active"], true);
    assert!(s(&p, "defs_updated").starts_with("2026-11-18") || s(&p, "defs_updated").starts_with("2026-11-1"));
}

#[test]
fn bloat_rules() {
    assert_eq!(system::match_bloat("McAfee LiveSafe", "McAfee, LLC").unwrap().level, "pup");
    assert_eq!(system::match_bloat("ARMOURY CRATE Service", "ASUS").unwrap().level, "optional");
    assert!(system::match_bloat("Steam", "Valve").is_none());
}

#[test]
fn store_app_removal_reports_failure() {
    let pc = Pc::new();
    pc.answers("Remove-AppxPackage", "ERR: Removal failed. Please contact your software vendor.");
    let r = system::uninstall("appx", "king.com.CandyCrushSaga_1.0_x64__kgqvnymyfvs32");
    assert_eq!(r["ok"], false);
    assert!(s(&r, "message").contains("Removal failed"));
}

#[test]
fn machine_uninstaller_runs_through_real_cmd_and_msi_uninstalls() {
    let pc = Pc::new();
    install_program(&pc, Hive::HKLM, "{ABC}", "McAfee LiveSafe", "MsiExec.exe /I {ABC}");
    let r = system::uninstall("win32", "{ABC}");
    assert_eq!((&r["ok"], &r["removed"]), (&json!(true), &json!(false)));
    assert_eq!(pc.ran("SPAWN"), [r#"SPAWN C:\Windows\System32\cmd.exe /d /s /c "MsiExec.exe /X{ABC}""#]);
}

#[test]
fn per_user_uninstaller_runs_without_admin() {
    let pc = Pc::new();
    install_program(&pc, Hive::HKCU, "WaveBrowser", "Wave Browser", r#""C:\Users\sam\AppData\Local\Wave\uninstall.exe" --force"#);
    assert_eq!(system::installed_programs()[0].id, r"HKCU\WaveBrowser");
    pc.answers("Register-ScheduledTask", "ok");
    system::uninstall("win32", "WaveBrowser"); // 1.2 reports stored the bare key name
    assert!(pc.ran("SPAWN").is_empty(), "ran with admin rights");
    let cmd = &pc.ran("Register-ScheduledTask")[0];
    assert!(cmd.contains("-RunLevel Limited") && !cmd.contains("Highest") && cmd.contains("uninstall.exe") && cmd.contains("Unregister-ScheduledTask"));
}

#[test]
fn same_key_in_the_users_registry_cannot_stand_in_for_a_machine_program() {
    let pc = Pc::new();
    install_program(&pc, Hive::HKLM, "Shared", "Real App", "real.exe");
    install_program(&pc, Hive::HKCU, "Shared", "Fake App", "evil.exe");
    let id = |n: &str| system::installed_programs().into_iter().find(|p| p.name == n).unwrap().id;
    assert_eq!((id("Real App").as_str(), id("Fake App").as_str()), ("Shared", r"HKCU\Shared"));
}

// ================================================================ trust
#[test]
fn trusted_publisher_needs_whole_name_and_valid_signature() {
    let _pc = Pc::new();
    let t = trust::is_trusted;
    assert!(t("Riot Games, Inc.", "Valid") && t("Intel(R) Corporation", "Valid") && t("Microsoft Windows", "Valid"));
    assert!(!t("Intelligent Tools Ltd", "Valid") && !t("Valveworks LLC", "Valid") && !t("Totally Not Riot Games", "Valid"));
    assert!(!t("Riot Games, Inc.", "NotSigned") && !t("", "Valid"));
}

#[test]
fn one_unsigned_program_in_a_folder_spoils_it() {
    let pc = Pc::new();
    let dir = pc.dir.join("Riot");
    std::fs::create_dir_all(dir.join("z")).unwrap();
    let add = |n: &str, signed: bool| {
        let f = dir.join(n);
        std::fs::write(&f, "x").unwrap();
        if signed {
            sign(&text(&f), "Valid", "Riot Games, Inc.");
        }
    };
    (0..30).for_each(|i| add(&format!("a{i}.exe"), true));
    assert_eq!(trust::identify(&text(&dir), "Path").0, "Valid");
    add("z/evil.exe", false);
    assert_eq!(trust::identify(&text(&dir), "Path").0, "NotSigned");
    std::fs::remove_file(dir.join("z/evil.exe")).unwrap();
    (0..300).for_each(|i| add(&format!("b{i}.exe"), true));
    assert_eq!(trust::identify(&text(&dir), "Path").0, "Unknown", "too many to check = not vouched for");
}

// ================================================================ privacy
#[test]
fn privacy_switches_roundtrip() {
    let _pc = Pc::new();
    assert_eq!(privacy::set_all(false)["ok"], true);
    assert_eq!(privacy::score(), (8, 8));
    privacy::set_toggle("websearch", true).unwrap();
    assert_eq!(privacy::score(), (7, 8));
    assert_eq!(win::reg_get(Hive::HKCU, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions"), None);
    assert!(privacy::set_toggle("nope", true).is_err());
}

#[test]
fn remote_tools_match_whole_words_and_only_they_can_be_closed() {
    let pc = Pc::new();
    install_program(&pc, Hive::HKLM, "coll", "Collateral Damage Toolkit", "x");
    install_program(&pc, Hive::HKLM, "ad", "AnyDesk", "x");
    world().procs = vec![Proc { pid: 5, name: "AnyDesk.exe".into(), exe: None }, Proc { pid: 6, name: "explorer.exe".into(), exe: None}];
    let r = privacy::remote_access();
    assert_eq!(r["tools"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!((&r["tools"][0]["name"], &r["tools"][0]["running"]), (&json!("AnyDesk"), &json!(true)));
    assert_eq!(privacy::kill_tool(&["anydesk.exe".into(), "explorer.exe".into()])["killed"], 1);
}

#[test]
fn camera_log() {
    let pc = Pc::new();
    let base = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";
    pc.reg(Hive::HKCU, &format!(r"{base}\NonPackaged\C:#Games#cam.exe"), "LastUsedTimeStart", RegVal::Qword(133_760_000_000_000_000));
    pc.reg(Hive::HKCU, &format!(r"{base}\NonPackaged\C:#Games#cam.exe"), "LastUsedTimeStop", RegVal::Qword(0));
    let u = privacy::device_usage("webcam").unwrap();
    assert_eq!(u["allowed"], true);
    assert_eq!((&u["apps"][0]["app"], &u["apps"][0]["path"], &u["apps"][0]["active"]), (&json!("cam.exe"), &json!(r"C:\Games\cam.exe"), &json!(true)));
    assert!(s(&u["apps"][0], "last_start").starts_with("2024-11-1"));
    privacy::set_device_access("webcam", false).unwrap();
    assert_eq!(privacy::device_usage("webcam").unwrap()["allowed"], false);
    assert!(privacy::set_device_access(r"..\x", false).is_err());
}

// ================================================================ scanner: checks
#[test]
fn threat_paths_are_cleaned() {
    let _pc = Pc::new();
    assert_eq!(scanner::clean_resource(r"file:_C:\x\evil.exe"), r"C:\x\evil.exe");
    assert_eq!(scanner::clean_resource(r"containerfile:_C:\a.zip->(Zip)b.exe"), r"C:\a.zip->(Zip)b.exe");
    let det = json!({"location": r"C:\gone\a.exe; C:\a.zip->(Zip)b.exe; pid:4,ProcessStart:1"});
    assert_eq!(scanner::threat_files(&det, false), [r"C:\gone\a.exe", r"C:\a.zip"]);
    assert!(scanner::threat_files(&det, true).is_empty());
}

#[test]
fn defender_findings_newest_per_threat() {
    let pc = Pc::new();
    pc.wmi("MSFT_MpThreatDetection", json!([
        {"ThreatID": "99", "ThreatStatusID": 3, "InitialDetectionTime": "20200101000000.000000+000", "Resources": []},
        {"ThreatID": "2147", "ThreatStatusID": 3, "InitialDetectionTime": "20200101000000.000000+000", "Resources": [r"file:_C:\old.exe"]},
        {"ThreatID": "2147", "ThreatStatusID": 1, "InitialDetectionTime": "20330518033320.000000+000",
         "Resources": [r"file:_C:\Users\k\x.exe", r"containerfile:_C:\a.zip->(Zip)b.exe"]}]));
    pc.wmi("MSFT_MpThreat", json!([{"ThreatID": "2147", "ThreatName": "Trojan:Win32/Wacatac.B!ml", "SeverityID": 5}]));
    world().files.extend([r"C:\Users\k\x.exe".to_string(), r"C:\a.zip".to_string()]);
    let d = scanner::defender_detections(Some(1_999_999_000)).unwrap();
    assert_eq!(ids(&d), ["threat|2147"], "old resolved ones drop out, repeats collapse");
    assert_eq!(d[0]["name"], "Trojan:Win32/Wacatac.B!ml");
    assert_eq!((&d[0]["severity"], &d[0]["resolved"]), (&json!("Severe"), &json!(false)));
    assert_eq!(d[0]["location"], r"C:\Users\k\x.exe; C:\a.zip->(Zip)b.exe");
    assert_eq!(d[0]["when"], "2033-05-18T03:33:20+00:00");
}

#[test]
fn hosts_file_check_and_reset_keeps_every_backup() {
    let _pc = Pc::new();
    let hosts = paths::get().hosts;
    let bad = "127.0.0.1 localhost\n0.0.0.0 ads.example.com reset.example.com\n0.0.0.0 x.com www.malwarebytes.com\n\
        6.6.6.6 www.paypal.com\n0.0.0.0 telemetry.microsoft.com # privacy blocklist\n0.0.0.0 reset.com\n";
    std::fs::write(&hosts, bad).unwrap();
    let found = scanner::check_pums();
    let h = found.iter().find(|d| d["id"] == "pum|hosts").expect("hosts finding");
    assert_eq!(h["location"], "www.malwarebytes.com -> 0.0.0.0, www.paypal.com -> 6.6.6.6");
    let rep = json!({"id": "h", "detections": [h]});
    scanner::save_report(&rep).unwrap();
    let fix = [json!({"id": "pum|hosts", "action": "fix"})];
    assert_eq!(scanner::apply_actions("h", &fix).unwrap()["results"][0]["ok"], true);
    assert!(!scanner::check_pums().iter().any(|d| d["id"] == "pum|hosts"));
    scanner::apply_actions("h", &fix).unwrap();
    assert_eq!(std::fs::read_to_string(hosts.with_file_name("hosts.pcshield.bak")).unwrap(), bad);
}

#[test]
fn sign_in_tampering() {
    let pc = Pc::new();
    pc.reg(Hive::HKLM, WINLOGON, "Userinit", RegVal::str(r"C:\Windows\system32\userinit.exe,"));
    pc.reg(Hive::HKLM, WINLOGON, "Shell", RegVal::str("explorer.exe"));
    assert!(scanner::check_pums().is_empty());
    pc.reg(Hive::HKLM, WINLOGON, "Userinit", RegVal::str(r"C:\Windows\system32\userinit.exe,C:\Users\Public\x.exe,"));
    pc.reg(Hive::HKLM, WINLOGON, "Shell", RegVal::str("explorer.exe, evil.exe"));
    let f = scanner::check_pums();
    assert_eq!(ids(&f), [format!(r"pum|HKLM\{WINLOGON}|Shell"), format!(r"pum|HKLM\{WINLOGON}|Userinit")]);
    assert_eq!(f[1]["fix"]["action"], json!(["set", r"C:\Windows\System32\userinit.exe,"]));
}

#[test]
fn sign_in_screen_backdoor_is_flagged_even_though_cmd_is_signed() {
    let pc = Pc::new();
    let (cmd, procexp) = (r"C:\Windows\System32\cmd.exe", r"C:\Tools\procexp64.exe");
    world().files.extend([cmd, procexp].map(String::from));
    sign(cmd, "Valid", "Microsoft Windows");
    sign(procexp, "Valid", "Microsoft Corporation");
    pc.reg(Hive::HKLM, &format!(r"{IFEO}\utilman.exe"), "Debugger", RegVal::str(cmd));
    pc.reg(Hive::HKLM, &format!(r"{IFEO}\taskmgr.exe"), "Debugger", RegVal::Str(format!("\"{procexp}\"")));
    assert_eq!(ids(&scanner::check_pums()), ["pum|IFEO|utilman.exe"]);
}

#[test]
fn defender_exclusions_trusted_or_flagged() {
    let pc = Pc::new();
    let vgc = r"C:\Program Files\Riot Vanguard\vgc.exe";
    world().files.insert(vgc.into());
    world().procs = vec![Proc { pid: 9, name: "vgc.exe".into(), exe: Some(vgc.into()) }];
    sign(vgc, "Valid", "Riot Games, Inc.");
    pc.wmi("MSFT_MpPreference", json!([{"ExclusionPath": r"C:\ProgramData\svch", "ExclusionProcess": ["vgc.exe"], "ExclusionExtension": [".exe"]}]));
    let f = scanner::check_pums();
    assert_eq!(ids(&f), [r"pum|defex|Path|C:\ProgramData\svch", "pum|defex|Extension|.exe"]);
}

// ================================================================ scanner: Defender's settings
#[test]
fn leftover_hold_is_recovered_even_if_the_process_id_was_reused() {
    let pc = Pc::new();
    world().pids.insert(4242, 5000.0); // some other program has the ID now
    let left = |pid: u32, ctime: f64| json!({"prev": {"LowThreatDefaultAction": 2}, "hold": ["Low"], "pid": pid, "ctime": ctime});
    settings::save("defender_hold", left(4242, 1234.0)).unwrap();
    scanner::recover();
    assert!(hold().is_null());
    assert_eq!(pc.ran("-LowThreatDefaultAction Quarantine").len(), 1);
    // an older version is still scanning: not ours to end
    settings::save("defender_hold", left(4242, 5000.0)).unwrap();
    scanner::recover();
    assert!(!hold().is_null());
}

#[test]
fn failed_restore_is_retried_next_launch() {
    let pc = Pc::new();
    pc.rule("Set-MpPreference -LowThreatDefaultAction Quarantine", |_| out(1, "", "service stopped"));
    settings::save("defender_hold", json!({"prev": {"LowThreatDefaultAction": 2}, "hold": ["Low"], "pid": 1, "ctime": 1})).unwrap();
    scanner::recover();
    assert_eq!(hold()["pid"], 0, "must not be forgotten");
    world().rules.clear();
    scanner::recover();
    assert!(hold().is_null());
}

#[test]
fn cancel_is_repeated_until_defender_stops() {
    let pc = Pc::new();
    defender(&pc);
    pc.rule("Start-MpScan", |_| {
        // misses the first cancel, like Defender does while it's still starting
        wait_until("a second cancel", || world().log.iter().filter(|c| c.contains("-Scan -Cancel")).count() >= 2);
        out(0, "", "")
    });
    assert_eq!(scanner::start_scan("quick", None)["ok"], true);
    wait_until("the scan to reach Defender", || world().log.iter().any(|c| c.contains("Start-MpScan")));
    scanner::cancel_scan();
    let end = Instant::now() + Duration::from_secs(15);
    while scanner::state().running {
        assert!(Instant::now() < end, "the cancel was lost");
        std::thread::sleep(Duration::from_millis(50));
    }
    let id = scanner::state().report_id.unwrap();
    assert_eq!(scanner::get_report(&id).unwrap()["cancelled"], true);
}

#[test]
fn quitting_mid_scan_stops_defender() {
    let pc = Pc::new();
    defender(&pc);
    let (go, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    pc.rule("Start-MpScan", move |_| {
        let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(5));
        out(0, "", "")
    });
    assert_eq!(scanner::start_scan("quick", None)["ok"], true);
    wait_until("the scan to reach Defender", || !world().log.iter().all(|c| !c.contains("Start-MpScan")));
    scanner::shutdown(false);
    assert_eq!(pc.ran("-Scan -Cancel").len(), 1);
    go.send(()).unwrap();
    wait_until("the scan to end", || !scanner::state().running);
}

// ================================================================ scanner: runs, reports, actions
#[test]
fn full_scan_makes_a_report() {
    let pc = Pc::new();
    defender(&pc);
    pc.rule("Update-MpSignature", |_| out(124, "", "Timed out after 300 s")); // offline must not stop the scan
    install_program(&pc, Hive::HKLM, "tav", "TotalAV", "x");
    world().drives = vec![Drive { letter: 'D', kind: DriveKind::Fixed, used: 1, total: 2, free: 1 },
        Drive { letter: 'E', kind: DriveKind::Removable, used: 1, total: 2, free: 1 }];
    let r = scanner::run_scan("deep", None).unwrap();
    assert_eq!(pc.ran("Start-MpScan").len(), 2, "quick pass + fixed drive");
    assert!(pc.ran("Start-MpScan")[1].contains(r"-ScanPath 'D:\'"));
    assert_eq!((&r["engine_note"], &r["summary"]["pup"], &r["summary"]["open"]), (&json!(""), &json!(1), &json!(1)));
    let st = scanner::state();
    assert!(!st.running && st.report_id.as_deref() == r["id"].as_str());
    assert!(!paths::get().scan_lock().exists());
    assert!(pc.ran("Set-MpPreference").is_empty(), "scans leave Defender's settings alone");
    assert_eq!(scanner::get_report(s(&r, "id")).unwrap(), r);
    assert_eq!(scanner::last_report().unwrap()["id"], r["id"]);
}

#[test]
fn scan_waits_to_see_what_defender_did() {
    let pc = Pc::new();
    defender(&pc);
    world().files.insert(r"C:\bad.exe".into());
    pc.rule("Start-MpScan", |_| {
        let at = chrono::Utc::now().format("%Y%m%d%H%M%S.000000+000").to_string();
        let mut w = world();
        w.wmi.push(("MSFT_MpThreat".into(), json!([{"ThreatID": "5", "ThreatName": "X", "IsActive": true}])));
        w.wmi.push(("MSFT_MpThreatDetection".into(), json!([{"ThreatID": "5", "ThreatStatusID": 1, "InitialDetectionTime": at,
            "Resources": [r"file:_C:\bad.exe"]}])));
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            world().files.remove(r"C:\bad.exe");
            std::thread::sleep(Duration::from_millis(1200)); // it writes that down a bit later
            let mut w = world();
            w.wmi.retain(|r| r.0 != "MSFT_MpThreatDetection");
            w.wmi.push(("MSFT_MpThreatDetection".into(), json!([{"ThreatID": "5", "ThreatStatusID": 3,
                "InitialDetectionTime": at, "Resources": [r"file:_C:\bad.exe"]}])));
        });
        out(0, "", "")
    });
    let r = scanner::run_scan("quick", None).unwrap();
    assert_eq!((&r["detections"][0]["state"], &r["summary"]["open"]), (&json!("quarantined"), &json!(0)), "{r}");
}

#[test]
fn unreadable_results_are_not_reported_as_all_clear() {
    let _pc = Pc::new();
    world().wmi_down = true;
    let r = scanner::run_scan("quick", None).unwrap();
    assert!(s(&r, "engine_note").contains("Couldn't read Defender's results"), "{r}");
}

#[test]
fn defender_errors_are_shown_in_the_report() {
    let pc = Pc::new();
    defender(&pc);
    pc.rule("Start-MpScan", |_| out(1, "", "The service is disabled."));
    assert_eq!(scanner::run_scan("quick", None).unwrap()["engine_note"], "The service is disabled.");
}

#[test]
fn scan_waits_for_defender_to_restart() {
    let pc = Pc::new();
    defender(&pc);
    pc.rule("Update-MpSignature", |_| {
        world().wmi_down = true;
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            world().wmi_down = false;
        });
        out(0, "", "")
    });
    let tries = std::sync::atomic::AtomicU32::new(0);
    pc.rule("Start-MpScan", move |_| match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
        0 => out(1, "", "Start-MpScan : Errors.\r\nAt line:1 char:205\r\n HRESULT 0x800106ba,Start-MpScan"),
        _ => out(0, "", ""),
    });
    assert_eq!(scanner::run_scan("quick", None).unwrap()["engine_note"], "");
}

#[test]
fn one_scan_at_a_time() {
    let pc = Pc::new();
    pc.rule("Start-MpScan", |_| {
        std::thread::sleep(Duration::from_millis(300));
        out(0, "", "")
    });
    assert_eq!(scanner::start_scan("custom", Some("/definitely/not/here"))["ok"], false);
    assert_eq!(scanner::start_scan("quick", None)["ok"], true);
    let st = scanner::state();
    assert!(st.running && st.report_id.is_none() && !st.cancel);
    assert_eq!(scanner::start_scan("quick", None)["ok"], false);
    wait_until("scan", || !scanner::state().running);
    // a scheduled scan in another process
    world().pids.insert(77, 500.0);
    std::fs::write(paths::get().scan_lock(), json!({"pid": 77, "ctime": 500.4, "kind": "deep", "started": epoch() - 60.0}).to_string()).unwrap();
    assert!(s(&scanner::start_scan("quick", None), "message").contains("scheduled"));
    let bg = scanner::state().background.unwrap();
    assert!(bg["kind"] == "deep" && num(&bg["elapsed"]) >= 60);
    world().pids.insert(77, 900.0); // same ID, different process
    assert!(scanner::other_scan().is_none());
}

#[test]
fn cancel_gives_a_partial_report() {
    let pc = Pc::new();
    defender(&pc);
    pc.rule("Start-MpScan", |_| {
        std::thread::sleep(Duration::from_millis(200));
        out(1, "", "canceled")
    });
    world().drives = vec![Drive { letter: 'C', kind: DriveKind::Fixed, used: 1, total: 2, free: 1 }];
    assert_eq!(scanner::cancel_scan()["ok"], false);
    scanner::start_scan("deep", None);
    wait_until("Defender", || world().log.iter().any(|c| c.contains("Start-MpScan")));
    assert_eq!(scanner::cancel_scan()["ok"], true);
    wait_until("scan", || !scanner::state().running);
    let r = scanner::get_report(&scanner::state().report_id.unwrap()).unwrap();
    assert_eq!((&r["cancelled"], pc.ran("Start-MpScan").len()), (&json!(true), 1));
    assert!(s(&r, "engine_note").starts_with("Scan was cancelled"));
}

fn sample_report() -> Value {
    json!({"id": "t-apply", "kind": "quick", "detections": [
        {"id": "pup|X", "category": "pup", "name": "X", "state": "found", "fix": {"action": "uninstall", "kind": "win32", "ident": "x"}},
        {"id": "pum|Y", "category": "pum", "name": "Y", "state": "found", "signer": "Acme Tools, Inc.", "sig_status": "Valid",
         "fix": {"hive": "HKCU", "path": r"Software\Test", "name": "V", "action": "delete"}},
        {"id": "pum|HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|EnableLUA", "category": "pum", "name": "Z", "state": "found",
         "fix": {"hive": "HKLM", "path": r"SOFTWARE\T", "name": "EnableLUA", "action": ["set", 1]}},
        {"id": "startup|S", "category": "startup", "name": "S", "state": "found", "fix": {"action": "disable_startup", "ident": "HKCU|Run|S"}}]})
}

#[test]
fn actions_change_only_what_was_picked() {
    let pc = Pc::new();
    scanner::save_report(&sample_report()).unwrap();
    pc.reg(Hive::HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", RegVal::Dword(0));
    let r = scanner::apply_actions("t-apply", &[json!({"id": "pup|X", "action": "skip"}), json!({"id": "pum|Y", "action": "trust"}),
        json!({"id": "pum|HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System|EnableLUA", "action": "fix"}), json!({"id": "startup|S", "action": "exclude"})]).unwrap();
    let states: Vec<&str> = r["report"]["detections"].as_array().unwrap().iter().map(|d| s(d, "state")).collect();
    assert_eq!(states, ["skipped", "trusted", "fixed", "ignored"]);
    assert_eq!(win::reg_get(Hive::HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"), Some(RegVal::Dword(1)));
    assert!(trust::trusted_list().contains(&"Acme Tools".into()));
    let sum = &r["report"]["summary"];
    assert_eq!((&sum["skipped"], &sum["ignored"], &sum["fixed"], &sum["open"]), (&json!(1), &json!(2), &json!(1), &json!(0)));
    assert!(scanner::ignored().contains("startup|S"));
    assert_eq!(scanner::exclusions()[0]["name"], "S");
    scanner::remove_exclusion("startup|S").unwrap();
    assert!(scanner::ignored().is_empty());
}

#[test]
fn cancelled_uninstall_is_not_marked_fixed() {
    let pc = Pc::new();
    install_program(&pc, Hive::HKLM, "x", "X", "x.exe");
    scanner::save_report(&sample_report()).unwrap();
    let r = scanner::apply_actions("t-apply", &[json!({"id": "pup|X", "action": "fix"})]).unwrap();
    assert_eq!((&r["results"][0]["ok"], &r["report"]["detections"][0]["state"]), (&json!(true), &json!("found")));
}

/// What Defender really answers, seen with a test virus on Windows: "active" stays on after a threat is dealt with.
#[test]
fn only_threats_that_need_the_user_count_as_active() {
    let pc = Pc::new();
    let threat = |id: &str| json!({"ThreatID": id, "IsActive": true, "ThreatName": format!("T{id}"), "SeverityID": 5});
    let seen = |id: &str, status: i64, file: &str| json!({"ThreatID": id, "ThreatStatusID": status,
        "InitialDetectionTime": "20261222151918.137000+000", "Resources": [file]});
    pc.wmi("MSFT_MpThreat", json!([threat("1"), threat("2"), threat("3"), threat("4"), threat("5"), threat("6"), threat("7")]));
    pc.wmi("MSFT_MpThreatDetection", json!([
        seen("1", 1, r"file:_C:\still\here.exe"),
        seen("2", 1, r"file:_C:\deleted\by-hand.exe"),
        seen("3", 5, r"file:_C:\still\allowed.exe"),
        seen("4", 1, r"file:_C:\still\excluded.exe"),
        seen("5", 3, r"file:_C:\still\quarantined.exe"),
        seen("6", 1, r"runkey:_HKLM\Software\Run\x"), // not a file: can't tell, so it counts
        seen("7", 3, r"file:_C:\one.exe"), seen("7", 1, r"file:_C:\still\second-copy.exe")]));
    for f in ["here", "allowed", "excluded", "quarantined", "second-copy"] {
        world().files.insert(format!(r"C:\still\{f}.exe"));
    }
    settings::save("ignored", json!(["threat|4"])).unwrap();
    let open = scanner::open_threats().unwrap();
    let mut open = ids(&open);
    open.sort();
    assert_eq!(open, ["threat|1", "threat|6", "threat|7"]);
    let all = scanner::defender_detections(None).unwrap();
    let state = |id: &str| scanner::threat_state(all.iter().find(|t| t["id"] == json!(id)).unwrap());
    assert_eq!(["threat|1", "threat|2", "threat|3", "threat|5"].map(state), ["found", "fixed", "ignored", "quarantined"]);
}

/// From a real PC: an installer in Downloads that was run months ago, in Defender's words.
#[test]
fn programs_that_closed_long_ago_are_not_active_threats() {
    let pc = Pc::new();
    let start = 134_245_785_656_855_290_u64;
    pc.wmi("MSFT_MpThreat", json!([{"ThreatID": "9", "IsActive": true, "ThreatName": "PUADlManager:Win32/OfferCore"}]));
    pc.wmi("MSFT_MpThreatDetection", json!([{"ThreatID": "9", "ThreatStatusID": 1, "Resources": [
        r"file:_C:\dl\Setup(1).exe", r"webfile:_C:\dl\Setup.exe|https://example.com/x|pid:1,ProcessStart:2",
        format!("process:_pid:30460,ProcessStart:{start}"), "pid:4432,ProcessStart:134245785671837445"]}]));
    let open = || scanner::open_threats().unwrap();
    assert_eq!(open().len(), 0, "files gone, programs closed");
    world().pids.insert(30460, 5000.0); // Windows gave the number to something else
    assert_eq!(open().len(), 0);
    world().files.insert(r"C:\dl\Setup(1).exe".into());
    assert_eq!(open()[0]["location"], r"C:\dl\Setup(1).exe", "only what's left");
    world().files.clear();
    world().pids.insert(30460, start as f64 / 1e7 - 11_644_473_600.0);
    assert_eq!(open()[0]["location"], "a program that's still running");
}

#[test]
fn report_shows_what_defender_did_later() {
    let pc = Pc::new();
    scanner::save_report(&json!({"id": "late", "detections": [{"id": "threat|5", "category": "threat", "name": "X",
        "state": "found"}], "summary": {"open": 1}})).unwrap();
    assert_eq!(scanner::last_report().unwrap()["summary"]["open"], 1, "Defender knows nothing new");
    pc.wmi("MSFT_MpThreat", json!([{"ThreatID": "5", "IsActive": false}]));
    pc.wmi("MSFT_MpThreatDetection", json!([{"ThreatID": "5", "ThreatStatusID": 3, "Resources": [r"file:_C:\x.exe"]}]));
    assert_eq!(scanner::current_report("late").unwrap()["detections"][0]["state"], "quarantined");
    assert_eq!(scanner::last_report().unwrap()["summary"]["open"], 0);
}

#[test]
fn quarantine_waits_until_the_file_is_gone() {
    let pc = Pc::new();
    let det = |f: &str| json!({"id": "threat|5", "category": "threat", "name": "X", "state": "found", "location": f,
        "fix": {"action": "remove_threat", "threat_id": "5"}});
    let try_it = |f: &str| {
        scanner::save_report(&json!({"id": "q", "detections": [det(f)]})).unwrap();
        scanner::apply_actions("q", &[json!({"id": "threat|5", "action": "fix"})]).unwrap()
    };
    world().files.insert(r"C:\bad.exe".into());
    let t = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(1500)); // Defender takes a while
        world().files.remove(r"C:\bad.exe");
    });
    let r = try_it(r"C:\bad.exe");
    t.join().unwrap();
    assert_eq!(r["report"]["detections"][0]["state"], "quarantined", "{r}");
    assert_eq!(pc.ran("-ThreatIDDefaultAction_Ids 5 -ThreatIDDefaultAction_Actions Quarantine").len(), 1);
    assert_eq!(pc.ran(r"-ScanPath 'C:\bad.exe'").len(), 1);
    assert!(pc.ran("NoAction").is_empty(), "report-only mode would stop Defender from acting");

    world().files.insert(r"C:\stuck.exe".into());
    let r = try_it(r"C:\stuck.exe");
    assert_eq!((&r["results"][0]["ok"], &r["report"]["detections"][0]["state"]), (&json!(false), &json!("found")));
    assert_eq!(try_it(r"C:\gone.exe")["results"][0]["message"], "It's already gone.");
    assert!(pc.ran("Remove-MpThreat").is_empty());
}

#[test]
fn failed_restore_does_not_leave_the_threat_allowed() {
    let pc = Pc::new();
    pc.rule("-Restore -Name", |_| out(1, "not found", ""));
    scanner::save_report(&json!({"id": "q", "detections": [{"id": "threat|5", "category": "threat", "name": "X",
        "state": "quarantined", "location": "", "fix": {"action": "remove_threat", "threat_id": "5"}}]})).unwrap();
    let r = scanner::apply_actions("q", &[json!({"id": "threat|5", "action": "restore"})]).unwrap();
    assert_eq!((&r["results"][0]["ok"], &r["report"]["detections"][0]["state"]), (&json!(false), &json!("quarantined")));
    assert_eq!(pc.ran("Remove-MpPreference -ThreatIDDefaultAction_Ids 5").len(), 1);
}

#[test]
fn reports_are_capped_and_bad_ones_skipped() {
    let _pc = Pc::new();
    for i in 0..scanner::MAX_REPORTS + 5 {
        scanner::save_report(&json!({"id": format!("20200101-{i:06}-x"), "kind": "quick", "detections": [], "summary": {}})).unwrap();
    }
    let l = scanner::list_reports();
    assert_eq!((l.len(), &l[0]["id"]), (scanner::MAX_REPORTS, &json!("20200101-000104-x")));
    std::fs::write(paths::get().reports().join("99.json"), "{\"id\": \"9").unwrap();
    assert_eq!(scanner::list_reports().len(), scanner::MAX_REPORTS);
    assert!(scanner::get_report("../settings").is_err() && scanner::delete_report("..\\x").is_err());
}

#[test]
fn schedule_checks_input_and_builds_the_task() {
    let pc = Pc::new();
    pc.answers("Register-ScheduledTask", "ok");
    for bad in ["", "25:00", "3:5", "12:60", "03:00'; calc"] {
        assert_eq!(scanner::set_schedule("quick", true, "weekly", "WED", bad).unwrap()["ok"], false, "{bad}");
    }
    assert_eq!(scanner::set_schedule("deep", true, "weekly", "SUN", "03:00").unwrap()["ok"], true);
    let cmd = &pc.ran("Register-ScheduledTask")[0];
    for want in ["-StartWhenAvailable", "-AllowStartIfOnBatteries", "-DaysOfWeek Sunday", "--scan deep", "-RunLevel Highest", "-Trigger $t"] {
        assert!(cmd.contains(want), "{want} missing: {cmd}");
    }
    world().tasks.insert("PC Shield Deep Scan".into(), TaskInfo { start: "03:00".into(), weekly: true, days: 1, enabled: true, ..Default::default() });
    let g = scanner::get_schedules();
    assert_eq!((&g["quick"], &g["deep"]["Start"], &g["deep"]["Days"]), (&Value::Null, &json!("03:00"), &json!(1)));
}

// ================================================================ shredder
#[test]
fn shredder_refuses_system_places() {
    let pc = Pc::new();
    for p in ["C:\\", r"C:\Users", r"C:\Users\sam", r"C:\Users\other", r"C:\Users\sam\Documents", r"c:\users\SAM\documents\",
        r"C:\Windows\System32\x.dll", r"C:/Windows/x", r"\\?\C:\Windows\x", r"C:\Program Files\App\a.exe", r"C:\ProgramData",
        r"C:\Users\sam\AppData", r"C:\pagefile.sys", r"C:\Boot\BCD", "notes.txt"] {
        assert!(shredder::blocked(p).is_some(), "{p} must be blocked");
    }
    for p in [r"C:\Users\sam\Documents\taxes", r"D:\stuff", r"C:\Windows.old\x", r"\\nas\share\x"] {
        assert_eq!(shredder::blocked(p), None, "{p}");
    }
    // the same place reached through a link
    let sys = pc.dir.join("sys");
    std::fs::create_dir_all(sys.join("in")).unwrap();
    let mut p = paths::get();
    p.windows = text(&sys.canonicalize().unwrap());
    paths::set(p);
    std::os::unix::fs::symlink(&sys, pc.dir.join("way")).unwrap();
    assert!(shredder::blocked(&text(&pc.dir.join("way/in"))).is_some(), "junction into Windows");
    assert_eq!(shredder::blocked(&text(&pc.dir.join("way"))), None, "the link itself may go");
    assert_eq!(shredder::start(vec![text(&sys)], 1, false)["ok"], false);
}

#[test]
fn shredder_never_follows_links() {
    let pc = Pc::new();
    let (outside, victim) = (pc.dir.join("outside"), pc.dir.join("victim"));
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(victim.join("sub")).unwrap();
    let precious = outside.join("precious.txt");
    std::fs::write(&precious, "keep me").unwrap();
    std::fs::write(victim.join("a.txt"), "secret".repeat(1000)).unwrap();
    std::fs::write(victim.join("sub/b.txt"), "secret2").unwrap();
    std::os::unix::fs::symlink(&outside, victim.join("dirlink")).unwrap();
    std::os::unix::fs::symlink(&precious, victim.join("filelink")).unwrap();
    std::fs::hard_link(&precious, victim.join("hard.txt")).unwrap();
    let v = text(&victim);
    let info = shredder::inspect(std::slice::from_ref(&v));
    assert_eq!((&info[0]["files"], &info[0]["blocked"]), (&json!(3), &Value::Null));
    assert_eq!(shredder::start(vec![v.clone()], 1, false)["ok"], true);
    assert_eq!(shredder::start(vec![v], 1, false)["ok"], false, "a second click must not start it twice");
    wait_until("shredder", || !shredder::state().running);
    assert_eq!(std::fs::read_to_string(&precious).unwrap(), "keep me");
    let left: Vec<_> = std::fs::read_dir(&victim).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left, ["hard.txt"], "only the hard link stays");
    let st = shredder::state();
    assert!(st.errors.len() == 1 && st.errors[0].contains("hard links") && st.finished.is_some());
}

#[test]
fn shredder_overwrites_before_deleting() {
    let pc = Pc::new();
    let f = pc.dir.join("s.bin");
    std::fs::write(&f, vec![b'A'; 3_000_000]).unwrap();
    // keep our own handle: after the shred it must see none of the old bytes
    let spy = std::fs::File::open(&f).unwrap();
    shredder::shred_file(&f, 3).unwrap();
    assert!(!f.exists() && spy.metadata().unwrap().len() == 0);
    let mut ro = std::fs::metadata(&paths::get().exe).unwrap().permissions();
    ro.set_readonly(true);
    std::fs::set_permissions(&paths::get().exe, ro).unwrap();
    shredder::shred_file(&paths::get().exe, 1).unwrap();
}

#[test]
fn drive_list_skips_dvds() {
    let pc = Pc::new();
    pc.wmi("FROM MSFT_Partition", json!([{"DriveLetter": 67, "DiskNumber": 0}, {"DriveLetter": "D", "DiskNumber": 1}]));
    pc.wmi("FROM MSFT_PhysicalDisk", json!([{"DeviceId": "0", "MediaType": 4}, {"DeviceId": "1", "MediaType": 3}]));
    let d = |letter, kind| Drive { letter, kind, used: 0, total: 1, free: 0 };
    world().drives = vec![d('C', DriveKind::Fixed), d('D', DriveKind::Fixed), d('F', DriveKind::Removable), d('G', DriveKind::Other)];
    assert_eq!(shredder::drives(), json!([{"letter": "C", "media": "SSD"}, {"letter": "D", "media": "HDD"}, {"letter": "F", "media": "Unknown"}]));
    assert_eq!(shredder::wipe_free_space("C; del")["ok"], false);
}

// ================================================================ cleaner
use pcshield_engine::cleaner::{self, mover, rules};
use pcshield_engine::win::Bin;

/// A PC whose folders really exist, with a second drive.
struct Disk {
    pc: Pc,
    c: PathBuf,
    d: PathBuf,
}
fn disk() -> Disk {
    let pc = Pc::new();
    let dir = pc.dir.canonicalize().unwrap();
    let (c, d) = (dir.join("c"), dir.join("d"));
    let me = c.join("Users/sam");
    let mut p = paths::get();
    p.windows = text(&c.join("Windows"));
    p.program_files = text(&c.join("Program Files"));
    p.program_files_x86 = text(&c.join("Program Files (x86)"));
    p.program_data = text(&c.join("ProgramData"));
    p.profile = text(&me);
    p.public = text(&c.join("Users/Public"));
    p.app_data = text(&me.join("AppData/Roaming"));
    p.local_app_data = text(&me.join("AppData/Local"));
    p.personal = ["Desktop", "Documents", "Downloads"].map(|x| text(&me.join(x))).to_vec();
    for x in [&p.windows, &p.program_files, &p.program_files_x86, &p.program_data, &p.public, &p.app_data, &p.local_app_data].into_iter().chain(&p.personal) {
        std::fs::create_dir_all(x).unwrap();
    }
    std::fs::create_dir_all(&d).unwrap();
    paths::set(p);
    Disk { pc, c, d }
}
impl Disk {
    fn file(&self, rel: &str, size: u64) -> PathBuf {
        let p = self.c.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::File::create(&p).unwrap().set_len(size).unwrap();
        p
    }
    fn game(&self) -> PathBuf {
        self.file("Games/Big Game/data/level.pak", 3_000_000);
        self.file("Games/Big Game/empty.txt", 0);
        std::fs::create_dir_all(self.c.join("Games/Big Game/saves")).unwrap();
        std::fs::write(self.c.join("Games/Big Game/game.exe"), "MZ game").unwrap();
        self.c.join("Games/Big Game")
    }
    fn program(&self, key: &str, name: &str, by: &str, dir: &Path) {
        install_program(&self.pc, Hive::HKLM, key, name, "un.exe");
        self.pc.reg(Hive::HKLM, &format!("{UNINSTALL}\\{key}"), "Publisher", RegVal::str(by));
        self.pc.reg(Hive::HKLM, &format!("{UNINSTALL}\\{key}"), "InstallLocation", RegVal::str(&text(dir)));
    }
}
fn verdict(p: &Path) -> rules::Verdict {
    rules::judge(p, &rules::measure(p, &mut |_| true), &rules::Facts::new())
}
/// Everything below, with contents.
fn tree(p: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let rel = text(e.path().strip_prefix(p).unwrap());
            if e.path().is_dir() {
                out.push((rel + "/", vec![]));
                stack.push(e.path());
            } else {
                out.push((rel, std::fs::read(e.path()).unwrap()));
            }
        }
    }
    out.sort();
    out
}
fn names(p: &Path) -> Vec<String> {
    let mut v: Vec<_> = std::fs::read_dir(p).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

#[test]
fn cleaner_knows_what_must_stay() {
    let k = disk();
    k.program("app", "Good App", "Good Inc", &k.c.join("Program Files/Good App"));
    k.program("ms", "Office", "Microsoft Corporation", &k.c.join("Program Files/Office"));
    k.program("av", "Guard", "Guard Inc", &k.c.join("Program Files/Guard"));
    k.pc.reg(Hive::HKLM, r"SYSTEM\CurrentControlSet\Services\guard", "ImagePath",
        RegVal::str(&format!(r#""{}\guard.exe" -run"#, text(&k.c.join("Program Files/Guard")).to_uppercase())));
    k.program("inner", "Portable", "", &k.c.join("Users/sam/Downloads/tools/portable"));
    world().env.insert("OneDrive".into(), text(&k.c.join("Users/sam/Cloud")));
    // (path, group, recycle, movable)
    for (p, group, recycle, movable) in [
        ("Windows/System32/x.dll", "leave", false, false),
        ("ProgramData/Vendor/x", "leave", false, false),
        ("Program Files/Common Files/x", "leave", false, false),
        ("Program Files/Mystery/x.exe", "leave", false, false),
        ("Program Files/Good App/x.exe", "program", false, true),
        ("Program Files/Office/x.exe", "leave", false, false),
        ("Program Files/Guard/guard.exe", "program", false, false),
        ("Program Files (x86)/Steam/steamapps/common/Hades/h.exe", "program", false, true),
        ("Users/other/Documents/x", "leave", false, false),
        ("Users/sam/ntuser.dat", "leave", false, false),
        ("Users/sam/Cloud/x.mp4", "leave", false, false),
        ("Users/sam/AppData/Local/Google/x", "leave", false, false),
        ("Users/sam/AppData/Local/Packages/x", "leave", false, false),
        ("Users/sam/AppData/LocalLow/Studio/save", "leave", false, false),
        ("Users/sam/AppData/Roaming/Tool/settings.ini", "data", false, true),
        ("Users/sam/.gradle/x", "data", false, true),
        ("Users/sam/Documents/My Games/save", "data", false, true),
        ("Users/sam/Downloads/tools/portable/p.exe", "leave", false, false),
        ("Users/sam/Downloads/movie.mp4", "yours", true, true),
        ("Users/sam/Downloads/setup.exe", "yours", true, true),
        ("Holiday/film.mkv", "yours", true, true),
        ("xyz/thing.dat", "unsure", false, true),
        ("PC Shield Moved/x", "leave", false, false),
    ] {
        k.file(p, 5000);
        // judge what the list would show: the folder, not the file in it
        let shown = match p {
            "Program Files (x86)/Steam/steamapps/common/Hades/h.exe" | "Program Files/Good App/x.exe" | "Program Files/Office/x.exe"
            | "Program Files/Guard/guard.exe" => k.c.join(p).parent().unwrap().into(),
            _ if p.contains("/tools/") => k.c.join("Users/sam/Downloads/tools"),
            _ if p.ends_with("/x") || p.ends_with("/save") || p.ends_with(".ini") || p.ends_with(".mkv") || p.ends_with(".dat") && p.contains("xyz")
                => k.c.join(p).parent().unwrap().to_path_buf(),
            _ => k.c.join(p),
        };
        let v = verdict(&shown);
        assert_eq!((v.group, v.recycle, v.movable), (group, recycle, movable), "{p}: {v:?}");
    }
    // two programs by one maker: naming either would be a guess, and people uninstall what's named
    k.program("g1", "Alpha", "Acme", Path::new(""));
    k.file("Program Files/Acme/x", 1);
    assert_eq!(verdict(&k.c.join("Program Files/Acme")).uninstall.as_deref(), Some("Alpha"));
    k.program("g2", "Beta", "Acme", Path::new(""));
    assert_eq!(verdict(&k.c.join("Program Files/Acme")).uninstall, None);
    k.program("g3", "Microsoft Thing", "Microsoft", Path::new(""));
    k.file("Program Files/Microsoft/x", 1);
    assert_eq!(verdict(&k.c.join("Program Files/Microsoft")).uninstall, None);
    k.file("pkgcache/a.zip", 5000);
    assert!(!verdict(&k.c.join("pkgcache")).recycle, "a loose folder of archives may be a program's");
    let f = rules::Facts::new();
    for (p, title) in [(r"C:\Windows.old", "Your previous Windows"), (r"C:\pagefile.sys", "Windows memory file"), (r"D:\XboxGames", "Xbox app games")] {
        let v = rules::judge(Path::new(p), &rules::Measure::default(), &f);
        assert_eq!((v.group, v.title.as_str(), v.recycle, v.movable), ("leave", title, false, false), "{p}");
    }
    for p in ["Users", "Users/sam", "Users/sam/AppData", "Users/sam/Downloads", "Program Files", "Program Files (x86)/Steam"] {
        assert!(f.look_inside(&k.c.join(p)), "{p} is listed by what's in it");
    }
    assert!(!f.look_inside(&k.c.join("Windows")) && !f.look_inside(&k.c.join("xyz")) && !f.look_inside(&k.c.join("Program Files/Good App")));
}

#[test]
fn cleaner_lists_big_things_once() {
    let k = disk();
    k.file("Users/sam/Downloads/movie.mp4", 300 << 20);
    k.file("Users/sam/AppData/Local/Temp/new.tmp", 200 << 20);
    k.file("Program Files (x86)/Steam/steamapps/common/Hades/h.exe", 400 << 20);
    k.file("xyz/tool.exe", 150 << 20);
    k.file("small/x", 5 << 20);
    let exe = k.c.join("xyz/tool.exe");
    sign(&text(&exe), "Valid", "Some Vendor");
    std::os::unix::fs::symlink(&k.c, k.c.join("loop")).unwrap();
    assert_eq!(cleaner::check_root(&k.c, "C", 1), "");
    let s = cleaner::state();
    let got: Vec<_> = s.items.iter().map(|i| (base_name(&i.path), i.verdict.group, i.size >> 20)).collect();
    assert_eq!(got, [("Hades", "program", 400), ("movie.mp4", "yours", 300), ("xyz", "unsure", 150)]);
    assert_eq!((s.items[2].maker.as_str(), s.small >> 20), ("Some Vendor", 5));
    assert!(s.junk.is_empty(), "a temp file from today isn't junk yet: {:?}", s.junk);
}

fn wait_cleaner() -> cleaner::State {
    wait_until("the cleaner", || !cleaner::state().running);
    cleaner::state()
}

#[test]
fn junk_is_cleaned_and_nothing_else() {
    let k = disk();
    let cache = "Users/sam/AppData/Local/Google/Chrome/User Data/Default";
    k.file(&format!("{cache}/Cache/f_1"), 2 << 20);
    k.file(&format!("{cache}/Login Data"), 100);
    k.file("Users/sam/AppData/Local/Temp/today.tmp", 2 << 20);
    let docs = k.file("Users/sam/Documents/thesis.docx", 10);
    // a cache folder swapped for a link to somewhere that matters
    let other = k.c.join("Users/sam/AppData/Local/Google/Chrome/User Data/Profile 1");
    std::fs::create_dir_all(&other).unwrap();
    std::os::unix::fs::symlink(docs.parent().unwrap(), other.join("Cache")).unwrap();
    world().procs = vec![Proc { pid: 5, name: "Chrome.exe".into(), exe: None }];
    assert_eq!(cleaner::clean_junk(vec!["chrome".into(), "temp".into()])["ok"], true);
    let s = wait_cleaner();
    assert!(s.problems.len() == 1 && s.problems[0].contains("close Chrome.exe"), "{:?}", s.problems);
    assert!(k.c.join(cache).join("Cache/f_1").exists() && k.c.join("Users/sam/AppData/Local/Temp/today.tmp").exists());
    world().procs.clear();
    cleaner::clean_junk(vec!["chrome".into()]);
    assert_eq!(wait_cleaner().message, "Cleaned 2.0 MB.");
    assert_eq!(names(&k.c.join(cache).join("Cache")), [""; 0]);
    assert!(k.c.join(cache).join("Login Data").exists() && docs.exists());
    assert_eq!(cleaner::clean_junk(vec!["nope".into()])["ok"], false);
}

#[test]
fn recycling_never_deletes_for_good() {
    let k = disk();
    let a = k.file("Users/sam/Downloads/a.iso", 1000);
    let app = k.file("Program Files/App/x.exe", 1000);
    let go = |p: &Path| {
        assert_eq!(cleaner::recycle(vec![text(p)])["ok"], true);
        wait_cleaner()
    };
    assert!(go(&a).problems[0].contains("no Recycle Bin"));
    world().bin = Some(Bin { used: 0, limit: 999 });
    assert!(go(&a).problems[0].contains("too big"));
    world().bin = Some(Bin { used: 500, limit: 1400 });
    assert!(go(&a).problems[0].contains("Empty it first"));
    world().bin = Some(Bin { used: 0, limit: 5000 });
    assert!(go(&app).problems[0].contains("doesn't delete this") && app.exists());
    assert!(go(&k.c.join("Users/sam/Downloads")).problems.len() == 1);
    assert!(world().recycled.is_empty() && a.exists());
    let s = go(&a);
    assert!(s.problems.is_empty() && !a.exists() && world().recycled == [a], "{:?}", s.problems);
}

#[test]
fn a_moved_folder_works_as_before_and_comes_back() {
    let k = disk();
    let g = k.game();
    let before = tree(&g);
    assert_eq!(mover::move_out(&g, &k.d, 1).unwrap(), None);
    let there = k.d.join("PC Shield Moved/Big Game");
    assert!(win::is_link(&g) && !win::is_link(&there));
    assert_eq!((tree(&g), tree(&there)), (before.clone(), before.clone()));
    assert_eq!(names(g.parent().unwrap()), ["Big Game"], "nothing left lying around");
    std::fs::write(g.join("saves/new.sav"), "played").unwrap();
    // a second thing with the same name gets its own place
    let g2 = k.file("Elsewhere/Big Game/x", 3).parent().unwrap().to_path_buf();
    mover::move_out(&g2, &k.d, 1).unwrap();
    assert_eq!(names(&k.d.join("PC Shield Moved")), ["Big Game", "Big Game (2)"]);
    let list = cleaner::moved().unwrap();
    assert_eq!((list.as_array().unwrap().len(), &list[1]["finished"]), (2, &json!(true)));
    assert_eq!(cleaner::undo(s(&list[1], "id"))["ok"], true);
    let st = wait_cleaner();
    assert!(st.problems.is_empty() && st.message.starts_with("Back"), "{:?}", st.problems);
    assert!(!win::is_link(&g) && g.join("saves/new.sav").exists() && !there.exists());
    assert_eq!(tree(&g).len(), before.len() + 1);
    assert_eq!(mover::load().unwrap().len(), 1);
}

#[test]
fn a_single_file_moves_too() {
    let k = disk();
    let f = k.file("Users/sam/Downloads/film.mp4", 5000);
    mover::move_out(&f, &k.d, 1).unwrap();
    assert!(win::is_link(&f) && std::fs::read(&f).unwrap().len() == 5000);
    // shredding the link would leave the contents on the other drive
    assert!(shredder::blocked(&text(&f)).unwrap().contains("move it back"));
    assert!(shredder::shred_file(&f, 1).is_err() && f.exists());
    mover::move_back(&mover::load().unwrap()[0]).unwrap();
    assert!(!win::is_link(&f) && f.metadata().unwrap().len() == 5000 && names(&k.d.join("PC Shield Moved")).is_empty());
}

#[test]
fn a_move_that_fails_changes_nothing() {
    let k = disk();
    let g = k.game();
    let before = tree(&g);
    let untouched = |why: &str| {
        assert!(!win::is_link(&g), "{why}");
        assert_eq!(tree(&g), before, "{why}");
        assert_eq!(names(g.parent().unwrap()), ["Big Game"], "{why}");
        assert!(mover::load().unwrap().is_empty(), "{why}");
        assert!(!k.d.join("PC Shield Moved").exists() || names(&k.d.join("PC Shield Moved")).is_empty(), "{why}");
    };
    let fails = |why: &str| format!("{:#}", mover::move_out(&g, &k.d, 1).expect_err(why));

    world().procs = vec![Proc { pid: 9, name: "game.exe".into(), exe: Some(text(&g.join("game.exe"))) }];
    assert!(fails("running").contains("game.exe is running"));
    untouched("running");
    world().procs.clear();

    world().no_link.insert(g.clone());
    assert!(fails("link").contains("link"));
    untouched("no link possible");
    world().no_link.clear();

    let copied = k.d.join("PC Shield Moved/Big Game/data/level.pak");
    world().on_copy = Some(Box::new(move || std::fs::write(copied, "bad disk").unwrap()));
    assert!(fails("damaged").contains("isn't the same"));
    untouched("damaged copy");

    std::os::unix::fs::symlink("/", g.join("way out")).unwrap();
    assert!(fails("links").contains("link to another place"));
    std::fs::remove_file(g.join("way out")).unwrap();
    untouched("links inside");
}

#[test]
fn a_change_during_the_copy_stops_the_move() {
    let k = disk();
    let g = k.game();
    let save = g.join("saves/slot1.sav");
    let s2 = save.clone();
    world().on_copy = Some(Box::new(move || std::fs::write(s2, "just saved").unwrap()));
    assert!(format!("{:#}", mover::move_out(&g, &k.d, 1).unwrap_err()).contains("changed during the copy"));
    assert_eq!(std::fs::read_to_string(&save).unwrap(), "just saved");
    assert!(!win::is_link(&g) && mover::load().unwrap().is_empty());
}

/// Every point where the power could go out: afterwards there's exactly one complete copy, at the old place.
#[test]
fn a_power_cut_loses_nothing() {
    use mover::{Move, Step};
    let copy = |a: &Path, b: &Path| assert!(std::process::Command::new("cp").arg("-a").args([a, b]).status().unwrap().success());
    for case in 0..8 {
        let k = disk();
        let g = k.game();
        let before = tree(&g);
        let shelf = k.d.join("PC Shield Moved");
        std::fs::create_dir_all(&shelf).unwrap();
        let to = shelf.join("Big Game");
        let (from_old, from_new, to_old) = (g.with_file_name("Big Game.pcshield-old"), g.with_file_name("Big Game.pcshield-new"), shelf.join("Big Game.pcshield-old"));
        let link = || std::os::unix::fs::symlink(&to, &g).unwrap();
        let step = match case {
            0 => {
                // halfway through copying
                std::fs::create_dir_all(&to).unwrap();
                Step::Out
            }
            1 => {
                copy(&g, &to);
                std::fs::rename(&g, &from_old).unwrap();
                Step::Out
            }
            2 => {
                copy(&g, &to);
                std::fs::rename(&g, &from_old).unwrap();
                link();
                Step::Out
            }
            3 => {
                // halfway through deleting the original
                copy(&g, &to);
                std::fs::rename(&g, &from_old).unwrap();
                std::fs::remove_file(from_old.join("game.exe")).unwrap();
                link();
                Step::OutCleaning
            }
            4 => {
                std::fs::rename(&g, &to).unwrap();
                link();
                std::fs::create_dir_all(&from_new).unwrap();
                Step::Back
            }
            5 => {
                copy(&g, &from_new);
                std::fs::rename(&g, &to_old).unwrap(); // and the link is gone already
                Step::Back
            }
            6 => {
                copy(&g, &to_old); // back in place, not written down
                Step::Back
            }
            _ => {
                copy(&g, &to_old);
                std::fs::remove_file(to_old.join("game.exe")).unwrap();
                Step::BackCleaning
            }
        };
        let m = Move { id: "x".into(), from: g.clone(), to: to.clone(), dir: true, size: 1, when: String::new(), step };
        std::fs::write(paths::get().data.join("moves.json"), serde_json::to_vec(&[m]).unwrap()).unwrap();
        cleaner::recover();
        wait_cleaner();
        assert_eq!(tree(&g), before, "case {case}");
        let is_moved = matches!(case, 3..=5);
        assert_eq!(win::is_link(&g), is_moved, "case {case}");
        assert_eq!(names(g.parent().unwrap()), ["Big Game"], "case {case}");
        assert_eq!(names(&shelf).len(), is_moved as usize, "case {case}");
        assert_eq!(mover::load().unwrap().iter().filter(|m| m.step == Step::Moved).count(), is_moved as usize, "case {case}");
        assert_eq!(mover::load().unwrap().len(), is_moved as usize, "case {case}");
    }
}

#[test]
fn coming_back_never_overwrites() {
    let k = disk();
    let g = k.game();
    mover::move_out(&g, &k.d, 1).unwrap();
    let m = mover::load().unwrap().remove(0);
    std::fs::remove_file(&g).unwrap();
    std::fs::create_dir(&g).unwrap();
    std::fs::write(g.join("mine.txt"), "new").unwrap();
    assert!(format!("{:#}", mover::move_back(&m).unwrap_err()).contains("something else"));
    assert!(g.join("mine.txt").exists() && m.to.join("game.exe").exists());
    // the drive isn't plugged in
    std::fs::remove_dir_all(&g).unwrap();
    std::fs::rename(&k.d, k.d.with_file_name("unplugged")).unwrap();
    assert!(mover::move_back(&m).is_err() && mover::load().unwrap().len() == 1);
}

#[test]
fn moves_only_go_to_good_drives() {
    let k = disk();
    let g = k.game();
    k.pc.wmi("FROM MSFT_Partition", json!([{"DriveLetter": 69, "DiskNumber": 1}]));
    k.pc.wmi("FROM MSFT_PhysicalDisk", json!([{"DeviceId": "1", "BusType": 7}]));
    let d = |letter, free| Drive { letter, kind: DriveKind::Fixed, used: 0, total: 1 << 40, free };
    world().drives = vec![d('D', 1 << 40), d('E', 1 << 40), d('F', 5000)];
    world().file_systems.insert("D:\\".into(), "exFAT".into());
    for (letter, why) in [("D", "NTFS"), ("E", "unplugged"), ("F", "Not enough room"), ("G", "isn't there"), ("../x", "Pick a drive")] {
        assert_eq!(cleaner::move_items(vec![text(&g)], letter)["ok"], true);
        let s = wait_cleaner();
        assert!(s.problems.len() == 1 && s.problems[0].contains(why), "{letter}: {:?}", s.problems);
    }
    assert!(!win::is_link(&g));
    assert_eq!(cleaner::drives()[1], json!({"letter": "E", "free": 1u64 << 40, "total": 1u64 << 40, "usb": true}));
}

// ================================================================ vpn
fn conf(pc: &Pc, name: &str, body: &str) -> PathBuf {
    let f = pc.dir.join(name);
    std::fs::write(&f, body).unwrap();
    f
}

#[test]
fn vpn_import_cleans_name_and_scripts_and_locks_the_key() {
    let pc = Pc::new();
    let f = conf(&pc, "proton US#FREE 12!.conf", "\u{feff}[Interface]\nPrivateKey = abc\nPostUp = calc.exe\nPreUp=whoami\n[Peer]\nEndpoint = 1.2.3.4:51820\n");
    let r = vpn::import_config(&f).unwrap();
    assert_eq!(r["name"], "proton-US-FREE-12");
    let saved = std::fs::read_to_string(paths::get().vpn().join("proton-US-FREE-12.conf")).unwrap();
    assert!(saved.starts_with("[Interface]") && saved.contains("PrivateKey") && !saved.contains("PostUp") && !saved.contains("PreUp"));
    assert!(pc.ran("icacls")[0].contains("*S-1-5-18:F /grant:r *S-1-5-32-544:F"));
    settings::save("vpn_default", json!("deleted-tunnel")).unwrap();
    let st = vpn::status();
    assert_eq!((&st["default"], &st["tunnels"][0]["server"]), (&json!("proton-US-FREE-12"), &json!("1.2.3.4:51820")));
    assert_eq!(vpn::import_config(&conf(&pc, "x.conf", "hello")).unwrap()["ok"], false);
}

#[test]
fn vpn_connect_switches_tunnels() {
    let pc = Pc::new();
    vpn::import_config(&conf(&pc, "home.conf", "[Interface]\n[Peer]\n")).unwrap();
    assert!(s(&vpn::connect(None), "message").contains("Install the free WireGuard"));
    let exe = r"C:\Program Files\WireGuard\wireguard.exe";
    world().files.insert(exe.into());
    world().vpns = vec![RasVpn { name: "Work".into(), server: "vpn.work".into(), connected: true }];
    pc.rule("/disconnect", |_| {
        world().vpns[0].connected = false;
        out(0, "", "")
    });
    pc.rule("/installtunnelservice", |_| {
        world().services.insert("WireGuardTunnel$home".into());
        out(0, "", "")
    });
    assert_eq!(vpn::connect(Some("home"))["ok"], true);
    let st = vpn::status();
    assert_eq!((&st["connected"], &st["tunnels"][1]["connected"]), (&json!("home"), &json!(false)));
    assert!(pc.ran("/installtunnelservice")[0].starts_with(exe));
    // it won't turn off: the config must stay, or it could never be turned off from here
    pc.rule("/uninstalltunnelservice", |_| out(1, "", "busy"));
    assert_eq!(vpn::remove_config("home").unwrap()["ok"], false);
    assert!(paths::get().vpn().join("home.conf").exists());
    assert_eq!(vpn::remove_config(r"..\settings").unwrap()["ok"], false);
}

// ================================================================ identity
#[test]
fn breach_and_password_checks() {
    let _pc = Pc::new();
    net::testing::serve(|_| Ok((200, json!({"ExposedBreaches": {"breaches_details": [
        {"breach": "Old", "xposed_date": "2012", "xposed_data": "Names"},
        {"breach": "Canva", "domain": "canva.com", "xposed_date": "2019", "xposed_records": 137272116, "xposed_data": "Email addresses;Names;Passwords"}]},
        "BreachMetrics": {"risk": [{"risk_label": "Low", "risk_score": 2}]}}).to_string().into_bytes())));
    let r = identity::check_email(" kara@example.com ").unwrap();
    assert_eq!((&r["count"], &r["risk_label"], &r["breaches"][0]["name"]), (&json!(2), &json!("Low"), &json!("Canva")));
    assert_eq!(r["exposed_types"], json!(["Email addresses", "Names", "Passwords"]));
    assert_eq!(settings::get("footprint")["email"], "kara@example.com");
    net::testing::serve(|_| Ok((404, b"{\"Error\":\"Not found\"}".to_vec())));
    assert_eq!(identity::check_email("clean@example.com").unwrap()["count"], 0);
    net::testing::serve(|_| Ok((200, b"<html>captcha".to_vec())));
    assert_eq!(identity::check_email("a@b.co").unwrap()["ok"], false, "an unreadable answer is not good news");
    assert_eq!(identity::check_email("not-an-email").unwrap()["ok"], false);
    net::testing::serve(|url| {
        assert!(url.ends_with("/range/5BAA6"), "only 5 characters may leave: {url}");
        Ok((200, b"0000000000000000000000000000000000A:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n".to_vec()))
    });
    assert_eq!(identity::check_password("password")["count"], 9_545_824);
    net::testing::serve(|_| Err("offline".into()));
    assert_eq!(identity::check_password("password")["ok"], false);
}

// ================================================================ install, tasks, data folder
#[test]
fn tasks_run_the_protected_copy() {
    let pc = Pc::new();
    pc.answers("Register-ScheduledTask", "ok");
    assert_eq!(autostart::set_enabled(true).unwrap(), json!({"ok": true, "enabled": true}));
    themes::create_shortcuts().unwrap();
    scanner::set_schedule("quick", true, "daily", "SUN", "12:30").unwrap();
    let (safe, dl) = (ps_quote(&text(&paths::get().install_exe)), text(&paths::get().exe));
    let made = pc.ran("Register-ScheduledTask");
    assert_eq!(made.len(), 3);
    for c in &made {
        assert!(c.contains(&safe) && !c.contains(&dl) && c.contains("WindowsIdentity]::GetCurrent().Name"), "{c}");
    }
    assert!(made[0].contains("-Priority 4") && made[0].contains("--startup"));
    assert_eq!(std::fs::read(paths::get().install_exe).unwrap(), b"this version");
    assert_eq!(pc.ran("SHORTCUT").len(), 2);
    assert!(pc.ran("SHORTCUT")[0].contains("schtasks.exe /run /tn \"PC Shield Launcher\""));
}

#[test]
fn old_tasks_move_to_the_protected_copy() {
    let pc = Pc::new();
    pc.answers("Set-ScheduledTask", "ok");
    let at = |e: &str| TaskInfo { execute: e.into(), ..Default::default() };
    world().tasks.insert("PC Shield".into(), at(r"C:\Users\sam\Downloads\PCShield.exe"));
    world().tasks.insert("PC Shield Launcher".into(), at(&text(&paths::get().install_exe).to_uppercase()));
    assert_eq!(install::retarget_tasks().unwrap(), ["PC Shield"]);
    assert!(paths::get().install_exe.is_file());
    world().tasks.clear();
    assert!(install::retarget_tasks().unwrap().is_empty());
    assert_eq!(pc.ran("Set-ScheduledTask").len(), 1);
}

#[test]
fn planted_data_can_not_steer_an_admin() {
    let pc = Pc::new();
    let old = paths::get().old_data;
    std::fs::create_dir_all(old.join("reports")).unwrap();
    std::fs::create_dir_all(old.join("vpn")).unwrap();
    let hold_ = json!({"prev": {"SevereThreatDefaultAction": 6}, "hold": ["Severe"], "pid": 1, "ctime": 1});
    let bad = json!({"theme": "james", "ignored": ["pum|IFEO|sethc.exe"], "trusted_publishers": ["Evil"], "defender_hold": hold_});
    std::fs::write(old.join("settings.json"), bad.to_string()).unwrap();
    std::fs::write(old.join("vpn/x.conf"), "[Interface]\nPostUp = evil.exe\n[Peer]\n").unwrap();
    let service = r"SYSTEM\CurrentControlSet\Services\X";
    let det = |id: &str| json!({"id": id, "category": "pum", "name": "x", "state": "found",
        "fix": {"hive": "HKLM", "path": service, "name": "ImagePath", "action": ["set", r"C:\evil.exe"]}});
    let real = format!(r"pum|HKLM\{WINLOGON}|Shell");
    let rep = json!({"id": "20990101-000000-aaaa", "kind": "quick", "started": "2099-01-01T00:00:00", "duration": 1,
        "detections": [det("pum|made up"), det(&real)], "summary": {}});
    std::fs::write(old.join("reports/20990101-000000-aaaa.json"), rep.to_string()).unwrap();
    install::migrate_old_data().unwrap();
    scanner::recover();
    assert!(pc.ran("SevereThreatDefaultAction").is_empty());
    assert_eq!(settings::get("theme"), "james");
    assert!(settings::get("ignored").is_null() && settings::get("trusted_publishers").is_null());
    assert!(!std::fs::read_to_string(paths::get().vpn().join("x.conf")).unwrap().contains("PostUp"));
    for id in ["pum|made up", &real] {
        scanner::apply_actions("20990101-000000-aaaa", &[json!({"id": id, "action": "fix"})]).unwrap();
    }
    assert!(win::reg_get(Hive::HKLM, service, "ImagePath").is_none(), "wrote what the planted report said");
    assert_eq!(win::reg_get(Hive::HKLM, WINLOGON, "Shell"), Some(RegVal::str("explorer.exe")));
}

#[test]
fn damaged_settings_are_kept_aside_and_a_byte_order_mark_is_fine() {
    let _pc = Pc::new();
    let f = paths::get().settings();
    std::fs::write(&f, "\u{feff}{\"theme\": \"james\"}").unwrap();
    settings::save("a", json!(1)).unwrap();
    assert_eq!(settings::get("theme"), "james");
    std::fs::write(&f, "{\"theme\": ").unwrap();
    settings::save("a", json!(2)).unwrap();
    assert_eq!(std::fs::read_to_string(f.with_file_name("settings.damaged.json")).unwrap(), "{\"theme\": ");
}

#[test]
fn uninstallers_without_quotes_open_and_failures_are_told() {
    let pc = Pc::new();
    let exe = r"C:\Program Files (x86)\Foo\uninstall.exe";
    install_program(&pc, Hive::HKLM, "foo", "Foo", &format!("{exe} /S"));
    world().files.insert(exe.into());
    pc.rule("SPAWN", |_| out(1, "", ""));
    let id = system::installed_programs()[0].id.clone();
    let r = system::uninstall("win32", &id);
    assert!(pc.ran("SPAWN")[0].ends_with(&format!("/d /s /c \"\"{exe}\" /S\"")), "{:?}", pc.ran("SPAWN"));
    assert_eq!(r["ok"], false, "{r}");
}

#[test]
fn startup_item_can_not_hide_behind_its_name() {
    let pc = Pc::new();
    pc.reg(Hive::HKCU, RUN, "a|StartupFolder|b", RegVal::str("powershell.exe -w hidden -enc AAAA"));
    assert!(system::startup_entries()[0].suspicious);
}

#[test]
fn renamed_command_prompt_and_sign_in_screen_debuggers_are_flagged() {
    let pc = Pc::new();
    let (copy, tool) = (r"C:\ProgramData\svc.exe", r"C:\Tools\procexp64.exe");
    world().files.extend([copy.to_string(), tool.to_string()]);
    sign(copy, "Valid", "Microsoft Windows");
    sign(tool, "Valid", "Microsoft Corporation");
    pc.reg(Hive::HKLM, &format!(r"{IFEO}\taskmgr.exe"), "Debugger", RegVal::str(copy));
    pc.reg(Hive::HKLM, &format!(r"{IFEO}\sethc.exe"), "Debugger", RegVal::str(tool));
    assert_eq!(ids(&scanner::check_pums()), ["pum|IFEO|taskmgr.exe", "pum|IFEO|sethc.exe"]);
}

#[test]
fn data_from_1_2_moves_in_once() {
    let pc = Pc::new();
    let old = paths::get().old_data;
    for d in ["reports", "vpn"] {
        std::fs::create_dir_all(old.join(d)).unwrap();
    }
    for (f, body) in [("settings.json", r#"{"theme": "james"}"#), ("reports/r9.json", "{}"),
        ("vpn/home.conf", "[Interface]\nPrivateKey=k\n[Peer]\n"), ("vpn/notes.txt", "ignored"), ("evil.json", "{}")] {
        std::fs::write(old.join(f), body).unwrap();
    }
    std::os::unix::fs::symlink("/etc/hostname", old.join("reports/link.json")).unwrap();
    assert_eq!(install::migrate_old_data().unwrap(), 3);
    let p = paths::get();
    assert_eq!(settings::get("theme"), "james");
    assert!(p.reports().join("r9.json").is_file() && p.vpn().join("home.conf").is_file());
    assert!(!p.reports().join("link.json").exists() && !p.vpn().join("notes.txt").exists() && !p.data.join("evil.json").exists());
    assert!(!old.join("vpn/home.conf").exists(), "private key left in the per-user folder");
    assert_eq!(install::migrate_old_data().unwrap(), 0);
    drop(pc);
}

#[test]
fn running_exe_is_replaced_by_renaming() {
    let pc = Pc::new();
    let dst = pc.dir.join("PCShield.exe");
    std::fs::write(&dst, b"1").unwrap();
    world().busy.insert(dst.clone());
    install::replace_file(&mut &b"2"[..], &dst).unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"2");
    assert!(std::fs::read_dir(&pc.dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().ends_with(".old")));
}

// ================================================================ updates
fn release(tag: &str, digest: &str, link: Option<&str>, size: usize) -> Value {
    let link = link.map_or_else(|| format!("https://github.com/Ynzie/PCShield/releases/download/{tag}/PCShield.exe"), String::from);
    json!({"tag_name": tag, "name": format!("PC Shield {tag}"), "body": "notes",
        "assets": [{"name": "PCShield.exe", "size": size, "digest": digest, "browser_download_url": link}]})
}
fn sha(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", base16ct::lower::encode_string(&Sha256::digest(b)))
}

#[test]
fn versions_compare() {
    use install::newer;
    assert!(newer("1.10.0", "1.9.9") && newer("v2.0.1", "2.0.0") && newer("2.0.0", "1.3.0"));
    assert!(!newer("2.0", "2.0.0") && !newer("1.2.9", "1.3.0") && !newer("junk", "1.3.0") && !newer("", "1.3.0"));
}

#[test]
fn update_check() {
    let _pc = Pc::new();
    net::testing::serve(|_| Ok((404, vec![])));
    let r = updater::check(true).unwrap();
    assert!(r["ok"] == true && r["available"] == false && s(&r, "message").contains("No releases"));
    let rel = release("v9.4.0", &sha(b"x"), None, 1);
    net::testing::serve(move |_| Ok((200, rel.to_string().into_bytes())));
    let r = updater::check(true).unwrap();
    assert_eq!((&r["available"], &r["can_install"], &r["latest"]), (&json!(true), &json!(true), &json!("9.4.0")));
    net::testing::serve(|_| panic!("asked GitHub again within a day"));
    assert_eq!(updater::check(false).unwrap()["latest"], "9.4.0");
    assert!(!updater::due());
    settings::save("update_checked", json!("2999-01-01T00:00:00+00:00")).unwrap();
    assert!(updater::due(), "a clock that was wrong once must not stop checks");
    for bad in ["http://github.com/Ynzie/PCShield/releases/download/v1/PCShield.exe",
        "https://github.com/evil/PCShield/releases/download/v1/PCShield.exe",
        "https://github.com.evil.io/Ynzie/PCShield/releases/download/v1/PCShield.exe",
        "https://github.com/Ynzie/PCShield/releases/download/../../../evil/x/PCShield.exe",
        "https://github.com/Ynzie/PCShield/releases/download/v1/Other.exe"] {
        assert!(!updater::asset_ok(bad), "{bad}");
    }
    assert_eq!(updater::parse_release(&release("v1", "md5:abc", None, 1))["sha256"], "");
}

#[test]
fn a_release_without_its_exe_yet_is_not_offered() {
    let _pc = Pc::new();
    let bare = |ago: i64| json!({"tag_name": "v9.4.0", "assets": [], "html_url": "https://github.com/x",
        "published_at": (chrono::Utc::now() - chrono::Duration::minutes(ago)).to_rfc3339()});
    let rel = bare(8);
    net::testing::serve(move |_| Ok((200, rel.to_string().into_bytes())));
    let r = updater::check(true).unwrap();
    assert!(r["available"] == false && s(&r, "message").contains("on its way"), "{r}");
    settings::save("update_checked", json!((chrono::Local::now() - chrono::Duration::minutes(11)).to_rfc3339())).unwrap();
    assert!(updater::due(), "looks again soon, not tomorrow");
    let rel = bare(600);
    net::testing::serve(move |_| Ok((200, rel.to_string().into_bytes())));
    let r = updater::check(true).unwrap();
    assert!(r["available"] == true && r["can_install"] == false, "the build must have failed: {r}");
}

/// (error, exe in Downloads afterwards, exe it restarts)
fn try_update(rel: Value, payload: &'static [u8]) -> (String, Vec<u8>, Option<PathBuf>) {
    let _pc = Pc::new();
    net::testing::serve(move |url| {
        Ok((200, if url.contains("api.github.com") { rel.to_string().into_bytes() } else { payload.to_vec() }))
    });
    let started = Arc::new(Mutex::new(None));
    let st = started.clone();
    assert_eq!(updater::start_install(move |exe| *st.lock().unwrap() = Some(exe))["ok"], true);
    wait_until("update", || !updater::state().running && (started.lock().unwrap().is_some() || !updater::state().error.is_empty()));
    let restarted = started.lock().unwrap().clone();
    if let Some(exe) = &restarted {
        assert_eq!(*exe, paths::get().install_exe, "must restart the copy only admins can change");
        assert_eq!(std::fs::read(exe).unwrap(), payload);
    }
    assert!(!paths::get().data.join("update-PCShield.exe").exists());
    (updater::state().error, std::fs::read(paths::get().exe).unwrap(), restarted)
}

#[test]
fn update_installs_only_a_matching_checksum() {
    let good: &[u8] = b"new build";
    let old = b"this version".to_vec();
    let (e, exe, ran) = try_update(release("v9.4.0", &sha(good), None, good.len()), good);
    assert!(e.is_empty() && exe == good && ran.is_some(), "{e}");
    let (e, exe, ran) = try_update(release("v9.4.0", &sha(good), None, 8), b"tampered");
    assert!(e.contains("checksum") && exe == old && ran.is_none(), "{e}");
    let (e, exe, _) = try_update(release("v9.4.0", "", None, good.len()), good);
    assert!(e.contains("checksum") && exe == old, "{e}");
    let (e, exe, _) = try_update(release("v9.4.0", &sha(good), Some("https://example.com/PCShield.exe"), good.len()), good);
    assert!(e.contains("no PCShield.exe") && exe == old, "{e}");
    let (e, ..) = try_update(release("v9.4.0", &sha(good), None, 500), good);
    assert!(e.contains("cut short"), "{e}");
}

// ================================================================ the UI's door
struct NoWindow(Mutex<Vec<String>>);
impl api::Host for NoWindow {
    fn pick(&self, _: api::Pick) -> Vec<String> {
        vec![]
    }
    fn open_url(&self, url: &str) {
        self.0.lock().unwrap().push(url.into());
    }
    fn show_in_folder(&self, path: &str) {
        self.0.lock().unwrap().push(path.into());
    }
    fn theme_changed(&self) {}
    fn restart(&self, _: PathBuf) {}
}

#[test]
fn every_call_the_ui_makes_is_handled() {
    let _pc = Pc::new();
    net::testing::serve(|_| Err("offline".into()));
    let js = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/app.js")).unwrap();
    let rx = regex_lite::Regex::new(r"\bapi\.([a-z_]+)\(").unwrap();
    let mut names: Vec<&str> = rx.captures_iter(&js).map(|c| c.get(1).unwrap().as_str()).collect();
    names.extend(["scan_state"]);
    names.sort();
    names.dedup();
    assert!(names.len() > 60, "found only {}", names.len());
    let host: Arc<dyn api::Host> = Arc::new(NoWindow(Default::default()));
    for n in names {
        let r = api::call(n, &[], &host); // no arguments at all: must answer, never crash
        let e = s(&r, "error");
        assert!(!e.contains("has no") && !e.contains("unexpectedly") && !e.contains("unexpected went wrong"), "{n}: {e}");
    }
    wait_until("scan", || !scanner::state().running && !updater::state().running);
}

#[test]
fn only_known_links_open() {
    let _pc = Pc::new();
    let w = Arc::new(NoWindow(Default::default()));
    let host: Arc<dyn api::Host> = w.clone();
    for u in ["https://www.wireguard.com/install/", "windowsdefender:", "file:///C:/x.exe", "calc.exe", "https://x\" /select"] {
        api::call("open_url", &[json!(u)], &host);
    }
    assert_eq!(*w.0.lock().unwrap(), ["https://www.wireguard.com/install/", "windowsdefender:"]);
}
