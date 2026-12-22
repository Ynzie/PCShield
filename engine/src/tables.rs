//! Lists of known programs and settings. Data only.
use crate::win::Hive::{self, HKCU, HKLM};

pub struct Bloat { pub key: &'static str, pub category: &'static str, pub level: &'static str, pub advice: &'static str }
/// "pup" is reported by scans; "optional" only shows on the Bloatware tab.
#[rustfmt::skip]
pub const BLOAT: &[Bloat] = &[
    Bloat { key: "mcafee", category: "Trial antivirus", level: "pup", advice: "Remove - Defender is free. If uninstall fails use McAfee's MCPR removal tool." },
    Bloat { key: "norton", category: "Trial antivirus", level: "pup", advice: "Remove unless you pay for it. Norton Remove & Reinstall tool cleans leftovers." },
    Bloat { key: "totalav", category: "Junk antivirus", level: "pup", advice: "Remove." },
    Bloat { key: "segurazo", category: "Junk antivirus", level: "pup", advice: "Remove." },
    Bloat { key: "shield antivirus", category: "Junk antivirus", level: "pup", advice: "Remove." },
    Bloat { key: "pc matic", category: "Trial antivirus", level: "pup", advice: "Remove." },
    Bloat { key: "avast", category: "Third-party antivirus", level: "optional", advice: "Remove if you want Defender as your antivirus." },
    Bloat { key: "avg ", category: "Third-party antivirus", level: "optional", advice: "Remove if you want Defender as your antivirus." },
    Bloat { key: "webroot", category: "Third-party antivirus", level: "optional", advice: "Remove if you want Defender as your antivirus." },
    Bloat { key: "bitdefender", category: "Third-party antivirus", level: "optional", advice: "Remove if you want Defender as your antivirus." },
    Bloat { key: "kaspersky", category: "Third-party antivirus", level: "optional", advice: "Remove if you want Defender as your antivirus." },
    Bloat { key: "driver booster", category: "Driver updater", level: "pup", advice: "Remove - use Windows Update and vendor sites." },
    Bloat { key: "driver easy", category: "Driver updater", level: "pup", advice: "Remove." },
    Bloat { key: "driversupport", category: "Driver updater", level: "pup", advice: "Remove." },
    Bloat { key: "driver support", category: "Driver updater", level: "pup", advice: "Remove." },
    Bloat { key: "advanced systemcare", category: "Fake optimizer", level: "pup", advice: "Remove." },
    Bloat { key: "reimage", category: "Scareware", level: "pup", advice: "Remove." },
    Bloat { key: "restoro", category: "Scareware", level: "pup", advice: "Remove." },
    Bloat { key: "fortect", category: "Scareware", level: "pup", advice: "Remove." },
    Bloat { key: "pc accelerate", category: "Scareware", level: "pup", advice: "Remove." },
    Bloat { key: "pc app store", category: "Adware", level: "pup", advice: "Remove." },
    Bloat { key: "wave browser", category: "Browser hijacker", level: "pup", advice: "Remove." },
    Bloat { key: "webcompanion", category: "Adware", level: "pup", advice: "Remove." },
    Bloat { key: "onelaunch", category: "Adware", level: "pup", advice: "Remove." },
    Bloat { key: "shift browser", category: "Browser hijacker", level: "pup", advice: "Remove." },
    Bloat { key: "pdf wizard", category: "Adware", level: "pup", advice: "Remove." },
    Bloat { key: "wildtangent", category: "OEM game trials", level: "pup", advice: "Remove." },
    Bloat { key: "ccleaner", category: "Optimizer", level: "optional", advice: "Not needed on Windows 10/11." },
    Bloat { key: "booking.com", category: "OEM promo", level: "optional", advice: "Remove." },
    Bloat { key: "expressvpn", category: "OEM promo", level: "optional", advice: "Remove unless used." },
    Bloat { key: "armoury crate", category: "Vendor RGB suite (heavy)", level: "optional", advice: "Very heavy. Keep only if needed for RGB/fans - use the Armoury Crate Uninstall Tool." },
    Bloat { key: "msi center", category: "Vendor suite (heavy)", level: "optional", advice: "Keep only if used for RGB/fans." },
    Bloat { key: "dragon center", category: "Vendor suite (outdated)", level: "optional", advice: "Replaced by MSI Center - usually safe to remove." },
    Bloat { key: "mystic light", category: "RGB utility", level: "optional", advice: "Keep only if used." },
    Bloat { key: "rgb fusion", category: "RGB utility", level: "optional", advice: "Keep only if used." },
    Bloat { key: "gigabyte control center", category: "Vendor suite", level: "optional", advice: "Keep only if used." },
    Bloat { key: "app center", category: "Vendor suite (Gigabyte, old)", level: "optional", advice: "Old and heavy - usually safe to remove." },
    Bloat { key: "polychrome", category: "RGB utility", level: "optional", advice: "Keep only if used." },
    Bloat { key: "icue", category: "RGB / peripheral suite", level: "optional", advice: "Keep if you have Corsair gear." },
    Bloat { key: "nzxt cam", category: "Monitoring / RGB suite", level: "optional", advice: "Known CPU hog. Keep only if needed for the cooler/RGB." },
    Bloat { key: "signalrgb", category: "RGB utility", level: "optional", advice: "Don't run more than one RGB app." },
    Bloat { key: "openrgb", category: "RGB utility", level: "optional", advice: "Don't run more than one RGB app." },
    Bloat { key: "l-connect", category: "RGB/fan utility", level: "optional", advice: "Keep only if used for fans." },
    Bloat { key: "razer synapse", category: "Peripheral suite", level: "optional", advice: "Keep if you have Razer gear." },
    Bloat { key: "ai suite", category: "ASUS tuning suite (old)", level: "optional", advice: "Old, buggy and heavy - usually safe to remove." },
];

/// (part of the package name, what it is)
#[rustfmt::skip]
pub const STORE_BLOAT: &[(&str, &str)] = &[
    ("king.com", "Candy Crush and friends"),
    ("candycrush", "Candy Crush"),
    ("disney", "Disney promo"),
    ("spotifyab", "Spotify (Store version)"),
    ("bytedance", "TikTok (preinstalled)"),
    ("facebook", "Facebook (preinstalled)"),
    ("instagram", "Instagram (preinstalled)"),
    ("amazon.com.amazon", "Amazon promo"),
    ("clipchamp", "Clipchamp"),
    ("microsoft.bingnews", "News"),
    ("microsoft.bingweather", "Weather"),
    ("microsoft.getstarted", "Tips"),
    ("microsoft.microsoftsolitairecollection", "Solitaire (ads)"),
    ("microsoft.windowsfeedbackhub", "Feedback Hub"),
    ("microsoft.zunevideo", "Movies & TV"),
    ("microsoft.549981c3f5f10", "Cortana"),
    ("dolbylaboratories.dolbyaccess", "Dolby Access (Atmos setup app)"),
    ("mcafee", "McAfee Store app"),
    ("norton", "Norton Store app"),
    ("linkedin", "LinkedIn (preinstalled)"),
];

/// (word in the program name, its processes, note)
#[rustfmt::skip]
pub const REMOTE_TOOLS: &[(&str, &[&str], &str)] = &[
    ("teamviewer", &["teamviewer.exe", "teamviewer_service.exe"], "Common remote tool - also used by scammers."),
    ("anydesk", &["anydesk.exe"], "Most common tool in tech-support scams."),
    ("rustdesk", &["rustdesk.exe"], "Open-source remote desktop."),
    ("chrome remote desktop", &["remoting_host.exe"], "Google's remote desktop host."),
    ("screenconnect", &["screenconnect.clientservice.exe", "screenconnect.windowsclient.exe"], "Heavily abused in scams."),
    ("connectwise", &["screenconnect.clientservice.exe"], "Heavily abused in scams."),
    ("logmein", &["logmein.exe", "lmiguardiansvc.exe"], "Remote access."),
    ("splashtop", &["srservice.exe", "srmanager.exe"], "Remote access."),
    ("ultravnc", &["winvnc.exe"], "VNC server."),
    ("tightvnc", &["tvnserver.exe"], "VNC server."),
    ("realvnc", &["vncserver.exe"], "VNC server."),
    ("vnc server", &["vncserver.exe"], "VNC server."),
    ("supremo", &["supremo.exe", "supremoservice.exe"], "Used in scams."),
    ("ammyy", &["aa_v3.exe", "ammyy_admin.exe"], "Frequently abused."),
    ("remote utilities", &["rutserv.exe", "rfusclient.exe"], "Frequently abused as a RAT."),
    ("netsupport", &["client32.exe"], "Frequently abused as a RAT."),
    ("zoho assist", &["zaservice.exe"], "Remote support."),
    ("ninjarmm", &["ninjarmmagent.exe"], "IT management agent."),
    ("atera", &["ateraagent.exe"], "IT management agent."),
    ("action1", &["action1_agent.exe"], "IT management agent."),
    ("parsec", &["parsecd.exe"], "Game streaming / remote desktop."),
    ("dwservice", &["dwagent.exe"], "Remote access."),
    ("meshcentral", &["meshagent.exe"], "Remote access."),
    ("aeroadmin", &["aeroadmin.exe"], "Remote access."),
    ("getscreen", &["getscreen.exe"], "Remote access."),
    ("remotepc", &["remotepcservice.exe"], "Remote access."),
];

#[rustfmt::skip]
pub const TRUSTED: &[&str] = &[
    "Microsoft",
    "Riot Games",
    "Valve",
    "Epic Games",
    "Electronic Arts",
    "Activision",
    "Blizzard",
    "Ubisoft",
    "Rockstar Games",
    "Take-Two",
    "BattlEye",
    "Even Balance",
    "Kamu",
    "NVIDIA",
    "Advanced Micro Devices",
    "Intel",
    "Discord",
    "ASUSTeK",
    "Micro-Star",
    "GIGA-BYTE",
    "Corsair",
    "Razer",
    "Logitech",
    "NZXT",
    "Overwolf",
    "Mojang",
    "Bungie",
    "Wargaming",
    "Respawn",
    "Valve Corp",
];

#[rustfmt::skip]
pub const WATCHED_EXES: &[&str] = &["taskmgr.exe", "regedit.exe", "msconfig.exe", "cmd.exe", "msmpeng.exe", "mpcmdrun.exe", "securityhealthsystray.exe", "explorer.exe", "utilman.exe", "sethc.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "chrome.exe", "firefox.exe", "msedge.exe", "mbam.exe"];

/// One registry value behind a privacy switch. `None` = the value doesn't exist in that state.
pub struct ToggleValue { pub hive: Hive, pub path: &'static str, pub name: &'static str, pub allow: Option<u32>, pub deny: u32 }
pub struct Toggle { pub id: &'static str, pub group: &'static str, pub title: &'static str, pub desc: &'static str, pub values: &'static [ToggleValue] }

#[rustfmt::skip]
pub const TOGGLES: &[Toggle] = &[
    Toggle { id: "adid", group: "Advertising and tracking", title: "Block apps from using your advertising ID",
        desc: "Stops apps building an ad profile from what you do.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo", name: "Enabled", allow: Some(1), deny: 0 },
        ] },
    Toggle { id: "start", group: "Advertising and tracking", title: "Hide suggested apps and promotions in Start",
        desc: "Removes sponsored apps and 'recommendations' from the Start menu.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SystemPaneSuggestionsEnabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-338388Enabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", name: "Start_IrisRecommendations", allow: Some(1), deny: 0 },
        ] },
    Toggle { id: "lock", group: "Advertising and tracking", title: "Hide ads and 'fun facts' on the lock screen",
        desc: "Stops promotional content on the lock screen.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "RotatingLockScreenOverlayEnabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-338387Enabled", allow: Some(1), deny: 0 },
        ] },
    Toggle { id: "notif", group: "Advertising and tracking", title: "Block tips and offers in notifications",
        desc: "Stops 'get the most out of Windows' nags and offers.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-338389Enabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-310093Enabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\UserProfileEngagement", name: "ScoobeSystemSettingEnabled", allow: Some(1), deny: 0 },
        ] },
    Toggle { id: "diag", group: "Windows privacy", title: "Limit diagnostic data and tailored experiences",
        desc: "Sends Microsoft only the required minimum and stops ads/tips based on it.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\Privacy", name: "TailoredExperiencesWithDiagnosticDataEnabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKLM, path: "SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", name: "AllowTelemetry", allow: None, deny: 1 },
        ] },
    Toggle { id: "settings", group: "Windows privacy", title: "Hide suggestions in the Settings app",
        desc: "Hides suggested content in Settings.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-338393Enabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-353694Enabled", allow: Some(1), deny: 0 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", name: "SubscribedContent-353696Enabled", allow: Some(1), deny: 0 },
        ] },
    Toggle { id: "websearch", group: "Windows privacy", title: "Keep Start and taskbar search off the web (no Bing)",
        desc: "Searching for a file won't send what you type to Bing.", values: &[
            ToggleValue { hive: HKCU, path: "Software\\Policies\\Microsoft\\Windows\\Explorer", name: "DisableSearchBoxSuggestions", allow: None, deny: 1 },
            ToggleValue { hive: HKCU, path: "Software\\Microsoft\\Windows\\CurrentVersion\\Search", name: "BingSearchEnabled", allow: Some(1), deny: 0 },
        ] },
    Toggle { id: "activity", group: "Windows privacy", title: "Stop Windows keeping your activity history",
        desc: "Stops Windows recording which apps, files and sites you use.", values: &[
            ToggleValue { hive: HKLM, path: "SOFTWARE\\Policies\\Microsoft\\Windows\\System", name: "PublishUserActivities", allow: None, deny: 0 },
            ToggleValue { hive: HKLM, path: "SOFTWARE\\Policies\\Microsoft\\Windows\\System", name: "UploadUserActivities", allow: None, deny: 0 },
        ] },
];
