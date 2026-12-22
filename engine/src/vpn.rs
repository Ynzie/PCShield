//! VPN switch. A VPN needs a server, so this drives two free, real options:
//!   * WireGuard tunnels (e.g. a free Proton VPN config) through the official WireGuard app
//!   * VPN connections already set up in Windows Settings (rasdial)
use crate::util::*;
use crate::{install, net, paths, settings, win};
use anyhow::{Context, Result};
use regex_lite::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Only the real install location: anywhere else could hold a fake wireguard.exe.
pub fn wireguard_exe() -> Option<String> {
    let exe = format!("{}\\WireGuard\\wireguard.exe", paths::get().program_files);
    win::is_file(&exe).then_some(exe)
}

#[derive(Clone, Debug, Serialize)]
pub struct Tunnel {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub name: String,
    pub server: String,
    pub connected: bool,
}

fn config(name: &str) -> PathBuf {
    paths::get().vpn().join(format!("{name}.conf"))
}

fn up(name: &str) -> bool {
    win::service_running(&format!("WireGuardTunnel${name}"))
}

fn wg_tunnels() -> Vec<Tunnel> {
    let mut names: Vec<String> = std::fs::read_dir(paths::get().vpn())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().strip_suffix(".conf").map(String::from))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let conf = std::fs::read(config(&name)).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let server = conf
                .lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("endpoint"))
                .map(|(_, v)| v.trim().to_string());
            Tunnel { kind: "wireguard", connected: up(&name), server: server.unwrap_or_default(), name }
        })
        .collect()
}

fn tunnels() -> Vec<Tunnel> {
    let mut t = wg_tunnels();
    t.extend(win::vpn_connections().into_iter().map(|v| {
        Tunnel { kind: "windows", name: v.name, server: v.server, connected: v.connected }
    }));
    t
}

/// The saved default, or the first one if it was removed or renamed.
fn default_of(all: &[Tunnel]) -> Option<String> {
    settings::get_str("vpn_default").filter(|d| all.iter().any(|t| t.name == *d)).or_else(|| Some(all.first()?.name.clone()))
}

pub fn status() -> Value {
    let all = tunnels();
    json!({"wireguard_installed": wireguard_exe().is_some(), "default": default_of(&all),
        "connected": all.iter().find(|t| t.connected).map(|t| &t.name), "tunnels": all})
}

/// Pre/PostUp/Down run commands as SYSTEM if WireGuard's script setting is ever turned on. A VPN config from the
/// internet never needs them.
pub fn without_scripts(conf: &str) -> String {
    let script = |l: &str| {
        let k = l.split('=').next().unwrap_or("").trim().to_lowercase();
        matches!(k.as_str(), "preup" | "postup" | "predown" | "postdown")
    };
    conf.lines().filter(|l| !script(l)).collect::<Vec<_>>().join("\n")
}

pub fn import_config(path: &Path) -> Result<Value> {
    let base = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let clean = Regex::new(r"[^A-Za-z0-9_=+.-]").unwrap().replace_all(&base, "-").into_owned();
    let name = clean[..clean.len().min(32)].trim_matches(['-', '.']).to_string();
    let name = if name.is_empty() { "tunnel".to_string() } else { name };
    let raw = std::fs::read(path).context("Couldn't read that file")?;
    let conf = String::from_utf8_lossy(&raw);
    let conf = conf.trim_start_matches('\u{feff}'); // WireGuard refuses a file that starts with a byte-order mark
    if !conf.contains("[Interface]") || !conf.contains("[Peer]") {
        return Ok(fail("That isn't a WireGuard .conf file."));
    }
    let dest = config(&name);
    // the folder is already admin-only, so the key is never readable by anyone else, even for a moment
    std::fs::write(&dest, without_scripts(conf)).context("Couldn't save the config")?;
    install::restrict_file(&dest);
    if settings::get("vpn_default").is_null() {
        settings::save("vpn_default", json!(name))?;
    }
    Ok(json!({"ok": true, "name": name}))
}

pub fn remove_config(name: &str) -> Result<Value> {
    if !wg_tunnels().iter().any(|t| t.name == name) {
        return Ok(fail("That VPN isn't in the list any more."));
    }
    let off = disconnect(Some(name));
    if off["ok"] != json!(true) {
        return Ok(off); // deleting the config of a running tunnel would leave it on with no way to turn it off here
    }
    if wireguard_exe().is_some() {
        let _ = wireguard(&["/uninstalltunnelservice", name]); // one that isn't running can still be installed
    }
    std::fs::remove_file(config(name)).context("Couldn't delete the config")?;
    if settings::get_str("vpn_default").as_deref() == Some(name) {
        settings::save("vpn_default", Value::Null)?;
    }
    Ok(ok())
}

pub fn set_default(name: &str) -> Result<Value> {
    settings::save("vpn_default", json!(name))?;
    Ok(ok())
}

fn said(r: &Output) -> String {
    format!("{} {}", r.out.trim(), r.err.trim()).trim().to_string()
}

fn wireguard(args: &[&str]) -> Result<(), String> {
    let exe = wireguard_exe().ok_or("Install the free WireGuard app first (button on the VPN tab).")?;
    let r = run(&exe, args, Duration::from_secs(60));
    if r.code == 0 { Ok(()) } else { Err(said(&r)) }
}

fn install_tunnel(name: &str) -> Result<(), String> {
    wireguard(&["/installtunnelservice", &text(&config(name))])
}

pub fn connect(name: Option<&str>) -> Value {
    let all = tunnels();
    let name = name.map(String::from).or_else(|| default_of(&all));
    let Some(t) = name.and_then(|n| all.iter().find(|t| t.name == n)) else {
        return fail("No VPN set up yet - import a WireGuard config on the VPN tab.");
    };
    if t.connected {
        return done("Connected.");
    }
    if t.kind == "wireguard" && wireguard_exe().is_none() {
        return fail("Install the free WireGuard app first (button on the VPN tab).");
    }
    for other in all.iter().filter(|o| o.connected) {
        disconnect(Some(&other.name));
    }
    let r = if t.kind == "wireguard" {
        install_tunnel(&t.name).and_then(|_| {
            for _ in 0..20 {
                if up(&t.name) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(500)); // it takes a moment to come up
            }
            let _ = wireguard(&["/uninstalltunnelservice", &t.name]); // don't leave a half-started tunnel behind
            Err("The tunnel didn't start - check the config or try another server.".into())
        })
    } else {
        let r = run("rasdial", &[&t.name], Duration::from_secs(90));
        if r.code == 0 { Ok(()) } else { Err(said(&r)) }
    };
    if r.is_ok() {
        let _ = settings::save("vpn_default", json!(t.name));
    }
    match r {
        Ok(()) => done("Connected."),
        Err(e) if e.is_empty() => fail("Couldn't connect."),
        Err(e) => fail(e),
    }
}

pub fn disconnect(name: Option<&str>) -> Value {
    let all = tunnels();
    let t = match name {
        Some(n) => all.iter().find(|t| t.name == n),
        None => all.iter().find(|t| t.connected),
    };
    let Some(t) = t.filter(|t| t.connected) else { return ok() };
    let r = if t.kind == "wireguard" {
        wireguard(&["/uninstalltunnelservice", &t.name])
    } else {
        let r = run("rasdial", &[&t.name, "/disconnect"], Duration::from_secs(60));
        if r.code == 0 { Ok(()) } else { Err(said(&r)) }
    };
    r.map_or_else(fail, |_| ok())
}

pub fn toggle() -> Value {
    if tunnels().iter().any(|t| t.connected) { disconnect(None) } else { connect(None) }
}

/// After moving configs (1.2 -> 1.3): reinstall running tunnels so their service reads the new path.
pub fn repoint_services() {
    for t in wg_tunnels().iter().filter(|t| t.connected) {
        let r = wireguard(&["/uninstalltunnelservice", &t.name]).and_then(|_| install_tunnel(&t.name));
        if let Err(e) = r {
            log(format!("moving VPN {}: {e}", t.name));
        }
    }
}

pub fn public_ip() -> Value {
    let ask = |url: &str| -> Option<Value> {
        let r = net::get(url, "application/json", Duration::from_secs(8)).ok().filter(|r| r.status == 200)?;
        serde_json::from_str::<Value>(&r.text().ok()?).ok().filter(|v| v["ip"].is_string())
    };
    let d = ask("https://ipinfo.io/json").or_else(|| ask("https://api.ipify.org?format=json")).unwrap_or_default();
    json!({"ip": d["ip"], "city": d["city"], "region": d["region"], "country": d["country"], "org": d["org"]})
}
