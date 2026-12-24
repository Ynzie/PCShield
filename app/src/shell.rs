//! The window and the tray icon.
use crate::desktop::{self, OnlyCopy, CLASS, TITLE};
use crate::start::Mode;
use pcshield_engine::util::log;
use pcshield_engine::{api, install, scanner, settings, themes, updater, vpn};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{AppHandle, Manager, RunEvent, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use windows::Win32::Foundation::HWND;

const MAIN: &str = "main";

/// web/app.js calls `pywebview.api.<name>(...)`, as it did in the Python version.
const BRIDGE: &str = "window.pywebview = {api: new Proxy({}, {get: (_, method) => (...args) =>
    window.__TAURI_INTERNALS__.invoke('call', {method, args})})};";

struct Shell {
    app: AppHandle,
    quitting: AtomicBool,
    maximized: AtomicBool,
    selftest: Option<PathBuf>,
}

type Shared = Arc<Shell>;

impl Shell {
    fn window(&self) -> Option<WebviewWindow> {
        self.app.get_webview_window(MAIN)
    }
    fn hwnd(&self) -> Option<HWND> {
        self.window()?.hwnd().ok().map(|h| HWND(h.0 as _))
    }
    fn tray(&self) -> Option<TrayIcon> {
        self.app.tray_by_id(MAIN)
    }

    fn show(&self) {
        let Some(w) = self.window() else { return };
        if !self.maximized.swap(true, SeqCst) {
            let _ = w.maximize(); // started in the tray: first time it opens
        }
        let _ = w.show();
        let _ = w.unminimize();
        if let Some(h) = self.hwnd() {
            let h = h.0 as isize;
            let _ = self.app.run_on_main_thread(move || desktop::bring_to_front(HWND(h as _)));
        }
    }

    fn notify(&self, text: impl Into<String>) {
        let text = text.into();
        if let Some(t) = self.tray() {
            let _ = t.with_inner_tray_icon(move |t| desktop::balloon(HWND(t.window_handle() as _), &text));
        }
    }

    fn quit(&self) {
        self.quitting.store(true, SeqCst);
        self.app.exit(0);
    }

    /// The X button. True = hide in the tray instead of quitting. Never holds up a Windows shutdown.
    fn stays_in_tray(&self) -> bool {
        !self.quitting.load(SeqCst)
            && !desktop::shutting_down()
            && self.tray().is_some()
            && settings::get_bool("close_to_tray", true)
    }

    fn vpn_switch(&self) {
        let r = vpn::toggle();
        self.notify(if r["ok"] == json!(true) {
            match vpn::status()["connected"].as_str() {
                Some(name) => format!("VPN connected ({name})"),
                None => "VPN off".into(),
            }
        } else {
            r["message"].as_str().unwrap_or("VPN couldn't change").to_string()
        });
    }

    /// Once a day (if on in Settings): look for a new release and mention each version once.
    fn watch_for_updates(&self) {
        std::thread::sleep(Duration::from_secs(20)); // after start-up has settled
        loop {
            if updater::due() {
                match updater::check(false) {
                    Ok(r) if r["available"] == json!(true) && settings::get("update_notified") != r["latest"] => {
                        let _ = settings::save("update_notified", r["latest"].clone());
                        self.notify(format!("PC Shield {} is available. Open Settings to update.", r["latest"].as_str().unwrap_or("")));
                    }
                    Err(e) => log(format!("update check: {e:#}")),
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
}

impl api::Host for Shell {
    fn pick(&self, what: api::Pick) -> Vec<String> {
        let mut d = self.app.dialog().file();
        if let Some(w) = self.window() {
            d = d.set_parent(&w);
        }
        let picked = match what {
            api::Pick::Files => d.blocking_pick_files().unwrap_or_default(),
            api::Pick::Folder => d.blocking_pick_folder().into_iter().collect(),
            api::Pick::VpnConfig => d.add_filter("WireGuard config", &["conf"]).blocking_pick_file().into_iter().collect(),
        };
        picked.into_iter().filter_map(|p| Some(p.into_path().ok()?.to_string_lossy().into_owned())).collect()
    }

    fn open_url(&self, url: &str) {
        desktop::open_url(url);
    }

    fn show_in_folder(&self, path: &str) {
        desktop::show_in_folder(path);
    }

    fn theme_changed(&self) {
        let t = themes::current();
        if let Some(h) = self.hwnd() {
            let h = h.0 as isize;
            let _ = self.app.run_on_main_thread(move || desktop::apply_theme(HWND(h as _), t));
        }
        if let (Some(tray), Ok(i)) = (self.tray(), Image::from_bytes(t.png)) {
            let _ = tray.set_icon(Some(i));
        }
    }

    fn restart(&self, exe: PathBuf) {
        if let Err(e) = std::process::Command::new(&exe).arg("--after-update").spawn() {
            log(format!("restart after update: {e}"));
        }
        std::thread::sleep(Duration::from_secs(1)); // let the page say "restarting"
        self.quit();
    }
}

#[tauri::command]
async fn call(method: String, args: Vec<Value>, shell: State<'_, Shared>) -> Result<Value, String> {
    let host: Arc<dyn api::Host> = shell.inner().clone();
    tauri::async_runtime::spawn_blocking(move || api::call(&method, &args, &host)).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn selftest_done(result: Value, shell: State<'_, Shared>) {
    if let Some(f) = &shell.selftest {
        let _ = std::fs::write(f, serde_json::to_vec_pretty(&result).unwrap_or_default());
        shell.quit();
    }
}

fn add_tray(shell: &Shared) -> tauri::Result<()> {
    let app = &shell.app;
    let item = |id: &str, text: &str| MenuItem::with_id(app, id, text, true, None::<&str>);
    let menu = Menu::with_items(app, &[
        &item("open", "Open PC Shield")?,
        &item("scan", "Quick scan")?,
        &item("vpn", "VPN on/off")?,
        &PredefinedMenuItem::separator(app)?,
        &item("quit", "Quit PC Shield")?,
    ])?;
    let (a, b) = (shell.clone(), shell.clone());
    TrayIconBuilder::with_id(MAIN)
        .icon(Image::from_bytes(themes::current().png)?)
        .tooltip(TITLE)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |_, e| match e.id().as_ref() {
            "open" => a.show(),
            "scan" => {
                scanner::start_scan("quick", None);
                a.show();
            }
            "vpn" => {
                let s = a.clone();
                std::thread::spawn(move || s.vpn_switch());
            }
            "quit" => a.quit(),
            _ => {}
        })
        .on_tray_icon_event(move |_, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                b.show();
            }
        })
        .build(app)?;
    desktop::let_tray_icon_come_back();
    Ok(())
}

fn add_window(shell: &Shared, mode: &Mode) -> tauri::Result<()> {
    let c = themes::current().caption;
    let mut b = WebviewWindowBuilder::new(&shell.app, MAIN, WebviewUrl::App("index.html".into()))
        .title(TITLE)
        .window_classname(CLASS)
        .inner_size(1400.0, 900.0)
        .min_inner_size(980.0, 640.0)
        .center()
        .maximized(!mode.hidden)
        .visible(false) // shown below, once it has its colors
        .theme(Some(tauri::Theme::Dark)) // or the title bar turns light when a Windows setting changes
        .background_color(Color((c >> 16) as u8, (c >> 8) as u8, c as u8, 255))
        .data_directory(install::webview_dir()?)
        .incognito(true)
        .devtools(mode.debug)
        .browser_accelerator_keys(mode.debug)
        .general_autofill_enabled(false)
        .initialization_script(BRIDGE)
        // the page never leaves the app
        .on_navigation(|u| u.host_str() == Some("tauri.localhost"))
        .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny);
    if shell.selftest.is_some() {
        b = b.initialization_script(include_str!("selftest.js"));
    }
    let w = b.build()?;
    if let Ok(h) = w.hwnd() {
        desktop::apply_theme(HWND(h.0 as _), themes::current());
    }
    let s = shell.clone();
    w.on_window_event(move |e| {
        if let WindowEvent::CloseRequested { api, .. } = e {
            if s.stays_in_tray() {
                api.prevent_close();
                if let Some(w) = s.window() {
                    let _ = w.hide();
                }
                if !settings::get_bool("tray_tip_shown", false) {
                    let _ = settings::save("tray_tip_shown", json!(true));
                    s.notify("Still running in the background. Right-click the tray icon to quit.");
                }
            } else {
                s.quit();
            }
        }
    });
    if !mode.hidden {
        shell.show();
    }
    Ok(())
}

pub fn open(mode: Mode, one: OnlyCopy) -> Result<(), String> {
    // The usual search also accepts a runtime registered by the user's own programs, whose code would run as admin.
    let runtime = desktop::webview_runtime().ok_or("no WebView2 runtime installed for all users")?;
    std::env::set_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", &runtime);
    tauri::webview_version().map_err(|e| format!("WebView2 runtime in {}: {e}", runtime.display()))?;
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![call, selftest_done])
        .setup(move |app| {
            let shell = Arc::new(Shell {
                app: app.handle().clone(),
                quitting: AtomicBool::new(false),
                maximized: AtomicBool::new(!mode.hidden),
                selftest: mode.selftest.clone(),
            });
            app.manage(shell.clone());
            if let Err(e) = add_tray(&shell) {
                log(format!("tray icon: {e}")); // without it the X button quits
            }
            if let Err(e) = add_window(&shell, &mode) {
                crate::start::window_failed(&e.to_string());
                std::process::exit(1); // returning the error here would end in a crash without a message
            }
            let s = shell.clone();
            one.on_show(move || s.show());
            if mode.selftest.is_none() {
                std::thread::spawn(move || shell.watch_for_updates());
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .map_err(|e| e.to_string())?;
    app.run(|_, e| {
        if let RunEvent::Exit = e {
            scanner::shutdown(desktop::shutting_down()); // stop our scan
        }
    });
    Ok(())
}
