//! PC Shield - home security + cleanup app. This crate is only the window, tray icon and start-up; everything the app
//! does is in engine/, and what it looks like is in web/.
//!
//!   PCShield.exe                  opens the app
//!   PCShield.exe --startup        starts in the tray (start with Windows)
//!   PCShield.exe --scan quick     scheduled scan, no window
//!   PCShield.exe --selftest F     opens every page, writes what went wrong to F, exits (GitHub's build runs this)
#![windows_subsystem = "windows"]

#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod shell;
#[cfg(windows)]
mod start;

#[cfg(windows)]
fn main() {
    start::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("PC Shield runs on Windows. Here you can run its tests: cargo test -p pcshield-engine");
}
