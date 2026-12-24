//! Everything PC Shield does, without any window code. The app calls [`api::call`].
pub mod api;
pub mod autostart;
pub mod cleaner;
pub mod identity;
pub mod install;
pub mod net;
pub mod paths;
pub mod privacy;
pub mod scanner;
pub mod settings;
pub mod shredder;
pub mod system;
pub mod tables;
pub mod themes;
pub mod trust;
pub mod updater;
pub mod util;
pub mod vpn;
pub mod win;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO: &str = "Ynzie/PCShield";
pub const APP_NAME: &str = "PC Shield";
