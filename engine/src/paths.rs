//! Where things live. Windows' own answers (SHGetKnownFolderPath), never %ProgramData% and friends: PC Shield
//! runs as admin, and any program running as the user can change that user's environment variables.
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

#[derive(Clone, Debug)]
pub struct Paths {
    /// Reports, settings, VPN configs. Only admins can change it (see install::secure_data_dir).
    pub data: PathBuf,
    /// Where versions before 1.3 kept their data.
    pub old_data: PathBuf,
    pub program_data: String,
    pub program_files: String,
    pub program_files_x86: String,
    pub windows: String,
    pub system32: String,
    pub profile: String,
    pub app_data: String,
    pub local_app_data: String,
    pub public: String,
    pub desktop: String,
    pub start_menu: String,
    pub startup_user: String,
    pub startup_all: String,
    pub personal: Vec<String>,
    pub temp: PathBuf,
    pub hosts: PathBuf,
    /// The protected copy the scheduled tasks run.
    pub install_exe: PathBuf,
    /// The exe that is running now.
    pub exe: PathBuf,
}

impl Paths {
    pub fn reports(&self) -> PathBuf {
        self.data.join("reports")
    }
    pub fn vpn(&self) -> PathBuf {
        self.data.join("vpn")
    }
    pub fn settings(&self) -> PathBuf {
        self.data.join("settings.json")
    }
    pub fn log(&self) -> PathBuf {
        self.data.join("pcshield.log")
    }
    pub fn icons(&self) -> PathBuf {
        self.data.join("icons")
    }
    pub fn scan_lock(&self) -> PathBuf {
        self.data.join("scan.lock")
    }
    pub fn install_dir(&self) -> PathBuf {
        self.install_exe.parent().map(PathBuf::from).unwrap_or_default()
    }
    pub fn powershell(&self) -> String {
        format!("{}\\WindowsPowerShell\\v1.0\\powershell.exe", self.system32)
    }
}

static PATHS: OnceLock<RwLock<Paths>> = OnceLock::new();

fn cell() -> &'static RwLock<Paths> {
    PATHS.get_or_init(|| RwLock::new(crate::win::discover_paths()))
}

pub fn get() -> Paths {
    cell().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Tests point PC Shield at scratch folders with this.
pub fn set(p: Paths) {
    *cell().write().unwrap_or_else(|e| e.into_inner()) = p;
}
