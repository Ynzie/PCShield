//! The only place that talks to Windows. `real` on Windows; `fake` everywhere else, so the logic can be
//! tested on any OS. Both provide the same functions.
use std::fmt;

#[cfg(not(windows))]
pub mod fake;
#[cfg(not(windows))]
pub use fake::*;
#[cfg(windows)]
mod real;
#[cfg(windows)]
mod signing;
#[cfg(windows)]
pub use real::*;
#[cfg(windows)]
pub use signing::signatures;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(clippy::upper_case_acronyms)]
pub enum Hive {
    HKCU,
    HKLM,
}

impl Hive {
    pub fn parse(s: &str) -> Option<Hive> {
        match s {
            "HKCU" => Some(Hive::HKCU),
            "HKLM" => Some(Hive::HKLM),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Hive::HKCU => "HKCU",
            Hive::HKLM => "HKLM",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RegVal {
    Dword(u32),
    Qword(u64),
    Str(String),
    Bytes(Vec<u8>),
}

impl RegVal {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            RegVal::Dword(n) => Some(*n as u64),
            RegVal::Qword(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RegVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn str(s: &str) -> RegVal {
        RegVal::Str(s.to_string())
    }
}

impl fmt::Display for RegVal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            RegVal::Dword(n) => write!(f, "{n}"),
            RegVal::Qword(n) => write!(f, "{n}"),
            RegVal::Str(s) => write!(f, "{s}"),
            RegVal::Bytes(b) => write!(f, "{}", base16ct::lower::encode_string(b)),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
}

/// CPU is a percentage of the whole machine (all cores together).
#[derive(Clone, Debug, Default)]
pub struct ProcSample {
    pub name: String,
    pub cpu: f64,
    pub mem: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveKind {
    Fixed,
    Removable,
    Other,
}

/// A drive with a disk in it (empty card readers are left out).
#[derive(Clone, Debug)]
pub struct Drive {
    pub letter: char,
    pub kind: DriveKind,
    pub used: u64,
    pub total: u64,
    pub free: u64,
}

#[derive(Clone, Debug, Default)]
pub struct TaskInfo {
    pub execute: String,
    pub enabled: bool,
    pub weekly: bool,
    pub days: u16,
    pub start: String,
    pub next: String,
    pub last: String,
}

#[derive(Clone, Debug, Default)]
pub struct RasVpn {
    pub name: String,
    pub server: String,
    pub connected: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Memory {
    pub total: u64,
    pub percent: f64,
}

/// How a file is stored, where that matters for moving it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    /// Kept online by OneDrive or similar: opening it downloads it.
    pub online: bool,
    /// Encrypted by Windows for one account.
    pub encrypted: bool,
}

/// Room for deleted files in a drive's Recycle Bin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bin {
    pub used: u64,
    pub limit: u64,
}
