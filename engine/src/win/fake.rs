//! Stand-in for Windows so the logic can be tested on any OS (what tests/fakewin.py did for the Python version).
use super::*;
use crate::paths::Paths;
use crate::util::{lock, Output};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

type Reply = Box<dyn Fn(&str) -> Output + Send>;
type RegKey = BTreeMap<String, (String, RegVal)>;

#[derive(Default)]
pub struct World {
    pub reg: BTreeMap<(Hive, String), RegKey>,
    reg_names: HashMap<(Hive, String), String>,
    /// First rule whose text is in the command line wins; no match = success with no output.
    pub rules: Vec<(String, Reply)>,
    pub log: Vec<String>,
    pub wmi: Vec<(String, Value)>,
    pub wmi_down: bool,
    pub env: HashMap<String, String>,
    pub files: HashSet<String>,
    pub dirs: HashSet<String>,
    pub sigs: HashMap<String, (String, String)>,
    pub procs: Vec<Proc>,
    pub pids: HashMap<u32, f64>,
    pub drives: Vec<Drive>,
    pub tasks: HashMap<String, TaskInfo>,
    pub services: HashSet<String>,
    pub vpns: Vec<RasVpn>,
    pub appx: Vec<(String, String)>,
    pub memory: Memory,
    /// Renames onto these paths fail once, like replacing a running exe.
    pub busy: HashSet<PathBuf>,
    /// Links onto these paths fail.
    pub no_link: HashSet<PathBuf>,
    /// Runs once, right after the first file is copied.
    pub on_copy: Option<Box<dyn FnOnce() + Send>>,
    pub recycled: Vec<PathBuf>,
    pub bin: Option<Bin>,
    pub file_systems: HashMap<String, String>,
}

impl PartialOrd for Hive {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Hive {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (*self as u8).cmp(&(*o as u8))
    }
}

static WORLD: OnceLock<Mutex<World>> = OnceLock::new();
static ONE_TEST_AT_A_TIME: Mutex<()> = Mutex::new(());

pub fn world() -> MutexGuard<'static, World> {
    lock(WORLD.get_or_init(Default::default))
}

/// A clean fake PC with its own scratch folders. Keep it alive for the whole test.
pub struct Pc {
    pub dir: PathBuf,
    _one: MutexGuard<'static, ()>,
}

impl Pc {
    pub fn new() -> Pc {
        let one = lock(&ONE_TEST_AT_A_TIME);
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pcshield-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        *world() = World::default();
        let mut p = discover_paths();
        p.data = dir.join("data");
        p.old_data = dir.join("old");
        p.temp = dir.join("temp");
        p.hosts = dir.join("hosts");
        p.install_exe = dir.join("pf").join("PCShield.exe");
        p.exe = dir.join("Downloads").join("PCShield.exe");
        for d in [p.reports(), p.vpn(), p.temp.clone(), dir.join("Downloads")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&p.exe, b"this version").unwrap();
        crate::paths::set(p);
        world().pids.insert(std::process::id(), 1000.0);
        world().memory = Memory { total: 16 << 30, percent: 40.0 };
        Pc { dir, _one: one }
    }
    pub fn rule(&self, text: &str, f: impl Fn(&str) -> Output + Send + 'static) {
        world().rules.push((text.into(), Box::new(f)));
    }
    pub fn answers(&self, text: &str, out: &'static str) {
        self.rule(text, move |_| Output { code: 0, out: out.into(), err: String::new() });
    }
    pub fn wmi(&self, text: &str, rows: Value) {
        world().wmi.push((text.into(), rows));
    }
    pub fn reg(&self, h: Hive, path: &str, name: &str, v: RegVal) {
        reg_set(h, path, name, &v).unwrap();
    }
    /// Commands run so far that contain this text.
    pub fn ran(&self, text: &str) -> Vec<String> {
        world().log.iter().filter(|c| c.contains(text)).cloned().collect()
    }
}

impl Default for Pc {
    fn default() -> Self {
        Pc::new()
    }
}

impl Drop for Pc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn discover_paths() -> Paths {
    let me = r"C:\Users\sam";
    Paths {
        data: "/nonexistent/pcshield".into(),
        old_data: "/nonexistent/old".into(),
        program_data: r"C:\ProgramData".into(),
        program_files: r"C:\Program Files".into(),
        program_files_x86: r"C:\Program Files (x86)".into(),
        windows: r"C:\Windows".into(),
        system32: r"C:\Windows\System32".into(),
        profile: me.into(),
        app_data: format!(r"{me}\AppData\Roaming"),
        local_app_data: format!(r"{me}\AppData\Local"),
        public: r"C:\Users\Public".into(),
        desktop: format!(r"{me}\Desktop"),
        start_menu: format!(r"{me}\Start"),
        startup_user: String::new(),
        startup_all: String::new(),
        personal: ["Desktop", "Documents", "Downloads"].iter().map(|d| format!(r"{me}\{d}")).collect(),
        temp: "/nonexistent/temp".into(),
        hosts: "/nonexistent/hosts".into(),
        install_exe: "/nonexistent/pf/PCShield.exe".into(),
        exe: "/nonexistent/PCShield.exe".into(),
    }
}

fn exec(line: String) -> Output {
    let mut w = world();
    w.log.push(line.clone());
    let i = w.rules.iter().position(|(t, _)| line.contains(t.as_str()));
    let Some(i) = i else { return Output::default() };
    let (t, f) = w.rules.remove(i);
    drop(w); // the reply may look at the world
    let r = f(&line);
    let mut w = world();
    let at = i.min(w.rules.len());
    w.rules.insert(at, (t, f));
    r
}

pub fn run(exe: &str, args: &[&str], _timeout: Duration) -> Output {
    exec(format!("{exe} {}", args.join(" ")))
}
pub fn spawn_wait(exe: &str, raw_args: &str, _timeout: Duration) -> io::Result<Option<i32>> {
    Ok(Some(exec(format!("SPAWN {exe} {raw_args}")).code))
}

// ---------------------------------------------------------------- registry
fn key(h: Hive, path: &str) -> (Hive, String) {
    (h, path.to_lowercase())
}
pub fn reg_get(h: Hive, path: &str, name: &str) -> Option<RegVal> {
    world().reg.get(&key(h, path))?.get(&name.to_lowercase()).map(|(_, v)| v.clone())
}
pub fn reg_set(h: Hive, path: &str, name: &str, v: &RegVal) -> io::Result<()> {
    let mut w = world();
    let mut at = String::new();
    for part in path.split('\\') {
        at = if at.is_empty() { part.into() } else { format!("{at}\\{part}") };
        w.reg.entry(key(h, &at)).or_default();
        w.reg_names.entry(key(h, &at)).or_insert(part.into());
    }
    w.reg.entry(key(h, path)).or_default().insert(name.to_lowercase(), (name.into(), v.clone()));
    Ok(())
}
pub fn reg_delete(h: Hive, path: &str, name: &str) -> io::Result<()> {
    if let Some(k) = world().reg.get_mut(&key(h, path)) {
        k.remove(&name.to_lowercase());
    }
    Ok(())
}
pub fn reg_subkeys(h: Hive, path: &str) -> Vec<String> {
    let w = world();
    let pre = format!("{}\\", path.to_lowercase());
    w.reg
        .keys()
        .filter(|(kh, p)| *kh == h && p.strip_prefix(&pre).is_some_and(|r| !r.contains('\\')))
        .map(|k| w.reg_names[k].clone())
        .collect()
}
pub fn reg_values(h: Hive, path: &str) -> Vec<(String, RegVal)> {
    world().reg.get(&key(h, path)).map(|k| k.values().cloned().collect()).unwrap_or_default()
}

// ---------------------------------------------------------------- the rest
pub fn wmi(_ns: &str, query: &str) -> anyhow::Result<Vec<Map<String, Value>>> {
    let w = world();
    if w.wmi_down {
        anyhow::bail!("WMI isn't answering");
    }
    let whole_word = |t: &str| query.split(t).nth(1).is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric()));
    let rows = w.wmi.iter().find(|(t, _)| whole_word(t)).map(|(_, v)| v.clone());
    Ok(match rows {
        Some(Value::Array(a)) => a.into_iter().filter_map(|v| v.as_object().cloned()).collect(),
        Some(Value::Object(o)) => vec![o],
        _ => vec![],
    })
}
pub fn env(name: &str) -> Option<String> {
    world().env.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
}
pub fn is_file(p: &str) -> bool {
    world().files.contains(p) || Path::new(p).is_file()
}
pub fn is_dir(p: &str) -> bool {
    world().dirs.contains(p) || Path::new(p).is_dir()
}
pub fn exists(p: &str) -> bool {
    is_file(p) || is_dir(p)
}
pub fn gone(p: &str) -> bool {
    p.len() > 3 && !exists(p)
}
pub const DEFENDER_ACTS_WITHIN: std::time::Duration = std::time::Duration::from_secs(3);
pub fn signatures(paths: &[String]) -> HashMap<String, (String, String)> {
    let w = world();
    paths
        .iter()
        .map(|p| p.to_lowercase())
        .map(|p| (p.clone(), w.sigs.get(&p).cloned().unwrap_or(("NotSigned".into(), String::new()))))
        .collect()
}
pub fn resolve_lnk(_p: &str) -> Option<String> {
    None
}
pub fn processes() -> Vec<Proc> {
    world().procs.clone()
}
pub fn sample_processes(_gap: Duration) -> Vec<ProcSample> {
    vec![]
}
pub fn process_started(pid: u32) -> Option<f64> {
    world().pids.get(&pid).copied()
}
pub fn process_read_bytes(_pid: u32) -> Option<u64> {
    None
}
pub fn kill(pid: u32) -> bool {
    let mut w = world();
    let n = w.procs.len();
    w.procs.retain(|p| p.pid != pid);
    w.procs.len() < n
}
pub fn drives() -> Vec<Drive> {
    world().drives.clone()
}
pub fn memory() -> Memory {
    world().memory
}
pub fn uptime() -> Duration {
    Duration::from_secs(3600)
}
pub fn task(name: &str) -> Option<TaskInfo> {
    world().tasks.get(name).cloned()
}
pub fn service_running(name: &str) -> bool {
    world().services.contains(name)
}
pub fn vpn_connections() -> Vec<RasVpn> {
    world().vpns.clone()
}
pub fn store_apps() -> Vec<(String, String)> {
    world().appx.clone()
}
pub fn is_admin() -> bool {
    true
}
pub fn acl_locked(_p: &Path) -> io::Result<bool> {
    Ok(true)
}
pub fn system_proxy() -> Option<String> {
    None
}
pub fn refresh_icons() {}
pub fn is_link(p: &Path) -> bool {
    p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
}
pub fn hard_links(p: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(p.metadata()?.nlink())
}
pub fn rename(a: &Path, b: &Path) -> io::Result<()> {
    if world().busy.remove(b) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    std::fs::rename(a, b)
}
pub fn open_locked(p: &Path) -> io::Result<std::fs::File> {
    std::fs::File::open(p)
}
pub fn write_shortcut(lnk: &str, target: &str, args: &str, dir: &str, icon: &str, _about: &str) -> anyhow::Result<()> {
    let mut w = world();
    w.files.insert(lnk.into());
    w.log.push(format!("SHORTCUT {lnk} -> {target} {args} in {dir} icon {icon}"));
    Ok(())
}

pub fn stored(_m: &std::fs::Metadata) -> Stored {
    Stored::default()
}
pub fn make_link(target: &Path, at: &Path, _dir: bool) -> io::Result<()> {
    if world().no_link.contains(at) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    std::os::unix::fs::symlink(target, at)
}
pub fn hold_dir(p: &Path) -> io::Result<std::fs::File> {
    std::fs::File::open(p)
}
pub fn file_system(root: &str) -> Option<String> {
    Some(world().file_systems.get(root).cloned().unwrap_or("NTFS".into()))
}
pub fn copy_file(from: &Path, to: &Path, more: &mut dyn FnMut(u64) -> bool) -> io::Result<()> {
    if to.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let n = std::fs::copy(from, to)?;
    let f = world().on_copy.take();
    if let Some(f) = f {
        f();
    }
    if more(n) { Ok(()) } else { Err(io::ErrorKind::Interrupted.into()) }
}
pub fn flush_drive(_p: &Path) -> io::Result<()> {
    Ok(())
}
pub fn copy_security(from: &Path, to: &Path, _top: bool) -> io::Result<()> {
    std::fs::set_permissions(to, from.metadata()?.permissions())
}
pub fn recycle_bin(_root: &str) -> Option<Bin> {
    world().bin
}
pub fn recycle(p: &Path) -> anyhow::Result<()> {
    if p.is_dir() { std::fs::remove_dir_all(p)? } else { std::fs::remove_file(p)? }
    world().recycled.push(p.into());
    Ok(())
}
pub fn create_admin_dir(p: &Path) -> io::Result<()> {
    std::fs::create_dir(p)
}
