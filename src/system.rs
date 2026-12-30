//! Services, scheduled tasks, PATH entries, firewall rules and running
//! processes: the parts of a program's footprint that live outside its own
//! folders and keys. Read here, removed through `safety`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{bail, Context, Result};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use winreg::RegValue;

use crate::model::{environment_key, Hive, FIREWALL_RULES_KEY};

mod links;
use crate::registry;
use crate::util;

pub const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";

/// Absolute path of a System32 executable, so PATH cannot redirect us.
pub fn system32(exe: &str) -> String {
    windir()
        .join("System32")
        .join(exe)
        .to_string_lossy()
        .to_string()
}

/// The Windows folder, as Windows itself names it. `%SystemRoot%` is only
/// asked when Windows does not answer, and only a full path counts: an empty
/// or relative value would put the Windows folder, and every guard on it, in
/// the current folder. A guard that disappears with an environment variable
/// is no guard.
pub fn windows_dir() -> PathBuf {
    windir()
}

fn windir() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        known_folder(Known::Windows)
            .or_else(|| {
                std::env::var_os("SystemRoot")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
            })
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    })
    .clone()
}

/// A folder Windows keeps, asked for by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    Windows,
    Profile,
    LocalAppData,
    ProgramData,
}

/// Where Windows says `which` is, whatever the environment says. None when
/// Windows does not answer.
pub fn known_folder(which: Known) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::*;
        let id = match which {
            Known::Windows => FOLDERID_Windows,
            Known::Profile => FOLDERID_Profile,
            Known::LocalAppData => FOLDERID_LocalAppData,
            Known::ProgramData => FOLDERID_ProgramData,
        };
        known_path(&id)
    }
    #[cfg(not(windows))]
    {
        let _ = which;
        None
    }
}

/// `SHGetKnownFolderPath` without creating the folder: one that is not
/// there yet still names the place it would be. Only a full path counts.
#[cfg(windows)]
fn known_path(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::*;
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) }.ok()?;
    let text = unsafe { raw.to_string() };
    unsafe { CoTaskMemFree(Some(raw.0 as *const _)) };
    Some(PathBuf::from(text.ok()?)).filter(|p| p.is_absolute())
}

/// `p` with the short 8.3 names Windows keeps for long ones written out in
/// full, as far down as `p` exists; the rest stays as written. A record made
/// from a short `%TEMP%` holds `C:\Users\RUNNER~1\...`, which a compare of
/// strings would take for some other place than `C:\Users\runneradmin\...`.
/// Without a `~` there is no short name in it, and the disk is not asked.
pub fn long_path(p: &Path) -> PathBuf {
    if !p.as_os_str().as_encoded_bytes().contains(&b'~') || !p.is_absolute() {
        return p.to_path_buf();
    }
    #[cfg(windows)]
    {
        let mut rest = Vec::new();
        let mut at = p;
        loop {
            if let Some(long) = long_path_name(at) {
                return rest.iter().rev().fold(long, |dir, name| dir.join(name));
            }
            let (Some(parent), Some(name)) = (at.parent(), at.file_name()) else {
                break;
            };
            rest.push(name);
            at = parent;
        }
    }
    p.to_path_buf()
}

/// What `GetLongPathNameW` makes of `p`; None when `p` is not there.
#[cfg(windows)]
fn long_path_name(p: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    let wide: Vec<u16> = p
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 32_768];
    let n = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

/// Case-insensitive "is `p` inside `dir`" on string paths, each read by its
/// long names and with doubled separators read once, as Windows reads them.
pub fn path_under(p: &Path, dir: &Path) -> bool {
    let norm = |x: &Path| {
        crate::scanner::single_separators(
            &long_path(x)
                .to_string_lossy()
                .to_lowercase()
                .replace('/', "\\"),
        )
        .trim_end_matches('\\')
        .to_string()
    };
    let (p, d) = (norm(p), norm(dir));
    !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
}

/// The folders Windows keeps for the user and the machine (Downloads, Saved
/// Games, the cloud folder, the Start menu, Program Files and the rest), where
/// Windows says they are. A redirected Documents or a Desktop moved to a cloud
/// folder is found where it really is, which the profile path plus a name
/// would miss. Read anew each time: a folder can move while this runs.
pub fn known_folders() -> Vec<PathBuf> {
    read_known_folders(KnownSet::All)
}

/// The folders whose contents the user arranges by hand: Downloads and the
/// desktops. A folder in there that a removal leaves empty is the user's.
pub fn user_file_folders() -> Vec<PathBuf> {
    read_known_folders(KnownSet::UserFiles)
}

/// An account of this PC, by its profile folder.
pub struct Account {
    pub profile: PathBuf,
    /// Where its own settings put the folders Windows keeps for it. Empty while they are not loaded or may not be read.
    pub moved: Vec<PathBuf>,
}

/// Every account with a profile on this PC. When Windows does not give the list, each folder beside this account's profile counts as one.
pub fn account_profiles() -> Vec<Account> {
    use crate::model::Hive;
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let listed: Vec<Account> = crate::registry::enum_subkeys(Hive::LocalMachine, LIST)
        .into_iter()
        .filter_map(|sid| {
            let key = format!(r"{LIST}\{sid}");
            let raw = crate::registry::read_string(Hive::LocalMachine, &key, "ProfileImagePath")?;
            let profile = PathBuf::from(util::expand_env_vars(&raw));
            profile.is_absolute().then(|| Account {
                moved: moved_folders(&sid, &profile),
                profile,
            })
        })
        .collect();
    if !listed.is_empty() {
        return listed;
    }
    known_folder(Known::Profile)
        .as_deref()
        .and_then(Path::parent)
        .and_then(|users| fs::read_dir(users).ok())
        .into_iter()
        .flat_map(|entries| entries.flatten())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| Account {
            profile: e.path(),
            moved: Vec::new(),
        })
        .collect()
}

/// The folders the account `sid` moved, from its settings while they are loaded.
fn moved_folders(sid: &str, profile: &Path) -> Vec<PathBuf> {
    let read = |key: &str| {
        winreg::RegKey::predef(winreg::enums::HKEY_USERS).open_subkey(format!(r"{sid}\{key}"))
    };
    let shell = read(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
        .map(|key| {
            key.enum_values()
                .filter_map(Result::ok)
                .filter_map(|(_, value)| crate::registry::as_text(&value))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let cloud = read(r"Software\Microsoft\OneDrive")
        .and_then(|key| key.get_value::<String, _>("UserFolder"))
        .ok();
    shell
        .into_iter()
        .chain(cloud)
        .filter_map(|text| crate::scanner::guards::in_profile(&text, &profile.to_string_lossy()))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect()
}

/// The folders a person keeps files in, of every account of this PC: Documents, the desktop, Downloads, pictures, music, films and the cloud folders.
pub fn persons_folders() -> Vec<PathBuf> {
    let mut out = read_known_folders(KnownSet::Persons);
    let cloud = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"];
    out.extend(cloud.iter().filter_map(|v| crate::scanner::env_dir(v)));
    for account in account_profiles() {
        let named = crate::scanner::guards::PERSONS_FOLDERS;
        out.extend(named.iter().map(|name| account.profile.join(name)));
    }
    out
}

#[derive(Clone, Copy)]
enum KnownSet {
    All,
    UserFiles,
    Persons,
}

#[cfg(windows)]
fn read_known_folders(set: KnownSet) -> Vec<PathBuf> {
    use windows::Win32::UI::Shell::*;

    let user_files = [
        FOLDERID_Desktop,
        FOLDERID_Downloads,
        FOLDERID_PublicDesktop,
        FOLDERID_PublicDownloads,
    ];
    let others = [
        FOLDERID_Profile,
        FOLDERID_Documents,
        FOLDERID_Music,
        FOLDERID_Pictures,
        FOLDERID_Videos,
        FOLDERID_SavedGames,
        FOLDERID_Contacts,
        FOLDERID_Favorites,
        FOLDERID_Links,
        FOLDERID_SavedSearches,
        FOLDERID_Objects3D,
        FOLDERID_SkyDrive,
        FOLDERID_Screenshots,
        FOLDERID_CameraRoll,
        FOLDERID_SavedPictures,
        FOLDERID_Templates,
        FOLDERID_SendTo,
        FOLDERID_Recent,
        FOLDERID_RoamingAppData,
        FOLDERID_LocalAppData,
        FOLDERID_LocalAppDataLow,
        FOLDERID_UserProgramFiles,
        FOLDERID_StartMenu,
        FOLDERID_Programs,
        FOLDERID_Startup,
        FOLDERID_Public,
        FOLDERID_PublicDocuments,
        FOLDERID_PublicMusic,
        FOLDERID_PublicPictures,
        FOLDERID_PublicVideos,
        FOLDERID_CommonStartMenu,
        FOLDERID_CommonPrograms,
        FOLDERID_CommonStartup,
        FOLDERID_ProgramData,
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86,
        FOLDERID_ProgramFilesX64,
        FOLDERID_ProgramFilesCommon,
        FOLDERID_ProgramFilesCommonX86,
        FOLDERID_ProgramFilesCommonX64,
        FOLDERID_UserProfiles,
        FOLDERID_Fonts,
        FOLDERID_Windows,
        FOLDERID_System,
        FOLDERID_SystemX86,
    ];
    let persons = [
        FOLDERID_Documents,
        FOLDERID_Music,
        FOLDERID_Pictures,
        FOLDERID_Videos,
        FOLDERID_SkyDrive,
        FOLDERID_PublicDocuments,
        FOLDERID_PublicMusic,
        FOLDERID_PublicPictures,
        FOLDERID_PublicVideos,
    ];
    let ids: Vec<windows::core::GUID> = match set {
        KnownSet::Persons => user_files.iter().chain(persons.iter()).copied().collect(),
        KnownSet::UserFiles => user_files.to_vec(),
        KnownSet::All => user_files.iter().chain(others.iter()).copied().collect(),
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for id in ids {
        if let Some(path) = known_path(&id) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn read_known_folders(_set: KnownSet) -> Vec<PathBuf> {
    Vec::new()
}

pub fn in_windows_dir(p: &Path) -> bool {
    path_under(p, &windir())
}

/// Does the file say that Microsoft made it? One that cannot be read, or says nothing, does not.
pub fn made_by_microsoft(file: &Path) -> bool {
    company_of(file).is_some_and(|c| {
        c.split(|ch: char| !ch.is_alphanumeric())
            .next()
            .is_some_and(|first| first.eq_ignore_ascii_case("microsoft"))
    })
}

/// The company name in the version details of a file.
fn company_of(file: &Path) -> Option<String> {
    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let name = HSTRING::from(file.as_os_str());
    // SAFETY: `name` is a live nul-terminated string.
    let size = unsafe { GetFileVersionInfoSizeW(&name, None) };
    if size == 0 {
        return None;
    }
    // Words of four bytes, as the details must lie on such a border.
    let mut block = vec![0u32; (size as usize).div_ceil(4)];
    // SAFETY: `block` holds at least `size` bytes.
    unsafe { GetFileVersionInfoW(&name, None, size, block.as_mut_ptr().cast()) }.ok()?;
    // What was asked for, its length, and how many words are left from there to the end of `block`: the length is only what the file claims.
    let ask = |sub: PCWSTR| -> Option<(*const u16, usize, usize)> {
        let mut at = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `block` was filled above and outlives what is read from it.
        let found = unsafe { VerQueryValueW(block.as_ptr().cast(), sub, &mut at, &mut len) };
        let room = (block.as_ptr_range().end as usize).saturating_sub(at as usize) / 2;
        (found.as_bool() && !at.is_null() && len > 0).then_some((
            at.cast_const().cast(),
            len as usize,
            room,
        ))
    };
    // Each language and code page is a pair of words; the length is in bytes.
    let (pairs, bytes, room) = ask(w!("\\VarFileInfo\\Translation"))?;
    // SAFETY: Windows gave `pairs` inside `block`, and no more is read than is left there.
    let pairs = unsafe { std::slice::from_raw_parts(pairs, (bytes / 2).min(room)) };
    pairs.as_chunks::<2>().0.iter().find_map(|p| {
        let sub = HSTRING::from(format!(
            "\\StringFileInfo\\{:04x}{:04x}\\CompanyName",
            p[0], p[1]
        ));
        let (text, len, room) = ask(PCWSTR(sub.as_ptr()))?;
        // SAFETY: Windows gave `text` inside `block`, and no more is read than is left there.
        let text =
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len.min(room)) });
        let text = text.trim_end_matches('\0').trim();
        (!text.is_empty()).then(|| text.to_string())
    })
}

/// Is nothing at `p`, as Windows says? A path it cannot look at, for want of
/// rights or for any other reason, is not missing.
pub fn is_missing(p: &Path) -> bool {
    matches!(p.try_exists(), Ok(false))
        && links::look(p, &disk_entry, &volume_available) == links::Look::Missing
}

/// Is there anything at `p`, a link at its end not followed? No only where nothing is there on a drive that is, an error where that cannot be told.
pub fn entry_there(p: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(_) if is_missing(p) && volume_available(p) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Is `p` where nothing can be said of it now: on a drive or share that is not there, or behind a link into one? Then it is not gone.
pub fn out_of_reach(p: &Path) -> bool {
    !volume_available(p) || (matches!(p.try_exists(), Ok(false)) && !is_missing(p))
}

/// "Not found" as Windows says it: no such file, no such folder. A network path that does not answer or a drive that is not ready cannot tell.
fn not_found(e: &io::Error) -> bool {
    if cfg!(windows) {
        matches!(e.raw_os_error(), Some(2 | 3))
    } else {
        e.kind() == io::ErrorKind::NotFound
    }
}

/// What the disk says of `p`, a link at its end not followed. A junction and a mounted folder are links here, as a symbolic link is.
fn disk_entry(p: &Path) -> links::Entry {
    match fs::symlink_metadata(p) {
        Err(e) if not_found(&e) => links::Entry::NotFound,
        Err(_) => links::Entry::Unreadable,
        Ok(m) if m.file_type().is_symlink() => links::Entry::Link(fs::read_link(p).ok()),
        Ok(_) => links::Entry::Plain,
    }
}

/// Is the drive or share this path sits on mounted? A path on an unplugged
/// drive is missing for now, not gone, and the setting works again once the
/// drive is back.
pub fn volume_available(p: &Path) -> bool {
    match p.ancestors().last() {
        Some(root) if !root.as_os_str().is_empty() => root.exists(),
        _ => false,
    }
}

/// Turn the first token of a command line into an executable path, resolving
/// the kernel-style prefixes service ImagePaths use.
pub fn command_exe(command: &str) -> Option<PathBuf> {
    let expanded = util::expand_env_vars(command.trim());
    let mut s = if expanded.starts_with('"') {
        util::split_command_line(&expanded).into_iter().next()?
    } else {
        // The same split as the launch: unknown where the program ends is no program.
        let i = util::program_prefix_end(&expanded)?;
        expanded[..i].to_string()
    };
    s = s.trim_matches('"').to_string();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest.to_string();
    }
    if let Some(rest) = s.strip_prefix(r"\SystemRoot\") {
        s = windir().join(rest).to_string_lossy().to_string();
    } else if let Some(rest) = s
        .strip_prefix("system32\\")
        .or_else(|| s.strip_prefix("System32\\"))
    {
        s = windir()
            .join("System32")
            .join(rest)
            .to_string_lossy()
            .to_string();
    }
    // Windows adds `.exe` to a program named without an extension.
    let path = PathBuf::from(&s);
    if path.extension().is_none() && !path.exists() {
        let with_exe = PathBuf::from(format!("{s}.exe"));
        if with_exe.is_file() {
            return Some(with_exe);
        }
    }
    Some(path)
}

/// `command_exe`, or where that is unknown every prefix that names a file: for claims that only ever protect.
pub fn command_programs(command: &str) -> Vec<PathBuf> {
    if let Some(exe) = command_exe(command) {
        return vec![exe];
    }
    let expanded = util::expand_env_vars(command.trim());
    expanded
        .char_indices()
        .filter(|&(_, c)| c == ' ' || c == '\t')
        .filter_map(|(i, _)| command_exe(&expanded[..i]))
        .filter(|p| p.is_file())
        .collect()
}

const APP_PATHS_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

/// Where Windows finds a program named without a folder, such as the
/// `powershell.exe` of an autostart command: the Windows folder, System32,
/// SysWOW64 and the PATH, then the program's App Paths entry, the places
/// `ShellExecuteEx` searches. `None` for a path with a folder in it, and for
/// a name nothing answers to: where that would run is unknown, which is not
/// the same as missing.
pub fn locate_bare_exe(exe: &Path) -> Option<PathBuf> {
    bare_name(exe)?;
    let windir = windir();
    let mut dirs = vec![
        windir.clone(),
        windir.join("System32"),
        windir.join("SysWOW64"),
    ];
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path).filter(|d| d.is_absolute()));
    }
    let app_path = |file: &str| {
        [Hive::CurrentUser, Hive::LocalMachine]
            .into_iter()
            .find_map(|hive| registry::read_string(hive, &format!(r"{APP_PATHS_KEY}\{file}"), ""))
            .map(|p| PathBuf::from(util::expand_env_vars(p.trim().trim_matches('"'))))
    };
    find_bare_exe(exe, &dirs, app_path, |p| p.is_file())
}

/// The file name of a path that is nothing but one, such as `powershell.exe`.
fn bare_name(exe: &Path) -> Option<String> {
    let mut parts = exe.components();
    match (parts.next(), parts.next()) {
        (Some(std::path::Component::Normal(name)), None) => {
            Some(name.to_string_lossy().to_string())
        }
        _ => None,
    }
}

/// The search behind `locate_bare_exe`, with the lookups passed in. A name
/// without an extension gets `.exe`, as Windows gives it one.
fn find_bare_exe(
    exe: &Path,
    dirs: &[PathBuf],
    app_path: impl Fn(&str) -> Option<PathBuf>,
    is_file: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let name = bare_name(exe)?;
    let file = if Path::new(&name).extension().is_some() {
        name
    } else {
        format!("{name}.exe")
    };
    dirs.iter()
        .map(|d| d.join(&file))
        .find(|p| is_file(p))
        .or_else(|| app_path(&file).filter(|p| p.is_absolute() && is_file(p)))
}

// Services
// --------

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: Option<String>,
    /// The raw `ImagePath` value.
    pub image_path: String,
    /// The executable from `image_path`, expanded.
    pub exe: Option<PathBuf>,
}

/// User-mode services (drivers are skipped) with a non-empty ImagePath.
pub fn services() -> Vec<ServiceInfo> {
    let mut out = Vec::new();
    for name in registry::enum_subkeys(Hive::LocalMachine, SERVICES_KEY) {
        let sub = format!("{SERVICES_KEY}\\{name}");
        // Type 0x10 own process, 0x20 shared process, 0x50/0x60 user services.
        let ty = registry::read_u32(Hive::LocalMachine, &sub, "Type").unwrap_or(0);
        if ty & 0x30 == 0 {
            continue;
        }
        // 0x80 marks a per-session copy of a user service (`CDPUserSvc_4a1f2`).
        // Windows makes and drops those itself, so one is never a leftover.
        if ty & 0x80 != 0 {
            continue;
        }
        let Some(image_path) = registry::read_string(Hive::LocalMachine, &sub, "ImagePath") else {
            continue;
        };
        let exe = command_exe(&image_path);
        // Most services name themselves through a resource string
        // (`@%SystemRoot%\\system32\\qmgr.dll,-1000`). Shown raw that is noise,
        // and matched raw it is worse, so the service's own name stands in.
        let display_name = registry::read_string(Hive::LocalMachine, &sub, "DisplayName")
            .filter(|d| !d.starts_with('@'));
        out.push(ServiceInfo {
            display_name,
            name,
            image_path,
            exe,
        });
    }
    out
}

/// Console tools start without a console window. The window app is a GUI
/// program, so each run would otherwise flash one.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What removing services and tasks needs from the machine: console tools
/// to run, a pause between checks and a log. Tests stand in for it.
trait Console {
    /// Start `cmd` with the process creation `flags` and collect its output.
    fn run(&mut self, cmd: &mut Command, flags: u32) -> io::Result<Output>;
    /// Wait a moment before looking again.
    fn pause(&mut self);
    /// Keep one line of what a tool said for the log.
    fn log(&mut self, line: &str);
}

/// The real machine.
struct Machine;

impl Console for Machine {
    fn run(&mut self, cmd: &mut Command, flags: u32) -> io::Result<Output> {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(flags).output()
    }

    fn pause(&mut self) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    fn log(&mut self, line: &str) {
        eprintln!("{line}");
        TOOL_LOG
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line.to_string());
    }
}

/// What console tools said since `take_tool_log` last ran. The window app
/// shows it in its log, as its standard error goes nowhere.
static TOOL_LOG: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The lines console tools left for the log since the last call.
pub fn take_tool_log() -> Vec<String> {
    std::mem::take(&mut *TOOL_LOG.lock().unwrap_or_else(|e| e.into_inner()))
}

/// What became of a service `delete_service` removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRemoval {
    /// It is gone.
    Removed,
    /// Windows only marked it for deletion, as it still runs or something
    /// holds it open. It goes at the next restart.
    AfterRestart,
}

/// How often removal looks for a deleted service to be gone, a pause apart:
/// a service that was stopping gets about five seconds to finish.
const SERVICE_GONE_CHECKS: usize = 20;

/// Stop and delete a service. Needs elevation.
pub fn delete_service(name: &str) -> Result<ServiceRemoval> {
    delete_service_with(name, &mut Machine)
}

/// `delete_service` on `console`.
fn delete_service_with(name: &str, console: &mut impl Console) -> Result<ServiceRemoval> {
    use windows::Win32::Globalization::CP_OEMCP;
    let sc = system32("sc.exe");
    // Stopping may fail because it is already stopped; that is fine.
    let _ = console.run(Command::new(&sc).args(["stop", name]), CREATE_NO_WINDOW);
    const FAILED: &str = "Windows could not remove the service.";
    let out = match console.run(Command::new(&sc).args(["delete", name]), CREATE_NO_WINDOW) {
        Ok(out) => out,
        Err(e) => {
            console.log(&format!("sc delete {name} could not start: {e}"));
            bail!(FAILED)
        }
    };
    match out.status.code() {
        // 1060: does not exist.
        Some(1060) => Ok(ServiceRemoval::Removed),
        // Windows deletes the service once it has stopped and nothing holds
        // it open; until then it is only marked (1072: marked before).
        Some(0) | Some(1072) => {
            for check in 0..SERVICE_GONE_CHECKS {
                if check > 0 {
                    console.pause();
                }
                let query = console.run(Command::new(&sc).args(["query", name]), CREATE_NO_WINDOW);
                if query.is_ok_and(|q| q.status.code() == Some(1060)) {
                    return Ok(ServiceRemoval::Removed);
                }
            }
            Ok(ServiceRemoval::AfterRestart)
        }
        Some(code) => {
            // sc writes to a pipe in the OEM code page, whatever the console uses.
            let said = one_line(&code_page_text(&out.stdout, CP_OEMCP));
            console.log(&format!("sc delete {name} ended with code {code}: {said}"));
            if code == 5 {
                bail!("Removing the service needs administrator rights.")
            }
            bail!(FAILED)
        }
        None => {
            console.log(&format!("sc delete {name} was terminated"));
            bail!(FAILED)
        }
    }
}

/// `text` on one line, each run of white space as one space.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Run the console tool `cmd`, called `what` in the log. When it cannot
/// start or ends with an error, the log gets what it wrote to stderr and
/// the error is the plain sentence `failed`.
fn run_tool(
    console: &mut impl Console,
    cmd: &mut Command,
    what: &str,
    failed: &'static str,
) -> Result<()> {
    use windows::Win32::Globalization::CP_OEMCP;
    match console.run(cmd, CREATE_NO_WINDOW) {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let ended = match out.status.code() {
                Some(code) => format!("ended with code {code}"),
                None => "was terminated".to_string(),
            };
            // Without a window the tool gets a console of its own, which
            // starts at the OEM code page whatever this process's console uses.
            let said = one_line(&code_page_text(&out.stderr, CP_OEMCP));
            console.log(&format!("{what} {ended}: {said}"));
            bail!(failed)
        }
        Err(e) => {
            console.log(&format!("{what} could not start: {e}"));
            bail!(failed)
        }
    }
}

/// `bytes` as a console tool wrote them to a pipe in `code_page`, or in UTF-16 after its byte order mark.
pub(crate) fn code_page_text(bytes: &[u8], code_page: u32) -> String {
    use windows::Win32::Globalization::{MultiByteToWideChar, MULTI_BYTE_TO_WIDE_CHAR_FLAGS};
    let flags = MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0);
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16_or_utf8(bytes);
    }
    if bytes.is_empty() || i32::try_from(bytes.len()).is_err() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    // SAFETY: both slices are live and the call reads and writes only within them.
    let needed = unsafe { MultiByteToWideChar(code_page, flags, bytes, None) };
    let mut wide = vec![0u16; usize::try_from(needed).unwrap_or(0)];
    if wide.is_empty() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    // SAFETY: as above.
    let written = unsafe { MultiByteToWideChar(code_page, flags, bytes, Some(&mut wide)) };
    wide.truncate(usize::try_from(written).unwrap_or(0));
    String::from_utf16_lossy(&wide)
}

// Scheduled tasks
// ---------------

#[derive(Debug, Clone)]
pub struct TaskInfo {
    /// Full task path, e.g. `\Vendor\Updater`.
    pub name: String,
    /// The task's XML file under `System32\Tasks`.
    pub file: PathBuf,
    /// `<Command>` of the first Exec action, expanded.
    pub command: Option<String>,
    pub exe: Option<PathBuf>,
}

fn tasks_root() -> PathBuf {
    windir().join("System32").join("Tasks")
}

/// Where Windows keeps the definition of the task `name`, such as `\Vendor\Update`.
pub fn task_file(name: &str) -> PathBuf {
    tasks_root().join(name.trim_start_matches('\\'))
}

/// Every task except Microsoft's own, read from the Task Scheduler folder.
pub fn scheduled_tasks() -> Vec<TaskInfo> {
    let root = tasks_root();
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                // Windows' own tasks live under \Microsoft.
                if dir == root && entry.file_name().eq_ignore_ascii_case("Microsoft") {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(&root).unwrap_or(&path);
                let name = format!("\\{}", rel.to_string_lossy().replace('/', "\\"));
                let command = read_task_command(&path);
                // `<Command>` holds only the program, arguments live elsewhere.
                let exe = command
                    .as_deref()
                    .and_then(|c| util::task_program(c, Path::exists, Path::is_file));
                out.push(TaskInfo {
                    name,
                    file: path,
                    command,
                    exe,
                });
            }
        }
    }
    out.sort_by_key(|t| t.name.to_lowercase());
    out
}

/// Pull `<Command>` out of a task XML file (UTF-16 LE with BOM).
fn read_task_command(file: &Path) -> Option<String> {
    let bytes = fs::read(file).ok()?;
    let text = decode_utf16_or_utf8(&bytes);
    let start = text.find("<Command>")? + "<Command>".len();
    let end = text[start..].find("</Command>")? + start;
    let raw = text[start..end].trim();
    if raw.is_empty() {
        return None;
    }
    Some(unescape_xml(raw))
}

/// Does the task defined in `file` do more than start its first program? A file that cannot be read may.
pub fn task_has_more_actions(file: &Path) -> bool {
    fs::read(file).map_or(true, |b| util::has_more_actions(&decode_utf16_or_utf8(&b)))
}

fn unescape_xml(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub fn decode_utf16_or_utf8(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let (pairs, _) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// Copy a task's XML definition to `out`. The file is already the format
/// `schtasks /create /xml` accepts.
pub fn export_task(task: &TaskInfo, out: &Path) -> Result<()> {
    fs::copy(&task.file, out)
        .with_context(|| format!("copying task definition {}", task.file.display()))?;
    Ok(())
}

pub fn delete_task(name: &str) -> Result<()> {
    delete_task_with(name, &mut Machine)
}

/// `delete_task` on `console`.
fn delete_task_with(name: &str, console: &mut impl Console) -> Result<()> {
    run_tool(
        console,
        Command::new(system32("schtasks.exe")).args(["/delete", "/tn", name, "/f"]),
        &format!("schtasks /delete {name}"),
        "Windows could not remove the scheduled task.",
    )
}

/// Re-create a task from an exported XML file.
pub fn import_task(name: &str, xml: &Path) -> Result<()> {
    import_task_with(name, xml, &mut Machine)
}

/// `import_task` on `console`.
fn import_task_with(name: &str, xml: &Path, console: &mut impl Console) -> Result<()> {
    run_tool(
        console,
        Command::new(system32("schtasks.exe"))
            .args(["/create", "/tn", name, "/xml"])
            .arg(xml)
            .arg("/f"),
        &format!("schtasks /create {name}"),
        "Windows could not put the scheduled task back.",
    )
}

// PATH
// ----

/// The entries of the user or machine `Path` variable, unexpanded, in order.
pub fn path_entries(hive: Hive) -> Vec<String> {
    registry::read_string(hive, environment_key(hive), "Path")
        .map(|s| {
            s.split(';')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The same `Path` entry, give or take case and a trailing slash?
pub fn same_path_entry(a: &str, b: &str) -> bool {
    a.trim()
        .trim_end_matches('\\')
        .eq_ignore_ascii_case(b.trim().trim_end_matches('\\'))
}

/// Every entry `remove_path_entry` would take out, with its position in the
/// list. A near-duplicate that differs only by a trailing slash goes with it,
/// so the backup has to know about that one too.
pub fn matching_path_entries(hive: Hive, entry: &str) -> Vec<(usize, String)> {
    path_entries(hive)
        .into_iter()
        .enumerate()
        .filter(|(_, e)| same_path_entry(e, entry))
        .collect()
}

/// Drop one entry (case-insensitive, trailing slashes ignored) from the
/// `Path` variable, keeping the value's registry type. Everything else in the
/// value is written back as it was, an empty segment included.
pub fn remove_path_entry(hive: Hive, entry: &str) -> Result<()> {
    let key = environment_key(hive);
    let raw = registry::read_raw(hive, key, "Path").context("reading Path")?;
    let current =
        <String as winreg::types::FromRegValue>::from_reg_value(&raw).context("decoding Path")?;
    let kept: Vec<&str> = current
        .split(';')
        .filter(|e| !same_path_entry(e, entry))
        .collect();
    let joined = kept.join(";");
    let bytes: Vec<u8> = joined
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    registry::write_raw(
        hive,
        key,
        "Path",
        &RegValue {
            bytes: bytes.into(),
            vtype: raw.vtype,
        },
    )
    .context("writing Path")?;
    broadcast_environment_change();
    Ok(())
}

/// Tell open windows the environment changed, so new shells pick up PATH.
#[cfg(windows)]
pub(crate) fn broadcast_environment_change() {
    use windows::core::w;
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(w!("Environment").as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1000,
            None,
        );
    }
}

#[cfg(not(windows))]
pub(crate) fn broadcast_environment_change() {}

// Firewall
// --------

#[derive(Debug, Clone)]
pub struct FirewallRule {
    /// The value name under `FirewallRules` (a GUID).
    pub id: String,
    pub name: String,
    /// The program the rule applies to.
    pub app: PathBuf,
    /// What [`rule_kind`] reads from the rule.
    pub kind: String,
}

/// Firewall rules bound to a program path (rules for services, ports only or
/// Store apps are skipped).
pub fn firewall_rules() -> Vec<FirewallRule> {
    let mut out = Vec::new();
    for (id, data) in registry::enum_string_values(Hive::LocalMachine, FIREWALL_RULES_KEY) {
        let mut app = None;
        let mut name = None;
        for part in data.split('|') {
            if let Some(v) = part.strip_prefix("App=") {
                app = Some(v.to_string());
            } else if let Some(v) = part.strip_prefix("Name=") {
                name = Some(v.to_string());
            }
        }
        let kind = rule_kind(&data);
        let Some(app) = app else { continue };
        if app.eq_ignore_ascii_case("System") || !app.contains('\\') {
            continue;
        }
        let app = PathBuf::from(util::expand_env_vars(&app));
        if in_windows_dir(&app) {
            continue;
        }
        let name = name.unwrap_or_else(|| id.clone());
        // Localised names arrive as resource references; show the file instead.
        let name = if name.starts_with('@') {
            app.file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or(name)
        } else {
            name
        };
        out.push(FirewallRule {
            id,
            name,
            app,
            kind,
        });
    }
    out
}

/// How a rule reads after its name: its direction, TCP or UDP, and the profiles it names.
fn rule_kind(data: &str) -> String {
    let mut dir = String::new();
    let mut proto = "";
    let mut profiles = Vec::new();
    for part in data.split('|') {
        if let Some(v) = part.strip_prefix("Dir=") {
            dir = v.to_lowercase();
        } else if let Some(v) = part.strip_prefix("Protocol=") {
            proto = match v {
                "6" => "tcp",
                "17" => "udp",
                _ => "",
            };
        } else if let Some(v) = part.strip_prefix("Profile=") {
            profiles.push(v.to_lowercase());
        }
    }
    [dir, proto.to_string(), profiles.join("/")]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

// Processes
// ---------

/// Running processes with their image paths, or `None` when no list can be read.
pub(crate) fn process_table() -> Option<System> {
    let mut sys = System::new().ok()?;
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    Some(sys)
}

/// Executable paths of all running processes.
pub fn running_exes() -> Vec<PathBuf> {
    let Some(sys) = process_table() else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = sys
        .processes()
        .values()
        .filter_map(|p| p.exe().map(Path::to_path_buf))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A running process.
pub struct Process {
    pub pid: u32,
    /// The process that started it.
    pub parent: Option<u32>,
    /// Its image, when it can be read.
    pub exe: Option<PathBuf>,
    /// When it started, in seconds since 1970; 0 when that cannot be read.
    pub start: u64,
}

/// Every running process. None when the list cannot be read: no list could be set up, or the one read lacks this process, which always runs.
pub fn process_tree() -> Option<Vec<Process>> {
    let sys = process_table()?;
    let tree: Vec<_> = sys
        .processes()
        .iter()
        .map(|(pid, p)| Process {
            pid: pid.as_u32(),
            parent: p.parent().map(|parent| parent.as_u32()),
            exe: p.exe().map(Path::to_path_buf),
            start: p.start_time(),
        })
        .collect();
    crate::uninstall::wait::was_read(tree.iter().map(|p| p.pid), std::process::id()).then_some(tree)
}

/// Every running process with a known image path.
/// This process and the ones that started it are never listed: ending the
/// terminal or the run that waits for an elevated one would lose the result.
pub fn running_processes() -> Vec<crate::complete::Running> {
    let Some(sys) = process_table() else {
        return Vec::new();
    };
    let parents: std::collections::HashMap<u32, u32> = sys
        .processes()
        .iter()
        .filter_map(|(pid, p)| p.parent().map(|parent| (pid.as_u32(), parent.as_u32())))
        .collect();
    let spared = lineage(std::process::id(), &parents);
    sys.processes()
        .iter()
        .filter(|(pid, _)| !spared.contains(&pid.as_u32()))
        .filter_map(|(pid, p)| {
            p.exe().map(|exe| crate::complete::Running {
                pid: pid.as_u32(),
                exe: exe.to_path_buf(),
            })
        })
        .collect()
}

/// `pid` and its parents, grandparents and so on. Windows reuses process
/// ids, so a loop is cut off instead of followed.
fn lineage(pid: u32, parents: &std::collections::HashMap<u32, u32>) -> Vec<u32> {
    let mut out = vec![pid];
    let mut at = pid;
    while let Some(&parent) = parents.get(&at) {
        if parent == 0 || out.contains(&parent) || out.len() >= 64 {
            break;
        }
        out.push(parent);
        at = parent;
    }
    out
}

/// Does the top-level window speak for the process: its own window, or the
/// frame Windows draws around a Store app's window? Closing that frame is
/// how a Store app is asked to close.
#[cfg(windows)]
fn speaks_for(hwnd: windows::Win32::Foundation::HWND, pid: u32) -> bool {
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, GetClassNameW, GetWindowThreadProcessId,
    };

    fn owner(hwnd: HWND) -> u32 {
        let mut owner = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut owner)) };
        owner
    }

    unsafe extern "system" fn child_of(hwnd: HWND, found: LPARAM) -> windows::core::BOOL {
        // SAFETY: `found` points to the pair that outlives the EnumChildWindows call.
        let found = unsafe { &mut *(found.0 as *mut (u32, bool)) };
        found.1 = owner(hwnd) == found.0;
        (!found.1).into()
    }

    if owner(hwnd) == pid {
        return true;
    }
    let mut class = [0u16; 32];
    let len = unsafe { GetClassNameW(hwnd, &mut class) }.max(0) as usize;
    if String::from_utf16_lossy(&class[..len]) != "ApplicationFrameWindow" {
        return false;
    }
    let mut found = (pid, false);
    let _ = unsafe {
        EnumChildWindows(
            Some(hwnd),
            Some(child_of),
            LPARAM(&mut found as *mut (u32, bool) as isize),
        )
    };
    found.1
}

/// Can the process be asked to close: does a window speak for it? One
/// without a window cannot be, and is left running.
#[cfg(windows)]
pub fn has_window(pid: u32) -> bool {
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::EnumWindows;

    unsafe extern "system" fn look(hwnd: HWND, found: LPARAM) -> windows::core::BOOL {
        // SAFETY: `found` points to the pair that outlives the EnumWindows call.
        let found = unsafe { &mut *(found.0 as *mut (u32, bool)) };
        found.1 = speaks_for(hwnd, found.0);
        (!found.1).into()
    }

    let mut found = (pid, false);
    let _ = unsafe { EnumWindows(Some(look), LPARAM(&mut found as *mut (u32, bool) as isize)) };
    found.1
}

#[cfg(not(windows))]
pub fn has_window(_pid: u32) -> bool {
    false
}

/// Ask each process to close its windows and give them all `grace`
/// together. Nothing is ended: a process still running after that, or one
/// without a window to be asked through, is left running and named.
#[cfg(windows)]
pub fn close_processes(
    procs: &[crate::complete::Running],
    grace: std::time::Duration,
) -> Vec<crate::complete::Closed> {
    use crate::complete::{CloseHow, Closed};
    use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, WAIT_OBJECT_0, WPARAM};
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, PostMessageW, WM_CLOSE};

    /// One process being asked, and how many of its windows were.
    struct Ask {
        pid: u32,
        windows: u32,
    }

    unsafe extern "system" fn ask_to_close(hwnd: HWND, ask: LPARAM) -> windows::core::BOOL {
        // SAFETY: `ask` points to the `Ask` that outlives the EnumWindows call.
        let ask = unsafe { &mut *(ask.0 as *mut Ask) };
        if speaks_for(hwnd, ask.pid)
            && unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok()
        {
            ask.windows += 1;
        }
        true.into()
    }

    let mut log = |line: &str| Machine.log(line);
    let mut out = Vec::new();
    let mut handles = Vec::new();
    for p in procs {
        let exe = p.exe.display().to_string();
        // No right to end it is asked for, so it cannot be ended here.
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        match unsafe { OpenProcess(access, false, p.pid) } {
            Ok(h) => {
                if !runs_image(h, &p.exe) {
                    let _ = unsafe { CloseHandle(h) };
                    continue;
                }
                let mut ask = Ask {
                    pid: p.pid,
                    windows: 0,
                };
                let _ = unsafe {
                    EnumWindows(Some(ask_to_close), LPARAM(&mut ask as *mut Ask as isize))
                };
                handles.push((p.pid, exe, h, ask.windows > 0));
            }
            Err(e) => out.push(not_opened(p.pid, exe, &e, &mut log)),
        }
    }
    let deadline = std::time::Instant::now() + grace;
    for (pid, exe, h, asked) in handles {
        let left = if asked {
            deadline.saturating_duration_since(std::time::Instant::now())
        } else {
            std::time::Duration::ZERO
        };
        let exited = unsafe { WaitForSingleObject(h, left.as_millis() as u32) } == WAIT_OBJECT_0;
        let _ = unsafe { CloseHandle(h) };
        out.push(Closed {
            pid,
            exe,
            how: if exited {
                CloseHow::Closed
            } else {
                CloseHow::Running
            },
            error: None,
            windowless: !asked,
        });
    }
    out
}

/// What became of a process that could not be opened. Windows refuses an
/// id that no longer belongs to any process, so that one has closed. Any
/// other refusal is one plain sentence, and what Windows said goes to the log.
#[cfg(windows)]
fn not_opened(
    pid: u32,
    exe: String,
    e: &windows::core::Error,
    log: &mut impl FnMut(&str),
) -> crate::complete::Closed {
    use crate::complete::{CloseHow, Closed};
    use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
    if e.code() == ERROR_INVALID_PARAMETER.to_hresult() {
        return Closed {
            pid,
            exe,
            how: CloseHow::Closed,
            error: None,
            windowless: false,
        };
    }
    log(&format!(
        "OpenProcess {exe} (process {pid}) failed with {:#010x}: {}",
        e.code().0 as u32,
        e.message()
    ));
    Closed {
        pid,
        exe,
        how: CloseHow::Failed,
        error: Some("Windows refused access to it.".to_string()),
        windowless: false,
    }
}

/// The same executable, whatever the case of the path.
fn same_image(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

/// Does the opened process still run `exe`? The id may belong to another
/// program by now: Windows reuses them. Only the image that was picked is touched.
#[cfg(windows)]
fn runs_image(h: windows::Win32::Foundation::HANDLE, exe: &Path) -> bool {
    use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok_and(|()| {
        same_image(
            Path::new(&String::from_utf16_lossy(&buf[..len as usize])),
            exe,
        )
    })
}

#[cfg(not(windows))]
pub fn close_processes(
    _procs: &[crate::complete::Running],
    _grace: std::time::Duration,
) -> Vec<crate::complete::Closed> {
    Vec::new()
}

/// How long an ended process gets to be gone.
#[cfg(windows)]
const END_WAIT_MS: u32 = 2000;

/// End each process by its id while it still runs the image it was listed
/// with. Only for the windowless processes from a program's own folder that
/// a removal was confirmed to end.
#[cfg(windows)]
pub fn end_processes(procs: &[crate::complete::Running]) -> Vec<crate::complete::Closed> {
    use crate::complete::{CloseHow, Closed};
    use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    let log = |line: &str| Machine.log(line);
    let mut out = Vec::new();
    for p in procs {
        let exe = p.exe.display().to_string();
        let said = |call: &str, e: &windows::core::Error| {
            format!(
                "{call} {exe} (process {}) failed with {:#010x}: {}",
                p.pid,
                e.code().0 as u32,
                e.message()
            )
        };
        let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let (how, error) = match unsafe { OpenProcess(access, false, p.pid) } {
            // It exited by itself since it was listed.
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => (CloseHow::Closed, None),
            Err(e) => {
                log(&said("OpenProcess", &e));
                (CloseHow::Failed, Some("Windows refused access to it."))
            }
            Ok(h) => {
                let done = if !runs_image(h, &p.exe) {
                    // The id is another program's by now; the listed one is gone.
                    (CloseHow::Closed, None)
                } else if let Err(e) = unsafe { TerminateProcess(h, 1) } {
                    log(&said("TerminateProcess", &e));
                    (CloseHow::Failed, Some("Windows refused to end it."))
                } else if unsafe { WaitForSingleObject(h, END_WAIT_MS) } == WAIT_OBJECT_0 {
                    (CloseHow::Ended, None)
                } else {
                    (CloseHow::Running, None)
                };
                let _ = unsafe { CloseHandle(h) };
                done
            }
        };
        out.push(Closed {
            pid: p.pid,
            exe,
            how,
            error: error.map(str::to_string),
            windowless: true,
        });
    }
    out
}

#[cfg(not(windows))]
pub fn end_processes(_procs: &[crate::complete::Running]) -> Vec<crate::complete::Closed> {
    Vec::new()
}

/// Does this process run as the user signed in to this session, the owner of its shell? None when that cannot be told: no shell, or its owner cannot be read.
#[cfg(windows)]
pub fn runs_as_session_user() -> Option<bool> {
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mine = token_user_sid(unsafe { GetCurrentProcess() })?;
    let theirs = session_user_sid()?;
    Some(mine == theirs)
}

#[cfg(not(windows))]
pub fn runs_as_session_user() -> Option<bool> {
    Some(true)
}

/// `%LOCALAPPDATA%` of the user signed in to this session, as Windows keeps it for that user's logon. None when it cannot be told.
#[cfg(windows)]
pub fn session_user_local_appdata() -> Option<PathBuf> {
    let sid = session_user_sid()?;
    let key = winreg::RegKey::predef(winreg::enums::HKEY_USERS)
        .open_subkey(format!(r"{sid}\Volatile Environment"))
        .ok()?;
    let dir: String = key.get_value("LOCALAPPDATA").ok()?;
    let dir = PathBuf::from(dir);
    dir.is_absolute().then_some(dir)
}

#[cfg(not(windows))]
pub fn session_user_local_appdata() -> Option<PathBuf> {
    None
}

/// The user of the process that owns this session's shell window.
#[cfg(windows)]
fn session_user_sid() -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
    unsafe {
        let shell = GetShellWindow();
        if shell.is_invalid() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(shell, Some(&mut pid));
        if pid == 0 {
            return None;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let sid = token_user_sid(process);
        let _ = CloseHandle(process);
        sid
    }
}

/// The user of a process's token, written `S-1-5-21-...`.
#[cfg(windows)]
fn token_user_sid(process: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount,
        GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::OpenProcessToken;
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        // Eight-byte words, so the TOKEN_USER at its start is aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let read = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        read.ok()?;
        let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let authority = GetSidIdentifierAuthority(sid);
        let count = GetSidSubAuthorityCount(sid);
        if authority.is_null() || count.is_null() {
            return None;
        }
        let value = (*authority)
            .Value
            .iter()
            .fold(0u64, |a, b| (a << 8) | u64::from(*b));
        let mut text = format!("S-1-{value}");
        for i in 0..u32::from(*count) {
            text.push_str(&format!("-{}", *GetSidSubAuthority(sid, i)));
        }
        Some(text)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Make `link` a junction to `to` by writing its reparse data: `mklink` refuses one that leads to a drive that is not there, also through another link.
    #[cfg(windows)]
    pub(crate) fn junction_unchecked(link: &Path, to: &Path) {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT: opens the folder itself.
        const FOLDER_ITSELF: u32 = 0x0200_0000 | 0x0020_0000;
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                device: *mut std::ffi::c_void,
                code: u32,
                input: *const u8,
                input_len: u32,
                output: *mut u8,
                output_len: u32,
                returned: *mut u32,
                overlapped: *mut std::ffi::c_void,
            ) -> i32;
        }
        let shown: Vec<u16> = to.as_os_str().encode_wide().collect();
        let real: Vec<u16> = r"\??\"
            .encode_utf16()
            .chain(shown.iter().copied())
            .collect();
        let (real_len, shown_len) = (real.len() as u16 * 2, shown.len() as u16 * 2);
        let mut data = Vec::new();
        data.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        // The four lengths and offsets, then both paths, each with its end mark.
        for n in [
            8 + real_len + 2 + shown_len + 2,
            0,
            0,
            real_len,
            real_len + 2,
            shown_len,
        ] {
            data.extend(n.to_le_bytes());
        }
        for unit in real.iter().chain(&[0]).chain(&shown).chain(&[0]) {
            data.extend(unit.to_le_bytes());
        }
        fs::create_dir(link).unwrap();
        let folder = fs::OpenOptions::new()
            .write(true)
            .custom_flags(FOLDER_ITSELF)
            .open(link)
            .unwrap();
        let mut returned = 0;
        let made = unsafe {
            DeviceIoControl(
                folder.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr(),
                data.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        assert!(made != 0, "{}", io::Error::last_os_error());
    }

    /// A junction below `dir` that leads round in a circle: nothing in it can be looked at, and nothing says it is gone.
    #[cfg(windows)]
    pub(crate) fn circle(dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let (a, b) = (dir.join("CircleA"), dir.join("CircleB"));
        junction_unchecked(&a, &b);
        junction_unchecked(&b, &a);
        a
    }

    #[test]
    fn a_path_through_a_junction_into_a_drive_that_is_not_there_is_not_missing() {
        let root = crate::backup::TestDir::new("oxidize_missing_link_test");
        fs::create_dir_all(&*root).unwrap();
        // A drive letter that is not in use.
        let free = ('D'..='Z')
            .rev()
            .map(|l| PathBuf::from(format!("{l}:\\")))
            .find(|d| !d.exists())
            .expect("a free drive letter");
        let unplugged = root.join("Unplugged");
        junction_unchecked(&unplugged, &free.join("Lumen"));
        assert_eq!(fs::read_link(&unplugged).unwrap(), free.join("Lumen"));
        assert!(!is_missing(&unplugged.join("lumen.exe")));
        // A folder deleted on a drive that is there stays missing.
        let gone = root.join("Gone");
        fs::create_dir_all(&gone).unwrap();
        let deleted = root.join("Deleted");
        junction_unchecked(&deleted, &gone);
        fs::remove_dir(&gone).unwrap();
        assert!(is_missing(&deleted.join("lumen.exe")));
        // A link to a link is followed to its end.
        let chain = root.join("Chain");
        junction_unchecked(&chain, &unplugged);
        assert!(!is_missing(&chain.join("lumen.exe")));
        let chain_gone = root.join("ChainGone");
        junction_unchecked(&chain_gone, &deleted);
        assert!(is_missing(&chain_gone.join("lumen.exe")));
        // Two links that lead to each other: cannot tell.
        let (a, b) = (root.join("LoopA"), root.join("LoopB"));
        junction_unchecked(&a, &b);
        junction_unchecked(&b, &a);
        assert!(!is_missing(&a.join("lumen.exe")));
        // A plain missing path.
        assert!(is_missing(&root.join(r"Plain\lumen.exe")));
    }

    #[test]
    fn a_rule_names_the_networks_it_is_limited_to() {
        let rule = |profiles: &str| {
            rule_kind(&format!(
                r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|{profiles}App=C:\Quillmark\quill.exe|Name=Quillmark|"
            ))
        };
        assert_eq!(rule("Profile=Private|"), "in tcp private");
        assert_eq!(rule("Profile=Public|"), "in tcp public");
        assert_eq!(
            rule("Profile=Domain|Profile=Private|"),
            "in tcp domain/private"
        );
        assert_eq!(rule(""), "in tcp");
        assert_eq!(
            rule_kind("v2.33|Action=Block|Dir=Out|Protocol=17|"),
            "out udp"
        );
        assert_eq!(rule_kind("v2.33|Action=Allow|Dir=In|Protocol=1|"), "in");
    }

    #[test]
    fn the_windows_folder_is_where_windows_says_it_is() {
        let dir = windows_dir();
        assert!(
            dir.is_absolute() && dir.join("System32").is_dir(),
            "{}",
            dir.display()
        );
        assert_eq!(Some(dir.clone()), known_folder(Known::Windows));
        let exe = PathBuf::from(system32("wevtutil.exe"));
        assert!(
            exe.is_absolute() && exe.starts_with(&dir),
            "{}",
            exe.display()
        );
    }

    /// Runs on CI only: it starts a process and reads which windows exist,
    /// which a desktop in use should not have done to it.
    #[cfg(windows)]
    #[test]
    fn a_process_without_a_window_is_left_running_and_named() {
        use std::os::windows::process::CommandExt;
        if std::env::var_os("CI").is_none() {
            return;
        }
        let exe = PathBuf::from(system32("PING.EXE"));
        let mut child = std::process::Command::new(&exe)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(!has_window(pid));
        let start = std::time::Instant::now();
        let closed = close_processes(
            &[crate::complete::Running { pid, exe }],
            std::time::Duration::from_secs(30),
        );
        let alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(alive, "the process was ended");
        assert_eq!(closed.len(), 1, "{closed:?}");
        assert_eq!(closed[0].how, crate::complete::CloseHow::Running);
        assert!(closed[0].windowless);
        // Not asked, so the grace is not waited out.
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    /// A copy of a console tool in a folder of its own, started without a
    /// window: a stand-in for a program's background helper.
    #[cfg(windows)]
    fn stand_in(dir: &Path) -> (std::process::Child, crate::complete::Running) {
        use std::os::windows::process::CommandExt;
        fs::create_dir_all(dir).unwrap();
        let exe = dir.join("helper.exe");
        fs::copy(system32("PING.EXE"), &exe).unwrap();
        let child = std::process::Command::new(&exe)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let pid = child.id();
        // The image as Windows names it: a temp folder may be given in short names.
        let exe = running_processes()
            .into_iter()
            .find(|p| p.pid == pid)
            .map_or(exe, |p| p.exe);
        (child, crate::complete::Running { pid, exe })
    }

    /// A program installed in the stand-in's folder.
    #[cfg(windows)]
    fn installed_at(helper: &crate::complete::Running) -> crate::model::ScanTarget {
        // Not this machine's programs.
        let none = crate::scanner::Snapshot::with_programs(Vec::new());
        let mut target =
            crate::scanner::name_only_target_with("Example Player", Some("Example Studio"), &none);
        target.install_location = helper.exe.parent().map(Path::to_path_buf);
        target.install_vouched = true;
        target
    }

    /// Stop a stand-in the test started, whatever the test did to it.
    #[cfg(windows)]
    fn stop(mut child: std::process::Child) -> bool {
        let ran = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        ran
    }

    #[cfg(windows)]
    #[test]
    fn a_listed_process_is_ended_by_its_id_and_no_other() {
        use crate::complete::{CloseHow, Running};
        let dir = crate::backup::TestDir::new("oxidize end stand-in");
        let (helper, listed) = stand_in(&dir.join("Example Player"));
        let (other, beside) = stand_in(&dir.join("Other"));

        // Picked from what really runs, with no window to go by.
        let target = installed_at(&listed);
        let ends =
            crate::complete::to_end(&running_processes(), &target, std::process::id(), |_| false);
        // The other one's id under the listed image: Windows reused the id.
        let reused = Running {
            pid: beside.pid,
            exe: listed.exe.clone(),
        };
        let ended = end_processes(&[listed.clone(), reused]);
        let helper_ran = stop(helper);
        let other_ran = stop(other);

        assert_eq!(ends, std::slice::from_ref(&listed));
        assert!(!helper_ran, "the listed process is still running");
        assert!(other_ran, "a process that was not listed was ended");
        assert_eq!(ended.len(), 2, "{ended:?}");
        assert_eq!(
            (ended[0].pid, &ended[0].how, ended[0].windowless),
            (listed.pid, &CloseHow::Ended, true)
        );
        // The listed image no longer runs under that id: nothing to end.
        assert_eq!(ended[1].how, CloseHow::Closed);
    }

    /// Runs on CI only: it reads which windows exist, which a desktop in
    /// use should not have done to it.
    #[cfg(windows)]
    #[test]
    fn a_windowless_stand_in_is_asked_first_then_ended() {
        use crate::complete::CloseHow;
        if std::env::var_os("CI").is_none() {
            return;
        }
        let dir = crate::backup::TestDir::new("oxidize end asked stand-in");
        let (helper, listed) = stand_in(&dir.join("Example Player"));
        let target = installed_at(&listed);
        let ends = crate::complete::to_end(
            &running_processes(),
            &target,
            std::process::id(),
            has_window,
        );
        let closed = close_processes(&ends, std::time::Duration::from_secs(30));
        let ended = end_processes(&ends);
        let ran = stop(helper);
        assert_eq!(ends, [listed]);
        assert_eq!(closed.len(), 1, "{closed:?}");
        assert_eq!(closed[0].how, CloseHow::Running);
        assert!(closed[0].windowless);
        assert_eq!(ended[0].how, CloseHow::Ended);
        assert!(!ran, "the stand-in is still running");
    }

    #[test]
    fn asking_to_close_never_ends_a_process() {
        let source = include_str!("system.rs");
        let start = source.find("pub fn close_processes(").unwrap();
        let end = source.find("fn same_image(").unwrap();
        for call in [
            concat!("Terminate", "Process"),
            concat!("PROCESS_", "TERMINATE"),
        ] {
            assert!(
                !source[start..end].contains(call),
                "{call} is in close_processes"
            );
        }
        // Ending is for the flow's confirmed list on the command line only.
        let call = concat!("end_", "processes(");
        for (file, source) in [
            ("complete.rs", include_str!("complete.rs")),
            ("mcp.rs", include_str!("mcp.rs")),
            ("oxidize-gui.rs", include_str!("bin/oxidize-gui.rs")),
        ] {
            assert!(!source.contains(call), "{file} ends processes");
        }
        assert_eq!(include_str!("commands.rs").matches(call).count(), 1);
    }

    #[test]
    fn a_path_entry_matches_only_the_same_folder() {
        for same in [
            r"C:\Tool",
            r"c:\tool",
            r"C:\Tool\",
            r" C:\Tool ",
            r"C:\Tool\\",
        ] {
            assert!(same_path_entry(same, r"C:\Tool"), "{same}");
        }
        for other in [
            r"C:\Tools",
            r"C:\Tool\bin",
            r"C:\Too",
            r"D:\Tool",
            r"C:\Tool.old",
            "",
        ] {
            assert!(!same_path_entry(other, r"C:\Tool"), "{other}");
        }
    }

    #[test]
    fn a_path_is_under_a_folder_only_below_a_separator() {
        let base = std::env::temp_dir().join("oxidize_path_under_none");
        let tool = base.join("Tool");
        assert!(path_under(&tool, &tool));
        assert!(path_under(&base.join(r"TOOL\bin"), &tool));
        assert!(path_under(&base.join(r"Tool\\bin"), &base.join(r"Tool\")));
        assert!(!path_under(&base.join("Tools"), &tool));
        assert!(!path_under(&tool, &base.join(r"Tool\bin")));
        // An empty folder holds nothing.
        assert!(!path_under(&tool, Path::new("")));
    }

    #[test]
    fn an_unquoted_path_with_spaces_is_never_cut_at_the_first_space() {
        let dir = crate::backup::TestDir::new("oxidize audit command exe");
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("start.bat");
        fs::write(&script, "@echo off").unwrap();
        let tool = dir.join("tool.exe");
        fs::write(&tool, "MZ").unwrap();

        // A working entry is found where it is, not at `C:\Users\...\oxidize`.
        let line = format!("{} /background", script.display());
        assert_eq!(command_exe(&line), Some(script.clone()));
        assert_eq!(command_exe(&script.to_string_lossy()), Some(script.clone()));
        // Windows adds `.exe` to a name without one, quoted or not.
        let bare = dir.join("tool");
        assert_eq!(
            command_exe(&format!("\"{}\" --quiet", bare.display())),
            Some(tool.clone())
        );
        assert_eq!(
            command_exe(&format!("{} --quiet", bare.display())),
            Some(tool.clone())
        );

        // Nothing on disk to go by: where the program ends is unknown.
        assert_eq!(command_exe(r"C:\Program Files\Gone Vendor\start /x"), None);
        // One token, or a first token that is a file name, is the program.
        assert_eq!(
            command_exe(r"C:\Gone\tool.cmd /x"),
            Some(PathBuf::from(r"C:\Gone\tool.cmd"))
        );
        assert_eq!(
            command_exe(r"C:\Gone\Vendor\start"),
            Some(PathBuf::from(r"C:\Gone\Vendor\start"))
        );
    }

    #[test]
    fn a_program_on_disk_ends_the_line_before_an_exe_in_its_arguments() {
        let dir = crate::backup::TestDir::new("oxidize audit command argument");
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("start.bat");
        fs::write(&script, "@echo off").unwrap();
        let tool = dir.join("tool.exe");
        fs::write(&tool, "MZ").unwrap();
        let app = dir.join("app.exe");

        let line = format!("{} {}", script.display(), app.display());
        assert_eq!(command_exe(&line), Some(script.clone()));
        // Named without its `.exe`, the program still ends before the argument.
        let line = format!("{} --run {}", dir.join("tool").display(), app.display());
        assert_eq!(command_exe(&line), Some(tool.clone()));
    }

    #[test]
    fn a_file_says_who_made_it() {
        let own = windows_dir().join("System32").join("spoolsv.exe");
        assert!(made_by_microsoft(&own), "{:?}", company_of(&own));
        // This test program has no such details, and a missing file says nothing.
        assert!(!made_by_microsoft(&std::env::current_exe().unwrap()));
        assert!(!made_by_microsoft(&windows_dir().join("no such file.exe")));
    }

    #[test]
    fn command_exe_handles_service_prefixes() {
        assert_eq!(
            command_exe(r#""C:\Program Files\Vendor\svc.exe" /run"#),
            Some(PathBuf::from(r"C:\Program Files\Vendor\svc.exe"))
        );
        let sys = command_exe(r"\SystemRoot\System32\svchost.exe -k netsvcs").unwrap();
        assert!(in_windows_dir(&sys));
        assert!(volume_available(&sys));
        assert!(!volume_available(Path::new(r"relative\path")));
        assert_eq!(command_exe(""), None);
        assert_eq!(
            command_exe(r"C:\Program Files\Vendor\svc.exe -k run"),
            Some(PathBuf::from(r"C:\Program Files\Vendor\svc.exe"))
        );
    }

    #[test]
    fn a_bare_name_is_found_where_windows_looks() {
        let dirs = [PathBuf::from(r"C:\W"), PathBuf::from(r"C:\W\System32")];
        let on_disk = [
            PathBuf::from(r"C:\W\System32\tool.exe"),
            PathBuf::from(r"C:\Apps\Foo\foo.exe"),
        ];
        let is_file = |p: &Path| on_disk.iter().any(|f| f == p);
        let app_path =
            |file: &str| (file == "foo.exe").then(|| PathBuf::from(r"C:\Apps\Foo\foo.exe"));
        let find = |exe: &str| find_bare_exe(Path::new(exe), &dirs, app_path, is_file);

        assert_eq!(
            find("tool.exe"),
            Some(PathBuf::from(r"C:\W\System32\tool.exe"))
        );
        // Windows adds the extension.
        assert_eq!(find("tool"), Some(PathBuf::from(r"C:\W\System32\tool.exe")));
        assert_eq!(find("foo.exe"), Some(PathBuf::from(r"C:\Apps\Foo\foo.exe")));
        // Nothing answers: unknown.
        assert_eq!(find("nothing.exe"), None);
        // A path with a folder is not looked up.
        assert_eq!(find(r"C:\Elsewhere\tool.exe"), None);
        assert_eq!(find(r"bin\tool.exe"), None);
    }

    /// An sc run that ended with `code` after printing `stdout`.
    fn sc_exited(code: u32, stdout: &[u8]) -> io::Result<Output> {
        use std::os::windows::process::ExitStatusExt;
        Ok(Output {
            status: std::process::ExitStatus::from_raw(code),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        })
    }

    /// A tool that exits with `code` and writes `stderr`, as schtasks does.
    fn tool_failed(code: u32, stderr: &[u8]) -> io::Result<Output> {
        use std::os::windows::process::ExitStatusExt;
        Ok(Output {
            status: std::process::ExitStatus::from_raw(code),
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
        })
    }

    /// A machine that answers each console tool from `results`, never
    /// running one, and keeps each command line, program first, the flags
    /// it started with and what went to the log.
    struct Fake {
        results: std::vec::IntoIter<io::Result<Output>>,
        ran: Vec<Vec<String>>,
        flags: Vec<u32>,
        pauses: usize,
        logged: Vec<String>,
    }

    impl Fake {
        fn new(results: Vec<io::Result<Output>>) -> Self {
            Fake {
                results: results.into_iter(),
                ran: Vec::new(),
                flags: Vec::new(),
                pauses: 0,
                logged: Vec::new(),
            }
        }
    }

    impl Console for Fake {
        fn run(&mut self, cmd: &mut Command, flags: u32) -> io::Result<Output> {
            let mut line = vec![cmd.get_program().to_string_lossy().into_owned()];
            line.extend(cmd.get_args().map(|a| a.to_string_lossy().into_owned()));
            self.ran.push(line);
            self.flags.push(flags);
            self.results
                .next()
                .expect("a tool ran more often than expected")
        }

        fn pause(&mut self) {
            self.pauses += 1;
        }

        fn log(&mut self, line: &str) {
            self.logged.push(line.to_string());
        }
    }

    /// Remove `name` with sc answering from `results`, never running it.
    /// Returns the outcome and each command line, program first.
    fn remove_service(
        name: &str,
        results: Vec<io::Result<Output>>,
    ) -> (Result<ServiceRemoval>, Vec<Vec<String>>) {
        let mut fake = Fake::new(results);
        let outcome = delete_service_with(name, &mut fake);
        (outcome, fake.ran)
    }

    /// What sc query prints for a service that is no longer there.
    fn no_such_service() -> io::Result<Output> {
        sc_exited(1060, b"[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n\r\n")
    }

    /// What sc query prints for a service that still runs.
    fn still_running() -> io::Result<Output> {
        sc_exited(
            0,
            b"\r\nSERVICE_NAME: Svc\r\n        STATE              : 4  RUNNING\r\n",
        )
    }

    fn sc_line(args: &[&str]) -> Vec<String> {
        let mut line = vec![system32("sc.exe")];
        line.extend(args.iter().map(|a| a.to_string()));
        line
    }

    #[test]
    fn a_running_service_is_stopped_then_deleted() {
        let stop_pending =
            b"\r\nSERVICE_NAME: Svc\r\n        STATE              : 3  STOP_PENDING\r\n";
        let (outcome, ran) = remove_service(
            "Svc",
            vec![
                sc_exited(0, stop_pending),
                sc_exited(0, b"[SC] DeleteService SUCCESS\r\n"),
                no_such_service(),
            ],
        );
        assert_eq!(outcome.unwrap(), ServiceRemoval::Removed);
        assert_eq!(
            ran,
            [
                sc_line(&["stop", "Svc"]),
                sc_line(&["delete", "Svc"]),
                sc_line(&["query", "Svc"])
            ]
        );
        assert!(Path::new(&ran[0][0]).is_absolute(), "{}", ran[0][0]);
        assert!(ran[0][0].to_lowercase().ends_with(r"\system32\sc.exe"));
    }

    #[test]
    fn a_stopping_service_counts_as_removed_once_it_is_gone() {
        let mut fake = Fake::new(vec![
            sc_exited(0, b""),
            sc_exited(0, b""),
            still_running(),
            still_running(),
            no_such_service(),
        ]);
        let outcome = delete_service_with("Svc", &mut fake);
        assert_eq!(outcome.unwrap(), ServiceRemoval::Removed);
        assert_eq!(fake.ran.len(), 5);
        assert_eq!(fake.pauses, 2);
    }

    #[test]
    fn a_service_that_will_not_stop_goes_after_a_restart() {
        let cannot_stop = b"[SC] ControlService FAILED 1052:\r\n\r\nThe requested control is not valid for this service.\r\n\r\n";
        let mut results = vec![
            sc_exited(1052, cannot_stop),
            sc_exited(0, b"[SC] DeleteService SUCCESS\r\n"),
        ];
        results.extend((0..SERVICE_GONE_CHECKS).map(|_| still_running()));
        let mut fake = Fake::new(results);
        let outcome = delete_service_with("Svc", &mut fake);
        assert_eq!(outcome.unwrap(), ServiceRemoval::AfterRestart);
        assert_eq!(fake.ran.len(), 2 + SERVICE_GONE_CHECKS);
        assert_eq!(fake.pauses, SERVICE_GONE_CHECKS - 1);
    }

    #[test]
    fn a_service_already_marked_for_deletion_goes_after_a_restart() {
        let marked = b"[SC] DeleteService FAILED 1072:\r\n\r\nThe specified service has been marked for deletion.\r\n\r\n";
        let mut results = vec![sc_exited(0, b""), sc_exited(1072, marked)];
        results.extend((0..SERVICE_GONE_CHECKS).map(|_| still_running()));
        let (outcome, _) = remove_service("Going", results);
        assert_eq!(outcome.unwrap(), ServiceRemoval::AfterRestart);
    }

    #[test]
    fn a_stopped_service_is_deleted_all_the_same() {
        let not_started =
            b"[SC] ControlService FAILED 1062:\r\n\r\nThe service has not been started.\r\n\r\n";
        let (outcome, ran) = remove_service(
            "Svc",
            vec![
                sc_exited(1062, not_started),
                sc_exited(0, b"[SC] DeleteService SUCCESS\r\n"),
                no_such_service(),
            ],
        );
        assert_eq!(outcome.unwrap(), ServiceRemoval::Removed);
        assert_eq!(ran.len(), 3);
    }

    #[test]
    fn a_failed_stop_still_leads_to_the_delete() {
        let cannot_stop = b"[SC] ControlService FAILED 1052:\r\n\r\nThe requested control is not valid for this service.\r\n\r\n";
        for stop in [
            sc_exited(1052, cannot_stop),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ] {
            let (outcome, ran) = remove_service(
                "Svc",
                vec![
                    stop,
                    sc_exited(0, b"[SC] DeleteService SUCCESS\r\n"),
                    no_such_service(),
                ],
            );
            assert_eq!(outcome.unwrap(), ServiceRemoval::Removed);
            assert_eq!(ran[1], sc_line(&["delete", "Svc"]));
        }
    }

    #[test]
    fn a_service_name_with_spaces_or_quotes_reaches_sc_as_one_argument() {
        for name in [
            "Vendor Update Service",
            r#"Vendor "Quoted" Service"#,
            r#"Ends with a quote""#,
            " padded ",
        ] {
            let (outcome, ran) = remove_service(
                name,
                vec![sc_exited(0, b""), sc_exited(0, b""), no_such_service()],
            );
            outcome.unwrap();
            assert_eq!(
                ran,
                [
                    sc_line(&["stop", name]),
                    sc_line(&["delete", name]),
                    sc_line(&["query", name])
                ],
                "{name}"
            );
        }
    }

    #[test]
    fn a_missing_service_counts_as_removed() {
        let missing = b"[SC] OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n\r\n";
        let (outcome, ran) = remove_service(
            "Gone",
            vec![sc_exited(1060, missing), sc_exited(1060, missing)],
        );
        assert_eq!(outcome.unwrap(), ServiceRemoval::Removed);
        assert_eq!(ran.len(), 2);
    }

    #[test]
    fn access_denied_is_one_plain_sentence_and_sc_output_goes_to_the_log() {
        let denied = b"[SC] OpenService FAILED 5:\r\n\r\nAccess is denied.\r\n\r\n";
        let mut fake = Fake::new(vec![sc_exited(5, denied), sc_exited(5, denied)]);
        let outcome = delete_service_with("Svc", &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Removing the service needs administrator rights."
        );
        assert_eq!(fake.ran.len(), 2);
        assert_eq!(
            fake.logged,
            ["sc delete Svc ended with code 5: [SC] OpenService FAILED 5: Access is denied."]
        );
    }

    #[test]
    fn any_other_sc_failure_is_one_plain_sentence() {
        let invalid = b"[SC] DeleteService FAILED 87:\r\n\r\nThe parameter is incorrect.\r\n\r\n";
        let mut fake = Fake::new(vec![sc_exited(0, b""), sc_exited(87, invalid)]);
        let outcome = delete_service_with("Svc", &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Windows could not remove the service."
        );
        assert_eq!(
            fake.logged,
            ["sc delete Svc ended with code 87: [SC] DeleteService FAILED 87: The parameter is incorrect."]
        );
    }

    #[test]
    fn sc_that_cannot_start_is_one_plain_sentence() {
        let mut fake = Fake::new(vec![
            Err(io::Error::from(io::ErrorKind::NotFound)),
            Err(io::Error::from(io::ErrorKind::NotFound)),
        ]);
        let outcome = delete_service_with("Svc", &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Windows could not remove the service."
        );
        assert_eq!(fake.logged.len(), 1);
        assert!(
            fake.logged[0].starts_with("sc delete Svc could not start: "),
            "{:?}",
            fake.logged
        );
    }

    #[test]
    fn a_task_that_cannot_be_removed_is_one_plain_sentence() {
        let task = r"\Vendor\Updater";
        let mut fake = Fake::new(vec![tool_failed(1, b"ERROR: Access is denied.\r\n")]);
        let outcome = delete_task_with(task, &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Windows could not remove the scheduled task."
        );
        assert_eq!(
            fake.logged,
            [r"schtasks /delete \Vendor\Updater ended with code 1: ERROR: Access is denied."]
        );
        let mut fake = Fake::new(vec![Err(io::Error::from(io::ErrorKind::NotFound))]);
        let outcome = delete_task_with(task, &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Windows could not remove the scheduled task."
        );
        assert!(
            fake.logged[0].starts_with(r"schtasks /delete \Vendor\Updater could not start: "),
            "{:?}",
            fake.logged
        );
    }

    #[test]
    fn a_task_that_cannot_be_put_back_is_one_plain_sentence() {
        let task = r"\Vendor\Updater";
        let xml = Path::new(r"C:\b\t.xml");
        let malformed =
            b"ERROR: The task XML is malformed.\r\n(1,2)::ERROR: incorrect document syntax\r\n";
        let mut fake = Fake::new(vec![tool_failed(1, malformed)]);
        let outcome = import_task_with(task, xml, &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Windows could not put the scheduled task back."
        );
        assert_eq!(
            fake.logged,
            [
                r"schtasks /create \Vendor\Updater ended with code 1: ERROR: The task XML is malformed. (1,2)::ERROR: incorrect document syntax"
            ]
        );
        let mut fake = Fake::new(vec![Err(io::Error::from(io::ErrorKind::NotFound))]);
        let outcome = import_task_with(task, xml, &mut fake);
        assert_eq!(
            format!("{:#}", outcome.unwrap_err()),
            "Windows could not put the scheduled task back."
        );
        assert!(
            fake.logged[0].starts_with(r"schtasks /create \Vendor\Updater could not start: "),
            "{:?}",
            fake.logged
        );
    }

    #[test]
    fn every_console_tool_starts_without_a_window() {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut service = Fake::new(vec![
            sc_exited(0, b""),
            sc_exited(0, b""),
            no_such_service(),
        ]);
        delete_service_with("Svc", &mut service).unwrap();
        let mut task = Fake::new(vec![sc_exited(0, b"")]);
        delete_task_with(r"\Vendor\Updater", &mut task).unwrap();
        let mut import = Fake::new(vec![sc_exited(0, b"")]);
        import_task_with(r"\Vendor\Updater", Path::new(r"C:\b\t.xml"), &mut import).unwrap();
        for fake in [service, task, import] {
            assert_eq!(fake.ran.len(), fake.flags.len());
            for (line, flags) in fake.ran.iter().zip(&fake.flags) {
                assert_eq!(*flags, CREATE_NO_WINDOW, "{line:?}");
            }
        }
    }

    #[test]
    fn text_is_read_in_the_code_page_it_was_written_in() {
        // "Accès refusé." in code pages 437 and 850.
        let french = b"Acc\x8as refus\x82.";
        assert_eq!(code_page_text(french, 437), "Accès refusé.");
        assert_eq!(code_page_text(french, 850), "Accès refusé.");
        assert_eq!(
            code_page_text("Dienst für Updates".as_bytes(), 65001),
            "Dienst für Updates"
        );
        assert_eq!(code_page_text(b"", 850), "");
    }

    #[test]
    fn the_log_reads_what_sc_printed_in_the_oem_code_page() {
        let denied = b"[SC] OpenService FAILED 5:\r\n\r\nAcc\x8as refus\x82.\r\n\r\n";
        let mut fake = Fake::new(vec![sc_exited(5, denied), sc_exited(5, denied)]);
        delete_service_with("Svc", &mut fake).unwrap_err();
        let oem = unsafe { windows::Win32::Globalization::GetOEMCP() };
        assert_eq!(
            fake.logged,
            [format!(
                "sc delete Svc ended with code 5: [SC] OpenService FAILED 5: {}",
                code_page_text(b"Acc\x8as refus\x82.", oem)
            )]
        );
        assert!(!fake.logged[0].contains(char::REPLACEMENT_CHARACTER));
    }

    #[test]
    fn text_with_a_utf16_byte_order_mark_is_read_as_utf16() {
        let wide: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("Accès refusé.".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(code_page_text(&wide, 850), "Accès refusé.");
        assert_eq!(code_page_text(&wide, 1252), "Accès refusé.");
        assert_eq!(
            code_page_text(b"Acc\xe8s refus\xe9.", 1252),
            "Accès refusé."
        );
    }

    #[test]
    fn the_log_reads_what_schtasks_printed_in_the_oem_code_page() {
        let mut fake = Fake::new(vec![tool_failed(1, b"ERREUR: Acc\x8as refus\x82.\r\n")]);
        delete_task_with(r"\Vendor\Updater", &mut fake).unwrap_err();
        let oem = unsafe { windows::Win32::Globalization::GetOEMCP() };
        assert_eq!(
            fake.logged,
            [format!(
                r"schtasks /delete \Vendor\Updater ended with code 1: {}",
                code_page_text(b"ERREUR: Acc\x8as refus\x82.", oem)
            )]
        );
        assert!(!fake.logged[0].contains(char::REPLACEMENT_CHARACTER));
    }

    #[test]
    fn the_window_app_can_take_what_the_tools_said() {
        Machine
            .log(r"schtasks /delete \Vendor\Updater ended with code 1: ERROR: Access is denied.");
        assert_eq!(
            take_tool_log(),
            [r"schtasks /delete \Vendor\Updater ended with code 1: ERROR: Access is denied."]
        );
        assert!(take_tool_log().is_empty());
    }

    #[cfg(windows)]
    fn windows_error(code: windows::Win32::Foundation::WIN32_ERROR) -> windows::core::Error {
        windows::core::Error::from_hresult(code.to_hresult())
    }

    #[cfg(windows)]
    #[test]
    fn a_process_gone_before_it_is_opened_counts_as_closed() {
        use crate::complete::CloseHow;
        use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
        let exe = r"C:\Example\player.exe";
        let mut logged = Vec::new();
        let c = not_opened(
            100,
            exe.into(),
            &windows_error(ERROR_INVALID_PARAMETER),
            &mut |line: &str| logged.push(line.to_string()),
        );
        assert_eq!((c.pid, c.exe.as_str()), (100, exe));
        assert_eq!((c.how, c.error), (CloseHow::Closed, None));
        assert!(logged.is_empty(), "{logged:?}");
    }

    #[cfg(windows)]
    #[test]
    fn a_process_that_cannot_be_opened_is_one_plain_sentence_and_windows_text_goes_to_the_log() {
        use crate::complete::CloseHow;
        use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
        let exe = r"C:\Example\player.exe";
        let denied = windows_error(ERROR_ACCESS_DENIED);
        let said = denied.message();
        let mut logged = Vec::new();
        let c = not_opened(100, exe.into(), &denied, &mut |line: &str| {
            logged.push(line.to_string())
        });
        assert_eq!(
            (c.how, c.error),
            (
                CloseHow::Failed,
                Some("Windows refused access to it.".to_string())
            )
        );
        assert_eq!(
            logged,
            [format!(
                r"OpenProcess C:\Example\player.exe (process 100) failed with 0x80070005: {said}"
            )]
        );
    }

    #[test]
    fn this_process_and_its_parents_are_spared() {
        let parents = std::collections::HashMap::from([(30, 20), (20, 10), (10, 0), (40, 30)]);
        assert_eq!(lineage(30, &parents), [30, 20, 10]);
        // A reused id that points back down is cut off.
        let looped = std::collections::HashMap::from([(5, 6), (6, 5)]);
        assert_eq!(lineage(5, &looped), [5, 6]);
        assert!(same_image(
            Path::new(r"C:\Apps\Example\player.exe"),
            Path::new(r"c:\apps\EXAMPLE\Player.exe")
        ));
    }

    #[test]
    fn running_processes_are_listed_with_their_image() {
        let me = std::env::current_exe().unwrap();
        assert!(
            running_exes().iter().any(|exe| same_image(exe, &me)),
            "{} is not listed",
            me.display()
        );
        assert!(running_processes()
            .iter()
            .all(|p| p.pid != std::process::id()));
    }

    /// Runs on CI only, since it starts a process.
    #[cfg(windows)]
    #[test]
    fn a_started_process_is_listed_with_its_pid_and_image() {
        use std::os::windows::process::CommandExt;
        if std::env::var_os("CI").is_none() {
            return;
        }
        let exe = PathBuf::from(system32("PING.EXE"));
        let mut child = std::process::Command::new(&exe)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let pid = child.id();
        let listed = running_processes();
        let _ = child.kill();
        let _ = child.wait();
        let found = listed.iter().find(|p| p.pid == pid);
        assert!(found.is_some_and(|p| same_image(&p.exe, &exe)), "{found:?}");
    }

    #[test]
    fn xml_unescape() {
        assert_eq!(unescape_xml("a &amp; b &quot;c&quot;"), "a & b \"c\"");
    }

    #[test]
    fn utf16_decoding() {
        let mut bytes = vec![0xFF, 0xFE];
        for u in "hi".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_utf16_or_utf8(&bytes), "hi");
        assert_eq!(decode_utf16_or_utf8(b"plain"), "plain");
    }
}
