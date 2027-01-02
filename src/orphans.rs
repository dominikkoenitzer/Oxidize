//! The sweep for things no installed program owns: folders under the usual
//! roots that no registered program claims, and PATH entries, autostart
//! values, programs registered with a browser, services and tasks whose file
//! no longer exists.
//!
//! Folder ownership is judged from the registry (install folders, uninstall
//! and icon paths), from name and publisher words of installed programs, and
//! from running processes. The result is a list to look at, not a verdict;
//! portable tools and caches of programs without an uninstall entry show up
//! here too.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;

use crate::model::{Confidence, Hive, Leftover, LeftoverKind, Package, Program};
use crate::reach::Reach;
use crate::scanner::{self, again::Seen};
use crate::system;
use crate::util::{self, normalize, significant_tokens};

/// A folder nobody claims.
#[derive(Debug, Clone, Serialize)]
pub struct OrphanFolder {
    pub path: PathBuf,
    pub size_bytes: u64,
    /// Last modification as `YYYY-MM-DD`.
    pub modified: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct OrphanReport {
    pub folders: Vec<OrphanFolder>,
    /// References to files that no longer exist. Safe to remove.
    pub dangling: Vec<Leftover>,
    /// The run is not under the account that is signed in, so what belongs to an account is left out.
    pub machine_only: bool,
}

/// Everything installed programs are known to own.
struct Claims {
    dirs: Vec<PathBuf>,
    words: HashSet<String>,
    names: HashSet<String>,
}

impl Claims {
    fn build(programs: &[Program]) -> Self {
        let mut claims = Self::of(programs);
        // Running processes own their folders too.
        for exe in system::running_exes() {
            if let Some(dir) = exe.parent() {
                if !scanner::is_kept_folder(dir) {
                    claims.dirs.push(dir.to_path_buf());
                }
            }
        }
        claims
    }

    /// What `programs` own by their entries.
    fn of(programs: &[Program]) -> Self {
        let mut dirs = Vec::new();
        let mut words = HashSet::new();
        let mut names = HashSet::new();
        // A program that records `AppData\Local` itself as its folder must
        // not claim everything under it.
        let mut push_dir = |s: &str| {
            let p = PathBuf::from(util::expand_env_vars(s.trim().trim_matches('"')));
            if !p.as_os_str().is_empty() && !scanner::is_kept_folder(&p) {
                dirs.push(p);
            }
        };
        for p in programs {
            if let Some(loc) = &p.install_location {
                push_dir(loc);
            }
            for cmd in [&p.uninstall_string, &p.quiet_uninstall_string]
                .into_iter()
                .flatten()
            {
                for exe in system::command_programs(cmd) {
                    if let Some(dir) = exe.parent() {
                        push_dir(&dir.to_string_lossy());
                    }
                }
            }
            if let Some(icon) = &p.display_icon {
                let without_index = icon.split(',').next().unwrap_or(icon);
                if let Some(dir) =
                    Path::new(util::expand_env_vars(without_index).trim_matches('"')).parent()
                {
                    push_dir(&dir.to_string_lossy());
                }
            }
            names.insert(normalize(&p.display_name));
            words.extend(
                significant_tokens(&p.display_name)
                    .into_iter()
                    .filter(|t| t.len() >= 4),
            );
            if let Some(pubr) = &p.publisher {
                names.insert(normalize(pubr));
                words.extend(
                    significant_tokens(pubr)
                        .into_iter()
                        .filter(|t| t.len() >= 4),
                );
            }
        }
        Claims { dirs, words, names }
    }

    /// Is `folder` owned: does a claimed path sit inside it or contain it, or
    /// does its name belong to an installed program?
    fn owns(&self, folder: &Path) -> bool {
        if self
            .dirs
            .iter()
            .any(|d| system::path_under(d, folder) || system::path_under(folder, d))
        {
            return true;
        }
        let name = folder
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let norm = normalize(&name);
        // A folder named exactly as a program or its publisher is theirs, however short the name.
        if !norm.is_empty() && self.names.contains(&norm) {
            return true;
        }
        // "BraveSoftware" against publisher "Brave Software Inc", "Google"
        // against "Google Chrome": one is a prefix of the other.
        if norm.len() >= 4
            && self
                .names
                .iter()
                .any(|n| n.len() >= 4 && (n.starts_with(&norm) || norm.starts_with(n.as_str())))
        {
            return true;
        }
        significant_tokens(&name)
            .iter()
            .any(|t| self.words.contains(t))
    }
}

/// Does one of these programs or Store apps claim the folder?
pub fn claimed_by(folder: &Path, programs: &[Program], apps: &[Package]) -> bool {
    let mut claims = Claims::of(programs);
    for app in apps {
        for name in [Some(&app.display_name), app.publisher.as_ref()]
            .into_iter()
            .flatten()
        {
            claims.names.insert(normalize(name));
            let words = significant_tokens(name).into_iter();
            claims.words.extend(words.filter(|t| t.len() >= 4));
        }
    }
    claims.owns(folder)
}

fn orphan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push = |p: Option<PathBuf>| {
        if let Some(p) = p {
            if p.is_dir() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    };
    push(scanner::env_dir("ProgramFiles"));
    push(scanner::env_dir("ProgramFiles(x86)"));
    push(scanner::env_dir("ProgramData"));
    push(scanner::env_dir("LOCALAPPDATA"));
    push(scanner::env_dir("LOCALAPPDATA").map(|p| p.join("Programs")));
    push(scanner::env_dir("APPDATA"));
    roots
}

fn modified_date(p: &Path) -> Option<String> {
    let t = std::fs::metadata(p).ok()?.modified().ok()?;
    let dt: chrono::DateTime<chrono::Local> = t.into();
    Some(dt.format("%Y-%m-%d").to_string())
}

/// Folders under the usual roots that no installed program claims.
pub fn unclaimed_folders(programs: &[Program]) -> Vec<OrphanFolder> {
    unclaimed_below(orphan_roots(), programs)
}

fn unclaimed_below(roots: Vec<PathBuf>, programs: &[Program]) -> Vec<OrphanFolder> {
    scanner::forget_guards();
    let mut programs = programs.to_vec();
    programs.extend(scanner::read_other_accounts().programs);
    programs.extend(scanner::read_nameless());
    let claims = Claims::build(&programs);
    let mut out = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if scanner::fs_denied(&name) || name.starts_with('.') {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if scanner::is_protected_path(&path)
                || scanner::path_within_shared_dir(&path)
                || claims.owns(&path)
            {
                continue;
            }
            out.push(OrphanFolder {
                size_bytes: scanner::dir_size(&path),
                modified: modified_date(&path),
                path,
            });
        }
    }
    let reach = Reach::now();
    out.retain(|f| !reach.leaves_out_folder(&f.path));
    out.sort_by_key(|f| std::cmp::Reverse(f.size_bytes));
    out
}

/// A missing folder counts, unless its parent is there and is neither a drive root nor in `roots`.
fn path_folder_gone(dir: &Path, roots: &[PathBuf]) -> bool {
    if !dir.is_absolute() || !system::is_missing(dir) || !system::volume_available(dir) {
        return false;
    }
    let Some(parent) = dir.parent().filter(|p| !system::is_missing(p)) else {
        return true;
    };
    // The same folder may be spelled with slashes, dots or a short name.
    let real = parent.canonicalize().ok();
    let name = parent.to_string_lossy();
    parent.parent().is_none()
        || real.as_deref().is_some_and(|p| p.parent().is_none())
        || roots.iter().any(|r| {
            system::same_path_entry(&name, &r.to_string_lossy())
                || (real.is_some() && r.canonicalize().ok() == real)
        })
}

/// PATH entries, autostart values, programs registered with a browser, services
/// and tasks pointing at files that are gone, and the empty uninstall entries
/// of removed Steam games.
pub fn dangling_references() -> Vec<Leftover> {
    let mut out = scanner::bare_steam_entries();

    let mut roots = orphan_roots();
    roots.extend(scanner::env_dir("USERPROFILE"));
    for hive in [Hive::CurrentUser, Hive::LocalMachine] {
        for entry in system::path_entries(hive) {
            let dir = PathBuf::from(util::expand_env_vars(&entry));
            if !path_folder_gone(&dir, &roots) {
                continue;
            }
            if hive == Hive::LocalMachine && per_user(&entry) {
                continue;
            }
            let item = Leftover::path_entry(hive, entry, Confidence::High, "folder does not exist");
            out.push(while_gone(item, &dir));
        }
    }

    const RUN_KEYS: &[(Hive, &str)] = &[
        (
            Hive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            Hive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            Hive::LocalMachine,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];
    for (hive, base) in RUN_KEYS {
        for (name, data) in crate::registry::enum_string_values(*hive, base) {
            let Some(exe) = system::command_exe(&data) else {
                continue;
            };
            if *hive == Hive::LocalMachine && per_user(&data) {
                continue;
            }
            if exe.is_absolute() && system::is_missing(&exe) && system::volume_available(&exe) {
                let item = Leftover::reg_value(
                    *hive,
                    *base,
                    name,
                    Confidence::High,
                    "autostart, file does not exist",
                );
                out.push(while_gone(item, &exe));
            }
        }
    }

    out.extend(dangling_hosts(&scanner::messaging_hosts()));

    for svc in system::services() {
        let Some(exe) = &svc.exe else { continue };
        if exe.is_absolute()
            && system::is_missing(exe)
            && system::volume_available(exe)
            && !system::in_windows_dir(exe)
        {
            let item = Leftover::service(
                svc.name,
                &exe.to_string_lossy(),
                Confidence::High,
                "file does not exist",
            );
            out.push(while_gone(item, exe));
        }
    }

    for task in system::scheduled_tasks() {
        let Some(exe) = &task.exe else { continue };
        if task_gone(&task) && !system::task_has_more_actions(&task.file) {
            let item = Leftover::task(
                task.name,
                &exe.to_string_lossy(),
                Confidence::High,
                "file does not exist",
            );
            out.push(while_gone(item, exe));
        }
    }

    let reach = Reach::now();
    out.retain(|l| !reach.leaves_out(l));
    out
}

/// The entries whose manifest is gone. The browser can start nothing through them.
fn dangling_hosts(hosts: &[scanner::MessagingHost]) -> Vec<Leftover> {
    hosts
        .iter()
        .filter(|h| {
            system::is_missing(&h.manifest)
                && system::volume_available(&h.manifest)
                && !system::in_windows_dir(&h.manifest)
                && !(h.hive == Hive::LocalMachine && per_user(&h.raw))
        })
        .map(|h| {
            let reason = "registered with a browser, file does not exist";
            let item = Leftover::reg_key(h.hive, &h.key, Confidence::High, reason);
            while_gone(item, &h.manifest)
        })
        .collect()
}

/// `item`, which goes only while `gone` is not there: it is looked at once more right before.
fn while_gone(mut item: Leftover, gone: &std::path::Path) -> Leftover {
    item.seen = Some(Arc::new(Seen::of_gone(gone.to_path_buf())));
    item
}

/// Does a command or folder of the whole machine name a per-user folder? Windows expands it for each account, so it can be there for another one.
fn per_user(raw: &str) -> bool {
    const PER_USER: &[&str] = &[
        "%localappdata%",
        "%appdata%",
        "%userprofile%",
        "%homepath%",
        "%temp%",
        "%tmp%",
        "%username%",
        // Also %OneDriveConsumer% and %OneDriveCommercial%.
        "%onedrive",
    ];
    let raw = raw.to_lowercase();
    PER_USER.iter().any(|v| raw.contains(v))
}

/// Is the file a task runs gone? A command in a per-user folder is expanded
/// for the task's own account, which may be another user's, so it never is.
fn task_gone(task: &system::TaskInfo) -> bool {
    let Some(exe) = &task.exe else { return false };
    !task.command.as_deref().is_some_and(per_user)
        && exe.is_absolute()
        && system::is_missing(exe)
        && system::volume_available(exe)
        && !system::in_windows_dir(exe)
}

pub fn sweep(programs: &[Program]) -> OrphanReport {
    OrphanReport {
        folders: unclaimed_folders(programs),
        dangling: dangling_references(),
        machine_only: Reach::now().machine_only(),
    }
}

/// Folders as leftovers, for callers that want one list type.
pub fn folder_leftovers(report: &OrphanReport) -> Vec<Leftover> {
    report
        .folders
        .iter()
        .map(|f| {
            Leftover::fs(
                LeftoverKind::Directory,
                f.path.clone(),
                Confidence::Low,
                "no installed program claims it",
                Some(f.size_bytes),
                f.size_bytes == 0,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(tag: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("oxidize_orphans_path_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    #[test]
    fn a_short_name_claims_the_folder_named_exactly_after_it() {
        use crate::model::{RegistrySource, RegistryView};
        let zed = Program {
            registry_key: "zed".to_string(),
            source: RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
            display_name: "Zed".to_string(),
            display_version: None,
            publisher: Some("Ixo".to_string()),
            install_date: None,
            install_location: Some(r"C:\Users\me\AppData\Local\Programs\Zed".to_string()),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        };
        let programs = [zed];
        for folder in [
            r"C:\Users\me\AppData\Local\Zed",
            r"C:\Users\me\AppData\Roaming\zed",
            r"C:\ProgramData\Ixo",
        ] {
            assert!(claimed_by(Path::new(folder), &programs, &[]), "{folder}");
        }
        // Only the whole name: a short word inside another name claims nothing.
        for folder in [
            r"C:\Users\me\AppData\Local\Zedra",
            r"C:\ProgramData\Ixo Tools Two",
        ] {
            assert!(!claimed_by(Path::new(folder), &programs, &[]), "{folder}");
        }
    }

    #[test]
    fn a_browser_entry_dangles_only_when_its_manifest_is_gone() {
        let base = scratch("host");
        let there = base.0.join("there.json");
        std::fs::write(&there, "{}").unwrap();
        let host = |hive, name: &str, raw: &str| scanner::MessagingHost {
            hive,
            key: format!(r"Software\Example\NativeMessagingHosts\{name}"),
            raw: raw.to_string(),
            manifest: PathBuf::from(util::expand_env_vars(raw)),
        };
        let gone = base.0.join("Quillmark Trial").join("host.json");
        let windows = system::windows_dir().join("zz-quillmark-host.json");
        let for_each = r"%LOCALAPPDATA%\zz-quillmark\host.json";
        let hosts = [
            host(Hive::CurrentUser, "gone", &gone.to_string_lossy()),
            host(Hive::CurrentUser, "there", &there.to_string_lossy()),
            host(Hive::CurrentUser, "windows", &windows.to_string_lossy()),
            host(Hive::LocalMachine, "account", for_each),
        ];
        let found = dangling_hosts(&hosts);
        let keys: Vec<_> = found.iter().filter_map(|l| l.subpath.as_deref()).collect();
        assert_eq!(keys, [hosts[0].key.as_str()]);
        assert_eq!(found[0].confidence, Confidence::High);
        assert!(found[0].seen.is_some());
    }

    #[test]
    fn a_run_by_another_account_lists_no_folder_of_an_account() {
        let base = scratch("reach");
        let roots = || vec![base.0.join("mara"), base.0.join("shared")];
        for root in roots() {
            std::fs::create_dir_all(root.join("Zzquillmark")).unwrap();
        }
        assert_eq!(unclaimed_below(roots(), &[]).len(), 2);
        let _run = crate::reach::test_machine_only(vec![base.0.join("mara")]);
        let found = unclaimed_below(roots(), &[]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, base.0.join("shared").join("Zzquillmark"));
    }

    #[test]
    fn a_command_of_the_whole_machine_in_a_per_user_folder_may_be_another_accounts() {
        assert!(per_user(r#""%LocalAppData%\Harbor\harbor.exe" /quiet"#));
        assert!(per_user(r"%USERPROFILE%\bin"));
        assert!(!per_user(r"%ProgramFiles%\Harbor\harbor.exe"));
    }

    #[test]
    fn a_task_run_from_a_users_own_folder_is_never_gone() {
        let raw = r"%LOCALAPPDATA%\oxidize_orphans_task_gone\Updater.exe";
        let task = system::TaskInfo {
            name: r"\Example Updater Task-S-1-5-21-1".to_string(),
            file: PathBuf::new(),
            command: Some(raw.to_string()),
            exe: Some(PathBuf::from(util::expand_env_vars(raw))),
        };
        assert!(!task.exe.as_ref().unwrap().exists());
        assert!(!task_gone(&task));
        for raw in [
            r"C:\Users\%USERNAME%\oxidize_orphans_task_gone\Updater.exe",
            r"%OneDriveCommercial%\oxidize_orphans_task_gone\Updater.exe",
        ] {
            let other = system::TaskInfo {
                command: Some(raw.to_string()),
                exe: Some(std::env::temp_dir().join(r"oxidize_orphans_task_gone\Updater.exe")),
                ..task.clone()
            };
            assert!(!task_gone(&other), "{raw}");
        }
        let machine = system::TaskInfo {
            command: None,
            exe: Some(std::env::temp_dir().join(r"oxidize_orphans_task_gone\Updater.exe")),
            ..task
        };
        assert!(task_gone(&machine));
    }

    #[test]
    fn a_folder_not_made_yet_inside_a_program_folder_is_not_gone() {
        let root = scratch("not_made");
        std::fs::create_dir(root.0.join("sdk")).unwrap();
        let tools = root.0.join("sdk").join("tools");
        assert!(!path_folder_gone(&tools, std::slice::from_ref(&root.0)));
    }

    #[test]
    fn a_folder_whose_program_folder_is_gone_is_gone() {
        let root = scratch("program_gone");
        let bin = root.0.join("app").join("bin");
        assert!(path_folder_gone(&bin, std::slice::from_ref(&root.0)));
    }

    #[test]
    fn a_missing_program_folder_right_under_a_root_is_gone() {
        let root = scratch("under_root");
        let app = root.0.join("app");
        assert!(path_folder_gone(&app, std::slice::from_ref(&root.0)));
        let spelled = PathBuf::from(format!("{}\\", root.0.display()).to_uppercase());
        assert!(path_folder_gone(&app, &[spelled]));
    }

    #[test]
    fn a_missing_program_folder_spelled_another_way_is_still_gone() {
        let root = scratch("spelled");
        std::fs::create_dir(root.0.join("sdk")).unwrap();
        let roots = std::slice::from_ref(&root.0);
        let slashes = PathBuf::from(root.0.join("app").to_string_lossy().replace('\\', "/"));
        assert!(path_folder_gone(&slashes, roots));
        let dots = root.0.join("sdk").join("..").join("app");
        assert!(path_folder_gone(&dots, roots));
    }

    #[test]
    fn a_missing_folder_right_under_a_drive_root_is_gone() {
        let drive = std::env::temp_dir()
            .ancestors()
            .last()
            .unwrap()
            .to_path_buf();
        let dir = drive.join(format!("oxidize_orphans_path_drive_{}", std::process::id()));
        assert!(!dir.exists());
        assert!(path_folder_gone(&dir, &[]));
    }

    #[test]
    fn a_folder_that_is_there_is_never_gone() {
        let root = scratch("there");
        let tools = root.0.join("sdk").join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        assert!(!path_folder_gone(&root.0.join("sdk"), &[]));
        assert!(!path_folder_gone(&tools, std::slice::from_ref(&root.0)));
    }

    /// A folder the current user may not look into, opened again when the test ends.
    struct Locked(PathBuf);

    impl Locked {
        fn new(dir: &Path) -> Locked {
            let user = std::env::var("USERNAME").unwrap();
            let out = std::process::Command::new("icacls")
                .arg(dir)
                .args(["/deny", &format!("{user}:(OI)(CI)(RX)")])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            Locked(dir.to_path_buf())
        }
    }

    impl Drop for Locked {
        fn drop(&mut self) {
            let user = std::env::var("USERNAME").unwrap_or_default();
            let _ = std::process::Command::new("icacls")
                .arg(&self.0)
                .args(["/remove:d", &user])
                .output();
        }
    }

    #[test]
    fn a_path_that_cannot_be_looked_at_is_not_missing() {
        let root = crate::backup::TestDir::new("oxidize_orphans_denied_test");
        let locked = root.join("Locked");
        std::fs::create_dir_all(locked.join("Tools")).unwrap();
        std::fs::write(locked.join(r"Tools\app.exe"), b"MZ").unwrap();
        let _lock = Locked::new(&locked);
        let exe = locked.join(r"Tools\app.exe");
        // `exists` says false for both; only `try_exists` tells them apart.
        assert!(!exe.exists());
        assert!(!system::is_missing(&exe));
        assert!(!path_folder_gone(&locked.join("Tools"), &[]));
        // A folder that is gone inside one that cannot be read keeps its entry too.
        assert!(!path_folder_gone(&locked.join(r"Tools\bin"), &[]));
        assert!(system::is_missing(&root.join(r"Gone\app.exe")));
    }
}
