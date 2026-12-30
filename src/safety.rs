//! Administrator detection, self-elevation, and the one function every
//! leftover is deleted through.
//!
//! Leftovers are only ever deleted through [`remove_leftovers`], the folders
//! of removed programs that `oxidize clean` finds included. A dry run changes
//! nothing, registry keys are exported before deletion, files are quarantined
//! rather than destroyed, and everything removed is written to a manifest that
//! `oxidize restore` can replay.
//!
//! Two other paths delete. The guarded Store-app removal in `packages.rs` is
//! carried out by Windows. The rest of `clean` deletes temporary files, crash
//! dumps, browser caches and Recycle Bin items directly, each checked again
//! right before it goes, and `clean --traces` clears Windows' lists of recent
//! use; none of these can be put back.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::backup::BackupSession;
use crate::documents::{self, Document};
use crate::model::{Leftover, LeftoverKind};
use crate::reach::{Reach, LEFT_OUT};
use crate::scanner;
use crate::scanner::again::{Again, Installed};
use crate::{clean, registry, system};

#[derive(Debug, Clone, Copy)]
pub struct SafetyContext {
    pub dry_run: bool,
    /// True with `--backup`. Off by default: removals are then permanent.
    pub make_backups: bool,
    /// True where the parent is someone's own folder, such as a project
    /// whose build output goes.
    pub keep_emptied_parents: bool,
}

#[derive(Debug, Clone)]
pub enum ItemStatus {
    Removed,
    /// A service Windows only marked for deletion: it goes at the next restart.
    RemovedAfterRestart,
    AlreadyGone,
    Failed(String),
    /// A dry run: the item would be removed.
    WouldRemove,
    /// It stays, as it is no longer what the list showed.
    Changed,
    /// Documents of a person's in it stay, and it with them; the rest of it goes.
    DocumentsKept(Vec<Document>),
}

/// Why an item with [`ItemStatus::Changed`] stays.
pub const CHANGED: &str = "changed since it was shown";

#[derive(Debug, Clone)]
pub struct ItemOutcome {
    pub path: String,
    pub kind: LeftoverKind,
    pub status: ItemStatus,
}

#[derive(Debug, Default, Clone)]
pub struct DeletionOutcome {
    pub attempted: usize,
    pub deleted: usize,
    pub skipped: usize,
    pub failed: usize,
    /// Items that stay because they changed since they were shown. No failure.
    pub kept: usize,
    /// The documents of a person's that stay, each once. Only [`remove_documents`] takes them.
    pub documents: Vec<Document>,
    pub backup_dir: Option<PathBuf>,
    pub backup_name: Option<String>,
    pub items: Vec<ItemOutcome>,
    /// Vendor folders that were left empty and removed too.
    pub emptied_parents: Vec<PathBuf>,
    /// Vendor registry keys that were left empty and removed too.
    pub emptied_keys: Vec<String>,
    /// Nothing was touched: every item only says it would be removed.
    pub dry_run: bool,
    /// Backups were off, so what went (or would go) is gone for good.
    pub permanent: bool,
}

impl DeletionOutcome {
    /// Did this item stay on purpose: changed since it was shown, or for the documents in it?
    pub fn stayed(&self, item: &Leftover) -> bool {
        self.items.iter().any(|i| {
            matches!(i.status, ItemStatus::Changed | ItemStatus::DocumentsKept(_))
                && i.kind == item.kind
                && i.path.eq_ignore_ascii_case(&item.path)
        })
    }

    /// Count a later removal in with this one. The backup stays this one's
    /// unless only the later one made one.
    pub fn absorb(&mut self, later: DeletionOutcome) {
        self.attempted += later.attempted;
        self.deleted += later.deleted;
        self.skipped += later.skipped;
        self.failed += later.failed;
        self.kept += later.kept;
        documents::add(&mut self.documents, later.documents);
        self.items.extend(later.items);
        self.emptied_parents.extend(later.emptied_parents);
        self.emptied_keys.extend(later.emptied_keys);
        self.permanent |= later.permanent;
        self.take_backup(later.backup_dir, later.backup_name);
    }

    fn take_backup(&mut self, dir: Option<PathBuf>, name: Option<String>) {
        if self.backup_dir.is_none() {
            self.backup_dir = dir;
            self.backup_name = name;
        }
    }

    /// Count the removal of the documents in with this one: what stayed for them is judged anew.
    pub fn absorb_documents(&mut self, later: DeletionOutcome) {
        for now in later.items {
            let before = self.items.iter_mut().find(|i| {
                matches!(i.status, ItemStatus::DocumentsKept(_))
                    && i.kind == now.kind
                    && i.path == now.path
            });
            if let Some(before) = before {
                *before = now;
            }
        }
        self.attempted += later.attempted;
        self.deleted += later.deleted;
        self.skipped += later.skipped;
        self.failed += later.failed;
        self.kept += later.kept;
        self.documents = later.documents;
        self.emptied_parents.extend(later.emptied_parents);
        self.take_backup(later.backup_dir, later.backup_name);
    }
}

/// A removal refused because backups are on and the backup folder could not
/// be made. Its text is the command line's; the window words it its own way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRefused {
    /// Why the folder could not be made.
    pub reason: String,
}

impl BackupRefused {
    /// The refusal that stopped a removal, if that is what `e` is.
    pub fn of(e: &anyhow::Error) -> Option<&BackupRefused> {
        e.downcast_ref()
    }

    /// The refusal for someone in the window, who has no flag to pass but
    /// has the setting.
    pub fn window_text(&self) -> String {
        "The backup folder could not be made. To delete without a backup, turn off \
         \"Back up before deleting\"."
            .to_string()
    }
}

impl std::fmt::Display for BackupRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "could not create the backup folder ({}); refusing to delete without a backup. \
             Leave out --backup to delete anyway.",
            self.reason
        )
    }
}

impl std::error::Error for BackupRefused {}

// Elevation
// ---------

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Relaunch the current process through the shell "runas" verb (UAC prompt),
/// forwarding our arguments, without waiting for it. Exit after this
/// returns `Ok`.
#[cfg(windows)]
pub fn relaunch_elevated() -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let list = crate::clean::protect::users_list_path();
    let process = shell_runas(&elevated_params(list.as_deref(), None, &args))?;
    unsafe {
        let _ = CloseHandle(process);
    }
    Ok(())
}

/// Run this command line again as administrator (UAC prompt) and wait for
/// it. With `result_file` the elevated run writes its stdout there. Returns
/// the run's exit code.
#[cfg(windows)]
pub fn run_elevated(result_file: Option<&Path>) -> Result<i32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let list = crate::clean::protect::users_list_path();
    let process = shell_runas(&elevated_params(list.as_deref(), result_file, &args))?;
    let mut code = 1u32;
    let read = unsafe {
        WaitForSingleObject(process, INFINITE);
        let read = GetExitCodeProcess(process, &mut code);
        let _ = CloseHandle(process);
        read
    };
    read.context("reading the exit code of the elevated run")?;
    Ok(code as i32)
}

/// Start this program through the "runas" verb with `params` and return
/// its process handle. A declined UAC prompt is [`Failure::cancelled`].
#[cfg(windows)]
fn shell_runas(params: &str) -> Result<windows::Win32::Foundation::HANDLE> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::ERROR_CANCELLED;
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_NORMAL;

    let wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
    let exe = std::env::current_exe().context("resolving current executable path")?;
    let exe_w = wide(exe.as_os_str());
    let params_w = wide(OsStr::new(params));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: if params.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params_w.as_ptr())
        },
        nShow: SW_NORMAL.0,
        ..Default::default()
    };
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        if e.code() == ERROR_CANCELLED.to_hresult() {
            return Err(
                crate::exit::Failure::cancelled("the UAC prompt was declined", false).into(),
            );
        }
        bail!("could not relaunch elevated: {e}");
    }
    if info.hProcess.is_invalid() {
        bail!("could not relaunch elevated: Windows returned no process");
    }
    Ok(info.hProcess)
}

/// The arguments of an elevated run: the user's protected list first, then the result file, so both come before the subcommand and any `--`, then ours unchanged but for a list handed to this run, which the new one replaces.
#[cfg(windows)]
fn elevated_params(list: Option<&Path>, result_file: Option<&Path>, args: &[String]) -> String {
    let mut all = Vec::with_capacity(args.len() + 4);
    if let Some(path) = list {
        all.push(quote_arg("--protected-list"));
        all.push(quote_arg(&path.to_string_lossy()));
    }
    if let Some(path) = result_file {
        all.push(quote_arg("--result-file"));
        all.push(quote_arg(&path.to_string_lossy()));
    }
    let mut rest = args.iter();
    let mut ours = true;
    while let Some(a) = rest.next() {
        // After `--` every argument is a name of the command's own.
        ours &= a != "--";
        if ours && a == "--protected-list" && list.is_some() {
            rest.next();
            continue;
        }
        all.push(quote_arg(a));
    }
    all.join(" ")
}

/// Start of the name of every file an elevated run writes its output to.
const RESULT_FILE_PREFIX: &str = "oxidize-elevated-";

/// New empty files in `%TEMP%` for an elevated run's stdout and stderr.
/// Returns the stdout file; [`error_file`] names the other.
pub fn new_result_file() -> Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let name = format!("{RESULT_FILE_PREFIX}{}-{stamp}.out", std::process::id());
    let path = std::env::temp_dir().join(name);
    for file in [path.clone(), error_file(&path)] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .with_context(|| format!("creating {}", file.display()))?;
    }
    Ok(path)
}

/// The stderr file next to a result file.
pub fn error_file(result_file: &Path) -> PathBuf {
    result_file.with_extension("err")
}

/// Whether `path` is named like a file [`new_result_file`] makes. An
/// elevated run writes to no other.
pub fn is_result_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(RESULT_FILE_PREFIX) && n.ends_with(".out"))
}

/// Send this process's stdout to `path`, an existing result file, and its
/// stderr to the [`error_file`] next to it. Call it before anything is
/// printed. Rust's stdout and stderr ask Windows for the handle on every
/// write, so `println!` and `eprintln!` follow.
#[cfg(windows)]
pub fn send_output_to(path: &Path) -> Result<()> {
    use windows::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

    if !is_result_file(path) {
        bail!("{} is not a result file", path.display());
    }
    redirect(STD_OUTPUT_HANDLE, path)?;
    redirect(STD_ERROR_HANDLE, &error_file(path))
}

/// Point one standard handle at an existing file, which stays open until
/// the process ends.
#[cfg(windows)]
fn redirect(which: windows::Win32::System::Console::STD_HANDLE, path: &Path) -> Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::SetStdHandle;

    let file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let handle = HANDLE(file.into_raw_handle());
    unsafe { SetStdHandle(which, handle) }
        .with_context(|| format!("redirecting output to {}", path.display()))
}

#[cfg(not(windows))]
pub fn run_elevated(_result_file: Option<&Path>) -> Result<i32> {
    bail!("elevation is only supported on Windows")
}

#[cfg(not(windows))]
pub fn send_output_to(_path: &Path) -> Result<()> {
    bail!("redirecting output is only supported on Windows")
}

/// Quote one argument so `CommandLineToArgvW` parses it back unchanged.
#[cfg(windows)]
fn quote_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .bytes()
            .any(|b| b == b' ' || b == b'\t' || b == b'"' || b == b'\\');
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(not(windows))]
pub fn relaunch_elevated() -> Result<()> {
    bail!("elevation is only supported on Windows")
}

/// Does any of these items need administrator rights to remove?
pub fn needs_elevation(items: &[Leftover]) -> bool {
    items.iter().any(|l| match l.kind {
        LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::PathEntry => {
            l.hive == Some(crate::model::Hive::LocalMachine)
        }
        LeftoverKind::Service | LeftoverKind::FirewallRule => true,
        LeftoverKind::ScheduledTask => true,
        LeftoverKind::File | LeftoverKind::Directory => {
            let p = Path::new(&l.path);
            [
                "ProgramFiles",
                "ProgramFiles(x86)",
                "ProgramW6432",
                "ProgramData",
            ]
            .iter()
            .filter_map(|v| scanner::env_dir(v))
            .any(|root| system::path_under(p, &root))
        }
    })
}

// The one destructive choke point
// -------------------------------

/// Remove the given leftovers under the safety context.
pub fn remove_leftovers(
    items: &[Leftover],
    program_label: &str,
    ctx: &SafetyContext,
) -> Result<DeletionOutcome> {
    remove_leftovers_into(items, program_label, ctx, None)
}

/// [`remove_leftovers`], adding to the backup at `backup` when one is given
/// instead of starting a new one.
pub fn remove_leftovers_into(
    items: &[Leftover],
    program_label: &str,
    ctx: &SafetyContext,
    backup: Option<&Path>,
) -> Result<DeletionOutcome> {
    remove_as_shown(items, program_label, ctx, backup, &Installed::now)
}

/// Remove the documents `earlier` left, after a yes that was only about them, into the same backup: exactly these, then the folders they leave empty. Whatever came since stays.
pub fn remove_documents(
    items: &[Leftover],
    program_label: &str,
    ctx: &SafetyContext,
    earlier: &DeletionOutcome,
) -> Result<DeletionOutcome> {
    let theirs = items.iter().filter(|l| {
        earlier.items.iter().any(|i| {
            matches!(i.status, ItemStatus::DocumentsKept(_)) && i.kind == l.kind && i.path == l.path
        })
    });
    let agreed = documents::agree(theirs.cloned().collect(), &earlier.documents);
    remove_leftovers_into(&agreed, program_label, ctx, earlier.backup_dir.as_deref())
}

/// The removal itself. `installed` reads what is installed now, once, to ask each item again whose it is.
pub(crate) fn remove_as_shown(
    items: &[Leftover],
    program_label: &str,
    ctx: &SafetyContext,
    backup: Option<&Path>,
    installed: &dyn Fn() -> Result<Installed>,
) -> Result<DeletionOutcome> {
    let mut outcome = DeletionOutcome {
        permanent: !ctx.make_backups,
        ..DeletionOutcome::default()
    };
    if items.is_empty() {
        return Ok(outcome);
    }
    scanner::forget_guards();
    let again = Again::new(items, installed)?;
    let reach = Reach::now();

    if ctx.dry_run {
        outcome.dry_run = true;
        // What the protected list keeps is shown as kept, never as going.
        outcome.items = items
            .iter()
            .map(|l| ItemOutcome {
                path: l.path.clone(),
                kind: l.kind,
                status: match kept_reason(l, &reach) {
                    Some(why) => ItemStatus::Failed(why),
                    None if again.changed(l) => ItemStatus::Changed,
                    None => match documents::split(l) {
                        Err(e) => ItemStatus::Failed(crate::util::plain_reason(e.as_ref())),
                        Ok(parts) if parts.stay.is_empty() => ItemStatus::WouldRemove,
                        Ok(parts) => ItemStatus::DocumentsKept(parts.stay),
                    },
                },
            })
            .collect();
        for i in &outcome.items {
            if let ItemStatus::DocumentsKept(stay) = &i.status {
                documents::add(&mut outcome.documents, stay.clone());
            }
        }
        let changed = |i: &&ItemOutcome| matches!(i.status, ItemStatus::Changed);
        outcome.kept = outcome.items.iter().filter(changed).count();
        // What stays for its documents, or because it is kept, is not among what would go.
        let staying = |i: &&ItemOutcome| {
            matches!(
                i.status,
                ItemStatus::DocumentsKept(_) | ItemStatus::Failed(_)
            )
        };
        outcome.attempted =
            items.len() - outcome.kept - outcome.items.iter().filter(staying).count();
        // What changed stays, as in the real run, and keeps its folder or key.
        (outcome.emptied_parents, outcome.emptied_keys) =
            would_empty_but(items, ctx.keep_emptied_parents, &|l| again.changed(l));
        return Ok(outcome);
    }

    // With backups on, failing to create the backup folder aborts. There is
    // no fall-through to an unbacked deletion; backups are on only by choice.
    let mut session = if ctx.make_backups {
        let session = match backup {
            Some(dir) => BackupSession::resume(dir, program_label),
            None => BackupSession::new(program_label),
        };
        match session {
            Ok(session) => Some(session),
            Err(e) => bail!(BackupRefused {
                reason: format!("{e:#}")
            }),
        }
    } else {
        None
    };

    // Tasks are looked up once so their XML can be copied before deletion.
    let tasks = if items.iter().any(|l| l.kind == LeftoverKind::ScheduledTask) {
        system::scheduled_tasks()
    } else {
        Vec::new()
    };

    // Only what a look right before the removal foresees as emptied goes after
    // it: that is what the dry run and the question showed.
    let (foreseen_folders, foreseen_keys) = would_empty(items, ctx.keep_emptied_parents);
    let mut removed_fs: Vec<PathBuf> = Vec::new();
    let mut removed_keys: Vec<(crate::model::Hive, String)> = Vec::new();
    for item in items {
        // Asked for each item when its turn comes: a long batch takes minutes.
        if again.changed(item) {
            outcome.kept += 1;
            outcome.items.push(ItemOutcome {
                path: item.path.clone(),
                kind: item.kind,
                status: ItemStatus::Changed,
            });
            continue;
        }
        let removal = remove_but_documents(item, session.as_mut(), &tasks, &reach);
        if let Ok(ItemStatus::DocumentsKept(stay)) = &removal {
            documents::add(&mut outcome.documents, stay.clone());
            outcome.items.push(ItemOutcome {
                path: item.path.clone(),
                kind: item.kind,
                status: ItemStatus::DocumentsKept(stay.clone()),
            });
            continue;
        }
        if matches!(removal, Ok(ItemStatus::Changed)) {
            outcome.kept += 1;
            outcome.items.push(ItemOutcome {
                path: item.path.clone(),
                kind: item.kind,
                status: ItemStatus::Changed,
            });
            continue;
        }
        outcome.attempted += 1;
        let status = match removal {
            Ok(ItemStatus::AlreadyGone) => {
                outcome.skipped += 1;
                ItemStatus::AlreadyGone
            }
            Ok(status) => {
                outcome.deleted += 1;
                if matches!(item.kind, LeftoverKind::File | LeftoverKind::Directory)
                    && !ctx.keep_emptied_parents
                {
                    removed_fs.push(PathBuf::from(&item.path));
                }
                if item.kind == LeftoverKind::RegistryKey {
                    if let (Some(hive), Some(subpath)) = (item.hive, item.subpath.as_deref()) {
                        removed_keys.push((hive, subpath.to_string()));
                    }
                }
                status
            }
            Err(e) => {
                outcome.failed += 1;
                ItemStatus::Failed(crate::util::plain_reason(e.as_ref()))
            }
        };
        outcome.items.push(ItemOutcome {
            path: item.path.clone(),
            kind: item.kind,
            status,
        });
    }

    // A vendor folder that only held this product is now empty. Removing an
    // empty folder needs no backup; it is recorded so restore recreates it.
    for p in removed_fs {
        if let Some(parent) = p.parent() {
            if foreseen_folders.iter().any(|f| f == parent)
                && may_remove_emptied(parent)
                && clean::protect::refusal(parent, false).is_none()
                && std::fs::remove_dir(parent).is_ok()
            {
                outcome.emptied_parents.push(parent.to_path_buf());
            }
        }
    }

    // The same for a vendor key that held nothing but this product. The
    // product's own .reg backup recreates the parent on restore.
    for (hive, subpath) in removed_keys {
        let foreseen = |parent: &String| {
            let name = format!("{}\\{}", hive.short_name(), parent);
            foreseen_keys.iter().any(|k| k.eq_ignore_ascii_case(&name))
        };
        if let Some(parent) = empty_vendor_key(hive, &subpath).filter(foreseen) {
            if registry::delete_key_tree(hive, &parent).is_ok() {
                outcome
                    .emptied_keys
                    .push(format!("{}\\{}", hive.short_name(), parent));
            }
        }
    }

    // A backup with no entry cannot be restored, so it is not named.
    if let Some(s) = &session {
        if s.has_entries() {
            outcome.backup_dir = Some(s.root().to_path_buf());
            outcome.backup_name = Some(s.name());
        } else {
            s.discard_if_unused();
        }
    }
    Ok(outcome)
}

/// The folders and vendor keys the real run removes at the end because
/// removing `items` leaves them empty, named the way the real run names
/// them. Only an item that is there counts, as only that one is removed.
pub fn would_empty(items: &[Leftover], keep_emptied_parents: bool) -> (Vec<PathBuf>, Vec<String>) {
    would_empty_but(items, keep_emptied_parents, &|_| false)
}

/// [`would_empty`], with the items `stays` names left where they are as well.
fn would_empty_but(
    items: &[Leftover],
    keep_emptied_parents: bool,
    stays: &dyn Fn(&Leftover) -> bool,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut folders = if keep_emptied_parents {
        Vec::new()
    } else {
        would_empty_folders(items, &system::user_file_folders())
    };
    let mut keys = would_empty_keys(items);
    // What no removal takes stays in its folder or key, so that one is not left empty.
    let reach = Reach::now();
    let kept: Vec<&Leftover> = items
        .iter()
        .filter(|l| stays(l) || kept_reason(l, &reach).is_some())
        .collect();
    folders.retain(|f| {
        !kept
            .iter()
            .any(|l| system::path_under(Path::new(&l.path), f))
    });
    keys.retain(|k| {
        !kept.iter().any(|l| match (l.hive, l.subpath.as_deref()) {
            (Some(hive), Some(sub)) => format!("{}\\{sub}", hive.short_name())
                .to_lowercase()
                .starts_with(&format!("{}\\", k.to_lowercase())),
            _ => false,
        })
    });
    (folders, keys)
}

fn would_empty_folders(items: &[Leftover], user_files: &[PathBuf]) -> Vec<PathBuf> {
    let key = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    // A folder with documents that stay is not gone, so nothing above it is left empty.
    let staying: std::collections::HashSet<String> = items
        .iter()
        .filter(|l| documents::split(l).is_ok_and(|parts| !parts.stay.is_empty()))
        .map(|l| key(Path::new(&l.path)))
        .collect();
    let going: std::collections::HashSet<String> = items
        .iter()
        .filter(|l| matches!(l.kind, LeftoverKind::File | LeftoverKind::Directory))
        .map(|l| Path::new(&l.path))
        .filter(|p| p.symlink_metadata().is_ok())
        .filter(|p| !staying.contains(&key(p)))
        .map(key)
        .collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for item in items {
        if !going.contains(&key(Path::new(&item.path))) {
            continue;
        }
        let Some(parent) = Path::new(&item.path).parent() else {
            continue;
        };
        if going.contains(&key(parent)) || out.iter().any(|p| p == parent) {
            continue;
        }
        let emptied = std::fs::read_dir(parent)
            .is_ok_and(|entries| entries.flatten().all(|e| going.contains(&key(&e.path()))));
        if emptied
            && clean::protect::refusal(parent, false).is_none()
            && !scanner::is_protected_path(parent)
            && !scanner::path_within_shared_dir(parent)
            && !scanner::within_any(parent, user_files)
        {
            out.push(parent.to_path_buf());
        }
    }
    out
}

fn would_empty_keys(items: &[Leftover]) -> Vec<String> {
    let going: Vec<(crate::model::Hive, &str)> = items
        .iter()
        .filter(|l| l.kind == LeftoverKind::RegistryKey)
        .filter_map(|l| Some((l.hive?, l.subpath.as_deref()?)))
        .filter(|(hive, subpath)| registry::key_exists(*hive, subpath))
        .collect();
    let mut out: Vec<String> = Vec::new();
    for (hive, subpath) in &going {
        let Some(parent) = vendor_key_above(subpath) else {
            continue;
        };
        let name = format!("{}\\{}", hive.short_name(), parent);
        if out.contains(&name) || !registry::key_exists(*hive, parent) {
            continue;
        }
        let goes = |sub: &String| {
            let path = format!("{parent}\\{sub}");
            going
                .iter()
                .any(|(h, s)| h == hive && s.eq_ignore_ascii_case(&path))
        };
        if registry::enum_value_names(*hive, parent).is_empty()
            && registry::enum_subkeys(*hive, parent).iter().all(goes)
        {
            out.push(name);
        }
    }
    out
}

/// May the folder a removed item sat in go now that it is empty? Only a
/// vendor's folder: never a protected or shared one, never a folder Windows
/// keeps for the user, and never one in Downloads or on a desktop, which
/// the user made. An installer that was the only file in Downloads leaves
/// Downloads standing.
fn may_remove_emptied(parent: &Path) -> bool {
    may_remove_emptied_beside(parent, &system::user_file_folders())
}

/// [`may_remove_emptied`] with the user's own folders given.
fn may_remove_emptied_beside(parent: &Path, user_files: &[PathBuf]) -> bool {
    !scanner::is_protected_path(parent)
        && !scanner::path_within_shared_dir(parent)
        && !scanner::within_any(parent, user_files)
        && scanner::is_dir_empty(parent)
}

/// The vendor key a removed product key sat under, by name alone. Only
/// `SOFTWARE\<vendor>` in either view qualifies, never a root and never a
/// denied name.
fn vendor_key_above(subpath: &str) -> Option<&str> {
    let (parent, _) = subpath.rsplit_once('\\')?;
    let (root, vendor) = parent.rsplit_once('\\')?;
    let is_software_root =
        root.eq_ignore_ascii_case("SOFTWARE") || root.eq_ignore_ascii_case(r"SOFTWARE\WOW6432Node");
    (is_software_root && !scanner::reg_denied(vendor)).then_some(parent)
}

/// That same vendor key, if the product was all it held.
fn empty_vendor_key(hive: crate::model::Hive, subpath: &str) -> Option<String> {
    let parent = vendor_key_above(subpath)?;
    registry::key_is_empty(hive, parent).then(|| parent.to_string())
}

/// Why the protected list keeps a file or folder item, read now; None for any other kind.
pub fn protected_reason(item: &Leftover) -> Option<String> {
    if !matches!(item.kind, LeftoverKind::File | LeftoverKind::Directory) {
        return None;
    }
    let path = Path::new(&item.path);
    if matches!(system::entry_there(path), Ok(false)) {
        return None;
    }
    clean::protect::refusal(path, false)
}

/// Why no removal takes a file or folder item, whoever hands it in: Windows or Oxidize keeps it or something in it, or the protected list names it.
fn kept_reason(item: &Leftover, reach: &Reach) -> Option<String> {
    if reach.leaves_out(item) {
        return Some(LEFT_OUT.to_string());
    }
    let is_path = matches!(item.kind, LeftoverKind::File | LeftoverKind::Directory);
    if is_path && scanner::is_protected_path(Path::new(&item.path)) {
        return Some("Windows or Oxidize keeps this folder or one inside it".to_string());
    }
    protected_reason(item)
}

/// Take back what the backup recorded for an item whose removal did not happen.
fn forget_backup(session: Option<&mut BackupSession>, count: Option<usize>) {
    if let (Some(s), Some(n)) = (session, count) {
        let _ = s.forget_since(n);
    }
}

/// Remove one item, all but the documents of a person's in it that nobody said yes to.
fn remove_but_documents(
    item: &Leftover,
    mut session: Option<&mut BackupSession>,
    tasks: &[system::TaskInfo],
    reach: &Reach,
) -> Result<ItemStatus> {
    let is_path = matches!(item.kind, LeftoverKind::File | LeftoverKind::Directory);
    let path = Path::new(&item.path);
    if !is_path || path.symlink_metadata().is_err() {
        return remove_one(item, session, tasks, reach);
    }
    // What is kept as a whole is not taken in pieces either.
    if let Some(why) = kept_reason(item, reach) {
        bail!(why);
    }
    let parts = documents::split(item)?;
    if parts.goes.len() == 1 && parts.goes[0].1 == path {
        return remove_one(item, session, tasks, reach);
    }
    let mut gone = false;
    for (kind, piece) in parts.goes {
        let mut one = item.clone();
        one.kind = kind;
        one.path = piece.display().to_string();
        match remove_one(&one, session.as_deref_mut(), tasks, reach) {
            Ok(_) => gone = true,
            Err(e) if gone => return Err(e).context("part of the folder is gone already"),
            Err(e) => return Err(e),
        }
    }
    if parts.stay.is_empty() {
        crate::backup::remove_empty_folders(path);
        // What came since the first removal was shown to nobody.
        return Ok(if system::entry_there(path).context(LOOKING)? {
            ItemStatus::Changed
        } else {
            ItemStatus::Removed
        });
    }
    Ok(ItemStatus::DocumentsKept(parts.stay))
}

/// What was tried when a file or folder cannot be looked at.
const LOOKING: &str = "looking at it";

/// Remove one item and say what became of it.
fn remove_one(
    item: &Leftover,
    mut session: Option<&mut BackupSession>,
    tasks: &[system::TaskInfo],
    reach: &Reach,
) -> Result<ItemStatus> {
    if reach.leaves_out(item) {
        bail!(LEFT_OUT);
    }
    match item.kind {
        LeftoverKind::RegistryKey => {
            let hive = item.hive.context("registry leftover missing hive")?;
            let subpath = item
                .subpath
                .as_deref()
                .context("registry leftover missing path")?;
            if registry::key_absent(hive, subpath) {
                return Ok(ItemStatus::AlreadyGone);
            }
            registry::check_deletable(hive, subpath).context("deleting registry key")?;
            if let Some(s) = session {
                s.backup_registry_key(item.kind, &item.path, hive, subpath)
                    .context("backing up registry key")?;
            }
            registry::delete_key_tree(hive, subpath).context("deleting registry key")?;
            Ok(ItemStatus::Removed)
        }
        LeftoverKind::RegistryValue | LeftoverKind::FirewallRule => {
            let hive = item.hive.context("registry leftover missing hive")?;
            let subpath = item
                .subpath
                .as_deref()
                .context("registry leftover missing path")?;
            let value = item
                .value_name
                .as_deref()
                .context("value leftover missing name")?;
            if registry::value_absent(hive, subpath, value) {
                return Ok(ItemStatus::AlreadyGone);
            }
            // Only the value is recorded, never the key around it. Exporting
            // the containing key would carry every other program in it, and a
            // Run key belongs to the whole machine.
            let before = session.as_deref().map(BackupSession::entry_count);
            if let Some(s) = session.as_deref_mut() {
                let raw =
                    registry::read_raw(hive, subpath, value).context("reading registry value")?;
                s.backup_value(item.kind, &item.path, hive, subpath, value, &raw)
                    .context("backing up registry value")?;
            }
            if let Err(e) = registry::delete_value(hive, subpath, value) {
                forget_backup(session, before);
                return Err(e).context("deleting registry value");
            }
            Ok(ItemStatus::Removed)
        }
        LeftoverKind::File | LeftoverKind::Directory => {
            let path = PathBuf::from(&item.path);
            if !system::entry_there(&path).context(LOOKING)? {
                return Ok(ItemStatus::AlreadyGone);
            }
            // The user's protected list too, read now, right before the removal.
            if let Some(why) = kept_reason(item, reach) {
                bail!(why);
            }
            match session {
                Some(s) => {
                    s.quarantine(item.kind, &path)
                        .context("moving to quarantine")?;
                }
                None => crate::backup::remove_whole(&path).context("deleting")?,
            }
            Ok(ItemStatus::Removed)
        }
        LeftoverKind::Service => {
            let name = item
                .name
                .as_deref()
                .context("service leftover missing name")?;
            let subpath = item
                .subpath
                .as_deref()
                .context("service leftover missing key")?;
            if registry::key_absent(crate::model::Hive::LocalMachine, subpath) {
                return Ok(ItemStatus::AlreadyGone);
            }
            let before = session.as_deref().map(BackupSession::entry_count);
            if let Some(s) = session.as_deref_mut() {
                s.backup_registry_key(
                    item.kind,
                    &item.path,
                    crate::model::Hive::LocalMachine,
                    subpath,
                )
                .context("backing up service key")?;
            }
            let removal = match system::delete_service(name) {
                Ok(removal) => removal,
                Err(e) => {
                    forget_backup(session, before);
                    return Err(e);
                }
            };
            Ok(match removal {
                system::ServiceRemoval::Removed => ItemStatus::Removed,
                system::ServiceRemoval::AfterRestart => ItemStatus::RemovedAfterRestart,
            })
        }
        LeftoverKind::ScheduledTask => {
            let name = item.name.as_deref().context("task leftover missing name")?;
            let Some(task) = tasks.iter().find(|t| t.name.eq_ignore_ascii_case(name)) else {
                // A folder of tasks that cannot be read lists none of them.
                if system::entry_there(&system::task_file(name)).context(LOOKING)? {
                    bail!("the task is there, but it cannot be read");
                }
                return Ok(ItemStatus::AlreadyGone);
            };
            let before = session.as_deref().map(BackupSession::entry_count);
            if let Some(s) = session.as_deref_mut() {
                s.backup_task(&item.path, task).context("backing up task")?;
            }
            if let Err(e) = system::delete_task(name) {
                forget_backup(session, before);
                return Err(e);
            }
            Ok(ItemStatus::Removed)
        }
        LeftoverKind::PathEntry => {
            let hive = item.hive.context("path leftover missing hive")?;
            let entry = item
                .name
                .as_deref()
                .context("path leftover missing entry")?;
            // The removal takes every entry for the same folder, so the backup
            // records each of them, not only the one that was flagged.
            let matches = system::matching_path_entries(hive, entry);
            if matches.is_empty() {
                if registry::text_unread(hive, crate::model::environment_key(hive), "Path") {
                    bail!("Path cannot be read");
                }
                return Ok(ItemStatus::AlreadyGone);
            }
            let before = session.as_deref().map(BackupSession::entry_count);
            if let Some(s) = session.as_deref_mut() {
                if let Err(e) = record_path_entries(s, &item.path, hive, &matches) {
                    forget_backup(session, before);
                    return Err(e);
                }
            }
            if let Err(e) = system::remove_path_entry(hive, entry) {
                // What went off Path all the same stays recorded, so a restore can put it back.
                if !system::matching_path_entries(hive, entry).is_empty() {
                    forget_backup(session, before);
                }
                return Err(e);
            }
            Ok(ItemStatus::Removed)
        }
    }
}

/// Record the `Path` entries one removal takes out, with their positions.
/// Restore replays the manifest backwards, so the last entry is recorded
/// first: put back front to back, each position is right again by the time
/// the next one goes in.
fn record_path_entries(
    session: &mut BackupSession,
    display: &str,
    hive: crate::model::Hive,
    matches: &[(usize, String)],
) -> Result<()> {
    for (index, text) in matches.iter().rev() {
        session
            .backup_path_entry(display, hive, text, *index)
            .context("recording PATH entry")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Hive};

    #[test]
    fn only_a_vendor_key_under_software_can_be_emptied() {
        // A product key two levels down names the vendor key above it.
        assert_eq!(
            vendor_key_above(r"SOFTWARE\Frobnic Labs\Frobnicator"),
            Some(r"SOFTWARE\Frobnic Labs")
        );
        assert_eq!(
            vendor_key_above(r"SOFTWARE\WOW6432Node\Frobnic Labs\Frobnicator"),
            Some(r"SOFTWARE\WOW6432Node\Frobnic Labs")
        );
        // Never a root, a top-level product key, or a denied vendor name.
        assert!(vendor_key_above(r"SOFTWARE\Frobnicator").is_none());
        assert!(vendor_key_above("SOFTWARE").is_none());
        assert!(vendor_key_above(r"SOFTWARE\Microsoft\Office").is_none());
        assert!(vendor_key_above(r"SOFTWARE\NVIDIA Corporation\Global").is_none());
        // A key that does not exist is not empty, so nothing is proposed.
        assert!(empty_vendor_key(Hive::CurrentUser, r"SOFTWARE\NoSuchVendor\NoSuchApp").is_none());
    }

    #[test]
    fn a_removal_that_fails_reads_as_the_words_of_windows() {
        use std::os::windows::fs::OpenOptionsExt;
        let base = crate::backup::TestDir::new("oxidize_failed_words_test");
        let file = base.join("held.txt");
        std::fs::create_dir_all(&*base).unwrap();
        std::fs::write(&file, "x").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&file)
            .unwrap();
        let item = Leftover::fs(
            LeftoverKind::File,
            file,
            Confidence::High,
            "test",
            None,
            false,
        );
        let ctx = SafetyContext {
            dry_run: false,
            make_backups: false,
            keep_emptied_parents: true,
        };
        let outcome = remove_leftovers(&[item], "Example", &ctx).unwrap();
        drop(held);
        let ItemStatus::Failed(text) = &outcome.items[0].status else {
            panic!("{:?}", outcome.items[0].status);
        };
        let words = std::io::Error::from_raw_os_error(32).to_string();
        assert!(!text.contains("os error"), "{text}");
        assert!(!text.ends_with('.'), "{text}");
        assert!(words.starts_with(text.as_str()), "{text}");
    }

    #[test]
    fn what_cannot_be_looked_at_is_never_already_gone() {
        let base = crate::backup::TestDir::new("oxidize_unread_item_test");
        let unread = system::tests::circle(&base).join("Lumen");
        let task = Leftover::task(unread.display().to_string(), "", Confidence::High, "test");
        for item in [folder_item(&unread, Confidence::High), task] {
            for make_backups in [false, true] {
                let ctx = removal(false, make_backups);
                let out = remove_leftovers(std::slice::from_ref(&item), "Lumen", &ctx).unwrap();
                assert_eq!((out.skipped, out.failed), (0, 1), "{:?}", out.items);
            }
        }
        // One that is not there is.
        let gone = folder_item(&base.join("Gone"), Confidence::High);
        let out = remove_leftovers(&[gone], "Lumen", &removal(false, false)).unwrap();
        assert_eq!((out.skipped, out.failed), (1, 0), "{:?}", out.items);
    }

    #[test]
    fn a_link_that_leads_nowhere_goes_as_a_link() {
        let base = crate::backup::TestDir::new("oxidize_dangling_item_test");
        let link = base.join("Lumen");
        for make_backups in [false, true] {
            // The removal before took the emptied folder along.
            std::fs::create_dir_all(&*base).unwrap();
            system::tests::junction_unchecked(&link, &base.join("Nowhere"));
            let ctx = removal(false, make_backups);
            let item = folder_item(&link, Confidence::High);
            let out = remove_leftovers(&[item], "Lumen", &ctx).unwrap();
            let _backup = crate::backup::TestCleanup(out.backup_dir.clone().into_iter().collect());
            assert_eq!((out.deleted, out.skipped), (1, 0), "{:?}", out.items);
            assert!(!link.is_symlink());
        }
    }

    #[test]
    fn a_folder_that_holds_a_kept_folder_is_refused() {
        let base = crate::backup::TestDir::new("oxidize_holds_kept_test");
        let lumen = base.join("Lumen");
        let documents = lumen.join("data").join("Documents");
        std::fs::create_dir_all(&documents).unwrap();
        std::fs::write(documents.join("letter.txt"), "x").unwrap();
        let _kept = scanner::KeptInTest::add(&documents);
        let item = Leftover::fs(
            LeftoverKind::Directory,
            lumen.clone(),
            Confidence::High,
            "test",
            None,
            false,
        );
        for dry_run in [true, false] {
            let out = remove_leftovers(
                std::slice::from_ref(&item),
                "Lumen",
                &removal(dry_run, false),
            )
            .unwrap();
            assert!(
                matches!(&out.items[0].status, ItemStatus::Failed(why) if why.contains("keeps this folder")),
                "{:?}",
                out.items[0].status
            );
        }
        assert!(documents.join("letter.txt").exists());
    }

    #[test]
    fn a_vendor_key_that_still_holds_something_is_kept() {
        // The test's vendor key goes when the test ends, also when it fails.
        struct Vendor(String);
        impl Drop for Vendor {
            fn drop(&mut self) {
                let _ = registry::delete_key_tree(Hive::CurrentUser, &self.0);
            }
        }
        let vendor = Vendor(format!(
            r"Software\OxidizeVendorKeyTest{}",
            std::process::id()
        ));
        let product = format!(r"{}\Removed", vendor.0);
        let other = format!(r"{}\Other", vendor.0);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        assert_eq!(vendor_key_above(&product), Some(vendor.0.as_str()));

        hkcu.create_subkey(&other).unwrap();
        assert_eq!(empty_vendor_key(Hive::CurrentUser, &product), None);

        hkcu.delete_subkey(&other).unwrap();
        let (key, _) = hkcu.create_subkey(&vendor.0).unwrap();
        key.set_value("kept", &"yes").unwrap();
        assert_eq!(empty_vendor_key(Hive::CurrentUser, &product), None);

        key.delete_value("kept").unwrap();
        assert_eq!(
            empty_vendor_key(Hive::CurrentUser, &product),
            Some(vendor.0.clone())
        );
    }

    #[test]
    fn only_a_vendor_folder_left_empty_goes_with_the_product() {
        let base = crate::backup::TestDir::new("oxidize_emptied_parent_test");
        let vendor = base.join("Example Vendor");
        let busy = base.join("Busy Vendor");
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::create_dir_all(&busy).unwrap();
        std::fs::write(busy.join("other product.txt"), "x").unwrap();
        assert!(may_remove_emptied(&vendor));
        assert!(!may_remove_emptied(&busy));
        // Never the folders Windows keeps, empty or not, nor temp itself.
        assert!(!may_remove_emptied(&std::env::temp_dir()));
        for folder in system::known_folders() {
            assert!(!may_remove_emptied(&folder), "{}", folder.display());
        }

        // The whole removal: the product goes, its empty vendor folder too.
        let product = vendor.join("Example Product");
        std::fs::create_dir_all(&product).unwrap();
        std::fs::write(product.join("settings.ini"), "x=1").unwrap();
        let item = Leftover::fs(
            LeftoverKind::Directory,
            product.clone(),
            Confidence::High,
            "test",
            None,
            false,
        );
        let ctx = SafetyContext {
            dry_run: false,
            make_backups: false,
            keep_emptied_parents: false,
        };
        let outcome = remove_leftovers(&[item], "Example Product", &ctx).unwrap();
        // No backup was asked for, so the outcome says it went for good.
        assert!(outcome.permanent && outcome.backup_name.is_none());
        assert_eq!(outcome.deleted, 1);
        assert_eq!(outcome.emptied_parents, std::slice::from_ref(&vendor));
        assert!(!vendor.exists());
        assert!(busy.join("other product.txt").exists());
    }

    #[test]
    fn a_dry_run_names_no_folder_or_key_that_a_changed_item_keeps() {
        struct Vendor(String);
        impl Drop for Vendor {
            fn drop(&mut self) {
                let _ = registry::delete_key_tree(Hive::CurrentUser, &self.0);
            }
        }
        let base = crate::backup::TestDir::new("oxidize_dry_changed_test");
        let vendor = base.join("Example Vendor");
        let (product, tool) = (vendor.join("Example Product"), vendor.join("Example Tool"));
        for dir in [&product, &tool] {
            std::fs::create_dir_all(dir.join("cache")).unwrap();
            std::fs::write(dir.join("cache").join("a.bin"), "x").unwrap();
        }
        // The list held the tool for a file that was gone, and that file is back.
        let back = base.join("tool.exe");
        std::fs::write(&back, "x").unwrap();
        let changed = |mut l: Leftover| {
            l.seen = Some(std::sync::Arc::new(crate::scanner::again::Seen::of_gone(
                back.clone(),
            )));
            l
        };
        let vendor_key = Vendor(format!(r"Software\OxidizeDryChanged{}", std::process::id()));
        let product_key = format!(r"{}\Example Product", vendor_key.0);
        let tool_key = format!(r"{}\Example Tool", vendor_key.0);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        hkcu.create_subkey(&product_key).unwrap();
        hkcu.create_subkey(&tool_key).unwrap();
        let dir = |p: &Path| {
            let high = Confidence::High;
            Leftover::fs(
                LeftoverKind::Directory,
                p.to_path_buf(),
                high,
                "test",
                None,
                false,
            )
        };
        let key = |sub: &str| Leftover::reg_key(Hive::CurrentUser, sub, Confidence::High, "test");
        let items = [
            dir(&product),
            changed(dir(&tool)),
            // One inside the changed folder still goes; the folder stays.
            dir(&tool.join("cache")),
            key(&product_key),
            changed(key(&tool_key)),
        ];
        let run = |dry_run: bool| {
            let ctx = SafetyContext {
                dry_run,
                make_backups: false,
                keep_emptied_parents: false,
            };
            remove_leftovers(&items, "Example Product", &ctx).unwrap()
        };
        let dry = run(true);
        assert!(
            matches!(dry.items[1].status, ItemStatus::Changed),
            "{:?}",
            dry.items
        );
        assert!(dry.emptied_parents.is_empty(), "{:?}", dry.emptied_parents);
        assert!(dry.emptied_keys.is_empty(), "{:?}", dry.emptied_keys);
        // The real run keeps the same.
        let real = run(false);
        assert_eq!(real.emptied_parents, dry.emptied_parents);
        assert_eq!(real.emptied_keys, dry.emptied_keys);
        assert!(!product.exists() && tool.exists() && !tool.join("cache").exists());
        assert!(registry::key_exists(Hive::CurrentUser, &tool_key));
    }

    #[test]
    fn a_dry_run_names_the_emptied_folder_and_key_the_real_run_removes() {
        struct Vendor(String);
        impl Drop for Vendor {
            fn drop(&mut self) {
                let _ = registry::delete_key_tree(Hive::CurrentUser, &self.0);
            }
        }
        let base = crate::backup::TestDir::new("oxidize_dry_emptied_test");
        let vendor = base.join("Example Vendor");
        let product = vendor.join("Example Product");
        std::fs::create_dir_all(&product).unwrap();
        std::fs::write(product.join("settings.ini"), "x=1").unwrap();
        let vendor_key = Vendor(format!(r"Software\OxidizeDryVendor{}", std::process::id()));
        let product_key = format!(r"{}\Example Product", vendor_key.0);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        hkcu.create_subkey(&product_key).unwrap();
        let items = [
            Leftover::fs(
                LeftoverKind::Directory,
                product.clone(),
                Confidence::High,
                "test",
                None,
                false,
            ),
            Leftover::reg_key(Hive::CurrentUser, &product_key, Confidence::High, "test"),
        ];
        let run = |dry_run: bool| {
            let ctx = SafetyContext {
                dry_run,
                make_backups: false,
                keep_emptied_parents: false,
            };
            remove_leftovers(&items, "Example Product", &ctx).unwrap()
        };
        let dry = run(true);
        // The dry run changed nothing.
        assert!(product.exists());
        assert!(registry::key_exists(Hive::CurrentUser, &product_key));
        assert_eq!(dry.emptied_parents, std::slice::from_ref(&vendor));
        assert_eq!(dry.emptied_keys, [format!(r"HKCU\{}", vendor_key.0)]);
        // The real run removes the very same.
        let real = run(false);
        assert_eq!(real.emptied_parents, dry.emptied_parents);
        assert_eq!(real.emptied_keys, dry.emptied_keys);
        assert!(!vendor.exists());
    }

    #[test]
    fn a_folder_the_user_made_in_downloads_stays_when_emptied() {
        // A stand-in for Downloads, holding the folder an installer was in.
        let base = crate::backup::TestDir::new("oxidize_user_files_guard_test");
        let downloads = base.join("Downloads");
        let installers = downloads.join("Installers");
        std::fs::create_dir_all(&installers).unwrap();
        let user_files = [downloads.clone()];
        assert!(!may_remove_emptied_beside(&installers, &user_files));
        assert!(!may_remove_emptied_beside(&downloads, &user_files));
        // The same empty folder anywhere else is a vendor's and goes.
        assert!(may_remove_emptied_beside(&installers, &[]));
    }

    fn with_backups() -> SafetyContext {
        SafetyContext {
            dry_run: false,
            make_backups: true,
            keep_emptied_parents: true,
        }
    }

    fn no_backup_folder_left() -> bool {
        let base = crate::backup::backups_base().unwrap();
        std::fs::read_dir(base).map_or(true, |mut entries| entries.next().is_none())
    }

    #[test]
    fn a_removal_where_everything_is_already_gone_names_no_backup() {
        let _cleanup = crate::backup::TestCleanup(vec![crate::backup::backups_base().unwrap()]);
        let base = crate::backup::TestDir::new("oxidize_nothing_backed_up_test");
        let item = Leftover::fs(
            LeftoverKind::File,
            base.join("gone.txt"),
            Confidence::High,
            "test",
            None,
            false,
        );
        let outcome = remove_leftovers(&[item], "Example Gone", &with_backups()).unwrap();
        assert_eq!(outcome.skipped, 1);
        assert!(outcome.backup_name.is_none() && outcome.backup_dir.is_none());
        assert!(no_backup_folder_left());
    }

    #[test]
    fn a_removal_where_every_item_fails_names_no_backup() {
        use std::os::windows::fs::OpenOptionsExt;
        let _cleanup = crate::backup::TestCleanup(vec![crate::backup::backups_base().unwrap()]);
        // Declared before the held file, so it is closed when the guard runs.
        let base = crate::backup::TestDir::new("oxidize_nothing_moved_test");
        std::fs::create_dir_all(&*base).unwrap();
        let file = base.join("held.txt");
        std::fs::write(&file, "held").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&file)
            .unwrap();
        let item = Leftover::fs(
            LeftoverKind::File,
            file.clone(),
            Confidence::High,
            "test",
            None,
            false,
        );
        let outcome = remove_leftovers(&[item], "Example Held", &with_backups()).unwrap();
        assert_eq!(outcome.failed, 1);
        assert!(outcome.backup_name.is_none() && outcome.backup_dir.is_none());
        assert!(no_backup_folder_left());
        drop(held);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "held");
    }

    #[test]
    fn a_key_whose_removal_is_refused_leaves_no_backup() {
        let _cleanup = crate::backup::TestCleanup(vec![crate::backup::backups_base().unwrap()]);
        // A shared key every profile has is refused by the rule; the removal runs on a stand-in.
        assert!(registry::is_shared_root_key(r"SOFTWARE\Policies"));
        struct Shared(String);
        impl Drop for Shared {
            fn drop(&mut self) {
                let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
                let _ = hkcu.delete_subkey_all(&self.0);
            }
        }
        let shared = Shared(registry::test_shared_key());
        assert!(registry::is_shared_root_key(&shared.0));
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        hkcu.create_subkey(&shared.0).unwrap();
        let item = Leftover::reg_key(Hive::CurrentUser, &shared.0, Confidence::High, "test");
        let outcome = remove_leftovers(&[item], "Example Refused", &with_backups()).unwrap();
        assert_eq!(outcome.failed, 1);
        assert!(!registry::key_absent(Hive::CurrentUser, &shared.0));
        assert!(outcome.backup_name.is_none() && outcome.backup_dir.is_none());
        assert!(no_backup_folder_left());
    }

    #[test]
    fn a_removal_that_backs_something_up_names_the_backup() {
        let _cleanup = crate::backup::TestCleanup(vec![crate::backup::backups_base().unwrap()]);
        let base = crate::backup::TestDir::new("oxidize_one_backed_up_test");
        std::fs::create_dir_all(&*base).unwrap();
        let file = base.join("settings.ini");
        std::fs::write(&file, "x=1").unwrap();
        let leftover = |name: &str| {
            Leftover::fs(
                LeftoverKind::File,
                base.join(name),
                Confidence::High,
                "test",
                None,
                false,
            )
        };
        let items = [leftover("settings.ini"), leftover("gone.txt")];
        let outcome = remove_leftovers(&items, "Example Kept", &with_backups()).unwrap();
        assert_eq!((outcome.deleted, outcome.skipped), (1, 1));
        assert!(!file.exists());
        let dir = outcome.backup_dir.clone().unwrap();
        assert_eq!(
            outcome.backup_name.as_deref(),
            dir.file_name().and_then(|n| n.to_str())
        );
        let manifest = crate::backup::read_manifest(&dir).unwrap();
        assert_eq!(manifest.entries.len(), 1);

        // A second pass that finds nothing more still names the first pass's backup.
        let later = remove_leftovers_into(
            &[leftover("gone.txt")],
            "Example Kept",
            &with_backups(),
            Some(&dir),
        )
        .unwrap();
        assert_eq!(later.backup_dir.as_deref(), Some(dir.as_path()));
        assert_eq!(later.backup_name, outcome.backup_name);
        assert_eq!(crate::backup::read_manifest(&dir).unwrap().entries.len(), 1);
    }

    #[test]
    fn hklm_items_need_administrator_rights() {
        let hklm = Leftover::reg_key(
            Hive::LocalMachine,
            r"SOFTWARE\Vendor",
            Confidence::High,
            "test",
        );
        let hkcu = Leftover::reg_key(
            Hive::CurrentUser,
            r"SOFTWARE\Vendor",
            Confidence::High,
            "test",
        );
        assert!(needs_elevation(&[hklm]));
        assert!(!needs_elevation(&[hkcu]));
    }

    #[test]
    fn services_rules_tasks_and_program_folders_need_administrator_rights() {
        let service = Leftover::service("ExampleSvc", "", Confidence::High, "test");
        let rule = Leftover::firewall_rule("{rule}", "Example", "", "", Confidence::High, "test");
        let task = Leftover::task(r"\Example\Updater", "", Confidence::High, "test");
        for item in [service, rule, task] {
            assert!(
                needs_elevation(std::slice::from_ref(&item)),
                "{}",
                item.path
            );
        }
        // The paths are only compared with the roots, never touched.
        let folder = |p: PathBuf| {
            Leftover::fs(
                LeftoverKind::Directory,
                p,
                Confidence::High,
                "test",
                None,
                false,
            )
        };
        for var in ["ProgramFiles", "ProgramData"] {
            let root = scanner::env_dir(var).unwrap();
            assert!(
                needs_elevation(&[folder(root.join("Example Vendor"))]),
                "{var}"
            );
        }
        let base = crate::backup::TestDir::new("oxidize_rights_test");
        assert!(!needs_elevation(&[folder(base.join("Example Vendor"))]));
    }

    #[test]
    fn an_emptied_folder_under_a_shared_name_stays() {
        let base = crate::backup::TestDir::new("oxidize_shared_name_test");
        let shared = base.join("Microsoft").join("Example");
        let vendor = base.join("Example Vendor").join("Example");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(&vendor).unwrap();
        assert!(!may_remove_emptied_beside(&shared, &[]));
        assert!(may_remove_emptied_beside(&vendor, &[]));
    }

    /// Two folders of a removed program, shown while nothing else was installed.
    fn shown_folders(base: &Path) -> Vec<Leftover> {
        let then = Installed {
            programs: Vec::new(),
            apps: Some(Vec::new()),
        };
        let target = scanner::name_target("Corvane Glide", Some("Corvane"));
        let seen = std::sync::Arc::new(crate::scanner::again::Seen::of_scan(&target, then));
        ["Corvane", "Glide"]
            .iter()
            .map(|name| {
                let path = base.join(name);
                std::fs::create_dir_all(path.join("Logs")).unwrap();
                let kind = LeftoverKind::Directory;
                let mut item = Leftover::fs(kind, path, Confidence::High, "test", None, false);
                item.seen = Some(seen.clone());
                item
            })
            .collect()
    }

    fn for_good() -> SafetyContext {
        SafetyContext {
            dry_run: false,
            make_backups: false,
            keep_emptied_parents: true,
        }
    }

    #[test]
    fn what_changed_since_it_was_shown_stays_and_is_no_failure() {
        let base = crate::backup::TestDir::new("oxidize_changed_since_shown");
        let items = shown_folders(&base);
        let mut other = crate::packages::fake::package("Corvane.Quill", "Quill");
        other.publisher = Some("Corvane".to_string());
        let now = || {
            Ok(Installed {
                programs: Vec::new(),
                apps: Some(vec![other.clone()]),
            })
        };
        let preview = SafetyContext {
            dry_run: true,
            ..for_good()
        };
        let dry = remove_as_shown(&items, "Corvane Glide", &preview, None, &now).unwrap();
        assert_eq!((dry.attempted, dry.kept, dry.failed), (1, 1, 0));
        let done = remove_as_shown(&items, "Corvane Glide", &for_good(), None, &now).unwrap();
        assert_eq!(
            (done.attempted, done.deleted, done.kept, done.failed),
            (1, 1, 1, 0)
        );
        assert!(done.stayed(&items[0]) && !done.stayed(&items[1]));
        assert!(base.join("Corvane").join("Logs").is_dir());
        assert!(!base.join("Glide").exists());
    }

    #[test]
    fn a_list_of_programs_that_cannot_be_read_stops_the_removal() {
        let base = crate::backup::TestDir::new("oxidize_unreadable_list");
        let items = shown_folders(&base);
        let unread = || bail!("the installed programs could not be read");
        assert!(remove_as_shown(&items, "Corvane Glide", &for_good(), None, &unread).is_err());
        assert!(base.join("Corvane").is_dir() && base.join("Glide").is_dir());
        // Build output has no owner, so its removal reads no list.
        let mut plain = items[1].clone();
        plain.seen = None;
        let done = remove_as_shown(&[plain], "Build output", &for_good(), None, &unread).unwrap();
        assert_eq!(done.deleted, 1);
    }

    #[test]
    fn a_later_removal_adds_up_with_the_first_field_by_field() {
        let item = |path: &str| ItemOutcome {
            path: path.to_string(),
            kind: LeftoverKind::File,
            status: ItemStatus::Removed,
        };
        let document = |path: &str| Document {
            path: PathBuf::from(path),
            bytes: 1,
            modified: None,
        };
        let mut first = DeletionOutcome {
            attempted: 3,
            deleted: 2,
            skipped: 1,
            failed: 0,
            kept: 1,
            documents: vec![document("a.odt")],
            backup_dir: Some(PathBuf::from("first backup")),
            backup_name: Some("first".to_string()),
            items: vec![item("a"), item("b")],
            emptied_parents: vec![PathBuf::from("p1")],
            emptied_keys: vec!["k1".to_string()],
            dry_run: false,
            permanent: false,
        };
        let later = DeletionOutcome {
            attempted: 20,
            deleted: 10,
            skipped: 4,
            failed: 6,
            kept: 5,
            documents: vec![document("a.odt"), document("b.odt")],
            backup_dir: Some(PathBuf::from("later backup")),
            backup_name: Some("later".to_string()),
            items: vec![item("c")],
            emptied_parents: vec![PathBuf::from("p2")],
            emptied_keys: vec!["k2".to_string()],
            dry_run: false,
            permanent: true,
        };
        first.absorb(later.clone());
        assert_eq!(first.kept, 6);
        let counts = (first.attempted, first.deleted, first.skipped, first.failed);
        assert_eq!(counts, (23, 12, 5, 6));
        let paths: Vec<&str> = first.items.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(paths, ["a", "b", "c"]);
        assert_eq!(
            first.emptied_parents,
            [PathBuf::from("p1"), PathBuf::from("p2")]
        );
        assert_eq!(first.emptied_keys, ["k1", "k2"]);
        // Gone for good if either removal was.
        assert!(first.permanent);
        // The first backup stays.
        assert_eq!(first.backup_dir, Some(PathBuf::from("first backup")));
        assert_eq!(first.backup_name.as_deref(), Some("first"));

        // A backup only the later removal made is taken.
        let mut none = DeletionOutcome::default();
        none.absorb(later);
        assert_eq!(none.backup_dir, Some(PathBuf::from("later backup")));
        assert_eq!(none.backup_name.as_deref(), Some("later"));
    }

    #[test]
    fn two_path_entries_come_back_where_they_were() {
        let before = [r"C:\A", r"C:\Tool", r"C:\B", r"C:\Tool\", r"C:\C"];
        let matches: Vec<(usize, String)> = before
            .iter()
            .enumerate()
            .filter(|(_, e)| system::same_path_entry(e, r"C:\Tool"))
            .map(|(i, e)| (i, e.to_string()))
            .collect();
        let mut session = BackupSession::new("Oxidize Path Order Test").unwrap();
        let cleanup = crate::backup::TestCleanup(vec![session.root().to_path_buf()]);
        record_path_entries(&mut session, "PATH entry", Hive::CurrentUser, &matches).unwrap();
        let manifest = crate::backup::read_manifest(session.root()).unwrap();
        drop(cleanup);

        // Restore replays the manifest newest first.
        let mut parts: Vec<&str> = before
            .iter()
            .copied()
            .filter(|e| !system::same_path_entry(e, r"C:\Tool"))
            .collect();
        for entry in manifest.entries.iter().rev() {
            match &entry.undo {
                crate::backup::Undo::PathAdd { entry, index, .. } => {
                    crate::restore::put_back(&mut parts, entry, *index)
                }
                other => panic!("unexpected undo: {other:?}"),
            }
        }
        assert_eq!(parts, before);
    }

    #[test]
    fn an_argument_survives_being_quoted_for_relaunch() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg("two words"), "\"two words\"");
        assert_eq!(quote_arg(r"C:\Program Files\"), r#""C:\Program Files\\""#);
    }

    /// Split a command line the way the elevated run's Windows does.
    #[cfg(windows)]
    fn split_like_windows(line: &str) -> Vec<String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::UI::Shell::CommandLineToArgvW;

        let wide: Vec<u16> = line.encode_utf16().chain(std::iter::once(0)).collect();
        let mut n = 0i32;
        unsafe {
            let argv = CommandLineToArgvW(PCWSTR(wide.as_ptr()), &mut n);
            assert!(!argv.is_null());
            let out = (0..n as usize)
                .map(|i| (*argv.add(i)).to_string().unwrap())
                .collect();
            let _ = LocalFree(Some(HLOCAL(argv as _)));
            out
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_result_file_survives_the_relaunch_command_line() {
        use crate::cli::{Cli, Commands};
        use clap::Parser;

        let path = Path::new(r"C:\Users\Example User\AppData\Local\Temp\oxidize-elevated-7-9.out");
        let args: Vec<String> = [
            "uninstall",
            "Example Player",
            r#"Odd "quoted" name\"#,
            "--json",
            "--yes",
            "--elevate",
            "--",
            "--not-a-flag",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // The user's list goes first, a blank and an umlaut in its path.
        let list = Path::new(r"C:\Users\Example Üser\AppData\Local\Oxidize\protected.txt");
        let params = elevated_params(Some(list), Some(path), &args);
        let argv = split_like_windows(&format!("oxidize.exe {params}"));
        assert_eq!(
            argv[1..3],
            ["--protected-list".to_string(), list.display().to_string()]
        );
        assert_eq!(
            argv[3..5],
            ["--result-file".to_string(), path.display().to_string()]
        );
        assert_eq!(argv[5..], args[..]);

        let cli = Cli::try_parse_from(&argv).unwrap();
        assert_eq!(cli.protected_list.as_deref(), Some(list));
        assert_eq!(cli.result_file.as_deref(), Some(path));
        assert!(cli.json && cli.yes && cli.elevate);
        let Commands::Uninstall(u) = cli.command else {
            panic!("not uninstall");
        };
        assert_eq!(
            u.targets,
            ["Example Player", r#"Odd "quoted" name\"#, "--not-a-flag"]
        );

        // A list handed to this run is replaced, never given twice.
        let mut again = vec![
            "--protected-list".to_string(),
            r"C:\Old\protected.txt".to_string(),
        ];
        again.extend(args.iter().cloned());
        let argv = split_like_windows(&format!(
            "oxidize.exe {}",
            elevated_params(Some(list), None, &again)
        ));
        assert_eq!(
            argv[1..3],
            ["--protected-list".to_string(), list.display().to_string()]
        );
        assert_eq!(argv[3..], args[..]);

        // Without a result file or a list the arguments go through unchanged.
        let argv = split_like_windows(&format!(
            "oxidize.exe {}",
            elevated_params(None, None, &args)
        ));
        assert_eq!(argv[1..], args[..]);
    }

    #[test]
    fn only_a_result_file_takes_the_elevated_output() {
        assert!(is_result_file(Path::new(
            r"C:\Temp\oxidize-elevated-12-345.out"
        )));
        for path in [
            r"C:\Temp\oxidize-elevated-12-345.txt",
            r"C:\Temp\other-12-345.out",
            r"C:\Temp\",
        ] {
            assert!(!is_result_file(Path::new(path)), "{path}");
        }

        // Refused before anything is opened or redirected, even where it could write.
        let dir = crate::backup::TestDir::new("oxidize_result_file_test");
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["oxidize-elevated-12-345.txt", "other-12-345.out"] {
            let path = dir.join(name);
            std::fs::write(&path, "kept").unwrap();
            assert!(send_output_to(&path).is_err(), "{name}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept", "{name}");
        }
    }

    #[test]
    fn a_result_file_is_new_and_empty() {
        let a = new_result_file().unwrap();
        let b = new_result_file().unwrap();
        assert_ne!(a, b);
        assert!(is_result_file(&a));
        assert!(!is_result_file(&error_file(&a)));
        for file in [&a, &error_file(&a)] {
            assert_eq!(std::fs::metadata(file).unwrap().len(), 0);
        }
        assert!(a.starts_with(std::env::temp_dir()));
        assert_eq!(error_file(&a).extension().unwrap(), "err");
        for file in [&a, &b] {
            let _ = std::fs::remove_file(file);
            let _ = std::fs::remove_file(error_file(file));
        }
    }

    #[test]
    fn a_backup_folder_that_cannot_be_made_is_a_refusal_each_front_end_words() {
        // A file stands where this test's backups folder belongs.
        let backups = crate::backup::backups_base().unwrap();
        let run = backups.parent().unwrap().to_path_buf();
        let _cleanup = crate::backup::TestCleanup(vec![run.clone()]);
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(&backups, "x").unwrap();
        let product = crate::backup::TestDir::new("oxidize_backup_refused_test");
        std::fs::create_dir_all(&*product).unwrap();
        let item = Leftover::fs(
            LeftoverKind::Directory,
            product.to_path_buf(),
            Confidence::High,
            "test",
            None,
            false,
        );
        let ctx = SafetyContext {
            dry_run: false,
            make_backups: true,
            keep_emptied_parents: true,
        };

        let e = remove_leftovers(&[item], "Example Product", &ctx).unwrap_err();
        assert!(product.exists());
        let refused = BackupRefused::of(&e).expect("a backup refusal");
        assert!(format!("{e:#}").ends_with("Leave out --backup to delete anyway."));
        let words = refused.window_text();
        assert!(words.contains("\"Back up before deleting\""), "{words}");
        for term in ["--", "os error", "("] {
            assert!(!words.contains(term), "{term} in {words}");
        }
    }

    /// Make `lines` this test thread's protected list, in a folder of `root`.
    fn protected_list(root: &Path, lines: &[String]) -> PathBuf {
        let file = root
            .join("list")
            .join("Oxidize")
            .join(clean::protect::FILE_NAME);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, lines.join("\r\n")).unwrap();
        clean::protect::use_test_list(&file);
        file
    }

    fn folder_item(path: &Path, confidence: Confidence) -> Leftover {
        Leftover::fs(
            LeftoverKind::Directory,
            path.to_path_buf(),
            confidence,
            "exact name, in the vendor's folder",
            None,
            false,
        )
    }

    fn removal(dry_run: bool, make_backups: bool) -> SafetyContext {
        SafetyContext {
            dry_run,
            make_backups,
            keep_emptied_parents: false,
        }
    }

    fn kept(outcome: &DeletionOutcome) -> bool {
        outcome
            .items
            .iter()
            .all(|i| matches!(&i.status, ItemStatus::Failed(why) if why.contains("protected")))
    }

    #[test]
    fn a_listed_data_folder_is_kept_in_the_dry_run_and_for_real() {
        let root = crate::backup::TestDir::new("oxidize_protect_data_folder_test");
        let data = root.join(r"AppData\Brightway\Lumen");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("settings.ini"), "theme=dark").unwrap();
        protected_list(&root, &[data.display().to_string()]);
        // High as a forced or unattended removal takes it, and Medium as `--all` does.
        for confidence in [Confidence::High, Confidence::Medium] {
            let items = [folder_item(&data, confidence)];
            let dry = remove_leftovers(&items, "Lumen", &removal(true, false)).unwrap();
            assert!(kept(&dry), "{:?}", dry.items);
            // It is not counted among what would be removed.
            assert_eq!((dry.attempted, dry.failed), (0, 0));
            for backup in [false, true] {
                let out = remove_leftovers(&items, "Lumen", &removal(false, backup)).unwrap();
                assert!(kept(&out), "{:?}", out.items);
                assert_eq!(out.deleted, 0);
                assert!(data.join("settings.ini").exists());
            }
        }
        // The vendor's folder holds it, so it does not go as a whole either.
        let vendor = data.parent().unwrap().to_path_buf();
        let out = remove_leftovers(
            &[folder_item(&vendor, Confidence::High)],
            "Lumen",
            &removal(false, false),
        )
        .unwrap();
        assert!(kept(&out), "{:?}", out.items);
        assert!(data.join("settings.ini").exists());
    }

    #[test]
    fn a_listed_file_keeps_the_folder_it_is_in() {
        let root = crate::backup::TestDir::new("oxidize_protect_listed_file_test");
        let cache = root.join(r"Lumen\Cache");
        std::fs::create_dir_all(&cache).unwrap();
        let file = cache.join("keep.db");
        std::fs::write(&file, "mine").unwrap();
        std::fs::write(cache.join("tmp.bin"), "x").unwrap();
        protected_list(&root, &[file.display().to_string()]);
        for dir in [cache.clone(), root.join("Lumen")] {
            let out = remove_leftovers(
                &[folder_item(&dir, Confidence::High)],
                "Lumen",
                &removal(false, false),
            )
            .unwrap();
            assert!(kept(&out), "{:?}", out.items);
        }
        assert!(file.exists());
    }

    #[test]
    fn a_listed_folder_by_another_name_is_the_same_folder() {
        let root = crate::backup::TestDir::new("oxidize_protect_junction_guard_test");
        let real = root.join("real");
        std::fs::create_dir_all(real.join("keep")).unwrap();
        std::fs::write(real.join(r"keep\a.txt"), "mine").unwrap();
        let link = root.join("link");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .unwrap();
        assert!(made.status.success());
        // Listed by the junction's name in another case, removed by the real name, and the other way.
        let by_link = link.join("KEEP").display().to_string();
        let by_real = format!(r"\\?\{}", real.join("keep").display());
        for (entry, gone) in [(by_link, real.join("keep")), (by_real, link.join("keep"))] {
            protected_list(&root, std::slice::from_ref(&entry));
            let out = remove_leftovers(
                &[folder_item(&gone, Confidence::High)],
                "Lumen",
                &removal(false, false),
            )
            .unwrap();
            assert!(kept(&out), "{entry}: {:?}", out.items);
            assert!(real.join(r"keep\a.txt").exists());
        }
        // A link that leads to the listed folder takes nothing behind it.
        let _ = remove_leftovers(
            &[folder_item(&link, Confidence::High)],
            "Lumen",
            &removal(false, false),
        );
        assert!(real.join(r"keep\a.txt").exists());
    }

    #[test]
    fn a_list_that_cannot_be_used_keeps_every_file_and_says_why() {
        let root = crate::backup::TestDir::new("oxidize_protect_unusable_test");
        let other = root.join("Other");
        for line in [
            r"Work\Keep",
            r"%OXIDIZE_PROTECT_NEVER_SET%\Keep",
            r"C:\",
            "C:Keep",
            r"\\?\C:\",
            r"C:\.",
        ] {
            std::fs::create_dir_all(&other).unwrap();
            let file = protected_list(&root, &[line.to_string()]);
            let out = remove_leftovers(
                &[folder_item(&other, Confidence::High)],
                "Lumen",
                &removal(false, false),
            )
            .unwrap();
            let ItemStatus::Failed(why) = &out.items[0].status else {
                panic!("{line}: {:?}", out.items);
            };
            assert!(why.contains(&file.display().to_string()), "{why}");
            assert!(other.exists(), "{line}");
        }
        // A missing list is an empty one: the folder goes.
        clean::protect::use_test_list(&root.join(r"none\protected.txt"));
        let out = remove_leftovers(
            &[folder_item(&other, Confidence::High)],
            "Lumen",
            &removal(false, false),
        )
        .unwrap();
        assert_eq!(out.deleted, 1, "{:?}", out.items);
        assert!(!other.exists());
    }

    #[test]
    fn a_folder_that_holds_a_listed_entry_is_not_emptied_away() {
        let root = crate::backup::TestDir::new("oxidize_protect_emptied_test");
        let vendor = root.join("Brightway");
        let app = vendor.join("Lumen");
        std::fs::create_dir_all(&app).unwrap();
        // Listed, not made yet: the vendor's folder holds it all the same.
        protected_list(&root, &[vendor.join("Later").display().to_string()]);
        let out = remove_leftovers(
            &[folder_item(&app, Confidence::High)],
            "Lumen",
            &removal(false, false),
        )
        .unwrap();
        assert_eq!(out.deleted, 1, "{:?}", out.items);
        assert!(out.emptied_parents.is_empty(), "{:?}", out.emptied_parents);
        assert!(vendor.exists());
        let (would, _) = would_empty(&[folder_item(&app, Confidence::High)], false);
        assert!(would.is_empty());
    }

    #[test]
    fn the_list_and_its_folder_are_kept_from_a_programs_removal() {
        let root = crate::backup::TestDir::new("oxidize_protect_own_list_test");
        let file = protected_list(&root, &[]);
        let own = file.parent().unwrap().to_path_buf();
        let out = remove_leftovers(
            &[folder_item(&own, Confidence::High)],
            "Oxidize",
            &removal(false, false),
        )
        .unwrap();
        assert!(kept(&out), "{:?}", out.items);
        assert!(file.exists());
    }

    /// `Lumen` in a data folder: a person's letter and photo beside what the program wrote.
    fn data_with_documents(root: &Path) -> PathBuf {
        let data = root.join("AppData").join("Brightway").join("Lumen");
        for (path, text) in [
            ("settings.ini", "theme=dark"),
            ("cache/a.bin", "x"),
            ("notes/letter.odt", "letter"),
            ("notes/index.db", "x"),
            ("notes/2024/harbor.JPG", "photo"),
        ] {
            let file = data.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }
        data
    }

    fn there(data: &Path) -> Vec<bool> {
        [
            "settings.ini",
            "cache",
            "notes/index.db",
            "notes/letter.odt",
            "notes/2024/harbor.JPG",
        ]
        .iter()
        .map(|p| data.join(p).exists())
        .collect()
    }

    #[test]
    fn documents_in_a_data_folder_never_go_with_the_rest() {
        for backup in [false, true] {
            let root = crate::backup::TestDir::new("oxidize_documents_stay_test");
            let data = data_with_documents(&root);
            for confidence in [Confidence::High, Confidence::Medium, Confidence::Low] {
                let items = [folder_item(&data, confidence)];
                let dry = remove_leftovers(&items, "Lumen", &removal(true, backup)).unwrap();
                assert_eq!(dry.documents.len(), 2, "{:?}", dry.items);
                assert!(dry.emptied_parents.is_empty(), "{:?}", dry.emptied_parents);
                let out = remove_leftovers(&items, "Lumen", &removal(false, backup)).unwrap();
                assert_eq!(there(&data), [false, false, false, true, true]);
                assert_eq!((out.deleted, out.failed), (0, 0), "{:?}", out.items);
                assert!(out.stayed(&items[0]));
                assert_eq!(documents::bytes(&out.documents), 11);
                assert!(out.emptied_parents.is_empty(), "{:?}", out.emptied_parents);
            }
        }
    }

    #[test]
    fn the_yes_to_the_documents_takes_the_ones_it_named_and_the_folder() {
        for backup in [false, true] {
            let root = crate::backup::TestDir::new("oxidize_documents_agreed_test");
            let data = data_with_documents(&root);
            let items = [folder_item(&data, Confidence::High)];
            let ctx = removal(false, backup);
            let mut out = remove_leftovers(&items, "Lumen", &ctx).unwrap();
            // One that came after the question was not part of the yes.
            let late = data.join("late.pdf");
            std::fs::write(&late, "new").unwrap();
            let second = remove_documents(&items, "Lumen", &ctx, &out).unwrap();
            assert_eq!(there(&data), [false; 5], "{:?}", second.items);
            assert_eq!(second.documents.len(), 1, "{:?}", second.items);
            assert!(late.exists());
            out.absorb_documents(second);
            let third = remove_documents(&items, "Lumen", &ctx, &out).unwrap();
            out.absorb_documents(third);
            assert!(!data.exists());
            assert!(out.documents.is_empty() && !out.stayed(&items[0]));
            assert_eq!((out.attempted, out.deleted, out.failed), (1, 1, 0));
        }
    }

    #[test]
    fn what_came_after_the_first_removal_stays() {
        for backup in [false, true] {
            let root = crate::backup::TestDir::new("oxidize_documents_late_test");
            let data = data_with_documents(&root);
            let items = [folder_item(&data, Confidence::High)];
            let ctx = removal(false, backup);
            let mut out = remove_leftovers(&items, "Lumen", &ctx).unwrap();
            let late = data.join("notes").join("mine.txt");
            std::fs::write(&late, "new").unwrap();
            // Written anew since the question: no longer the photo it named.
            let photo = data.join("notes/2024/harbor.JPG");
            std::fs::write(&photo, "another photo").unwrap();
            let second = remove_documents(&items, "Lumen", &ctx, &out).unwrap();
            assert!(!data.join("notes/letter.odt").exists());
            assert!(late.exists() && photo.exists(), "{:?}", second.items);
            out.absorb_documents(second);
            // The photo agreed to as it is now, only the text is left, and named as changed.
            let third = remove_documents(&items, "Lumen", &ctx, &out).unwrap();
            assert!(late.exists() && !photo.exists(), "{:?}", third.items);
            assert!(matches!(third.items[0].status, ItemStatus::Changed));
            assert_eq!((third.kept, third.deleted, third.failed), (1, 0, 0));
        }
    }

    #[test]
    fn a_document_listed_by_itself_and_with_its_folder_is_named_once() {
        let root = crate::backup::TestDir::new("oxidize_documents_once_test");
        let data = data_with_documents(&root);
        let mut letter = folder_item(&data.join("notes/letter.odt"), Confidence::High);
        letter.kind = LeftoverKind::File;
        let items = [
            letter,
            folder_item(&data.join("notes"), Confidence::High),
            folder_item(&data, Confidence::High),
        ];
        let out = remove_leftovers(&items, "Lumen", &removal(false, false)).unwrap();
        assert_eq!(out.documents.len(), 2, "{:?}", out.items);
        assert_eq!(there(&data), [false, false, false, true, true]);
    }

    #[test]
    fn a_data_folder_without_documents_goes_whole() {
        let root = crate::backup::TestDir::new("oxidize_documents_none_test");
        let data = root.join("AppData").join("Brightway").join("Lumen");
        std::fs::create_dir_all(data.join("cache")).unwrap();
        std::fs::write(data.join("cache").join("a.bin"), "x").unwrap();
        let out = remove_leftovers(
            &[folder_item(&data, Confidence::High)],
            "Lumen",
            &removal(false, false),
        )
        .unwrap();
        assert_eq!((out.deleted, out.documents.len()), (1, 0));
        assert!(!data.exists());
    }
}
