//! Removing a program completely in one go. Close what runs from its folders,
//! let its own uninstaller run only when Oxidize cannot do the job alone,
//! remove every leftover with a backup, then scan again and say what is left.
//!
//! The decisions here are pure so they can be tested without a PC: which
//! folders belong to the program, which running processes live in them,
//! whether the vendor's uninstaller is needed and what the second scan means.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::model::{
    Confidence, Hive, Leftover, LeftoverKind, Package, Program, ScanReport, ScanTarget,
};
use crate::safety::{BackupRefused, DeletionOutcome, SafetyContext};
use crate::uninstall::{Done, Failure, FailureKind, Ran, Started, UninstallPlan};
use crate::{scanner, system};

/// How long a program gets to close its windows before the flow stops.
pub const CLOSE_GRACE: Duration = Duration::from_secs(3);

/// The longest the one-shot flow waits for a vendor uninstaller that keeps
/// running after the process it started has exited.
pub const VENDOR_WAIT: Duration = Duration::from_secs(60);

/// One running process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Running {
    pub pid: u32,
    pub exe: PathBuf,
}

/// What happened to one process the flow closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CloseHow {
    /// It exited by itself: once asked to close, or before it could be.
    Closed,
    /// It was still running after the grace period, or had no window to be
    /// asked through and was not listed to end. It is left running and the
    /// flow stops.
    Running,
    /// It could not be asked, usually for want of administrator rights.
    Failed,
    /// It had no window and ran from the program's own folder, so it was
    /// ended by its id once the removal was confirmed.
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Closed {
    pub pid: u32,
    pub exe: String,
    pub how: CloseHow,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// It had no window, so it could not be asked to close: a helper
    /// running in the background.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub windowless: bool,
}

/// The one error for processes that are still there, or None when none is.
/// Only a confirmed windowless one is ended, so the flow stops on the rest.
pub fn still_running(closed: &[Closed]) -> Option<String> {
    let names: Vec<&str> = closed
        .iter()
        .filter(|c| !matches!(c.how, CloseHow::Closed | CloseHow::Ended))
        .map(|c| {
            Path::new(&c.exe)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&c.exe)
        })
        .collect();
    match names.as_slice() {
        [] => None,
        [one] => Some(format!(
            "{one} is still running, so nothing was removed. Close it and try again."
        )),
        many => Some(format!(
            "{} are still running, so nothing was removed. Close them and try again.",
            many.join(", ")
        )),
    }
}

/// The folders a program's processes may run from: its install folder and
/// every folder the scan gives it at High confidence. Protected and shared
/// locations never count, so nothing outside the program is touched.
pub fn owned_dirs(target: &ScanTarget, footprint: &[Leftover]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(loc) = scanner::own_install_folder(target) {
        dirs.push(loc.to_path_buf());
    }
    dirs.extend(
        footprint
            .iter()
            .filter(|l| l.kind == LeftoverKind::Directory && l.confidence == Confidence::High)
            .map(|l| PathBuf::from(&l.path)),
    );
    dirs.retain(|d| {
        d.is_absolute() && !scanner::is_protected_path(d) && !scanner::path_within_shared_dir(d)
    });
    dirs.sort();
    dirs.dedup_by(|a, b| a.as_os_str().eq_ignore_ascii_case(b.as_os_str()));
    dirs
}

/// The processes whose image lives inside one of `dirs`. Anything in the
/// Windows folder and this process itself are never picked.
pub fn processes_in(running: &[Running], dirs: &[PathBuf], own_pid: u32) -> Vec<Running> {
    running
        .iter()
        .filter(|p| p.pid != own_pid && p.pid > 4)
        .filter(|p| !system::in_windows_dir(&p.exe))
        .filter(|p| dirs.iter().any(|d| system::path_under(&p.exe, d)))
        .cloned()
        .collect()
}

/// The processes running from a Store app's install folder. Only a folder
/// named after the package counts, so a sparse package pointing at a
/// program's folder, or a protected folder, never picks anything.
pub fn app_processes(running: &[Running], app: &Package, own_pid: u32) -> Vec<Running> {
    processes_in(running, &app_dirs(app), own_pid)
}

/// A Store app's own install folder, when it is named after the package and not protected.
pub fn app_dirs(app: &Package) -> Vec<PathBuf> {
    app.installed_path
        .iter()
        .map(PathBuf::from)
        .filter(|d| {
            d.is_absolute()
                && !scanner::is_protected_path(d)
                && d.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_lowercase().starts_with(&app.name.to_lowercase()))
        })
        .collect()
}

/// The processes a confirmed removal may end: those running from the
/// program's own install folder with no window to be asked through.
pub fn to_end(
    running: &[Running],
    target: &ScanTarget,
    own_pid: u32,
    has_window: impl Fn(u32) -> bool,
) -> Vec<Running> {
    let own = owned_dirs(target, &[]);
    processes_in(running, &own, own_pid)
        .into_iter()
        .filter(|p| !has_window(p.pid))
        .collect()
}

/// The processes that stayed for want of a window and were listed to end,
/// matched by id and image.
fn listed_to_end(closed: &[Closed], listed: &[Running]) -> Vec<Running> {
    closed
        .iter()
        .filter(|c| c.how == CloseHow::Running && c.windowless)
        .filter_map(|c| {
            listed
                .iter()
                .find(|p| p.pid == c.pid && p.exe.as_os_str().eq_ignore_ascii_case(&c.exe))
        })
        .cloned()
        .collect()
}

/// Whether the vendor's uninstaller runs, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum VendorStep {
    /// Run it. `silent` says whether it runs without asking anything.
    Run { silent: bool, reason: String },
    /// Oxidize removes the footprint itself.
    Skip { reason: String },
}

impl VendorStep {
    pub fn runs(&self) -> bool {
        matches!(self, VendorStep::Run { .. })
    }
}

/// Decide whether the vendor's uninstaller is needed. Oxidize removes the
/// whole footprint itself when the program is registered for the current
/// user only, has a known folder of its own, and owns nothing machine-wide:
/// no service, firewall rule, machine key or file under Program Files or
/// ProgramData. A program with no command to uninstall it leads on to a
/// question of its own instead. An MSI product always goes through Windows Installer, which
/// keeps its own records of it. `machine_dirs` are the machine-wide roots, and
/// `there` says whether a folder is there, or cannot be told to be gone.
pub fn vendor_step(
    program: &Program,
    plan: &UninstallPlan,
    target: &ScanTarget,
    footprint: &[Leftover],
    machine_dirs: &[PathBuf],
    there: &dyn Fn(&Path) -> bool,
) -> VendorStep {
    let silent = runs_silently(program, plan);
    let run = |reason: &str| VendorStep::Run {
        silent,
        reason: reason.to_string(),
    };
    if plan.argv.is_empty() {
        return run("no uninstall command is recorded");
    }
    if plan.is_msi || program.is_windows_installer {
        return run("Windows Installer product");
    }
    if program.source.hive != Hive::CurrentUser {
        return run("installed for all users");
    }
    let mut high_dirs = footprint
        .iter()
        .filter(|l| l.kind == LeftoverKind::Directory && l.confidence == Confidence::High);
    // A recorded install folder that would stay, shared ones too, keeps the files the uninstaller removes.
    let recorded = target
        .install_location
        .clone()
        .or_else(|| scanner::recorded_install_folder(program));
    let asked =
        scanner::looked_into(target).is_some_and(|dir| scanner::is_asked_about(dir, footprint));
    let has_folder = match recorded.as_deref() {
        Some(loc) => {
            // One that may hold a person's files stays until it is asked about.
            scanner::own_install_folder(target)
                .is_some_and(|own| !scanner::is_asked_about(own, footprint))
                || high_dirs.any(|l| system::path_under(loc, Path::new(&l.path)))
        }
        // A settings folder that goes says nothing of the program's own that would stay.
        None => high_dirs.next().is_some() && !asked,
    };
    if !has_folder {
        return run(if asked {
            "its folder is asked about and may stay"
        } else {
            "no folder of its own is known"
        });
    }
    let machine_wide = footprint.iter().any(|l| match l.kind {
        LeftoverKind::Service | LeftoverKind::FirewallRule => true,
        LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::PathEntry => {
            l.hive == Some(Hive::LocalMachine)
        }
        // A task a per-user installer made is the user's to delete.
        LeftoverKind::ScheduledTask => false,
        LeftoverKind::File | LeftoverKind::Directory => machine_dirs
            .iter()
            .any(|root| system::path_under(Path::new(&l.path), root)),
    });
    if machine_wide {
        return run("owns something machine-wide");
    }
    if let Some(why) = unplaced(program, target, plan, there) {
        return run(why);
    }
    VendorStep::Skip {
        reason: "installed for this user only; Oxidize removes all of it".to_string(),
    }
}

/// Why nobody can say where the program stands, or None where that is known. Then it counts as standing: only its own uninstaller takes it, or a yes to a question of its own.
pub fn unplaced(
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    there: &dyn Fn(&Path) -> bool,
) -> Option<&'static str> {
    let homes = homes(program, target, plan);
    if homes.is_empty() {
        return Some("where it is installed is not known");
    }
    // Its launcher may have moved it.
    (crate::uninstall::hands_over(plan) && !homes.iter().any(|dir| there(dir)))
        .then_some("it is not in the folder its entry records")
}

/// The program's own folder where it is not there, on a drive that answers. A person may have moved the program by hand, so it is said before anything goes. Of a launcher's game its own line tells.
pub fn not_there(
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    there: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if crate::uninstall::hands_over(plan) {
        return None;
    }
    let homes = homes(program, target, plan);
    // The icon can show that it stands elsewhere, in an entry that is out of date.
    let icon = icon_folder(program, target).filter(|dir| !scanner::in_installer_cache(dir));
    if homes.iter().chain(&icon).any(|dir| there(dir)) {
        return None;
    }
    homes.into_iter().next()
}

/// [`not_there`] in words.
pub fn not_there_line(dir: &Path) -> String {
    format!(
        "Its folder, {}, is not there. If you moved it, its settings and data may still go.",
        dir.display()
    )
}

/// What is said before the program's own uninstaller runs in a folder that may hold a person's files. No backup covers what it deletes.
pub fn own_files_line(target: &ScanTarget, plan: &UninstallPlan) -> Option<String> {
    if plan.argv.is_empty() {
        return None;
    }
    let (dir, file) = scanner::may_hold_own_files(target)?;
    let such = file.map(|f| format!(", such as {f}")).unwrap_or_default();
    Some(format!(
        "{} may hold files of your own{such}. The program's own uninstaller may delete them, and a backup does not cover that. Move them first if you want to keep them.",
        dir.display()
    ))
}

/// An uninstaller that runs without asking: the plan carries the unattended
/// switches, Windows Installer's, a recorded quiet command or the ones an
/// `unins000.exe` uninstaller documents.
/// A quiet command the plan does not use says nothing.
pub fn runs_silently(_program: &Program, plan: &UninstallPlan) -> bool {
    plan.unattended
}

/// The machine-wide folders: what is under them needs administrator rights.
pub fn machine_dirs() -> Vec<PathBuf> {
    [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "PUBLIC",
    ]
    .iter()
    .filter_map(|v| scanner::env_dir(v))
    .collect()
}

/// What the second scan says.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Verdict {
    /// The program is gone and nothing at the chosen level is left.
    pub nothing_left: bool,
    pub still_installed: bool,
    /// Items at or above the chosen level that are still there.
    pub remaining: Vec<Leftover>,
    /// Items found below the chosen level, which were never meant to go.
    pub below_level: usize,
    /// Those items, with their reasons.
    pub kept: Vec<Leftover>,
}

/// Judge the scan made after the removal. `level` is the lowest confidence
/// the removal acted on.
pub fn verdict(still_installed: bool, rescan: &ScanReport, level: Confidence) -> Verdict {
    let (remaining, below): (Vec<Leftover>, Vec<Leftover>) = rescan
        .items
        .iter()
        .cloned()
        .partition(|l| l.confidence <= level);
    Verdict {
        // A run that covers only a part of the PC cannot say so for the whole.
        nothing_left: !still_installed && remaining.is_empty() && !rescan.machine_only,
        still_installed,
        remaining,
        below_level: below.len(),
        kept: below,
    }
}

/// Close the processes that run from the program's folders: ask each to
/// close its windows and wait up to `grace`. What stays is left running.
pub fn close_processes(dirs: &[PathBuf], grace: Duration) -> Vec<Closed> {
    if dirs.is_empty() {
        return Vec::new();
    }
    let picked = processes_in(&system::running_processes(), dirs, std::process::id());
    system::close_processes(&picked, grace)
}

// The flow
// --------

/// What the flow needs from a PC. The command line, the window and the MCP
/// server each bring their own; tests bring a fake.
pub trait Pc {
    fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport;
    fn still_installed(&self, program: &Program) -> bool;
    /// Every running process with a known image.
    fn running(&self) -> Vec<Running>;
    /// Ask these processes to close through their windows; none is ended.
    fn close(&self, procs: &[Running]) -> Vec<Closed>;
    /// The windowless processes from the program's own folder that the
    /// removal was confirmed to end. None unless the caller listed them.
    fn may_end(&self) -> Vec<Running> {
        Vec::new()
    }
    /// End these by their ids. Only ever given processes from `may_end`.
    fn end(&self, procs: &[Running]) -> Vec<Closed> {
        procs
            .iter()
            .map(|p| Closed {
                pid: p.pid,
                exe: p.exe.display().to_string(),
                how: CloseHow::Running,
                error: None,
                windowless: true,
            })
            .collect()
    }
    /// Run the vendor's uninstaller; returns how it went.
    fn run_uninstaller(&self, plan: &UninstallPlan) -> anyhow::Result<Ran>;
    /// Why the uninstaller cannot start because its file is gone, if it is.
    fn uninstaller_missing(&self, plan: &UninstallPlan) -> Option<String> {
        crate::uninstall::missing_program(plan)
    }
    /// Why the uninstaller would not start because of the protected list, read now.
    fn uninstaller_stop(&self, plan: &UninstallPlan) -> Option<String> {
        crate::uninstall::stop_for(plan).map(|stop| stop.0)
    }
    /// Wait until the uninstaller is done: its entry gone and nothing that looks like it running. `Ran::gone` takes the answer and looks at the protected list again.
    fn wait_until_gone(&self, program: &Program, plan: &UninstallPlan, started: &Started) -> Done;
    /// Does `remove` only list what would go? A dry run asks before it calls it.
    fn only_lists(&self) -> bool;
    /// Remove the items, with a backup unless told otherwise.
    fn remove(&self, items: &[Leftover], label: &str) -> anyhow::Result<DeletionOutcome>;
    /// Remove items found only after `earlier`, into its backup when it
    /// made one.
    fn remove_more(
        &self,
        items: &[Leftover],
        label: &str,
        earlier: &DeletionOutcome,
    ) -> anyhow::Result<DeletionOutcome>;
    fn machine_dirs(&self) -> Vec<PathBuf>;
    /// Does this run hold administrator rights?
    fn elevated(&self) -> bool {
        crate::safety::is_elevated()
    }
    /// Is the folder there? One that cannot be read or reached counts as there.
    fn there(&self, dir: &Path) -> bool {
        !system::is_missing(dir)
    }
    /// Is the folder on a drive that is not there now?
    fn away(&self, dir: &Path) -> bool {
        system::out_of_reach(dir)
    }
    /// Told whether the vendor's uninstaller runs, before anything changes.
    fn decided(&self, _vendor: &VendorStep) {}
}

#[derive(Debug, Clone)]
pub struct Options {
    /// The lowest confidence removed.
    pub level: Confidence,
    pub dry_run: bool,
    /// Run the vendor's uninstaller even when Oxidize could do without it.
    pub use_uninstaller: bool,
    /// The list the person said yes to, where it was shown before the start. Without it the first scan is the list.
    pub shown: Option<Vec<Leftover>>,
    /// Take what was `shown` without the uninstaller, which failed this way: the second run, after the yes to the list of a [`Lead`]. The program's own entry goes only when it is on that list, and last.
    pub without_uninstaller: Option<FailureKind>,
}

/// Where a run leads when the program's own uninstaller failed or is missing: the list of what the program has here, which nothing of has been removed from. It goes only after a yes of its own.
#[derive(Debug, Clone)]
pub struct Lead {
    pub why: Failure,
    /// The program's footprint with its own entry, at the usual confidence. The program counts as installed.
    pub report: ScanReport,
    /// Its files are gone; what is left is its entry and what it left behind.
    pub program_gone: bool,
    /// Its entry names a folder it is in. Without one the program counts as standing, and nothing of the list can go.
    pub place_known: bool,
    /// The folder its entry records, where a launcher would uninstall it and the folder is gone: the program may stand elsewhere.
    pub not_in: Option<PathBuf>,
}

impl Lead {
    /// How the program stands, for the line above its list.
    pub fn stands(&self, name: &str) -> String {
        if let Some(dir) = self.not_in.as_ref().filter(|_| self.program_gone) {
            format!(
                "{name} is not in the folder its entry records, {}. \
                 If you moved it, uninstall it from its launcher.",
                dir.display()
            )
        } else if self.program_gone {
            format!("The files of {name} are gone. What is left of it is listed here.")
        } else if self.place_known {
            format!("{name} is still installed. What it has on this PC is listed here.")
        } else if let Some(dir) = &self.not_in {
            format!(
                "{name} is not in the folder its entry records, {}, and where it is now is not known, \
                 so it counts as still installed: what it has on this PC is listed here, and Oxidize \
                 removes none of it.",
                dir.display()
            )
        } else {
            format!(
                "Where {name} is installed is not recorded, so it counts as still installed: \
                 what it has on this PC is listed here, and Oxidize removes none of it."
            )
        }
    }
}

/// What one complete removal did.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub closed: Vec<Closed>,
    /// In a dry run, the processes that would be closed.
    pub would_close: Vec<Running>,
    /// In a dry run, those of `would_close` that would be ended: they have
    /// no window and run from the program's own folder.
    pub would_end: Vec<Running>,
    /// In a dry run, why the uninstaller would not be started because of the protected list, as the run says it. The run looks again all the same.
    pub would_stop: Option<String>,
    /// The program's own folder, when it was not there at the start.
    pub not_there: Option<PathBuf>,
    pub vendor: VendorStep,
    /// How the vendor's uninstaller ended, when it ran.
    pub uninstaller: Option<String>,
    /// The leftovers scan the removal worked from.
    pub report: ScanReport,
    /// What was selected for removal, or would be in a dry run.
    pub selected: Vec<Leftover>,
    pub removal: Option<DeletionOutcome>,
    /// What is there now and was on no list before the start. It stays; a scan of the leftovers shows it and can remove it.
    pub unseen: Vec<Leftover>,
    pub verdict: Verdict,
    /// Why the flow stopped early, when it did.
    pub error: Option<String>,
    /// `error` with its whole chain, system error numbers included, for JSON.
    /// None when `error` already says it all.
    pub error_chain: Option<String>,
    /// The backup refusal that stopped the removal, for the window to word.
    pub refused: Option<BackupRefused>,
    /// How the run ended for what runs after it: a listed entry gone or a wait that ran out ends a batch.
    pub end: crate::uninstall::End,
    /// Set when the uninstaller failed or is missing and the program is still registered.
    pub lead: Option<Lead>,
    pub seconds: f64,
}

impl Outcome {
    /// The program is gone, every item went and nothing is left.
    pub fn complete(&self) -> bool {
        self.error.is_none()
            && self.verdict.nothing_left
            && self
                .removal
                .as_ref()
                .is_none_or(|o| o.failed == 0 && o.kept == 0 && o.documents.is_empty())
    }

    /// A removal without the uninstaller went through and left the program's entry, since the program still stands or its entry was not on the list.
    pub fn entry_stays(&self) -> bool {
        !self.vendor.runs()
            && self.verdict.still_installed
            && self.error.is_none()
            && self.removal.is_some()
    }

    /// The vendor's uninstaller ran without error and the program is still registered.
    pub fn uninstaller_left_it_registered(&self) -> bool {
        self.vendor.runs() && self.verdict.still_installed && self.error.is_none()
    }
}

/// Why the second run stops when the file whose absence led to it is there again.
const THERE_AGAIN: &str =
    "The uninstaller is there again, so nothing was removed. Uninstall the program with it.";

/// Why nothing is offered or removed while the program's own drive is not there.
pub const DRIVE_AWAY: &str = "The folder of this program cannot be reached, as its drive may not be connected. Nothing was removed.";

/// Why a plan to remove a launcher's game without the launcher no longer holds.
pub const PLACE_CHANGED: &str = "This program is no longer in the folder its entry records, so it counts as still installed. Nothing was removed. Plan its removal again.";

/// Why a list is not taken when the entry names no folder of the program.
const PLACE_UNKNOWN: &str = "Where this program is installed is not known, so it counts as still installed. Nothing was removed.";

/// Why a dry run stops when the removal under it would really remove.
const NOT_A_DRY_RUN: &str = "Nothing was removed: this dry run was set up to remove for real.";

/// Remove `program` completely: scan its footprint, close its processes,
/// run its uninstaller only when needed, remove everything at `opts.level`
/// and scan again. `target` is captured before anything changes.
pub fn remove_completely(
    pc: &dyn Pc,
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    opts: &Options,
) -> Outcome {
    let start = std::time::Instant::now();
    // A dry run changes nothing between its two looks, so one scan of the
    // program as gone serves both: the footprint is the same without the
    // program's own uninstall entry.
    let full = opts.dry_run.then(|| pc.scan(target, false));
    let footprint = match &full {
        Some(report) => scanner::as_footprint(report, target),
        None => pc.scan(target, true),
    };
    let whole = footprint.clone();
    let footprint = match &opts.shown {
        Some(shown) if opts.without_uninstaller.is_some() => {
            // The failed uninstaller may have taken what proved an item; the yes was to the grade shown.
            let mut footprint = footprint;
            let agreed = ScanReport {
                items: shown.clone(),
                ..ScanReport::default()
            };
            keep_proven(&mut footprint, &agreed);
            as_shown(footprint, shown)
        }
        Some(shown) => as_shown(footprint, shown),
        None => footprint,
    };
    let registered = pc.still_installed(program);
    let vendor = if !registered {
        VendorStep::Skip {
            reason: "no longer registered".to_string(),
        }
    } else if opts.without_uninstaller.is_some() {
        VendorStep::Skip {
            reason: "it failed or is missing".to_string(),
        }
    } else if opts.use_uninstaller {
        VendorStep::Run {
            silent: runs_silently(program, plan),
            reason: "asked for".to_string(),
        }
    } else {
        // By all that is there now, not only by what the list had.
        let there = |dir: &Path| pc.there(dir);
        vendor_step(
            program,
            plan,
            target,
            &whole.items,
            &pc.machine_dirs(),
            &there,
        )
    };
    // Without its uninstaller nobody else would notice that its drive is not there.
    let away = registered && !vendor.runs() && is_away(pc, program, target, plan);
    // One that cannot start is told as missing, not as about to run.
    if !away && (!vendor.runs() || pc.uninstaller_missing(plan).is_none()) {
        pc.decided(&vendor);
    }
    let mut out = Outcome {
        closed: Vec::new(),
        would_close: Vec::new(),
        would_end: Vec::new(),
        would_stop: None,
        not_there: registered
            .then(|| not_there(program, target, plan, &|dir| pc.there(dir)))
            .flatten(),
        vendor,
        uninstaller: None,
        report: ScanReport::default(),
        selected: Vec::new(),
        removal: None,
        unseen: Vec::new(),
        verdict: Verdict {
            still_installed: true,
            ..Verdict::default()
        },
        error: None,
        error_chain: None,
        refused: None,
        end: crate::uninstall::End::Ran,
        lead: None,
        seconds: 0.0,
    };

    let dirs = owned_dirs(target, &footprint.items);
    let picked = processes_in(&pc.running(), &dirs, std::process::id());

    // The list was shown because the file was gone; a program that was installed again since is not taken by it, nor one whose drive went since.
    let changed = match opts.without_uninstaller.filter(|_| registered) {
        // A bare name is only looked up at the start, so nothing can be said of it here.
        Some(FailureKind::Missing)
            if !names_bare(plan) && pc.uninstaller_missing(plan).is_none() =>
        {
            Some(THERE_AGAIN)
        }
        _ if away => Some(DRIVE_AWAY),
        Some(_) if homes(program, target, plan).is_empty() => Some(PLACE_UNKNOWN),
        _ => None,
    };
    if let Some(why) = changed {
        out.error = Some(why.to_string());
        out.seconds = start.elapsed().as_secs_f64();
        return out;
    }

    // An uninstaller that would not start stops the dry run as it stops the run: nothing is listed to go.
    if let Some(e) = (opts.dry_run && out.vendor.runs())
        .then(|| pc.uninstaller_missing(plan))
        .flatten()
    {
        out.lead = Failure::missing(&e)
            .and_then(|why| lead_on(pc, program, target, plan, why, Some(whole)));
        let away = out.lead.is_none() && is_away(pc, program, target, plan);
        out.error = Some(if away { DRIVE_AWAY.to_string() } else { e });
        out.verdict.still_installed = pc.still_installed(program);
        out.seconds = start.elapsed().as_secs_f64();
        return out;
    }

    if opts.dry_run {
        // Everything the removal would take: the footprint as leftovers.
        let listed = pc.may_end();
        out.would_end = picked
            .iter()
            .filter(|p| listed.contains(p))
            .cloned()
            .collect();
        out.would_close = picked;
        out.would_stop = out
            .vendor
            .runs()
            .then(|| pc.uninstaller_stop(plan))
            .flatten();
        out.report = match &opts.shown {
            Some(shown) if opts.without_uninstaller.is_some() => {
                as_agreed(footprint, target, shown)
            }
            // The own entry is on no list of a program that is installed, and goes with it.
            Some(_) if registered => with_own_entry(footprint, target),
            Some(_) => footprint,
            None => full.unwrap_or_default(),
        };
        out.selected = at_level(&out.report, opts.level);
        if pc.only_lists() {
            out.removal = pc.remove(&out.selected, &program.display_name).ok();
        } else {
            out.error = Some(NOT_A_DRY_RUN.to_string());
        }
        out.seconds = start.elapsed().as_secs_f64();
        return out;
    }

    // An uninstaller that cannot start leaves the program as it is, its windows open.
    if let Some(e) = out
        .vendor
        .runs()
        .then(|| pc.uninstaller_missing(plan))
        .flatten()
    {
        out.lead = Failure::missing(&e)
            .and_then(|why| lead_on(pc, program, target, plan, why, Some(whole)));
        let away = out.lead.is_none() && is_away(pc, program, target, plan);
        out.error = Some(if away { DRIVE_AWAY.to_string() } else { e });
        out.verdict.still_installed = pc.still_installed(program);
        out.seconds = start.elapsed().as_secs_f64();
        return out;
    }

    if !picked.is_empty() {
        out.closed = pc.close(&picked);
        let ends = listed_to_end(&out.closed, &pc.may_end());
        if !ends.is_empty() {
            for ended in pc.end(&ends) {
                if let Some(c) = out.closed.iter_mut().find(|c| c.pid == ended.pid) {
                    *c = ended;
                }
            }
        }
        if let Some(e) = still_running(&out.closed) {
            // Its files are in use, so neither the uninstaller nor the removal starts.
            out.error = Some(e);
            out.verdict.still_installed = true;
            out.seconds = start.elapsed().as_secs_f64();
            return out;
        }
    }

    let mut installed = true;
    if out.vendor.runs() {
        let ran = match pc.run_uninstaller(plan) {
            Ok(ran) => ran,
            Err(e) => {
                set_error(&mut out, &e);
                out.lead = crate::uninstall::failure_of(&e)
                    .and_then(|why| lead_on(pc, program, target, plan, why, Some(whole)));
                out.verdict.still_installed = pc.still_installed(program);
                out.seconds = start.elapsed().as_secs_f64();
                return out;
            }
        };
        out.uninstaller = Some(ran.said.clone());
        // A listed entry the uninstaller took, or a wait that ran out, ends the run here.
        installed = match ran.gone(|| pc.wait_until_gone(program, plan, ran.started())) {
            Ok(gone) => !gone,
            Err(e) => {
                set_error(&mut out, &e);
                out.verdict.still_installed = pc.still_installed(program);
                out.seconds = start.elapsed().as_secs_f64();
                return out;
            }
        };
        if installed {
            // The scan would list the live install; leave it alone, but lead on where the uninstaller failed.
            out.lead = ran
                .failure
                .and_then(|why| lead_after(pc, program, target, plan, why, &whole));
            out.verdict.still_installed = true;
            out.seconds = start.elapsed().as_secs_f64();
            return out;
        }
    }

    // Skipped, the footprint is what goes, its uninstall entry with it; run,
    // what the uninstaller left is scanned for.
    let mut shown_before = Vec::new();
    out.report = if out.vendor.runs() {
        let mut after = pc.scan(target, false);
        keep_proven(&mut after, &footprint);
        // What came while the uninstaller ran is new to the list that was shown.
        if let Some(seen) = footprint.items.iter().find_map(|l| l.seen.clone()) {
            for item in &mut after.items {
                item.seen = Some(seen.clone());
            }
        }
        shown_before = footprint.items;
        as_shown(after, &shown_before)
    } else if let (Some(_), Some(shown)) = (opts.without_uninstaller, &opts.shown) {
        as_agreed(footprint, target, shown)
    } else if registered {
        with_own_entry(footprint, target)
    } else {
        ScanReport {
            installed: false,
            ..footprint
        }
    };
    out.selected = at_level(&out.report, opts.level);
    // Without the uninstaller the entry waits until the program is seen to be gone.
    let (own_entry, first): (Vec<Leftover>, Vec<Leftover>) = out
        .selected
        .iter()
        .cloned()
        .partition(|l| opts.without_uninstaller.is_some() && is_own_entry(l, target));
    if !first.is_empty() {
        match pc.remove(&first, &program.display_name) {
            Ok(o) => out.removal = Some(o),
            Err(e) => stopped(&mut out, &e),
        }
    }
    if !own_entry.is_empty() && out.error.is_none() && !stands(pc, program, target, plan, &out) {
        let name = &program.display_name;
        let went = match &out.removal {
            Some(earlier) => pc.remove_more(&own_entry, name, earlier),
            None => pc.remove(&own_entry, name),
        };
        match went {
            Ok(o) => match &mut out.removal {
                Some(earlier) => earlier.absorb(o),
                None => out.removal = Some(o),
            },
            Err(e) => stopped(&mut out, &e),
        }
    }
    if installed {
        installed = pc.still_installed(program);
    }
    let mut rescan = pc.scan(target, installed);
    // Windows' records of a file the removal took, such as the history of a
    // shortcut that went, can only be told apart once the file is gone. Those
    // under a key the user was shown and chose go in one more pass, into the
    // same backup; there is never a third. The rest stay, named by the scan after.
    let removed_some = out.removal.as_ref().is_some_and(|o| o.deleted > 0);
    if !installed && removed_some && out.error.is_none() {
        let late: Vec<Leftover> = appeared(&out.report, &rescan)
            .into_iter()
            .filter(|l| under_shown_key(l, &out.selected))
            .collect();
        if let Some(first) = out.removal.as_mut().filter(|_| !late.is_empty()) {
            match pc.remove_more(&late, &program.display_name, first) {
                Ok(o) => first.absorb(o),
                Err(e) => stopped(&mut out, &e),
            }
            out.report.items.extend(late.iter().cloned());
            out.selected.extend(late);
            rescan = pc.scan(target, installed);
        }
    }
    keep_proven(&mut rescan, &out.report);
    shown_before.extend(out.report.items.iter().cloned());
    out.unseen = rescan
        .items
        .iter()
        .filter(|l| l.confidence <= opts.level && shown_grade(l, &shown_before).is_none())
        .cloned()
        .collect();
    out.verdict = verdict(installed, &rescan, opts.level);
    out.seconds = start.elapsed().as_secs_f64();
    out
}

/// The lead a failed or missing uninstaller leaves, or None where the program is no longer registered or its drive is not there. `before` is a scan made since anything last changed, else the PC is scanned now.
pub fn lead_on(
    pc: &dyn Pc,
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    why: Failure,
    before: Option<ScanReport>,
) -> Option<Lead> {
    // One that wants administrator rights ends with an error code, too, and does its work once it has them.
    let wants_rights = why.kind == FailureKind::Failed
        && program.source.hive == Hive::LocalMachine
        && !pc.elevated();
    if wants_rights || !pc.still_installed(program) || is_away(pc, program, target, plan) {
        return None;
    }
    let footprint = before.unwrap_or_else(|| pc.scan(target, true));
    let homes = homes(program, target, plan);
    let program_gone = why.kind == FailureKind::Missing
        && !homes.is_empty()
        && !homes.iter().any(|dir| pc.there(dir))
        && !holds_program(&footprint.items, &homes);
    let mut report = with_own_entry(footprint, target);
    report.installed = true;
    Some(Lead {
        why,
        report,
        program_gone,
        place_known: !homes.is_empty(),
        not_in: homes
            .first()
            .filter(|_| program_gone && crate::uninstall::hands_over(plan))
            .cloned()
            .or_else(|| launcher_folder_gone(pc, program, plan, &homes)),
    })
}

/// The folder the entry records where it holds the launcher and is gone, so no folder of the program is known.
fn launcher_folder_gone(
    pc: &dyn Pc,
    program: &Program,
    plan: &UninstallPlan,
    homes: &[PathBuf],
) -> Option<PathBuf> {
    scanner::recorded_install_folder(program).filter(|dir| {
        homes.is_empty() && crate::uninstall::holds_launcher(plan, dir) && !pc.there(dir)
    })
}

/// [`lead_on`] after an uninstaller that ran: what it took is off the list, and what was proven before it ran stays so.
pub fn lead_after(
    pc: &dyn Pc,
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    why: Failure,
    before: &ScanReport,
) -> Option<Lead> {
    let mut lead = lead_on(pc, program, target, plan, why, None)?;
    keep_proven(&mut lead.report, before);
    Some(lead)
}

/// The folder of the program's icon, where its entry names no install folder; never one of Windows or of another program.
fn icon_folder(program: &Program, target: &ScanTarget) -> Option<PathBuf> {
    let icon = program.display_icon.as_deref()?;
    let file = crate::util::expand_env_vars(icon.split(',').next().unwrap_or(icon));
    let dir = Path::new(file.trim().trim_matches('"')).parent()?;
    let foreign = system::in_windows_dir(dir)
        || target
            .other_installs
            .iter()
            .any(|other| system::path_under(dir, other));
    (!foreign).then(|| dir.to_path_buf())
}

/// The folders the program itself is in, as its entry and its uninstall command name them; never one that holds other programs.
fn homes(program: &Program, target: &ScanTarget, plan: &UninstallPlan) -> Vec<PathBuf> {
    let recorded = scanner::recorded_install_folder(program);
    // A launcher's own folder and the icons it keeps say nothing of where the game is.
    let told = if crate::uninstall::hands_over(plan) {
        Vec::new()
    } else {
        recorded
            .is_none()
            .then(|| icon_folder(program, target))
            .flatten()
            .into_iter()
            .chain(crate::uninstall::command_folders(plan))
            // Only what the entry itself records may lie in a shared place.
            .filter(|dir| !scanner::path_within_shared_dir(dir))
            .collect()
    };
    recorded
        .filter(|dir| !crate::uninstall::holds_launcher(plan, dir))
        .into_iter()
        .chain(told)
        .filter(|dir| {
            dir.is_absolute() && !scanner::is_kept_folder(dir) && !scanner::in_installer_cache(dir)
        })
        .collect()
}

/// Does the command name its program without a folder?
fn names_bare(plan: &UninstallPlan) -> bool {
    plan.argv
        .first()
        .is_some_and(|exe| !Path::new(exe).is_absolute())
}

/// Is a folder of the program on a drive that is not there? Then nobody can say whether it still stands.
fn is_away(pc: &dyn Pc, program: &Program, target: &ScanTarget, plan: &UninstallPlan) -> bool {
    on_absent_drive(program, target, plan, &|dir| pc.away(dir))
}

/// [`is_away`] for a caller with its own view of the disk.
pub fn on_absent_drive(
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    away: &dyn Fn(&Path) -> bool,
) -> bool {
    homes(program, target, plan).iter().any(|dir| away(dir))
}

/// Does the list still hold the program's own folder?
fn holds_program(items: &[Leftover], homes: &[PathBuf]) -> bool {
    items
        .iter()
        .filter(|l| l.kind == LeftoverKind::Directory && l.confidence <= Confidence::Medium)
        .any(|l| {
            let dir = Path::new(&l.path);
            homes
                .iter()
                .any(|home| system::path_under(home, dir) || system::path_under(dir, home))
        })
}

/// Does the program still stand after a removal without its uninstaller? Then it stays registered.
fn stands(
    pc: &dyn Pc,
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
    out: &Outcome,
) -> bool {
    let stayed = out
        .removal
        .as_ref()
        .is_some_and(|o| o.failed > 0 || o.kept > 0 || !o.documents.is_empty());
    // Nothing of the rest went, as when its question was answered no.
    let declined = out
        .removal
        .as_ref()
        .is_some_and(|o| o.attempted == 0 && o.items.is_empty());
    let homes = homes(program, target, plan);
    // The scan may know a folder of the program only as a guess, or not at all, so the disk is asked too.
    stayed
        || declined
        || homes.iter().any(|dir| pc.there(dir))
        || holds_program(&pc.scan(target, true).items, &homes)
}

/// The footprint as the yes covers it: what was `shown`, the program's own entry only when it was among it.
fn as_agreed(footprint: ScanReport, target: &ScanTarget, shown: &[Leftover]) -> ScanReport {
    if shown.iter().any(|l| is_own_entry(l, target)) {
        with_own_entry(footprint, target)
    } else {
        ScanReport {
            installed: false,
            ..footprint
        }
    }
}

/// Is this the program's own entry in the list of installed programs?
pub fn is_own_entry(item: &Leftover, target: &ScanTarget) -> bool {
    target.registry.as_ref().is_some_and(|(key, source)| {
        let own = format!("{}\\{}", source.view.uninstall_base(), key);
        item.kind == LeftoverKind::RegistryKey
            && item.hive == Some(source.hive)
            && item
                .subpath
                .as_deref()
                .is_some_and(|sub| sub.eq_ignore_ascii_case(&own))
    })
}

/// What of `report` was on the list `shown`, or lies in a folder or key of it. Each item keeps the more careful of its two grades.
fn as_shown(mut report: ScanReport, shown: &[Leftover]) -> ScanReport {
    report.items.retain_mut(|item| {
        let Some((grade, reason)) = shown_grade(item, shown) else {
            return false;
        };
        if item.confidence < grade {
            item.confidence = grade;
            item.reason = reason.to_string();
        }
        true
    });
    report
}

/// The grade `item` was shown with, by itself or by the surest listed folder or key it lies in, and why. None when nobody was shown it. A folder the protected list keeps was shown as one that stays.
fn shown_grade<'a>(item: &Leftover, shown: &'a [Leftover]) -> Option<(Confidence, &'a str)> {
    let itself = shown
        .iter()
        .find(|s| s.kind == item.kind && s.path.eq_ignore_ascii_case(&item.path));
    if itself.is_some_and(|s| s.protected.is_some()) && item.protected.is_none() {
        return None;
    }
    let holds = |s: &&Leftover| match (s.kind, item.kind) {
        (LeftoverKind::Directory, LeftoverKind::Directory | LeftoverKind::File) => {
            system::path_under(Path::new(&item.path), Path::new(&s.path))
        }
        (LeftoverKind::RegistryKey, _) => under_shown_key(item, std::slice::from_ref(*s)),
        _ => false,
    };
    itself
        .or_else(|| {
            shown
                .iter()
                .filter(|s| s.protected.is_none())
                .filter(holds)
                .min_by_key(|s| s.confidence)
        })
        .map(|s| (s.confidence, s.reason.as_str()))
}

/// An item the earlier scan found High keeps that level and its reason: its
/// proof was read before the uninstaller or the removal could take it. A
/// folder either scan asks about for what it holds stays asked about.
fn keep_proven(report: &mut ScanReport, before: &ScanReport) {
    let same =
        |a: &Leftover, b: &Leftover| a.kind == b.kind && a.path.eq_ignore_ascii_case(&b.path);
    let asks = |l: &Leftover| l.held.as_ref().is_some_and(|h| h.asks());
    for item in report.items.iter_mut() {
        // Of two looks into a folder the more careful one holds.
        if let Some(asked) = before.items.iter().find(|b| asks(b) && same(b, item)) {
            if item.confidence < asked.confidence {
                item.confidence = asked.confidence;
                item.reason = asked.reason.clone();
            }
            continue;
        }
        // `Low` says something speaks against it, never that a proof is gone.
        if item.confidence != Confidence::Medium || asks(item) {
            continue;
        }
        let proven = before
            .items
            .iter()
            .find(|b| b.confidence == Confidence::High && same(b, item));
        if let Some(proven) = proven {
            item.confidence = Confidence::High;
            item.reason = proven.reason.clone();
        }
    }
}

/// Keep why the removal stopped, and its kind when it was a backup refusal.
fn stopped(out: &mut Outcome, e: &anyhow::Error) {
    out.refused = BackupRefused::of(e).cloned();
    set_error(out, e);
}

/// Keep `e` as plain words for the window and the terminal, and as its whole
/// chain for JSON.
fn set_error(out: &mut Outcome, e: &anyhow::Error) {
    let plain = crate::util::plain_error(e.as_ref());
    let chain = format!("{e:#}");
    out.error_chain = (chain != plain).then_some(chain);
    out.error = Some(plain);
    out.end = crate::uninstall::end_of(e);
}

/// The High items of `rescan` that the scan the removal worked from did not
/// list.
fn appeared(report: &ScanReport, rescan: &ScanReport) -> Vec<Leftover> {
    let same =
        |a: &Leftover, b: &Leftover| a.kind == b.kind && a.path.eq_ignore_ascii_case(&b.path);
    rescan
        .items
        .iter()
        .filter(|l| l.confidence == Confidence::High)
        .filter(|l| !report.items.iter().any(|r| same(r, l)))
        .cloned()
        .collect()
}

/// Is `item` a registry key or value under a key the removal was shown and
/// chose (`shown`)? Nothing else that appears after it goes unseen.
fn under_shown_key(item: &Leftover, shown: &[Leftover]) -> bool {
    if !matches!(
        item.kind,
        LeftoverKind::RegistryKey | LeftoverKind::RegistryValue
    ) {
        return false;
    }
    let (Some(hive), Some(sub)) = (item.hive, item.subpath.as_deref()) else {
        return false;
    };
    shown
        .iter()
        .filter(|s| s.kind == LeftoverKind::RegistryKey && s.hive == Some(hive))
        .filter_map(|s| s.subpath.as_deref())
        .any(|key| key_within(sub, key))
}

/// Is the key path `sub` the key `key` or below it, in any case?
fn key_within(sub: &str, key: &str) -> bool {
    let (sub, key) = (sub.to_lowercase(), key.to_lowercase());
    sub == key
        || sub
            .strip_prefix(&key)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// The footprint plus the program's own uninstall entry, which a scan of an
/// installed program leaves out.
fn with_own_entry(mut footprint: ScanReport, target: &ScanTarget) -> ScanReport {
    if let Some((key, source)) = &target.registry {
        let subpath = format!("{}\\{}", source.view.uninstall_base(), key);
        let listed = footprint
            .items
            .iter()
            .any(|l| l.hive == Some(source.hive) && l.subpath.as_deref() == Some(subpath.as_str()));
        if !listed {
            footprint.items.insert(
                0,
                Leftover::reg_key(
                    source.hive,
                    subpath,
                    Confidence::High,
                    "the program's own uninstall entry",
                ),
            );
        }
    }
    footprint.installed = false;
    footprint
}

fn at_level(report: &ScanReport, level: Confidence) -> Vec<Leftover> {
    report
        .items
        .iter()
        .filter(|l| l.confidence <= level && l.protected.is_none())
        .cloned()
        .collect()
}

/// This PC. `quiet` gives the vendor's uninstaller no console, for callers
/// whose own input and output are taken: the window and the MCP server.
pub struct ThisPc {
    pub safety: SafetyContext,
    pub quiet: bool,
}

impl Pc for ThisPc {
    fn only_lists(&self) -> bool {
        self.safety.dry_run
    }

    fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport {
        scanner::scan(target, installed)
    }

    fn still_installed(&self, program: &Program) -> bool {
        crate::uninstall::still_installed(program)
    }

    fn running(&self) -> Vec<Running> {
        system::running_processes()
    }

    fn close(&self, procs: &[Running]) -> Vec<Closed> {
        system::close_processes(procs, CLOSE_GRACE)
    }

    fn run_uninstaller(&self, plan: &UninstallPlan) -> anyhow::Result<Ran> {
        use std::process::Stdio;
        let io = || {
            if self.quiet {
                Stdio::null()
            } else {
                Stdio::inherit()
            }
        };
        crate::uninstall::start(plan, io(), io(), Some(VENDOR_WAIT), || {
            format!("was still running after {} s", VENDOR_WAIT.as_secs())
        })
    }

    fn wait_until_gone(&self, program: &Program, plan: &UninstallPlan, started: &Started) -> Done {
        crate::uninstall::wait_for_completion(program, plan, VENDOR_WAIT, started)
    }

    fn remove(&self, items: &[Leftover], label: &str) -> anyhow::Result<DeletionOutcome> {
        crate::safety::remove_leftovers(items, label, &self.safety)
    }

    fn remove_more(
        &self,
        items: &[Leftover],
        label: &str,
        earlier: &DeletionOutcome,
    ) -> anyhow::Result<DeletionOutcome> {
        crate::safety::remove_leftovers_into(
            items,
            label,
            &self.safety,
            earlier.backup_dir.as_deref(),
        )
    }

    fn machine_dirs(&self) -> Vec<PathBuf> {
        machine_dirs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RegistrySource, RegistryView};
    use std::cell::RefCell;

    #[test]
    fn only_what_runs_from_the_apps_own_folder_is_picked() {
        let apps = r"C:\Program Files\WindowsApps";
        let mut app = crate::packages::fake::package("Vendor.Notes", "Notes");
        app.installed_path = Some(format!(r"{apps}\Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe"));
        let running: Vec<Running> = [
            (100, r"Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe\Notes.exe"),
            (
                101,
                r"Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe\sync\Sync.exe",
            ),
            (102, r"Vendor.NotesPro_2.0.0.0_x64__8wekyb3d8bbwe\Notes.exe"),
            (
                103,
                r"Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe.old\Notes.exe",
            ),
            (104, r"Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe\Notes.exe"),
        ]
        .into_iter()
        .map(|(pid, exe)| Running {
            pid,
            exe: PathBuf::from(format!(r"{apps}\{exe}")),
        })
        .collect();
        let pids = |app: &Package| -> Vec<u32> {
            app_processes(&running, app, 104)
                .iter()
                .map(|p| p.pid)
                .collect()
        };
        // Its own processes, not a sibling package's, a look-alike folder's
        // or this process itself.
        assert_eq!(pids(&app), [100, 101]);

        let mut elsewhere = app.clone();
        for path in [
            None,
            Some(r"Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe".to_string()),
            // A sparse package points at its program's folder.
            Some(r"C:\Program Files\Notes Editor".to_string()),
            Some(apps.to_string()),
        ] {
            elsewhere.installed_path = path.clone();
            assert!(pids(&elsewhere).is_empty(), "{path:?}");
        }
    }

    /// A PC in memory: the footprint shrinks by what was removed.
    struct FakePc {
        items: RefCell<Vec<Leftover>>,
        installed: RefCell<bool>,
        /// What the removal refuses.
        stuck: Vec<String>,
        /// What the vendor's uninstaller takes with it.
        vendor_takes: Vec<String>,
        /// The vendor's uninstaller is still running when the wait ends.
        never_ends: bool,
        /// Its copy is still running when the wait for it ends.
        copy_outlives_wait: bool,
        /// Listed entries there before the uninstaller that it takes.
        takes_listed: Vec<String>,
        /// What is there once the vendor's uninstaller ran.
        vendor_leaves: Vec<Leftover>,
        /// Why the protected list keeps the uninstaller from starting.
        stop: Option<String>,
        /// The uninstaller's file is gone.
        uninstaller_gone: bool,
        /// The uninstaller ends with this code and leaves the program registered.
        exits: Option<i32>,
        /// This run holds administrator rights.
        elevated: bool,
        /// The program's own folder is there and on no list.
        folder_unlisted: bool,
        /// Its drive is not there.
        away: bool,
        /// Processes that stay when they are asked to close.
        stays: Vec<u32>,
        /// Processes with no window, so they are not asked and stay.
        windowless: Vec<u32>,
        /// What the removal was confirmed to end.
        may_end: Vec<Running>,
        /// An ended process is still there after the wait.
        outlives_end: bool,
        /// Items a scan finds only once the item at the path is gone.
        shows_once_gone: RefCell<Vec<(String, Leftover)>>,
        /// The backup folder cannot be made.
        no_backup: bool,
        /// The removal fails with an access-denied system error under a context.
        denied: bool,
        /// `remove` only lists.
        dry_run: bool,
        /// Backups made so far.
        backups: RefCell<usize>,
        calls: RefCell<Vec<String>>,
    }

    impl FakePc {
        fn new(items: Vec<Leftover>) -> Self {
            FakePc {
                items: RefCell::new(items),
                installed: RefCell::new(true),
                stuck: Vec::new(),
                vendor_takes: Vec::new(),
                never_ends: false,
                copy_outlives_wait: false,
                takes_listed: Vec::new(),
                stop: None,
                uninstaller_gone: false,
                exits: None,
                elevated: true,
                folder_unlisted: false,
                away: false,
                stays: Vec::new(),
                windowless: Vec::new(),
                may_end: Vec::new(),
                outlives_end: false,
                vendor_leaves: Vec::new(),
                shows_once_gone: RefCell::new(Vec::new()),
                no_backup: false,
                denied: false,
                dry_run: false,
                backups: RefCell::new(0),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        /// Take the items off the PC, all but the stuck ones, and let what
        /// only shows once they are gone appear.
        fn take(&self, items: &[Leftover]) -> DeletionOutcome {
            let mut o = DeletionOutcome {
                attempted: items.len(),
                ..DeletionOutcome::default()
            };
            for l in items {
                if self.stuck.contains(&l.path) {
                    o.failed += 1;
                } else {
                    o.deleted += 1;
                    self.items.borrow_mut().retain(|i| i.path != l.path);
                    if l.path.ends_with(r"Uninstall\example-player") {
                        *self.installed.borrow_mut() = false;
                    }
                    let shown: Vec<Leftover> = self
                        .shows_once_gone
                        .borrow_mut()
                        .extract_if(.., |(after, _)| *after == l.path)
                        .map(|(_, item)| item)
                        .collect();
                    self.items.borrow_mut().extend(shown);
                }
            }
            o
        }
    }

    impl Pc for FakePc {
        fn only_lists(&self) -> bool {
            self.dry_run
        }

        fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport {
            self.calls.borrow_mut().push(format!("scan {installed}"));
            // A scan of an installed program leaves its own entry out.
            let mut items = self.items.borrow().clone();
            if installed && *self.installed.borrow() {
                items.retain(|l| !l.path.ends_with(r"Uninstall\example-player"));
            }
            ScanReport {
                machine_only: false,
                program_name: target.display_name.clone(),
                installed,
                items,
            }
        }

        fn still_installed(&self, _program: &Program) -> bool {
            *self.installed.borrow()
        }

        fn running(&self) -> Vec<Running> {
            vec![
                Running {
                    pid: 100,
                    exe: PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer\player.exe"),
                },
                Running {
                    pid: 200,
                    exe: PathBuf::from(r"C:\Users\me\AppData\Local\Other\player.exe"),
                },
            ]
        }

        fn close(&self, procs: &[Running]) -> Vec<Closed> {
            let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
            self.calls
                .borrow_mut()
                .push(format!("close {}", pids.join(",")));
            procs
                .iter()
                .map(|p| Closed {
                    pid: p.pid,
                    exe: p.exe.display().to_string(),
                    how: if self.stays.contains(&p.pid) || self.windowless.contains(&p.pid) {
                        CloseHow::Running
                    } else {
                        CloseHow::Closed
                    },
                    error: None,
                    windowless: self.windowless.contains(&p.pid),
                })
                .collect()
        }

        fn may_end(&self) -> Vec<Running> {
            self.may_end.clone()
        }

        fn end(&self, procs: &[Running]) -> Vec<Closed> {
            let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
            self.calls
                .borrow_mut()
                .push(format!("end {}", pids.join(",")));
            procs
                .iter()
                .map(|p| Closed {
                    pid: p.pid,
                    exe: p.exe.display().to_string(),
                    how: if self.outlives_end {
                        CloseHow::Running
                    } else {
                        CloseHow::Ended
                    },
                    error: None,
                    windowless: true,
                })
                .collect()
        }

        fn elevated(&self) -> bool {
            self.elevated
        }

        fn there(&self, dir: &Path) -> bool {
            let listed = |l: &Leftover| Path::new(&l.path) == dir;
            self.away || self.folder_unlisted || self.items.borrow().iter().any(listed)
        }

        fn away(&self, _dir: &Path) -> bool {
            self.away
        }

        fn run_uninstaller(&self, plan: &UninstallPlan) -> anyhow::Result<Ran> {
            self.calls.borrow_mut().push("uninstall".to_string());
            if let Some(code) = self.exits {
                self.items
                    .borrow_mut()
                    .retain(|l| !self.vendor_takes.contains(&l.path));
                return Ok(Ran::exited(code, plan.is_msi));
            }
            if self.uninstaller_gone {
                anyhow::bail!("{}: uninstall.exe", crate::uninstall::UNINSTALLER_MISSING);
            }
            self.items
                .borrow_mut()
                .retain(|l| !self.vendor_takes.contains(&l.path));
            self.items
                .borrow_mut()
                .extend(self.vendor_leaves.iter().cloned());
            let note = self
                .takes_listed
                .iter()
                .map(|e| (e.clone(), (1, 1)))
                .collect();
            if self.never_ends {
                return Ok(Ran::noted("was still running after 60 s", false, note));
            }
            Ok(Ran::noted("finished", true, note))
        }

        fn uninstaller_missing(&self, _plan: &UninstallPlan) -> Option<String> {
            self.uninstaller_gone
                .then(|| format!("{}: uninstall.exe", crate::uninstall::UNINSTALLER_MISSING))
        }

        fn uninstaller_stop(&self, _plan: &UninstallPlan) -> Option<String> {
            self.stop.clone()
        }

        fn wait_until_gone(
            &self,
            _program: &Program,
            _plan: &UninstallPlan,
            _started: &Started,
        ) -> Done {
            if self.copy_outlives_wait {
                return Done::Running;
            }
            if self.exits.is_some() {
                return Done::Registered;
            }
            *self.installed.borrow_mut() = false;
            Done::Gone
        }

        fn remove(&self, items: &[Leftover], _label: &str) -> anyhow::Result<DeletionOutcome> {
            self.calls
                .borrow_mut()
                .push(format!("remove {}", items.len()));
            if self.dry_run {
                return Ok(DeletionOutcome {
                    attempted: items.len(),
                    dry_run: true,
                    ..DeletionOutcome::default()
                });
            }
            if self.no_backup {
                return Err(anyhow::Error::new(BackupRefused {
                    reason: "Access is denied. (os error 5)".to_string(),
                }));
            }
            if self.denied {
                return Err(anyhow::Error::from(std::io::Error::from_raw_os_error(5))
                    .context(r"removing C:\Example"));
            }
            let n = self.backups.replace_with(|n| *n + 1) + 1;
            Ok(DeletionOutcome {
                backup_name: Some(format!("backup {n}")),
                ..self.take(items)
            })
        }

        fn remove_more(
            &self,
            items: &[Leftover],
            _label: &str,
            earlier: &DeletionOutcome,
        ) -> anyhow::Result<DeletionOutcome> {
            self.calls.borrow_mut().push(format!(
                "remove {} more into {}",
                items.len(),
                earlier.backup_name.as_deref().unwrap_or("nothing")
            ));
            Ok(DeletionOutcome {
                backup_name: earlier.backup_name.clone(),
                ..self.take(items)
            })
        }

        fn machine_dirs(&self) -> Vec<PathBuf> {
            machine()
        }
    }

    fn entry() -> Leftover {
        Leftover::reg_key(
            Hive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\example-player",
            Confidence::High,
            "orphaned uninstall entry",
        )
    }

    fn per_user_footprint() -> Vec<Leftover> {
        vec![
            entry(),
            dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High),
            dir(
                r"C:\Users\me\AppData\Local\Temp\ExamplePlayer",
                Confidence::Medium,
            ),
        ]
    }

    fn opts(level: Confidence) -> Options {
        Options {
            level,
            dry_run: false,
            use_uninstaller: false,
            shown: None,
            without_uninstaller: None,
        }
    }

    /// The first run of a program whose uninstaller does not do its work.
    fn failing(pc: &FakePc, hive: Hive, is_msi: bool) -> Outcome {
        let opts = Options {
            use_uninstaller: true,
            ..opts(Confidence::High)
        };
        remove_completely(pc, &program(hive), &target(), &plan(is_msi), &opts)
    }

    /// The second run, after the yes to `shown`.
    fn agreed(pc: &FakePc, kind: FailureKind, shown: Vec<Leftover>) -> Outcome {
        let opts = Options {
            shown: Some(shown),
            without_uninstaller: Some(kind),
            ..opts(Confidence::High)
        };
        let p = program(Hive::CurrentUser);
        remove_completely(pc, &p, &target(), &plan(false), &opts)
    }

    fn nothing_went(pc: &FakePc) {
        assert!(
            !pc.calls().iter().any(|c| c.starts_with("remove")),
            "{:?}",
            pc.calls()
        );
    }

    #[test]
    fn a_failed_uninstaller_leads_on_to_the_list_and_removes_nothing() {
        for (code, is_msi, kind) in [
            (1, false, FailureKind::Failed),
            (1603, true, FailureKind::Failed),
            (1612, true, FailureKind::InstallerCache),
        ] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.exits = Some(code);
            let out = failing(&pc, Hive::CurrentUser, is_msi);
            nothing_went(&pc);
            assert!(out.removal.is_none() && out.verdict.still_installed);
            assert!(!out.complete());
            let lead = out.lead.expect("a list to go on with");
            assert_eq!(lead.why.kind, kind);
            assert!(lead.report.installed && !lead.program_gone);
            // Its own entry and everything the scan has, each as sure as it is.
            assert_eq!(paths(&lead.report.items), paths(&per_user_footprint()));
            assert_eq!(lead.report.items[2].confidence, Confidence::Medium);
        }
    }

    #[test]
    fn what_the_failed_uninstaller_took_is_off_the_list() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.exits = Some(2);
        pc.vendor_takes = vec![per_user_footprint()[1].path.clone()];
        let lead = failing(&pc, Hive::CurrentUser, false).lead.unwrap();
        let left = [
            per_user_footprint()[0].clone(),
            per_user_footprint()[2].clone(),
        ];
        assert_eq!(paths(&lead.report.items), paths(&left));
    }

    #[test]
    fn a_missing_uninstaller_leads_on_before_anything_closes() {
        for dry_run in [false, true] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.uninstaller_gone = true;
            pc.dry_run = dry_run;
            let opts = Options {
                dry_run,
                use_uninstaller: true,
                ..opts(Confidence::High)
            };
            let p = program(Hive::CurrentUser);
            let out = remove_completely(&pc, &p, &target(), &plan(false), &opts);
            assert_eq!(pc.calls().len(), 1, "{:?}", pc.calls());
            assert!(out.error.is_some() && out.selected.is_empty());
            assert!(out.verdict.still_installed);
            let lead = out.lead.expect("a list to go on with");
            assert_eq!(lead.why.kind, FailureKind::Missing);
            assert_eq!(paths(&lead.report.items), paths(&per_user_footprint()));
        }
    }

    #[test]
    fn a_program_without_a_command_counts_as_one_whose_uninstaller_is_missing() {
        let pc = FakePc::new(per_user_footprint());
        let p = program(Hive::LocalMachine);
        let none = UninstallPlan::without_command(&p);
        assert_eq!(none.display(), "");
        let why = crate::uninstall::missing_program(&none).expect("nothing to start");
        let kind = Failure::missing(&why).map(|f| f.kind);
        assert_eq!(kind, Some(FailureKind::Missing));
        nothing_went(&pc);
    }

    #[test]
    fn a_program_of_this_user_without_a_command_leads_on_and_loses_nothing() {
        for dry_run in [false, true] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.uninstaller_gone = true;
            pc.dry_run = dry_run;
            let p = program(Hive::CurrentUser);
            let opts = Options {
                dry_run,
                ..opts(Confidence::High)
            };
            let none = UninstallPlan::without_command(&p);
            let out = remove_completely(&pc, &p, &target(), &none, &opts);
            nothing_went(&pc);
            assert!(out.lead.is_some() && out.selected.is_empty(), "{out:?}");
            assert!(out.verdict.still_installed);
        }
    }

    #[test]
    fn a_program_on_a_drive_that_is_not_there_is_not_gone() {
        let mut pc = FakePc::new(vec![entry(), dir(DATA, Confidence::High)]);
        pc.uninstaller_gone = true;
        pc.away = true;
        let out = failing(&pc, Hive::CurrentUser, false);
        assert!(out.lead.is_none(), "{out:?}");
        assert_eq!(out.error.as_deref(), Some(DRIVE_AWAY));
        // The drive went between the list and the yes.
        let out = agreed(&pc, FailureKind::Missing, vec![entry()]);
        assert_eq!(out.error.as_deref(), Some(DRIVE_AWAY));
        nothing_went(&pc);
        // Its uninstaller ran from elsewhere and failed.
        pc.uninstaller_gone = false;
        pc.exits = Some(1);
        assert!(failing(&pc, Hive::CurrentUser, false).lead.is_none());
        nothing_went(&pc);
    }

    #[test]
    fn a_program_of_this_user_on_a_drive_that_is_not_there_loses_nothing() {
        for dry_run in [false, true] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.dry_run = dry_run;
            pc.away = true;
            let opts = Options {
                dry_run,
                ..opts(Confidence::High)
            };
            let p = program(Hive::CurrentUser);
            let run = |pc: &FakePc| remove_completely(pc, &p, &target(), &plan(false), &opts);
            let out = run(&pc);
            assert_eq!(out.error.as_deref(), Some(DRIVE_AWAY), "{out:?}");
            assert!(out.selected.is_empty() && out.lead.is_none());
            assert!(out.verdict.still_installed && !out.complete());
            nothing_went(&pc);
            // With the drive there it goes as before.
            pc.away = false;
            let out = run(&pc);
            assert_eq!(out.error, None);
            assert_eq!(out.selected.len(), 2);
        }
    }

    /// Programs of this user that nobody can say the place of: a bundle whose files are in the installer's cache, a launcher's game with no folder recorded, and one that is not in its folder.
    fn unplaced_programs() -> [(&'static str, Program, UninstallPlan); 3] {
        let mut bundle = program(Hive::CurrentUser);
        let cached = r"C:\Users\me\AppData\Local\Package Cache\{1}\setup.exe";
        bundle.install_location = None;
        bundle.display_icon = Some(format!("{cached},0"));
        let mut setup = plan(false);
        setup.argv = vec![cached.to_string(), "/uninstall".to_string()];
        let (mut moved, link) = game();
        moved.source.hive = Hive::CurrentUser;
        moved.install_location = Some(r"D:\Games\Example Player".to_string());
        let mut unrecorded = moved.clone();
        unrecorded.install_location = None;
        [
            ("bundle", bundle, setup),
            ("game without a folder", unrecorded, link.clone()),
            ("moved game", moved, link),
        ]
    }

    #[test]
    fn a_program_of_this_user_nobody_can_place_goes_only_by_its_uninstaller() {
        let list = || vec![entry(), dir(DATA, Confidence::High)];
        for (name, p, plan) in unplaced_programs() {
            let mut t = target();
            t.install_location = scanner::recorded_install_folder(&p);
            for dry_run in [false, true] {
                let opts = Options {
                    dry_run,
                    ..opts(Confidence::High)
                };
                let mut pc = FakePc::new(list());
                pc.dry_run = dry_run;
                let out = remove_completely(&pc, &p, &t, &plan, &opts);
                assert!(out.vendor.runs(), "{name}: {out:?}");
                let ran = pc.calls().contains(&"uninstall".to_string());
                assert_eq!(ran, !dry_run, "{name}");

                // One that is missing leaves the program and its data, and says so.
                let mut pc = FakePc::new(list());
                pc.dry_run = dry_run;
                pc.uninstaller_gone = true;
                let out = remove_completely(&pc, &p, &t, &plan, &opts);
                assert!(out.error.is_some() && !out.complete(), "{name}: {out:?}");
                assert!(out.lead.is_some() && out.selected.is_empty(), "{name}");
                assert!(out.verdict.still_installed, "{name}");
                assert_eq!(pc.items.borrow().len(), 2, "{name}");
                nothing_went(&pc);
            }
        }
    }

    #[test]
    fn a_program_that_is_not_in_its_folder_is_told_with_the_folder() {
        const HOME: &str = r"D:\Apps\Example Player";
        let mut p = program(Hive::CurrentUser);
        p.install_location = Some(HOME.to_string());
        p.display_icon = None;
        let mut how = plan(false);
        how.argv = vec![format!(r"{HOME}\uninstall.exe")];
        let mut t = target();
        t.install_location = scanner::recorded_install_folder(&p);
        let says = |p: &Program, how: &UninstallPlan, there: bool| {
            super::not_there(p, &t, how, &|dir| {
                assert_eq!(dir, Path::new(HOME));
                there
            })
        };
        assert_eq!(says(&p, &how, false), Some(PathBuf::from(HOME)));
        assert_eq!(says(&p, &how, true), None);
        let line = super::not_there_line(Path::new(HOME));
        assert!(
            line.contains(HOME) && line.contains("is not there"),
            "{line}"
        );
        // The icon shows that it stands elsewhere.
        p.display_icon = Some(r"E:\Example Player\player.exe,0".to_string());
        let moved = |dir: &Path| dir == Path::new(r"E:\Example Player");
        assert_eq!(super::not_there(&p, &t, &how, &moved), None);
        assert!(super::not_there(&p, &t, &how, &|_| false).is_some());
        p.display_icon = None;
        // One whose folder is not recorded has none to name.
        p.install_location = None;
        how.argv = vec!["uninstall.exe".to_string()];
        let mut t = target();
        t.install_location = None;
        assert_eq!(super::not_there(&p, &t, &how, &|_| false), None);
        // A launcher's game has a line of its own.
        let [_, _, (_, game, link)] = unplaced_programs();
        assert_eq!(super::not_there(&game, &t, &link, &|_| false), None);
    }

    #[test]
    fn a_game_of_this_user_that_is_in_its_folder_goes_as_before() {
        let [_, _, (_, p, link)] = unplaced_programs();
        let mut t = target();
        t.install_location = scanner::recorded_install_folder(&p);
        let items = vec![entry(), dir(DATA, Confidence::High)];
        let step = |there: bool| {
            super::vendor_step(&p, &link, &t, &items, &machine(), &|dir| {
                assert_eq!(dir, Path::new(r"D:\Games\Example Player"));
                there
            })
        };
        assert!(step(false).runs());
        assert!(!step(true).runs());
    }

    #[test]
    fn an_uninstaller_that_works_runs_whatever_its_drive_says() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.away = true;
        let p = program(Hive::LocalMachine);
        let opts = opts(Confidence::High);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts);
        assert!(pc.calls().contains(&"uninstall".to_string()), "{out:?}");
    }

    #[test]
    fn a_program_whose_folder_is_only_a_guess_stays_registered() {
        let home = per_user_footprint()[1].clone();
        let guess = dir(&home.path, Confidence::Medium);
        let data = dir(DATA, Confidence::High);
        // The folder is a guess, or on no list at all.
        for (items, unlisted) in [
            (vec![entry(), guess, data.clone()], false),
            (vec![entry(), data.clone()], true),
        ] {
            let mut pc = FakePc::new(items);
            pc.uninstaller_gone = true;
            pc.folder_unlisted = unlisted;
            let out = agreed(&pc, FailureKind::Missing, vec![entry(), data.clone()]);
            assert!(!paths(&pc.items.borrow()).contains(&DATA));
            assert!(*pc.installed.borrow() && out.entry_stays(), "{out:?}");
        }
    }

    #[test]
    fn nothing_goes_of_a_program_whose_folder_nobody_recorded() {
        let mut p = program(Hive::CurrentUser);
        p.install_location = None;
        let none = UninstallPlan::without_command(&p);
        for kind in [FailureKind::Missing, FailureKind::Failed] {
            let list = vec![entry(), dir(DATA, Confidence::High)];
            let mut pc = FakePc::new(list.clone());
            pc.uninstaller_gone = true;
            let first = remove_completely(&pc, &p, &target(), &none, &opts(Confidence::High));
            let lead = first.lead.expect("the list is shown");
            assert!(!lead.place_known && !lead.program_gone);
            assert_eq!(paths(&lead.report.items), paths(&list));
            let opts = Options {
                shown: Some(list),
                without_uninstaller: Some(kind),
                ..opts(Confidence::High)
            };
            let out = remove_completely(&pc, &p, &target(), &none, &opts);
            assert_eq!(out.error.as_deref(), Some(PLACE_UNKNOWN));
            nothing_went(&pc);
        }
    }

    /// A Windows Installer product that only its icon tells the folder of.
    fn known_by_its_icon() -> (Program, UninstallPlan) {
        let mut p = program(Hive::CurrentUser);
        p.install_location = None;
        p.display_icon = Some(r#""D:\Apps\Example Player\player.exe",0"#.to_string());
        let mut msi = plan(true);
        msi.argv = vec!["msiexec.exe".to_string(), "/x{1}".to_string()];
        (p, msi)
    }

    #[test]
    fn a_program_only_its_icon_tells_the_folder_of_stays_registered_while_it_stands() {
        let (p, msi) = known_by_its_icon();
        for (stands, away) in [(true, false), (false, true), (false, false)] {
            let mut pc = FakePc::new(vec![entry(), dir(DATA, Confidence::High)]);
            pc.exits = Some(1612);
            pc.folder_unlisted = stands;
            pc.away = away;
            let first = remove_completely(&pc, &p, &target(), &msi, &opts(Confidence::High));
            nothing_went(&pc);
            assert_eq!(first.lead.is_none(), away, "{first:?}");
            assert!(first.lead.is_none_or(|l| l.place_known));
            let opts = Options {
                shown: Some(vec![entry(), dir(DATA, Confidence::High)]),
                without_uninstaller: Some(FailureKind::InstallerCache),
                ..opts(Confidence::High)
            };
            remove_completely(&pc, &p, &target(), &msi, &opts);
            assert_eq!(*pc.installed.borrow(), stands || away);
            assert_eq!(paths(&pc.items.borrow()).contains(&DATA), away);
        }
    }

    /// A game for all users that its store's launcher uninstalls.
    fn game() -> (Program, UninstallPlan) {
        let mut p = program(Hive::LocalMachine);
        p.install_location = Some(r"D:\Games\Example Game".to_string());
        p.display_icon = Some(r"C:\Launcher\icons\1.ico".to_string());
        let mut link = plan(false);
        link.argv = vec![
            r"C:\Launcher\launcher.exe".to_string(),
            "launcher://uninstall/1".to_string(),
        ];
        (p, link)
    }

    #[test]
    fn the_folder_of_a_launcher_is_not_where_the_game_is() {
        let (mut p, link) = game();
        assert_eq!(
            homes(&p, &target(), &link),
            [Path::new(r"D:\Games\Example Game")]
        );
        // Its icons lie below it or beside it; a folder that holds the launcher is not the game's either.
        for (icon, folder) in [
            (r"C:\Launcher\icons\1.ico", None),
            (r"C:\ProgramData\Launcher\icons\1.ico", None),
            (r"C:\Launcher\icons\1.ico", Some(r"C:\Launcher")),
        ] {
            p.display_icon = Some(icon.to_string());
            p.install_location = folder.map(str::to_string);
            assert!(homes(&p, &target(), &link).is_empty(), "{icon} {folder:?}");
        }
        // A library below the launcher holds games.
        let below = r"C:\Launcher\library\Example Game";
        p.install_location = Some(below.to_string());
        assert_eq!(homes(&p, &target(), &link), [Path::new(below)]);
    }

    #[test]
    fn a_game_that_its_own_exe_uninstalls_is_not_called_unrecorded_once_its_folder_is_gone() {
        let (mut p, mut link) = game();
        p.install_location = Some(r"D:\Games\Example".to_string());
        link.argv = vec![
            r"D:\Games\Example\game.exe".to_string(),
            "example://uninstall/1".to_string(),
        ];
        let mut pc = FakePc::new(vec![entry(), dir(DATA, Confidence::High)]);
        pc.uninstaller_gone = true;
        let first = remove_completely(&pc, &p, &target(), &link, &opts(Confidence::High));
        nothing_went(&pc);
        let lead = first.lead.expect("a list");
        assert!(!lead.place_known && !lead.program_gone);
        let stands = lead.stands("Example");
        assert!(!stands.contains("not recorded"), "{stands}");
        assert!(stands.contains(r"D:\Games\Example"), "{stands}");
        assert!(stands.contains("Oxidize removes none of it"), "{stands}");
    }

    #[test]
    fn a_game_goes_without_its_launcher_and_stays_registered_while_it_stands() {
        let (p, link) = game();
        for stands in [false, true] {
            let list = vec![entry(), dir(DATA, Confidence::High)];
            let mut pc = FakePc::new(list.clone());
            pc.uninstaller_gone = true;
            pc.folder_unlisted = stands;
            let first = remove_completely(&pc, &p, &target(), &link, &opts(Confidence::High));
            assert!(!pc.calls().contains(&"uninstall".to_string()));
            nothing_went(&pc);
            assert_eq!(first.lead.expect("a list").program_gone, !stands);
            let yes = Options {
                shown: Some(list),
                without_uninstaller: Some(FailureKind::Missing),
                ..opts(Confidence::High)
            };
            remove_completely(&pc, &p, &target(), &link, &yes);
            assert_eq!(*pc.installed.borrow(), stands);
        }
    }

    #[test]
    fn an_installers_own_cache_does_not_tell_where_the_program_is() {
        for (cache, there) in [
            (r"C:\ProgramData\Package Cache\{1}", false),
            (r"C:\Users\me\AppData\Roaming\Microsoft\Installer\{1}", true),
            (
                r"C:\Program Files (x86)\InstallShield Installation Information\{1}",
                false,
            ),
        ] {
            let mut p = program(Hive::CurrentUser);
            p.install_location = None;
            p.display_icon = Some(format!(r"{cache}\setup.exe,0"));
            let mut setup = plan(false);
            setup.argv = vec![format!(r"{cache}\setup.exe"), "/uninstall".to_string()];
            let list = vec![entry(), dir(DATA, Confidence::High)];
            let mut pc = FakePc::new(list.clone());
            pc.uninstaller_gone = true;
            pc.folder_unlisted = there;
            let first = Options {
                use_uninstaller: true,
                ..opts(Confidence::High)
            };
            let first = remove_completely(&pc, &p, &target(), &setup, &first);
            let lead = first.lead.expect("the list is shown");
            assert!(!lead.program_gone && !lead.place_known, "{cache}");
            let yes = Options {
                shown: Some(list),
                without_uninstaller: Some(FailureKind::Missing),
                ..opts(Confidence::High)
            };
            let out = remove_completely(&pc, &p, &target(), &setup, &yes);
            assert_eq!(out.error.as_deref(), Some(PLACE_UNKNOWN));
            nothing_went(&pc);
            p.install_location = Some(cache.to_string());
            assert!(homes(&p, &target(), &setup).is_empty(), "{cache}");
            // Any other folder the entry records itself counts, also a shared one.
            let shared = r"C:\Program Files\Microsoft\Example";
            p.install_location = Some(shared.to_string());
            assert_eq!(homes(&p, &target(), &setup), [Path::new(shared)]);
        }
    }

    #[test]
    fn an_icon_in_the_folder_of_another_program_says_nothing_of_this_one() {
        let (p, msi) = known_by_its_icon();
        let mut t = target();
        assert_eq!(homes(&p, &t, &msi), [Path::new(r"D:\Apps\Example Player")]);
        t.other_installs = vec![PathBuf::from(r"D:\Apps\Example Player")];
        assert!(homes(&p, &t, &msi).is_empty());
    }

    #[test]
    fn an_uninstaller_named_without_a_folder_is_not_said_to_be_there_again() {
        let pc = FakePc::new(vec![entry()]);
        let p = program(Hive::CurrentUser);
        let mut bare = plan(false);
        bare.argv = vec!["uninst.exe".to_string()];
        let opts = Options {
            shown: Some(vec![entry()]),
            without_uninstaller: Some(FailureKind::Missing),
            ..opts(Confidence::High)
        };
        let out = remove_completely(&pc, &p, &target(), &bare, &opts);
        assert!(out.error.is_none() && out.complete(), "{out:?}");
    }

    #[test]
    fn an_agreed_folder_goes_also_when_the_failed_uninstaller_took_its_proof() {
        let shown = per_user_footprint()[..2].to_vec();
        let guess = dir(&shown[1].path, Confidence::Medium);
        let mut pc = FakePc::new(vec![entry(), guess]);
        pc.exits = Some(2);
        let out = agreed(&pc, FailureKind::Failed, shown);
        assert_eq!(out.selected.len(), 2, "{out:?}");
        assert!(out.complete(), "{out:?}");
    }

    #[test]
    fn a_stop_that_is_no_failure_leads_nowhere() {
        // Finished, cancelled, or another installation in progress.
        for code in [0, 1602, 1618] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.exits = Some(code);
            assert!(failing(&pc, Hive::CurrentUser, true).lead.is_none());
            nothing_went(&pc);
        }
        let mut pc = FakePc::new(per_user_footprint());
        pc.exits = Some(1);
        pc.copy_outlives_wait = true;
        assert!(failing(&pc, Hive::CurrentUser, false).lead.is_none());
        nothing_went(&pc);
    }

    #[test]
    fn an_uninstaller_that_may_only_want_rights_leads_on_once_it_has_them() {
        for (elevated, hive, leads) in [
            (false, Hive::LocalMachine, false),
            (true, Hive::LocalMachine, true),
            (false, Hive::CurrentUser, true),
        ] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.exits = Some(5);
            pc.elevated = elevated;
            assert_eq!(failing(&pc, hive, false).lead.is_some(), leads);
        }
    }

    #[test]
    fn after_the_yes_the_list_goes_and_the_programs_entry_last() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.uninstaller_gone = true;
        let shown = per_user_footprint()[..2].to_vec();
        let out = agreed(&pc, FailureKind::Missing, shown);
        assert_eq!(
            pc.calls(),
            [
                "scan true",
                "close 100",
                "remove 1",
                "scan true",
                "remove 1 more into backup 1",
                "scan false"
            ]
        );
        assert!(out.complete(), "{out:?}");
        assert_eq!(out.verdict.below_level, 1);
    }

    #[test]
    fn a_program_that_still_stands_stays_registered() {
        let home = per_user_footprint()[1].clone();
        // Its folder could not go, or was left out of the yes.
        let cases = [
            (vec![home.path.clone()], per_user_footprint()[..2].to_vec()),
            (Vec::new(), vec![entry()]),
        ];
        for (stuck, shown) in cases {
            let mut pc = FakePc::new(per_user_footprint());
            pc.uninstaller_gone = true;
            pc.stuck = stuck;
            let out = agreed(&pc, FailureKind::Missing, shown);
            assert!(*pc.installed.borrow());
            assert!(out.verdict.still_installed && !out.complete(), "{out:?}");
        }
    }

    #[test]
    fn a_protected_folder_stays_and_so_does_the_entry() {
        let mut items = per_user_footprint();
        items[1].protected = Some("on the protected list".to_string());
        let mut pc = FakePc::new(items.clone());
        pc.uninstaller_gone = true;
        let lead = failing(&pc, Hive::CurrentUser, false).lead.unwrap();
        let out = agreed(&pc, FailureKind::Missing, lead.report.items);
        assert!(!paths(&out.selected).contains(&items[1].path.as_str()));
        assert_eq!(paths(&pc.items.borrow()), paths(&items));
        assert!(out.verdict.still_installed);
    }

    #[test]
    fn a_dead_entry_is_told_and_goes_alone() {
        let data = dir(DATA, Confidence::High);
        let mut pc = FakePc::new(vec![entry(), data]);
        pc.uninstaller_gone = true;
        let lead = failing(&pc, Hive::CurrentUser, false).lead.unwrap();
        assert!(lead.program_gone);
        let out = agreed(&pc, FailureKind::Missing, vec![entry()]);
        assert_eq!(paths(&out.selected), [entry().path]);
        assert!(!out.verdict.still_installed, "{out:?}");
        assert_eq!(paths(&pc.items.borrow()), [DATA]);
    }

    #[test]
    fn a_game_whose_folder_and_launcher_are_gone_goes_with_its_service_and_rules() {
        let service = Leftover::service(
            "Example Player Service".to_string(),
            r"C:\Windows\SysWOW64\exampleservice32.exe",
            Confidence::High,
            "named after the program",
        );
        let mut pc = FakePc::new(vec![entry(), service.clone()]);
        pc.uninstaller_gone = true;
        let p = program(Hive::LocalMachine);
        let mut link = plan(false);
        link.argv = vec![
            r"C:\Launcher\launcher.exe".to_string(),
            "launcher://uninstall/42".to_string(),
        ];
        let first = remove_completely(&pc, &p, &target(), &link, &opts(Confidence::High));
        nothing_went(&pc);
        let lead = first.lead.expect("a list");
        assert!(lead.program_gone);
        let stands = lead.stands("Example Player");
        assert!(stands.contains("If you moved it"), "{stands}");
        assert_eq!(paths(&lead.report.items).len(), 2);
        let again = Options {
            shown: Some(lead.report.items),
            without_uninstaller: Some(FailureKind::Missing),
            ..opts(Confidence::High)
        };
        let out = remove_completely(&pc, &p, &target(), &link, &again);
        assert!(!out.verdict.still_installed, "{out:?}");
        assert!(pc.items.borrow().is_empty());
    }

    #[test]
    fn an_entry_left_out_of_the_yes_stays() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.uninstaller_gone = true;
        let home = per_user_footprint()[1].clone();
        let out = agreed(&pc, FailureKind::Missing, vec![home.clone()]);
        assert_eq!(paths(&out.selected), [home.path]);
        assert!(out.verdict.still_installed);
    }

    #[test]
    fn a_list_from_before_the_uninstaller_came_back_takes_nothing() {
        let pc = FakePc::new(per_user_footprint());
        let out = agreed(&pc, FailureKind::Missing, per_user_footprint());
        assert_eq!(out.error.as_deref(), Some(THERE_AGAIN));
        nothing_went(&pc);
    }

    #[test]
    fn a_per_user_program_goes_in_one_pass_without_its_uninstaller() {
        let pc = FakePc::new(per_user_footprint());
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(!out.vendor.runs());
        assert_eq!(
            pc.calls(),
            ["scan true", "close 100", "remove 2", "scan false"]
        );
        assert!(out.complete(), "{out:?}");
        // The medium item was found but never meant to go.
        assert_eq!(out.verdict.below_level, 1);
    }

    #[test]
    fn a_process_that_stays_stops_the_flow_before_anything_runs_or_goes() {
        // Skipped uninstaller and one that would run alike.
        for p in [program(Hive::CurrentUser), program(Hive::LocalMachine)] {
            let mut pc = FakePc::new(per_user_footprint());
            pc.stays = vec![100];
            let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
            assert_eq!(pc.calls(), ["scan true", "close 100"]);
            assert_eq!(out.closed[0].how, CloseHow::Running);
            assert_eq!(
                out.error.as_deref(),
                Some(
                    "player.exe is still running, so nothing was removed. Close it and try again."
                )
            );
            assert!(out.verdict.still_installed, "{out:?}");
            assert!(out.removal.is_none(), "{out:?}");
            assert!(!out.complete(), "{out:?}");
        }
    }

    /// The fake's process that runs from the program's own folder.
    fn helper() -> Running {
        FakePc::new(Vec::new()).running()[0].clone()
    }

    #[test]
    fn a_windowless_process_from_the_programs_own_folder_is_listed_to_end() {
        let at = |pid: u32, exe: &str| Running {
            pid,
            exe: PathBuf::from(exe),
        };
        let running = vec![
            at(100, r"D:\Apps\Example Player\player.exe"),
            at(101, r"D:\Apps\Example Player\v2\player.exe"),
            at(102, r"D:\Apps\Other\player.exe"),
            // This process, even when it runs from there.
            at(7, r"D:\Apps\Example Player\oxidize.exe"),
        ];
        let has_window = |pid: u32| pid == 101;
        let pids = |t: &ScanTarget| -> Vec<u32> {
            to_end(&running, t, 7, has_window)
                .iter()
                .map(|p| p.pid)
                .collect()
        };
        let mut t = target();
        t.install_location = Some(PathBuf::from(r"D:\Apps\Example Player"));
        assert_eq!(pids(&t), [100]);
        // A recorded folder that is not the program's own ends nothing.
        t.install_location = Some(PathBuf::from(r"D:\Apps"));
        assert!(pids(&t).is_empty());
        t.install_location = None;
        assert!(pids(&t).is_empty());
    }

    #[test]
    fn a_confirmed_windowless_process_is_ended_and_the_removal_goes_on() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.windowless = vec![100];
        pc.may_end = vec![helper()];
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert_eq!(
            pc.calls(),
            [
                "scan true",
                "close 100",
                "end 100",
                "remove 2",
                "scan false"
            ]
        );
        assert_eq!(out.closed.len(), 1);
        assert_eq!(out.closed[0].how, CloseHow::Ended);
        assert!(out.closed[0].windowless);
        assert!(out.complete(), "{out:?}");
    }

    #[test]
    fn any_other_process_that_stays_still_stops_the_removal() {
        let mut other = helper();
        other.exe.set_file_name("other.exe");
        type Case = (
            Vec<u32>,
            Vec<u32>,
            Vec<Running>,
            bool,
            &'static [&'static str],
        );
        // Stayed with a window, windowless but unlisted, listed as another image, outlived the end.
        let cases: [Case; 4] = [
            (
                vec![100],
                vec![],
                vec![helper()],
                false,
                &["scan true", "close 100"],
            ),
            (
                vec![],
                vec![100],
                vec![],
                false,
                &["scan true", "close 100"],
            ),
            (
                vec![],
                vec![100],
                vec![other],
                false,
                &["scan true", "close 100"],
            ),
            (
                vec![],
                vec![100],
                vec![helper()],
                true,
                &["scan true", "close 100", "end 100"],
            ),
        ];
        for (stays, windowless, may_end, outlives, calls) in cases {
            let mut pc = FakePc::new(per_user_footprint());
            pc.stays = stays;
            pc.windowless = windowless;
            pc.may_end = may_end;
            pc.outlives_end = outlives;
            let p = program(Hive::CurrentUser);
            let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
            assert_eq!(pc.calls(), calls);
            assert_eq!(out.closed[0].how, CloseHow::Running, "{out:?}");
            assert_eq!(
                out.error.as_deref(),
                Some(
                    "player.exe is still running, so nothing was removed. Close it and try again."
                )
            );
            assert!(out.removal.is_none(), "{out:?}");
        }
    }

    #[test]
    fn a_dry_run_whose_uninstaller_would_not_start_lists_nothing_to_go() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.uninstaller_gone = true;
        let p = program(Hive::CurrentUser);
        let opts = Options {
            dry_run: true,
            use_uninstaller: true,
            ..opts(Confidence::High)
        };
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts);
        assert!(out.error.is_some(), "{out:?}");
        assert!(out.selected.is_empty(), "{out:?}");
        assert!(out.verdict.still_installed, "{out:?}");
    }

    #[test]
    fn a_dry_run_names_what_would_be_ended_and_ends_nothing() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.windowless = vec![100];
        pc.may_end = vec![helper()];
        pc.dry_run = true;
        let p = program(Hive::CurrentUser);
        let opts = Options {
            dry_run: true,
            ..opts(Confidence::High)
        };
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts);
        assert_eq!(out.would_close, [helper()]);
        assert_eq!(out.would_end, [helper()]);
        let calls = pc.calls();
        assert!(!calls
            .iter()
            .any(|c| c.starts_with("close") || c.starts_with("end")));
    }

    #[test]
    fn an_access_denied_removal_reads_plain_and_keeps_its_chain_for_json() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.denied = true;
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        let plain = out.error.clone().unwrap_or_default();
        assert!(plain.starts_with(r"removing C:\Example: "), "{plain}");
        assert!(!plain.contains("os error"), "{plain}");
        let chain = out.error_chain.clone().unwrap_or_default();
        assert!(chain.contains("(os error 5)"), "{chain}");
    }

    #[test]
    fn an_error_without_a_system_error_has_no_separate_chain() {
        let mut out = remove_completely(
            &FakePc::new(per_user_footprint()),
            &program(Hive::CurrentUser),
            &target(),
            &plan(false),
            &opts(Confidence::High),
        );
        set_error(&mut out, &anyhow::anyhow!("no backup").context("restoring"));
        assert_eq!(out.error.as_deref(), Some("restoring: no backup"));
        assert_eq!(out.error_chain, None);
    }

    #[test]
    fn a_backup_folder_that_cannot_be_made_stops_the_removal_as_a_refusal() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.no_backup = true;
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(
            pc.calls().contains(&"remove 2".to_string()),
            "{:?}",
            pc.calls()
        );
        assert_eq!(pc.items.borrow().len(), 3);
        assert!(out.removal.is_none(), "{out:?}");
        assert!(!out.complete(), "{out:?}");
        assert_eq!(
            out.refused,
            Some(BackupRefused {
                reason: "Access is denied. (os error 5)".to_string()
            })
        );
        // The command line keeps its flag.
        let said = out.error.unwrap_or_default();
        assert!(
            said.ends_with("Leave out --backup to delete anyway."),
            "{said}"
        );
    }

    #[test]
    fn a_registration_left_after_a_skipped_uninstaller_is_not_put_on_it() {
        // The uninstall entry could not be deleted: still registered, no error.
        let mut pc = FakePc::new(per_user_footprint());
        pc.stuck = vec![entry().path];
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(!out.vendor.runs(), "{out:?}");
        assert!(out.verdict.still_installed, "{out:?}");
        assert!(out.error.is_none(), "{out:?}");
        assert!(!out.uninstaller_left_it_registered(), "{out:?}");

        // An uninstaller that ran and has not finished: it may still be running, and that is the error.
        let mut pc = FakePc::new(per_user_footprint());
        pc.never_ends = true;
        let p = program(Hive::LocalMachine);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(out.vendor.runs(), "{out:?}");
        assert_eq!(out.error.as_deref(), Some(crate::uninstall::STILL_RUNNING));
        assert!(out.verdict.still_installed, "{out:?}");
        assert!(!out.complete(), "{out:?}");

        // One that never started is not said to be running.
        let mut out = out;
        out.uninstaller = None;
        out.error = Some("The uninstaller did not start.".to_string());
        assert!(!out.uninstaller_left_it_registered(), "{out:?}");
    }

    #[test]
    fn processes_that_stay_are_named_in_one_sentence() {
        let closed = |how: CloseHow, exe: &str| Closed {
            pid: 1,
            exe: exe.to_string(),
            how,
            error: None,
            windowless: false,
        };
        assert_eq!(
            still_running(&[closed(CloseHow::Closed, r"C:\a\a.exe")]),
            None
        );
        assert_eq!(
            still_running(&[closed(CloseHow::Ended, r"C:\a\tray.exe")]),
            None
        );
        assert_eq!(
            still_running(&[
                closed(CloseHow::Running, r"C:\a\tray.exe"),
                closed(CloseHow::Closed, r"C:\a\a.exe"),
                closed(CloseHow::Failed, r"C:\a\svc.exe"),
            ])
            .as_deref(),
            Some("tray.exe, svc.exe are still running, so nothing was removed. Close them and try again.")
        );
    }

    const SHORTCUT: &str =
        r"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Example Player.lnk";

    /// A record of Windows' that the scan finds only once the file it names
    /// is gone.
    fn record(name: &str) -> Leftover {
        Leftover::reg_value(
            Hive::CurrentUser,
            r"Software\Microsoft\Windows\CurrentVersion\UFH\SHC",
            name,
            Confidence::High,
            "shortcut history of the program",
        )
    }

    fn with_shortcut() -> Vec<Leftover> {
        let mut items = per_user_footprint();
        items.push(Leftover::fs(
            LeftoverKind::File,
            PathBuf::from(SHORTCUT),
            Confidence::High,
            "shortcut to the program",
            None,
            false,
        ));
        items
    }

    /// The program's own key, shown and chosen, and a value below it found at High once the shortcut is gone.
    fn shown_key() -> Leftover {
        Leftover::reg_key(
            Hive::CurrentUser,
            r"Software\ExamplePlayer",
            Confidence::High,
            "named like the program",
        )
    }

    #[test]
    fn what_appears_under_a_key_shown_but_not_chosen_is_named_and_left() {
        let mut items = with_shortcut();
        let mut shared = shown_key();
        shared.confidence = Confidence::Medium;
        items.push(shared);
        let pc = FakePc::new(items);
        pc.shows_once_gone
            .borrow_mut()
            .push((SHORTCUT.to_string(), history("35")));
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(
            pc.calls().iter().all(|c| !c.contains("more")),
            "{:?}",
            pc.calls()
        );
        assert!(!out.complete());
    }

    fn history(name: &str) -> Leftover {
        Leftover::reg_value(
            Hive::CurrentUser,
            r"Software\ExamplePlayer\History",
            name,
            Confidence::High,
            "names a file of the program",
        )
    }

    fn with_shortcut_and_key() -> Vec<Leftover> {
        let mut items = with_shortcut();
        items.push(shown_key());
        items
    }

    #[test]
    fn what_appears_outside_a_key_shown_before_is_named_and_left() {
        let pc = FakePc::new(with_shortcut());
        pc.shows_once_gone
            .borrow_mut()
            .push((SHORTCUT.to_string(), record("35")));
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(
            pc.calls().iter().all(|c| !c.contains("more")),
            "{:?}",
            pc.calls()
        );
        assert!(!out.complete());
        let left: Vec<&str> = out
            .verdict
            .remaining
            .iter()
            .map(|l| l.path.as_str())
            .collect();
        assert_eq!(left, [record("35").path.as_str()]);
        assert_eq!(out.selected.len(), 3);
    }

    #[test]
    fn what_shows_only_once_its_file_is_gone_goes_in_one_more_pass() {
        let pc = FakePc::new(with_shortcut_and_key());
        pc.shows_once_gone
            .borrow_mut()
            .push((SHORTCUT.to_string(), history("35")));
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert_eq!(
            pc.calls(),
            [
                "scan true",
                "close 100",
                "remove 4",
                "scan false",
                "remove 1 more into backup 1",
                "scan false"
            ]
        );
        assert!(out.complete(), "{out:?}");
        // One removal, one backup, counted together.
        let removal = out.removal.as_ref().unwrap();
        assert_eq!((removal.attempted, removal.deleted), (5, 5));
        assert_eq!(removal.backup_name.as_deref(), Some("backup 1"));
        assert_eq!(out.selected.len(), 5);
        assert!(out
            .report
            .items
            .iter()
            .any(|l| l.path == history("35").path));
    }

    /// A program whose uninstaller runs, takes its entry and lets `after` appear.
    fn pc_with_uninstaller(shown: &[Leftover], after: Vec<Leftover>) -> FakePc {
        let mut items = vec![entry()];
        items.extend(shown.iter().cloned());
        let mut pc = FakePc::new(items);
        pc.vendor_takes = vec![entry().path];
        pc.vendor_leaves = after;
        pc
    }

    fn uninstalled(pc: &FakePc, level: Confidence, dry_run: bool) -> Outcome {
        let opts = Options {
            dry_run,
            use_uninstaller: true,
            ..opts(level)
        };
        remove_completely(
            pc,
            &program(Hive::CurrentUser),
            &target(),
            &plan(false),
            &opts,
        )
    }

    fn paths(items: &[Leftover]) -> Vec<&str> {
        items.iter().map(|l| l.path.as_str()).collect()
    }

    const DATA: &str = r"C:\Users\me\AppData\Roaming\Example Data";

    #[test]
    fn what_only_the_second_scan_finds_stays_and_is_named() {
        let home = dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High);
        let inside = dir(
            r"C:\Users\me\AppData\Local\ExamplePlayer\Logs",
            Confidence::High,
        );
        let new = dir(DATA, Confidence::High);
        let pc = pc_with_uninstaller(
            std::slice::from_ref(&home),
            vec![inside.clone(), new.clone()],
        );
        let out = uninstalled(&pc, Confidence::High, false);
        assert_eq!(paths(&out.selected), [&home.path, &inside.path]);
        assert_eq!(paths(&out.unseen), [DATA]);
        assert_eq!(paths(&out.verdict.remaining), [DATA]);
        assert!(!out.complete());
    }

    #[test]
    fn the_more_careful_of_the_two_grades_holds() {
        let run = |before, after, level| {
            let mut pc = pc_with_uninstaller(&[dir(DATA, before)], vec![dir(DATA, after)]);
            pc.vendor_takes.push(DATA.to_string());
            let out = uninstalled(&pc, level, false);
            assert!(out.unseen.is_empty());
            !out.selected.is_empty()
        };
        let (high, medium, low) = (Confidence::High, Confidence::Medium, Confidence::Low);
        assert!(!run(medium, high, high));
        assert!(run(medium, high, medium));
        assert!(!run(medium, low, medium));
        assert!(!run(high, low, medium));
        // Its proof went with the uninstaller, nothing speaks against it.
        assert!(run(high, medium, high));
        // What lies in a folder that was asked about is asked about too.
        let inside = dir(&format!(r"{DATA}\Logs"), high);
        let pc = pc_with_uninstaller(&[dir(DATA, medium)], vec![inside.clone()]);
        assert!(uninstalled(&pc, high, false).selected.is_empty());
        // A folder the protected list keeps was shown as one that stays.
        let mut kept = dir(DATA, high);
        kept.protected = Some("on the protected list".to_string());
        let pc = pc_with_uninstaller(&[kept], vec![inside.clone()]);
        let out = uninstalled(&pc, high, false);
        assert!(out.selected.is_empty());
        assert!(paths(&out.unseen).contains(&inside.path.as_str()));
    }

    #[test]
    fn what_was_shown_as_kept_stays_when_the_list_no_longer_keeps_it() {
        let mut kept = dir(DATA, Confidence::High);
        kept.protected = Some("on the protected list".to_string());
        let now = dir(DATA, Confidence::High);
        assert!(shown_grade(&now, std::slice::from_ref(&kept)).is_none());
        assert!(shown_grade(&kept, std::slice::from_ref(&kept)).is_some());
    }

    #[test]
    fn what_came_while_the_uninstaller_ran_is_new_to_the_list() {
        use crate::scanner::again::{Installed, Seen};
        let moment = || {
            let then = Installed {
                programs: Vec::new(),
                apps: Some(Vec::new()),
            };
            Some(std::sync::Arc::new(Seen::of_scan(&target(), then)))
        };
        let (mut before, mut after) = (dir(DATA, Confidence::High), dir(DATA, Confidence::High));
        (before.seen, after.seen) = (moment(), moment());
        let mut pc = pc_with_uninstaller(std::slice::from_ref(&before), vec![after]);
        pc.vendor_takes.push(DATA.to_string());
        let out = uninstalled(&pc, Confidence::High, false);
        let seen = out.selected[0].seen.as_ref().unwrap();
        assert!(std::sync::Arc::ptr_eq(seen, before.seen.as_ref().unwrap()));
    }

    #[test]
    fn a_short_list_does_not_make_the_uninstaller_needless() {
        let home = dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High);
        let service =
            Leftover::service("Example".to_string(), "", Confidence::High, "runs from it");
        let pc = pc_with_uninstaller(&[home.clone(), service], Vec::new());
        let opts = Options {
            shown: Some(vec![home]),
            ..opts(Confidence::High)
        };
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts);
        assert!(out.vendor.runs());
    }

    #[test]
    fn the_preview_and_the_run_name_the_same() {
        let home = dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High);
        let ran = uninstalled(
            &pc_with_uninstaller(
                std::slice::from_ref(&home),
                vec![dir(DATA, Confidence::High)],
            ),
            Confidence::High,
            false,
        );
        let mut pc = pc_with_uninstaller(&[home], Vec::new());
        pc.dry_run = true;
        let previewed = uninstalled(&pc, Confidence::High, true);
        let own = entry().path;
        let shown: Vec<&str> = paths(&previewed.selected)
            .into_iter()
            .filter(|p| *p != own)
            .collect();
        assert_eq!(paths(&ran.selected), shown);
    }

    #[test]
    fn nothing_goes_that_the_list_of_the_question_did_not_have() {
        let home = dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High);
        let new = dir(DATA, Confidence::High);
        for (use_uninstaller, dry_run) in [(false, false), (true, false), (false, true)] {
            let mut pc = pc_with_uninstaller(&[home.clone(), new.clone()], Vec::new());
            pc.dry_run = dry_run;
            let opts = Options {
                dry_run,
                use_uninstaller,
                shown: Some(vec![home.clone()]),
                ..opts(Confidence::High)
            };
            let p = program(Hive::CurrentUser);
            let out = remove_completely(&pc, &p, &target(), &plan(false), &opts);
            let went = paths(&out.selected);
            assert!(
                went.contains(&home.path.as_str()) && !went.contains(&DATA),
                "{went:?}"
            );
            assert_eq!(went.contains(&entry().path.as_str()), !use_uninstaller);
            if !dry_run {
                assert_eq!(paths(&out.unseen), [DATA]);
            }
        }
    }

    #[test]
    fn there_is_never_a_third_pass() {
        let pc = FakePc::new(with_shortcut_and_key());
        let (first, second) = (history("35"), history("36"));
        pc.shows_once_gone.borrow_mut().extend([
            (SHORTCUT.to_string(), first.clone()),
            (first.path.clone(), second.clone()),
        ]);
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        let more = pc.calls().iter().filter(|c| c.contains("more")).count();
        assert_eq!(more, 1);
        // What shows after the extra pass is named, not taken.
        assert!(!out.complete());
        let left: Vec<&str> = out
            .verdict
            .remaining
            .iter()
            .map(|l| l.path.as_str())
            .collect();
        assert_eq!(left, [second.path.as_str()]);
    }

    #[test]
    fn nothing_more_goes_when_the_removal_took_nothing() {
        let mut pc = FakePc::new(with_shortcut());
        pc.stuck = with_shortcut().into_iter().map(|l| l.path).collect();
        pc.shows_once_gone
            .borrow_mut()
            .push((SHORTCUT.to_string(), record("35")));
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(pc.calls().iter().all(|c| !c.contains("more")));
        assert!(!out.complete());
    }

    #[test]
    fn a_program_already_gone_goes_straight_to_its_leftovers() {
        let mut items = per_user_footprint();
        items.remove(0);
        let pc = FakePc::new(items);
        *pc.installed.borrow_mut() = false;
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert_eq!(
            out.vendor,
            VendorStep::Skip {
                reason: "no longer registered".to_string()
            }
        );
        // Only the folder: the entry that is gone is not listed again.
        assert_eq!(out.selected.len(), 1);
        assert!(out.complete(), "{out:?}");
    }

    #[test]
    fn a_dry_run_of_a_program_already_gone_skips_the_uninstaller_as_the_removal_does() {
        let pc = FakePc::new(per_user_footprint());
        *pc.installed.borrow_mut() = false;
        let p = program(Hive::LocalMachine);
        let mut o = opts(Confidence::High);
        let real = remove_completely(&pc, &p, &target(), &plan(false), &o).vendor;
        o.dry_run = true;
        let mut pc = FakePc::new(per_user_footprint());
        pc.dry_run = true;
        *pc.installed.borrow_mut() = false;
        let dry = remove_completely(&pc, &p, &target(), &plan(false), &o).vendor;
        assert_eq!(dry, real);
    }

    #[test]
    fn medium_takes_the_medium_items_too() {
        let pc = FakePc::new(per_user_footprint());
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::Medium));
        assert!(out.complete());
        assert_eq!(out.verdict.below_level, 0);
        assert_eq!(out.selected.len(), 3);
    }

    #[test]
    fn a_machine_wide_program_runs_its_uninstaller_first() {
        let mut items = per_user_footprint();
        items.push(Leftover::service(
            "ExampleSvc",
            r"C:\Users\me\AppData\Local\ExamplePlayer\svc.exe",
            Confidence::High,
            "inside the install folder",
        ));
        let mut pc = FakePc::new(items);
        pc.vendor_takes = vec![
            "service ExampleSvc  (C:\\Users\\me\\AppData\\Local\\ExamplePlayer\\svc.exe)"
                .to_string(),
            entry().path,
        ];
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(out.vendor.runs());
        assert_eq!(
            pc.calls(),
            [
                "scan true",
                "close 100",
                "uninstall",
                "scan false",
                "remove 1",
                "scan false"
            ]
        );
        assert!(out.complete(), "{out:?}");
    }

    #[test]
    fn a_missing_uninstaller_stops_the_flow_before_anything_closes() {
        let mut items = per_user_footprint();
        items.push(Leftover::service(
            "ExampleSvc",
            r"D:\ExamplePlayer\svc.exe",
            Confidence::High,
            "named after the program",
        ));
        let mut pc = FakePc::new(items);
        pc.uninstaller_gone = true;
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(out.vendor.runs());
        assert_eq!(pc.calls(), ["scan true"]);
        assert!(out.closed.is_empty());
        let error = out.error.unwrap_or_default();
        assert!(
            error.starts_with(crate::uninstall::UNINSTALLER_MISSING),
            "{error}"
        );
        assert!(out.verdict.still_installed);
    }

    #[test]
    fn an_uninstaller_still_running_keeps_its_leftovers() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.never_ends = true;
        let p = program(Hive::CurrentUser);
        let mut o = opts(Confidence::High);
        o.use_uninstaller = true;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        assert_eq!(pc.calls(), ["scan true", "close 100", "uninstall"]);
        assert!(out.removal.is_none(), "{out:?}");
        assert!(out.verdict.still_installed);
        assert_eq!(
            out.uninstaller.as_deref(),
            Some("was still running after 60 s")
        );
        assert_eq!(out.error.as_deref(), Some(crate::uninstall::STILL_RUNNING));
        assert_eq!(out.end, crate::uninstall::End::StillRunning);
    }

    #[test]
    fn a_listed_entry_gone_once_the_uninstaller_is_done_ends_the_run_before_any_leftover() {
        // Noted before the start, gone once the uninstaller's copy is done.
        let keep = crate::backup::test_path("oxidize_flow_listed_gone").join("Keep");
        let mut pc = FakePc::new(per_user_footprint());
        pc.takes_listed = vec![keep.display().to_string()];
        let p = program(Hive::CurrentUser);
        let mut o = opts(Confidence::High);
        o.use_uninstaller = true;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        // No leftover goes and there is no second pass.
        assert_eq!(pc.calls(), ["scan true", "close 100", "uninstall"]);
        assert!(out.removal.is_none(), "{out:?}");
        let error = out.error.as_deref().unwrap_or_default();
        assert!(error.contains(&keep.display().to_string()), "{error}");
        assert!(error.contains("protected list"), "{error}");
        assert!(!out.complete());
        assert_eq!(out.end, crate::uninstall::End::ListedGone);
    }

    #[test]
    fn a_dry_run_names_the_stop_of_the_protected_list_and_the_run_looks_again() {
        let stop = "The uninstaller was not started: C:\\Apps\\Example holds or lies in C:\\Apps\\Example\\Keep, which is on the protected list, and the uninstaller could delete it. What happens to C:\\Apps\\Example\\Keep is the user's decision.";
        let mut pc = FakePc::new(per_user_footprint());
        pc.stop = Some(stop.to_string());
        pc.dry_run = true;
        let p = program(Hive::CurrentUser);
        let mut o = opts(Confidence::High);
        o.use_uninstaller = true;
        o.dry_run = true;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        assert_eq!(out.would_stop.as_deref(), Some(stop));
        assert!(!pc.calls().contains(&"uninstall".to_string()));
        // Without the uninstaller there is nothing to stop.
        let mut skip = opts(Confidence::High);
        skip.dry_run = true;
        let pc2 = FakePc {
            stop: Some(stop.to_string()),
            dry_run: true,
            ..FakePc::new(per_user_footprint())
        };
        let out = remove_completely(
            &pc2,
            &program(Hive::CurrentUser),
            &target(),
            &plan(false),
            &skip,
        );
        assert_eq!(out.would_stop.is_some(), out.vendor.runs());
        // The real run does not take the dry run's word: it starts the uninstaller, which looks itself.
        o.dry_run = false;
        pc.dry_run = false;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        assert!(pc.calls().contains(&"uninstall".to_string()));
        assert!(out.would_stop.is_none());
    }

    #[test]
    fn a_copy_still_running_when_the_wait_ends_is_no_success() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.copy_outlives_wait = true;
        let p = program(Hive::CurrentUser);
        let mut o = opts(Confidence::High);
        o.use_uninstaller = true;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        assert_eq!(pc.calls(), ["scan true", "close 100", "uninstall"]);
        assert!(out.removal.is_none(), "{out:?}");
        assert_eq!(out.error.as_deref(), Some(crate::uninstall::STILL_RUNNING));
        assert_eq!(out.end, crate::uninstall::End::StillRunning);
        assert!(!out.complete());
    }

    #[test]
    fn an_item_that_stays_is_named_and_the_run_is_not_complete() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.stuck = vec![r"C:\Users\me\AppData\Local\ExamplePlayer".to_string()];
        let p = program(Hive::CurrentUser);
        let out = remove_completely(&pc, &p, &target(), &plan(false), &opts(Confidence::High));
        assert!(!out.complete());
        assert!(!out.verdict.nothing_left);
        let left: Vec<&str> = out
            .verdict
            .remaining
            .iter()
            .map(|l| l.path.as_str())
            .collect();
        assert_eq!(left, [r"C:\Users\me\AppData\Local\ExamplePlayer"]);
    }

    #[test]
    fn a_dry_run_over_a_removal_that_is_not_one_removes_nothing() {
        let pc = FakePc::new(per_user_footprint());
        let p = program(Hive::CurrentUser);
        let mut o = opts(Confidence::High);
        o.dry_run = true;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        assert_eq!(out.error.as_deref(), Some(NOT_A_DRY_RUN));
        assert!(out.removal.is_none(), "{out:?}");
        assert!(!pc.calls().iter().any(|c| c.starts_with("remove")));
        assert_eq!(pc.items.borrow().len(), 3);
        // The real one says what its safety settings say.
        for dry_run in [true, false] {
            let pc = ThisPc {
                safety: SafetyContext {
                    dry_run,
                    make_backups: false,
                    keep_emptied_parents: false,
                },
                quiet: true,
            };
            assert_eq!(pc.only_lists(), dry_run);
        }
    }

    #[test]
    fn a_dry_run_lists_every_item_and_changes_nothing() {
        let mut pc = FakePc::new(per_user_footprint());
        pc.dry_run = true;
        let p = program(Hive::CurrentUser);
        let mut o = opts(Confidence::Medium);
        o.dry_run = true;
        let out = remove_completely(&pc, &p, &target(), &plan(false), &o);
        assert_eq!(out.selected.len(), 3);
        // The fake's remove is the dry-run path of the real one; nothing
        // was closed and no uninstaller ran.
        assert_eq!(pc.calls(), ["scan false", "remove 3"]);
        assert_eq!(pc.items.borrow().len(), 3);
        assert!(*pc.installed.borrow());
        let pids: Vec<u32> = out.would_close.iter().map(|p| p.pid).collect();
        assert_eq!(pids, [100]);
        assert!(!out.complete());
    }

    #[test]
    fn a_footprint_is_the_scan_without_the_own_uninstall_entry() {
        let report = ScanReport {
            machine_only: false,
            program_name: "Example Player".into(),
            installed: false,
            items: per_user_footprint(),
        };
        let f = scanner::as_footprint(&report, &target());
        assert!(f.installed);
        assert_eq!(f.items.len(), 2);
        assert!(f.items.iter().all(|l| !l.path.ends_with("example-player")));
    }

    fn program(hive: Hive) -> Program {
        Program {
            registry_key: "example-player".to_string(),
            source: RegistrySource::new(hive, RegistryView::Native64),
            display_name: "Example Player".to_string(),
            display_version: None,
            publisher: Some("Example Studio".to_string()),
            install_date: None,
            install_location: Some(r"C:\Users\me\AppData\Local\ExamplePlayer".to_string()),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: Some(
                r"C:\Users\me\AppData\Local\ExamplePlayer\uninstall.exe".to_string(),
            ),
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    fn plan(is_msi: bool) -> UninstallPlan {
        UninstallPlan {
            argv: vec![r"C:\Users\me\AppData\Local\ExamplePlayer\uninstall.exe".to_string()],
            raw_args: None,
            quoted: false,
            is_msi,
            source: "UninstallString".to_string(),
            unattended: is_msi,
            folders: Vec::new(),
            program: None,
        }
    }

    fn target() -> ScanTarget {
        // Not this machine's programs.
        let none = scanner::Snapshot::with_programs(Vec::new());
        let mut t = scanner::name_only_target_with("Example Player", Some("Example Studio"), &none);
        t.install_location = Some(PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer"));
        t.registry = Some((
            "example-player".to_string(),
            RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
        ));
        t
    }

    fn dir(path: &str, conf: Confidence) -> Leftover {
        Leftover::fs(
            LeftoverKind::Directory,
            PathBuf::from(path),
            conf,
            "named after the program",
            None,
            false,
        )
    }

    /// [`super::vendor_step`] with every folder there.
    fn vendor_step(
        program: &Program,
        plan: &UninstallPlan,
        target: &ScanTarget,
        footprint: &[Leftover],
        machine_dirs: &[PathBuf],
    ) -> VendorStep {
        super::vendor_step(program, plan, target, footprint, machine_dirs, &|_| true)
    }

    fn machine() -> Vec<PathBuf> {
        vec![
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\ProgramData"),
        ]
    }

    #[test]
    fn a_per_user_program_with_nothing_machine_wide_skips_its_uninstaller() {
        let footprint = vec![
            dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High),
            Leftover::reg_key(
                Hive::CurrentUser,
                r"Software\Example Studio",
                Confidence::High,
                "the vendor's key",
            ),
        ];
        let step = vendor_step(
            &program(Hive::CurrentUser),
            &plan(false),
            &target(),
            &footprint,
            &machine(),
        );
        assert!(!step.runs(), "{step:?}");
    }

    #[test]
    fn anything_machine_wide_keeps_the_vendors_uninstaller() {
        let p = program(Hive::CurrentUser);
        let cases = vec![
            Leftover::service("ExampleSvc", r"C:\x\svc.exe", Confidence::High, "own"),
            Leftover::reg_key(
                Hive::LocalMachine,
                r"SOFTWARE\Example Studio",
                Confidence::High,
                "own",
            ),
            dir(r"C:\ProgramData\ExamplePlayer", Confidence::High),
            Leftover::firewall_rule(
                "{id}",
                "Example",
                "",
                r"C:\x\a.exe",
                Confidence::High,
                "own",
            ),
        ];
        for item in cases {
            let step = vendor_step(
                &p,
                &plan(false),
                &target(),
                std::slice::from_ref(&item),
                &machine(),
            );
            assert!(step.runs(), "{} should keep the uninstaller", item.path);
        }
        // Registered for every user, or an MSI product: always.
        let step = vendor_step(
            &program(Hive::LocalMachine),
            &plan(false),
            &target(),
            &[],
            &machine(),
        );
        assert!(step.runs());
        let step = vendor_step(&p, &plan(true), &target(), &[], &machine());
        assert_eq!(
            step,
            VendorStep::Run {
                silent: true,
                reason: "Windows Installer product".to_string()
            }
        );
    }

    #[test]
    fn a_program_without_a_known_folder_keeps_its_uninstaller() {
        let mut t = target();
        t.install_location = None;
        let step = vendor_step(
            &program(Hive::CurrentUser),
            &plan(false),
            &t,
            &[dir(
                r"C:\Users\me\AppData\Roaming\Other",
                Confidence::Medium,
            )],
            &machine(),
        );
        assert!(step.runs());
    }

    #[test]
    fn a_recorded_folder_that_stays_keeps_the_uninstaller() {
        // The settings folder goes, the program files named otherwise would stay.
        let mut t = target();
        t.install_location = Some(PathBuf::from(r"D:\Example Studio\EP-files"));
        let settings = dir(r"D:\Settings\ExamplePlayer", Confidence::High);
        let step = vendor_step(
            &program(Hive::CurrentUser),
            &plan(false),
            &t,
            std::slice::from_ref(&settings),
            &machine(),
        );
        assert!(step.runs(), "{step:?}");

        // A High folder around the recorded one takes it along.
        let around = dir(r"D:\Example Studio", Confidence::High);
        let step = vendor_step(
            &program(Hive::CurrentUser),
            &plan(false),
            &t,
            &[settings, around],
            &machine(),
        );
        assert!(!step.runs(), "{step:?}");
    }

    /// The program's own folder with a person's file in it, as the scan lists it.
    fn asked(path: &str) -> Leftover {
        let mut item = dir(path, Confidence::Medium);
        item.held = Some(std::sync::Arc::new(crate::model::Held {
            names: ["plan.odt".to_string()].into(),
            ..crate::model::Held::default()
        }));
        item
    }

    #[test]
    fn an_install_folder_with_a_persons_files_keeps_the_uninstaller() {
        let p = program(Hive::CurrentUser);
        let base = std::env::temp_dir().join("oxidize_no_such_folder");
        let own = base.join("ExamplePlayer");
        let mut t = target();
        t.install_location = Some(own.clone());
        let step = |item: Leftover| {
            let items = [item];
            vendor_step(&p, &plan(false), &t, &items, &machine())
        };
        assert!(!step(dir(&own.to_string_lossy(), Confidence::High)).runs());
        assert!(step(asked(&own.to_string_lossy())).runs());
        assert!(matches!(
            step(asked(&own.to_string_lossy())),
            VendorStep::Run { reason, .. } if reason.contains("asked about")
        ));
        // Also when only the vendor's folder around it is listed.
        assert!(step(asked(&base.to_string_lossy())).runs());
    }

    #[test]
    fn a_folder_no_entry_records_with_a_persons_files_keeps_the_uninstaller() {
        let mut p = program(Hive::CurrentUser);
        p.install_location = None;
        let own = std::env::temp_dir()
            .join("oxidize_no_such_folder")
            .join("ExamplePlayer");
        let mut t = target();
        t.install_location = None;
        t.home = Some(own.clone());
        // Its settings go, which says nothing of the folder that stays.
        let settings = dir(r"D:\Settings\ExamplePlayer", Confidence::High);
        let step = |item: Leftover| {
            let items = [settings.clone(), item];
            vendor_step(&p, &plan(false), &t, &items, &machine())
        };
        assert!(step(asked(&own.to_string_lossy())).runs());
        assert!(!step(dir(&own.to_string_lossy(), Confidence::High)).runs());
    }

    #[test]
    fn a_look_at_the_machine_alone_never_says_nothing_is_left() {
        let mut rescan = ScanReport::default();
        assert!(verdict(false, &rescan, Confidence::High).nothing_left);
        rescan.machine_only = true;
        assert!(!verdict(false, &rescan, Confidence::High).nothing_left);
    }

    #[test]
    fn a_removal_that_left_something_out_is_not_complete() {
        let pc = FakePc::new(per_user_footprint());
        let p = program(Hive::CurrentUser);
        let high = opts(Confidence::High);
        let mut out = remove_completely(&pc, &p, &target(), &plan(false), &high);
        assert!(out.complete());
        out.removal.as_mut().unwrap().kept = 1;
        assert!(!out.complete());
    }

    #[test]
    fn a_folder_either_scan_asks_about_is_never_raised() {
        let path = r"D:\Quillmark";
        let report = |item: Leftover| ScanReport {
            machine_only: false,
            program_name: "Quillmark".to_string(),
            installed: false,
            items: vec![item],
        };
        for (before, after) in [
            (dir(path, Confidence::High), asked(path)),
            (asked(path), dir(path, Confidence::High)),
            (asked(path), dir(path, Confidence::Medium)),
        ] {
            let mut rescan = report(after);
            keep_proven(&mut rescan, &report(before));
            assert_eq!(rescan.items[0].confidence, Confidence::Medium);
        }
        let mut rescan = report(dir(path, Confidence::Medium));
        keep_proven(&mut rescan, &report(dir(path, Confidence::High)));
        assert_eq!(rescan.items[0].confidence, Confidence::High);
    }

    #[test]
    fn a_shared_recorded_folder_keeps_the_uninstaller() {
        // Another program records the same folder, so the target drops it and the scan leaves it.
        let p = program(Hive::CurrentUser);
        let mut t = target();
        t.install_location = None;
        let settings = dir(r"D:\Settings\ExamplePlayer", Confidence::High);
        let step = vendor_step(
            &p,
            &plan(false),
            &t,
            std::slice::from_ref(&settings),
            &machine(),
        );
        assert!(step.runs(), "{step:?}");

        // A High folder that is the recorded one still takes it along.
        let own = dir(p.install_location.as_deref().unwrap(), Confidence::High);
        let step = vendor_step(&p, &plan(false), &t, &[settings, own], &machine());
        assert!(!step.runs(), "{step:?}");
    }

    #[test]
    fn only_processes_inside_the_programs_folders_are_picked() {
        let dirs = vec![
            PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer"),
            PathBuf::from(r"C:\Users\me\AppData\Local\Temp\ExamplePlayer"),
        ];
        let running = vec![
            Running {
                pid: 100,
                exe: PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer\v2\player.exe"),
            },
            Running {
                pid: 101,
                exe: PathBuf::from(r"c:\users\ME\appdata\local\temp\exampleplayer\helper.exe"),
            },
            // Same name, other folder.
            Running {
                pid: 102,
                exe: PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayerBeta\player.exe"),
            },
            Running {
                pid: 103,
                exe: PathBuf::from(r"C:\Program Files\Other\player.exe"),
            },
            Running {
                pid: 104,
                exe: PathBuf::from(r"C:\Windows\System32\svchost.exe"),
            },
            // This process, even when it runs from there.
            Running {
                pid: 7,
                exe: PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer\oxidize.exe"),
            },
        ];
        let picked: Vec<u32> = processes_in(&running, &dirs, 7)
            .iter()
            .map(|p| p.pid)
            .collect();
        assert_eq!(picked, [100, 101]);
        // No folders, nothing picked.
        assert!(processes_in(&running, &[], 7).is_empty());
    }

    #[test]
    fn a_recorded_folder_named_otherwise_is_not_the_programs_to_close() {
        let mut t = target();
        // Recorded, but its name says nothing about the program: whatever
        // else runs from there stays untouched.
        t.install_location = Some(PathBuf::from(r"D:\Apps"));
        assert!(owned_dirs(&t, &[]).is_empty());
        // The vendor's folder is not the program's either.
        t.install_location = Some(PathBuf::from(r"C:\Users\me\AppData\Local\Example Studio"));
        assert!(owned_dirs(&t, &[]).is_empty());
        // Its own folder is.
        t.install_location = Some(PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer"));
        assert_eq!(owned_dirs(&t, &[]).len(), 1);
    }

    #[test]
    fn owned_folders_never_include_a_protected_or_shared_location() {
        let mut t = target();
        t.install_location = Some(PathBuf::from(r"C:\"));
        let footprint = vec![
            dir(r"C:\Users\me\AppData\Local\ExamplePlayer", Confidence::High),
            dir(
                r"C:\Users\me\AppData\Roaming\ExamplePlayer",
                Confidence::Medium,
            ),
            dir(
                r"C:\Program Files\Common Files\ExamplePlayer",
                Confidence::High,
            ),
            dir(r"C:\Windows", Confidence::High),
        ];
        let dirs = owned_dirs(&t, &footprint);
        assert_eq!(
            dirs,
            [PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer")]
        );
    }

    #[test]
    fn the_second_scan_says_nothing_left_only_when_nothing_at_the_level_remains() {
        let rescan = ScanReport {
            machine_only: false,
            program_name: "Example Player".to_string(),
            installed: false,
            items: vec![dir(r"C:\x\Example", Confidence::Low)],
        };
        let v = verdict(false, &rescan, Confidence::High);
        assert!(v.nothing_left);
        assert_eq!(v.below_level, 1);
        // What was kept is named, not only counted.
        assert_eq!(v.kept.len(), 1);
        assert_eq!(v.kept[0].path, r"C:\x\Example");

        let v = verdict(false, &rescan, Confidence::Low);
        assert!(!v.nothing_left);
        assert_eq!(v.remaining.len(), 1);

        let empty = ScanReport::default();
        let v = verdict(true, &empty, Confidence::High);
        assert!(!v.nothing_left, "still installed is never nothing left");
    }

    #[test]
    fn a_leftover_proven_before_the_uninstaller_stays_sure_after_it() {
        let before = ScanReport {
            machine_only: false,
            program_name: "Example Player".to_string(),
            installed: false,
            items: vec![dir(r"C:\x\ExamplePlayer", Confidence::High)],
        };
        // The uninstaller took the file that proved it; the folder stayed.
        let mut rescan = ScanReport {
            machine_only: false,
            program_name: "Example Player".to_string(),
            installed: false,
            items: vec![
                dir(r"C:\X\ExamplePlayer", Confidence::Medium),
                dir(r"C:\x\Other", Confidence::Medium),
            ],
        };
        keep_proven(&mut rescan, &before);
        assert_eq!(rescan.items[0].confidence, Confidence::High);
        assert_eq!(rescan.items[1].confidence, Confidence::Medium);
        let v = verdict(false, &rescan, Confidence::High);
        assert!(!v.nothing_left);
        assert_eq!(v.remaining.len(), 1);
    }
}
