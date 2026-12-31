//! Running a program's own registered uninstaller.
//!
//! The program is started itself, never through `cmd.exe` unless it is a
//! script, and gets its arguments as the line wrote them. MSI products go through a synchronous `msiexec /x`, which has a
//! reliable exit code. EXE uninstallers often copy themselves to `%TEMP%` and
//! exit early, so completion is confirmed by watching the registry and the
//! process list afterwards.

use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::model::Program;
use crate::{registry, system, util};

/// Why an uninstaller did not start when Windows asked for administrator rights.
pub const NEEDS_ADMIN: &str =
    "the uninstaller needs administrator rights. Add --elevate or use an elevated terminal.";
pub const UNINSTALLER_MISSING: &str = "the uninstaller file is missing";
/// Said where only a launcher would be opened for a program whose folder is gone.
pub const FOLDER_GONE: &str = "the folder of this program is gone, so its launcher was not opened";
/// Said of a launcher that Windows cannot start.
pub const CLIENT_BROKEN: &str = "the launcher that uninstalls this program does not start";
/// Said of an uninstaller on a drive that is not there: it is not missing.
pub const OUT_OF_REACH: &str =
    "the uninstaller cannot be reached, as its drive may not be connected";
/// Neither the uninstall command nor its quiet variant is recorded.
pub const NO_COMMAND: &str = "no uninstall command recorded for this program";
/// A quoted program that is there, but no kind of file Oxidize starts.
pub const NOT_STARTED: &str = "the uninstall entry names a file Oxidize does not start";
/// A line whose program cannot be told; the whole line follows it.
pub const UNREADABLE: &str =
    "The uninstall command could not be read with certainty, so nothing was started.";

mod end;
mod failure;
mod launch;
pub(crate) mod wait;

pub use end::{run_until_stopped, End};
pub use failure::{failure_of, Failure, FailureKind, Missing};
pub use launch::{leave_wait, wait_limit};
pub use wait::Done;

#[derive(Debug, Clone)]
pub struct UninstallPlan {
    /// `argv[0]` is the executable.
    pub argv: Vec<String>,
    /// The arguments as the line wrote them, handed over unchanged; `None` quotes `argv` where it has to be.
    pub raw_args: Option<String>,
    /// The line put its program in quotes, so it is named without doubt.
    pub quoted: bool,
    pub is_msi: bool,
    /// Where the command came from.
    pub source: String,
    /// The command runs without asking anything.
    pub unattended: bool,
    /// Folders the uninstaller may delete, besides those of `program`. One
    /// that holds an entry of the protected list keeps it from starting.
    pub folders: Vec<std::path::PathBuf>,
    /// The program whose install folder and data folders, at any confidence,
    /// are looked for right before the uninstaller starts.
    pub program: Option<Box<Program>>,
}

impl UninstallPlan {
    /// The plan of a program that has no uninstall command recorded: nothing to start, so its uninstaller counts as missing.
    pub fn without_command(program: &Program) -> Self {
        UninstallPlan {
            argv: Vec::new(),
            raw_args: None,
            quoted: false,
            is_msi: false,
            source: "none".to_string(),
            unattended: true,
            folders: Vec::new(),
            program: Some(Box::new(program.clone())),
        }
    }

    /// The command as it is started: the arguments letter for letter, the program as the file that starts.
    pub fn display(&self) -> String {
        match self.argv.split_first() {
            Some((exe, args)) => {
                let file = program_file(exe).unwrap_or_else(|| exe.clone());
                launch::command_line(&file, args, self.raw_args.as_deref())
            }
            None => String::new(),
        }
    }
}

fn looks_like_guid(s: &str) -> bool {
    let s = s.trim();
    s.len() == 38
        && s.starts_with('{')
        && s.ends_with('}')
        && s[1..s.len() - 1]
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// Decide how to uninstall `program`.
pub fn plan(program: &Program, silent: bool) -> Result<UninstallPlan> {
    if let Some(why) = crate::reach::Reach::now().refuses_program(program) {
        bail!(why);
    }
    if program.is_windows_installer && looks_like_guid(&program.registry_key) {
        let mut argv = vec![
            system::system32("msiexec.exe"),
            "/x".to_string(),
            program.registry_key.clone(),
        ];
        if silent {
            argv.push("/qn".to_string());
            argv.push("/norestart".to_string());
        }
        return Ok(UninstallPlan {
            argv,
            raw_args: None,
            quoted: true,
            is_msi: true,
            source: "MSI product code".to_string(),
            unattended: silent,
            folders: Vec::new(),
            program: Some(Box::new(program.clone())),
        });
    }

    let mut stamped = false;
    let (raw, source) = if silent {
        match (&program.quiet_uninstall_string, &program.uninstall_string) {
            (Some(q), _) => (q.clone(), "QuietUninstallString".to_string()),
            (None, Some(u)) if unins_uninstaller(u) => (
                format!("{u} {UNINS_SILENT}"),
                "UninstallString with the unins000.exe silent switches".to_string(),
            ),
            (None, Some(u)) if stamped_uninstaller(u) => {
                stamped = true;
                (
                    u.clone(),
                    "UninstallString with the /S silent switch".to_string(),
                )
            }
            (None, Some(u)) => (u.clone(), "UninstallString, no quiet variant".to_string()),
            (None, None) => return Err(Missing(NO_COMMAND.to_string()).into()),
        }
    } else {
        let u = match (&program.uninstall_string, &program.quiet_uninstall_string) {
            (Some(u), _) => u.clone(),
            (None, Some(_)) => bail!(NO_COMMAND),
            (None, None) => return Err(Missing(NO_COMMAND.to_string()).into()),
        };
        (u, "UninstallString".to_string())
    };

    let expanded = util::expand_env_vars(&raw);
    let quoted = expanded.trim_start().starts_with('"');
    let (exe, rest) = util::uninstall_program(&expanded);
    let mut argv = vec![exe];
    argv.extend(util::split_command_line(rest));
    if argv[0].trim().is_empty() {
        bail!("uninstall command parsed to nothing: {raw}");
    }
    // A program that reads its own command line gets the arguments as written; a script keeps the quoting that guards its interpreter.
    let mut raw_args = (!launch::is_script(&argv[0])).then(|| rest.to_string());
    // The switch goes right after the program, since `_?=` has to stay last.
    if stamped
        && !argv[1..]
            .iter()
            .any(|a| a.eq_ignore_ascii_case(STAMPED_SILENT))
    {
        argv.insert(1, STAMPED_SILENT.to_string());
        raw_args = raw_args.map(|rest| format!("{STAMPED_SILENT} {rest}").trim_end().to_string());
    }
    let unattended =
        silent && (program.quiet_uninstall_string.is_some() || unins_uninstaller(&raw) || stamped);
    Ok(UninstallPlan {
        argv,
        raw_args,
        quoted,
        is_msi: false,
        source,
        unattended,
        folders: Vec::new(),
        program: Some(Box::new(program.clone())),
    })
}

/// `plan`, or the plan without a command where none is recorded: what a run that can go on without the uninstaller starts from.
pub fn plan_or_none(program: &Program, silent: bool) -> Result<UninstallPlan> {
    plan(program, silent).or_else(|e| match failure_of(&e) {
        Some(_) => Ok(UninstallPlan::without_command(program)),
        None => Err(e),
    })
}

/// The install folder and the program's data folders at any confidence, for
/// an uninstaller that no scan went before: it looks for them itself.
fn uninstaller_folders(program: &Program) -> Vec<std::path::PathBuf> {
    let snap = crate::scanner::Snapshot::new();
    let target = crate::scanner::build_target_with(program, &snap);
    let report = crate::scanner::scan_with(&target, true, &snap);
    use crate::model::LeftoverKind;
    // The folder as recorded, quotes and variables read, never a bad name.
    crate::scanner::recorded_install_folder(program)
        .into_iter()
        .chain(target.install_location.clone())
        .chain(
            report
                .all()
                .filter(|l| matches!(l.kind, LeftoverKind::Directory | LeftoverKind::File))
                .map(|l| std::path::PathBuf::from(&l.path)),
        )
        .collect()
}

/// Does the command only hand a link to a launcher, as a game of a store does? Then its file is the launcher's, and starting it removes nothing by itself.
pub(crate) fn hands_over(plan: &UninstallPlan) -> bool {
    plan.argv.iter().skip(1).any(|arg| {
        let web = arg
            .get(..4)
            .is_some_and(|start| start.eq_ignore_ascii_case("http"));
        !web && crate::scanner::is_link(arg)
    })
}

/// Is `dir` where the launcher of `plan` itself is? Then it is not the folder of the game.
pub(crate) fn holds_launcher(plan: &UninstallPlan, dir: &Path) -> bool {
    hands_over(plan)
        && plan
            .argv
            .first()
            .is_some_and(|exe| system::path_under(Path::new(exe), dir))
}

/// The folders an uninstaller works in by its command alone, also where no install folder is recorded: its own folder and the one NSIS's `_?=` names; never a folder of Windows.
pub(crate) fn command_folders(plan: &UninstallPlan) -> Vec<std::path::PathBuf> {
    let own = plan
        .argv
        .first()
        .map(Path::new)
        .filter(|exe| exe.is_absolute())
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    let named = plan
        .argv
        .iter()
        .skip(1)
        .filter_map(|a| a.strip_prefix("_?="))
        .map(|dir| std::path::PathBuf::from(dir.trim_matches('"')))
        .filter(|dir| dir.is_absolute());
    own.into_iter()
        .chain(named)
        .filter(|dir| !system::in_windows_dir(dir))
        .collect()
}

/// The uninstaller did not start: a folder it may delete holds an entry of
/// the protected list, or the list cannot be used. An error of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedStop(pub String);

impl std::fmt::Display for ProtectedStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtectedStop {}

/// An entry of the protected list went while an uninstaller or a Store app's removal ran. An error of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedGone(pub Vec<String>);

impl std::fmt::Display for ProtectedGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "What the protected list names, or the list file itself, is gone since the removal started: {}.",
            self.0.join(", ")
        )
    }
}

impl std::error::Error for ProtectedGone {}

/// An entry of the protected list cannot be read after a removal ran, so whether it is still there cannot be told. An error of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedUnsure(pub Vec<String>);

impl std::fmt::Display for ProtectedUnsure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Whether what the protected list names, or the list file itself, is still there cannot be told, as it cannot be read now: {}.",
            self.0.join(", ")
        )
    }
}

impl std::error::Error for ProtectedUnsure {}

/// The wait for the uninstaller ran out: `STILL_RUNNING`, as an error of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StillRunning;

impl std::fmt::Display for StillRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(STILL_RUNNING)
    }
}

impl std::error::Error for StillRunning {}

/// How a run that stopped with `e` ended, for the runs after it: read from the type of the error, not its words.
pub fn end_of(e: &anyhow::Error) -> End {
    if carries::<ProtectedGone>(e) || carries::<ProtectedUnsure>(e) {
        End::ListedGone
    } else if carries::<StillRunning>(e) {
        End::StillRunning
    } else if carries::<ProtectedStop>(e) {
        End::NotStarted
    } else {
        End::Ran
    }
}

/// Does `e` hold a `T`: as itself, as a cause in its chain, or as a context put on it (the chain shows a context only as its wrapper).
fn carries<T: std::error::Error + Send + Sync + 'static>(e: &anyhow::Error) -> bool {
    carried::<T>(e).is_some()
}

fn carried<T: std::error::Error + Send + Sync + 'static>(e: &anyhow::Error) -> Option<&T> {
    e.downcast_ref::<T>()
        .or_else(|| e.chain().find_map(|c| c.downcast_ref::<T>()))
}

/// Why the uninstaller must not start: one of `folders` is, holds or lies in
/// an entry of the protected list, read now. The words leave the entry to the user.
pub fn protected_stop(folders: &[std::path::PathBuf]) -> Option<ProtectedStop> {
    use crate::clean::protect::{self, Verdict};
    for folder in folders {
        match protect::verdict(folder, false) {
            // An uninstaller that deletes through a link in its folder takes what the link leads to.
            Verdict::Free => match protect::link_into_list(folder) {
                Some((link, Verdict::Listed(entry))) => {
                    return Some(ProtectedStop(format!(
                        "The uninstaller was not started: {} in {} leads into {entry}, which is on \
                         the protected list, and the uninstaller could delete through it. What \
                         happens to {entry} is the user's decision.",
                        link.display(),
                        folder.display()
                    )))
                }
                Some((_, Verdict::Unsure(why))) => {
                    return Some(ProtectedStop(format!(
                        "The uninstaller was not started: {why}"
                    )))
                }
                _ => {}
            },
            Verdict::Listed(entry) => {
                return Some(ProtectedStop(format!(
                    "The uninstaller was not started: {} holds or lies in {entry}, which is on the \
                     protected list, and the uninstaller could delete it. What happens to {entry} \
                     is the user's decision.",
                    folder.display()
                )))
            }
            Verdict::Unsure(why) => {
                return Some(ProtectedStop(format!(
                    "The uninstaller was not started: {}",
                    why
                )))
            }
        }
    }
    None
}

/// Why the uninstaller of `plan` is not started because of the protected list, read now: what the run stops with, and what a dry run names. The folders it may delete are looked for now, also where no scan went before, and so is every listed entry, as the run notes them before it starts.
pub fn stop_for(plan: &UninstallPlan) -> Option<ProtectedStop> {
    let mut folders = plan.folders.clone();
    folders.extend(command_folders(plan));
    if let Some(program) = &plan.program {
        folders.extend(uninstaller_folders(program));
    }
    protected_stop(&folders).or_else(|| {
        crate::clean::protect::existing_entries()
            .err()
            .map(|e| ProtectedStop(format!("The uninstaller was not started: {e:#}")))
    })
}

/// The entries of the protected list that exist before an uninstaller runs.
fn listed_before(plan: &UninstallPlan) -> Result<Vec<(String, crate::clean::protect::FileId)>> {
    if let Some(stop) = stop_for(plan) {
        return Err(stop.into());
    }
    crate::clean::protect::existing_entries()
        .map_err(|e| ProtectedStop(format!("The uninstaller was not started: {e:#}")).into())
}

/// After a removal: a listed entry noted `before` that is gone now ends it, and so does one that cannot be read now.
pub fn check_after(before: &[(String, crate::clean::protect::FileId)]) -> Result<()> {
    let since = crate::clean::protect::gone_since(before);
    if !since.gone.is_empty() {
        Err(ProtectedGone(since.gone).into())
    } else if !since.unsure.is_empty() {
        Err(ProtectedUnsure(since.unsure).into())
    } else {
        Ok(())
    }
}

/// What an `unins000.exe` uninstaller takes to run without a window or a
/// question.
const UNINS_SILENT: &str = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART";

/// One widely used installer names its uninstaller `unins000.exe` (the digits count up when
/// several installs share a folder) and documents the silent switches, so it
/// runs unattended even when no quiet command was recorded.
fn unins_uninstaller(command: &str) -> bool {
    let argv = util::split_uninstall_command(&util::expand_env_vars(command));
    let Some(base) = argv.first().and_then(|exe| util::file_basename_lower(exe)) else {
        return false;
    };
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    stem.len() == 8 && stem.starts_with("unins") && stem[5..].bytes().all(|b| b.is_ascii_digit())
}

/// What a stamped uninstaller takes to run without a window.
const STAMPED_SILENT: &str = "/S";

/// The stamp another widely used install system writes after its program code, behind four bytes of flags.
const STAMP: &[u8; 16] = b"\xEF\xBE\xAD\xDENullsoftInst";

/// An uninstaller with the stamp, told by its file, since its name is the author's choice.
fn stamped_uninstaller(command: &str) -> bool {
    let argv = util::split_uninstall_command(&util::expand_env_vars(command));
    let Some(exe) = argv.first() else {
        return false;
    };
    std::fs::File::open(exe).is_ok_and(|f| stamped_uninstaller_data(std::io::BufReader::new(f)))
}

/// Finds the stamp where its install system does, at a 512-byte block, whatever its flags say: the registry names it the uninstaller, and installers take `/S` too.
fn stamped_uninstaller_data(mut file: impl std::io::Read) -> bool {
    let mut block = [0u8; 512];
    while file.read_exact(&mut block).is_ok() {
        if &block[4..20] == STAMP {
            return true;
        }
    }
    false
}

/// Start the uninstaller: the one way to it. The protected list is looked at first and the entries that exist are noted; then its process is waited for, up to `max` or, with `None`, for as long as someone clicks through it, and the list is looked at again when it ended. The MCP server passes `Stdio::null()` for both: its own are the protocol stream. Whether the program is gone comes only from `Ran::gone`, which looks once more.
pub fn start(
    plan: &UninstallPlan,
    stdin: Stdio,
    stdout: Stdio,
    max: Option<Duration>,
    still_running: impl FnOnce() -> String,
) -> Result<Ran> {
    if let Some(why) = missing_program(plan) {
        return Err(match Failure::missing(&why) {
            Some(_) => Missing(why).into(),
            None => anyhow::anyhow!(why),
        });
    }
    let (exe, args) = plan
        .argv
        .split_first()
        .context("the plan names no uninstaller")?;
    let file = program_file(exe).ok_or_else(|| Missing(format!("{UNINSTALLER_MISSING}: {exe}")))?;
    let before = listed_before(plan)?;
    let running =
        system::process_tree().map(|tree| tree.iter().map(|p| (p.pid, p.start)).collect());
    let mut command = Command::new(file);
    match plan.raw_args.as_deref() {
        #[cfg(windows)]
        Some(raw) => {
            use std::os::windows::process::CommandExt;
            if !raw.is_empty() {
                command.raw_arg(raw);
            }
        }
        _ => {
            command.args(args);
        }
    }
    let mut child = command
        .stdin(stdin)
        .stdout(stdout)
        .spawn()
        .map_err(|e| launch_error(e, exe, hands_over(plan)))?;
    let mut started = Started {
        pid: Some(child.id()),
        running,
        handle: None,
    };
    let start = Instant::now();
    let status = loop {
        let status = match child.try_wait() {
            Ok(status) => status,
            Err(e) => {
                // Whether it still runs cannot be told: a listed entry gone wins, else it ends as a wait that ran out.
                check_after(&before)?;
                return Err(anyhow::Error::new(e).context(StillRunning));
            }
        };
        if let Some(status) = status {
            break Some(status);
        }
        if max.is_some_and(|max| start.elapsed() >= max) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    if status.is_some() {
        check_after(&before)?;
    }
    // While its handle is open, Windows does not give the uninstaller's id to another process.
    started.handle = Some(std::sync::Arc::new(child));
    Ok(Ran {
        before,
        started,
        ..Ran::of(status, plan.is_msi, still_running)
    })
}

/// The uninstaller's first process, and the processes that ran before it started: what counts as the uninstaller while the wait looks for it.
#[derive(Debug, Clone, Default)]
pub struct Started {
    pid: Option<u32>,
    /// Their ids and start times; None when the list could not be read before the start.
    running: Option<Vec<(u32, u64)>>,
    /// The first process, held open so that its id stays its own through the wait.
    handle: Option<std::sync::Arc<std::process::Child>>,
}

impl PartialEq for Started {
    fn eq(&self, other: &Self) -> bool {
        self.pid == other.pid && self.running == other.running
    }
}

impl Eq for Started {}

/// Why the uninstaller is not started, known before anything runs: its file
/// is really not there, it is no kind of file Oxidize starts, or where its
/// program ends cannot be told (`launch::launch`). A bare name is missing
/// where Windows finds it in none of its folders and the PATH.
pub fn missing_program(plan: &UninstallPlan) -> Option<String> {
    let Some(exe) = plan.argv.first() else {
        return Some(NO_COMMAND.to_string());
    };
    if !Path::new(exe).is_absolute() {
        return program_file(exe)
            .is_none()
            .then(|| format!("{UNINSTALLER_MISSING}: {exe}"));
    }
    // The launcher would open and could do nothing for a program that is not there.
    let folder = plan
        .program
        .as_deref()
        .filter(|_| hands_over(plan))
        .and_then(crate::scanner::recorded_install_folder);
    if let Some(dir) = folder.filter(|dir| !holds_launcher(plan, dir) && system::is_missing(dir)) {
        return Some(format!("{FOLDER_GONE}: {}", dir.display()));
    }
    let disk = |p: &str| match std::fs::metadata(p) {
        Ok(m) if m.is_dir() => launch::Disk::Folder,
        Ok(_) => launch::Disk::File,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => launch::Disk::Gone,
        Err(_) => launch::Disk::Unknown,
    };
    let read_whole = util::program_prefix_end(exe) == Some(exe.len());
    match launch::launch(exe, plan.quoted, read_whole, disk) {
        launch::Launch::Start => None,
        launch::Launch::Missing if system::out_of_reach(Path::new(exe)) => {
            Some(format!("{OUT_OF_REACH}: {exe}"))
        }
        launch::Launch::Missing => Some(format!("{UNINSTALLER_MISSING}: {exe}")),
        launch::Launch::OtherKind => Some(format!("{NOT_STARTED}: {exe}")),
        launch::Launch::Unreadable => Some(format!("{UNREADABLE} {}", plan.argv.join(" "))),
    }
}

/// The file `exe` starts: a name without a folder as Windows finds it, never beside Oxidize.
fn program_file(exe: &str) -> Option<String> {
    launch::program_file(exe, |name| {
        system::locate_bare_exe(Path::new(name)).map(|p| p.to_string_lossy().into_owned())
    })
}

/// What a dry run names as the stop of `plan`, read now as the run reads it; `starts` is false where the run would not start the uninstaller.
pub fn dry_run_stop(plan: &UninstallPlan, starts: bool) -> Option<ProtectedStop> {
    launch::dry_run_stop(
        starts,
        || missing_program(plan).is_some(),
        || stop_for(plan),
    )
}

/// What keeps the uninstaller of `plan` from starting, read now in the run's order: a file that does not start, then the protected list.
pub fn dry_run_refusal(plan: &UninstallPlan) -> Option<String> {
    launch::dry_run_refusal(missing_program(plan), || stop_for(plan).map(|stop| stop.0))
}

fn launch_error(e: std::io::Error, exe: &str, hands_over: bool) -> anyhow::Error {
    if e.raw_os_error() == Some(740) {
        anyhow::anyhow!(NEEDS_ADMIN)
    } else if e.kind() == std::io::ErrorKind::NotFound {
        Missing(format!("{UNINSTALLER_MISSING}: {exe}")).into()
    } else if hands_over && matches!(e.raw_os_error(), Some(193 | 216 | 1392 | 14001)) {
        // Only what stays: no program, one for another machine, a damaged file, a part of Windows it needs that is missing.
        Missing(format!("{CLIENT_BROKEN}: {exe}")).into()
    } else {
        anyhow::Error::new(e).context(format!("failed to launch {exe}"))
    }
}

/// Why a run ends when the wait for the uninstaller ran out: no success.
pub const STILL_RUNNING: &str = "The uninstaller may still be running: the protected list was \
     looked at only up to the end of the wait, and nothing more was removed.";

/// How a run of the vendor's uninstaller went, with the entries of the protected list that were there before it started. Only `start` makes one, and only `gone` tells whether the program is gone, after the second look.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the protected list is looked at again only through Ran::gone"]
pub struct Ran {
    /// How it ended, or that it was still running, in words.
    pub said: String,
    /// False when it was still running at the end of the wait.
    pub ended: bool,
    /// Why it did not do its work, told by its exit code.
    pub failure: Option<Failure>,
    /// The note made before the start, for the look once it is done.
    before: Vec<(String, crate::clean::protect::FileId)>,
    /// What counts as the uninstaller while the wait looks for it.
    started: Started,
}

impl Ran {
    /// What the wait for the first process found; `running` says it was still running.
    fn of(status: Option<ExitStatus>, is_msi: bool, running: impl FnOnce() -> String) -> Ran {
        match status {
            Some(status) => Ran {
                said: describe_exit(status, is_msi),
                ended: true,
                failure: Failure::of_exit(status.code(), is_msi, &describe_exit(status, is_msi)),
                before: Vec::new(),
                started: Started::default(),
            },
            None => Ran {
                said: running(),
                ended: false,
                failure: None,
                before: Vec::new(),
                started: Started::default(),
            },
        }
    }

    /// A run as a test double reports it, with its own note.
    #[cfg(test)]
    pub(crate) fn noted(
        said: &str,
        ended: bool,
        before: Vec<(String, crate::clean::protect::FileId)>,
    ) -> Ran {
        Ran {
            said: said.to_string(),
            ended,
            failure: None,
            before,
            started: Started::default(),
        }
    }

    /// A run that ended with `code`, for a test double.
    #[cfg(test)]
    pub(crate) fn exited(code: i32, is_msi: bool) -> Ran {
        let said = format!("exited with code {code}");
        let failure = Failure::of_exit(Some(code), is_msi, &said);
        Ran {
            failure,
            ..Ran::noted(&said, true, Vec::new())
        }
    }

    /// What counts as the uninstaller while the wait looks for it.
    pub fn started(&self) -> &Started {
        &self.started
    }

    /// Whether the program is gone, once the uninstaller is done: `done` waits for that, and is asked only when its first process ended. Then the protected list is looked at again: an entry gone since the start ends the run with `ProtectedGone`, and a wait that ran out is no success.
    pub fn gone(&self, done: impl FnOnce() -> Done) -> Result<bool> {
        let done = if self.ended { done() } else { Done::Running };
        let since = crate::clean::protect::gone_since(&self.before);
        if since.gone.is_empty() && !since.unsure.is_empty() {
            return Err(ProtectedUnsure(since.unsure).into());
        }
        match wait::after(done, since.gone) {
            wait::After::Done(gone) => Ok(gone),
            wait::After::ListedGone(gone) => Err(ProtectedGone(gone).into()),
            wait::After::StillRunning => Err(StillRunning.into()),
        }
    }
}

/// Is the program's Uninstall key still there?
pub fn still_installed(program: &Program) -> bool {
    registry::key_exists(program.source.hive, &program.uninstall_subpath())
}

/// After the launched process exits, an EXE uninstaller may still be running as a detached copy, and go on deleting after its entry is gone. Wait while a process that looks like the uninstaller is alive, up to `max`, whether the entry is there or not; a list of processes that cannot be read is no answer, so the wait goes on to `max`. `msiexec /x` returns once it is done.
pub fn wait_for_completion(
    program: &Program,
    plan: &UninstallPlan,
    max: Duration,
    started: &Started,
) -> Done {
    if plan.is_msi {
        return wait::until_done(
            || still_installed(program),
            || Some(false),
            max,
            Duration::ZERO,
        );
    }
    // A folder the scanner calls too wide, such as Program Files itself or a profile, would hold other programs.
    let narrow = |dir: &std::path::PathBuf| !crate::scanner::is_kept_folder(dir);
    let install_dir = crate::scanner::recorded_install_folder(program)
        .or_else(|| {
            program
                .install_location
                .as_deref()
                .map(util::expand_env_vars)
                .map(std::path::PathBuf::from)
        })
        .filter(narrow);
    let command: Vec<std::path::PathBuf> =
        command_folders(plan).into_iter().filter(narrow).collect();
    let named: Vec<std::path::PathBuf> =
        wait::named_folders(plan.argv.get(1..).unwrap_or_default())
            .into_iter()
            .filter(narrow)
            .collect();
    let package_caches: Vec<std::path::PathBuf> = [
        system::known_folder(system::Known::ProgramData)
            .or_else(|| crate::scanner::env_dir("ProgramData")),
        system::known_folder(system::Known::LocalAppData)
            .or_else(|| crate::scanner::env_dir("LOCALAPPDATA")),
    ]
    .into_iter()
    .flatten()
    .map(|data| data.join("Package Cache"))
    .collect();
    let temp: Vec<std::path::PathBuf> = ["TMP", "TEMP"]
        .into_iter()
        .filter_map(crate::scanner::env_dir)
        .collect();
    let windows = system::windows_dir();
    // Matching on the file name alone waits for any unrelated program that happens to share it: a Steam game uninstalls through `steam.exe`, which runs the whole time, and every Squirrel app uninstalls through `Update.exe`. What the uninstaller started counts only where its helpers run, so a browser it opened does not keep the wait open.
    let places = wait::Places {
        install: install_dir.as_deref(),
        command: &command,
        named: &named,
        package_caches: &package_caches,
        temp: &temp,
        windows: &windows,
        under: &system::path_under,
        temp_copy: &is_temp_uninstaller,
    };
    let me = std::process::id();
    // What an ended process of the uninstaller started still descends from it.
    let family = std::cell::RefCell::new(wait::Family::default());
    let alive = || {
        let tree = system::process_tree()?;
        let parents = family.borrow().parents(
            tree.iter()
                .filter_map(|p| p.parent.map(|parent| (p.pid, parent)))
                .collect(),
        );
        let by_id: std::collections::HashMap<u32, &system::Process> =
            tree.iter().map(|p| (p.pid, p)).collect();
        let ran_before =
            |p: &system::Process| wait::ran_before(started.running.as_deref(), p.pid, p.start);
        // The walk up from a process ends at the shell and at a process that ran before the start.
        let stop = |pid: u32| {
            by_id
                .get(&pid)
                .is_some_and(|p| ran_before(p) || p.exe.as_deref().is_some_and(wait::is_shell))
        };
        let mut any = false;
        for p in &tree {
            let descends = started
                .pid
                .is_some_and(|root| wait::descends(p.pid, root, &parents, stop));
            if let Some(&parent) = parents.get(&p.pid).filter(|_| descends) {
                family.borrow_mut().note(p.pid, parent);
            }
            any |= p.pid != me && places.counts(p.exe.as_deref(), descends, ran_before(p));
        }
        Some(any)
    };
    wait::until_done(
        || still_installed(program),
        alive,
        max,
        Duration::from_millis(500),
    )
}

/// Some uninstallers run from `%TEMP%\<random>\_iu14D2N.tmp` or similar.
fn is_temp_uninstaller(exe: &Path) -> bool {
    // A stamped uninstaller takes the temp folder from Windows, which reads TMP before TEMP.
    ["TMP", "TEMP"]
        .into_iter()
        .filter_map(std::env::var_os)
        .any(|temp| temp_uninstaller_in(exe, Path::new(&temp)))
}

fn temp_uninstaller_in(exe: &Path, temp: &Path) -> bool {
    if !system::path_under(exe, temp) {
        return false;
    }
    let lower = |s: &std::ffi::OsStr| s.to_string_lossy().to_lowercase();
    let name = exe.file_name().map(lower).unwrap_or_default();
    let folder = exe
        .parent()
        .and_then(Path::file_name)
        .map(lower)
        .unwrap_or_default();
    name.contains("unins")
        || name.ends_with(".tmp")
        || name.contains("setup")
        || name.contains("install")
        || stamped_copy(&folder, &name)
}

/// A stamped uninstaller runs from its copy in `~nsuA.tmp\Au_.exe`, `Un_A.exe` in newer versions.
fn stamped_copy(folder: &str, name: &str) -> bool {
    let copy_folder = folder.starts_with("~nsu") && folder.ends_with(".tmp");
    let un_letter = name
        .strip_prefix("un_")
        .and_then(|rest| rest.strip_suffix(".exe"))
        .is_some_and(|l| l.len() == 1 && l.bytes().all(|b| b.is_ascii_alphabetic()));
    copy_folder || name == "au_.exe" || un_letter
}

pub fn describe_exit(status: ExitStatus, is_msi: bool) -> String {
    match status.code() {
        Some(0) => "finished".to_string(),
        Some(3010) => "finished, a reboot is required".to_string(),
        Some(1641) => "finished, a reboot has been started".to_string(),
        Some(1605) if is_msi => "reported the product as not installed (1605)".to_string(),
        Some(1602) if is_msi => "was cancelled (1602)".to_string(),
        Some(1618) if is_msi => "found another installation in progress (1618)".to_string(),
        Some(code @ (1612 | 1619)) if is_msi => {
            format!("found that its own installer file is gone ({code})")
        }
        Some(code) => format!("exited with code {code}"),
        None => "ended without an exit code".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(uninstall: &str, quiet: Option<&str>) -> Program {
        use crate::model::{Hive, RegistrySource, RegistryView};
        Program {
            registry_key: "app_is1".to_string(),
            source: RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
            display_name: "App".to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: None,
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: Some(uninstall.to_string()),
            quiet_uninstall_string: quiet.map(str::to_string),
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    #[test]
    fn a_program_is_gone_only_once_its_uninstaller_has_ended() {
        use std::os::windows::process::ExitStatusExt;
        let running = Ran::of(None, false, || "was still running after 60 s".into());
        assert_eq!(running.said, "was still running after 60 s");
        assert!(!running.ended);
        // Still running is no success: the list was looked at only up to then.
        let e = running
            .gone(|| panic!("the entry is not looked at"))
            .unwrap_err();
        assert_eq!(e.to_string(), STILL_RUNNING);

        let ended = Ran::of(Some(ExitStatus::from_raw(0)), false, String::new);
        assert_eq!(ended.said, "finished");
        assert!(ended.gone(|| Done::Gone).unwrap());
        assert!(!ended.gone(|| Done::Registered).unwrap());
        assert_eq!(
            ended.gone(|| Done::Running).unwrap_err().to_string(),
            STILL_RUNNING
        );
    }

    #[test]
    fn an_unins000_uninstaller_gets_its_silent_switches() {
        let p = program(r#""C:\Apps\App\unins000.exe""#, None);
        let silent = plan(&p, true).unwrap();
        assert!(silent.unattended);
        assert_eq!(
            silent.argv,
            [
                r"C:\Apps\App\unins000.exe",
                "/VERYSILENT",
                "/SUPPRESSMSGBOXES",
                "/NORESTART"
            ]
        );
        // Not asked for silence: the command as recorded.
        let asked = plan(&p, false).unwrap();
        assert!(!asked.unattended);
        assert_eq!(asked.argv, [r"C:\Apps\App\unins000.exe"]);
    }

    #[test]
    fn a_line_is_started_refused_or_missing_as_it_is() {
        let root = crate::backup::TestDir::new("oxidize_launch_test");
        let odd = root.join("uninst -x64 S.exe");
        let txt = root.join("readme.txt");
        let python = root.join("python.exe");
        std::fs::create_dir_all(root.join("scripts")).unwrap();
        for f in [
            &odd,
            &txt,
            &python,
            &root.join("scripts").join("uninstall.py"),
        ] {
            std::fs::write(f, b"").unwrap();
        }
        let planned = |line: String| plan(&program(&line, None), false).unwrap();
        // A quoted existing .exe with an odd name starts.
        assert_eq!(
            missing_program(&planned(format!("\"{}\" /S", odd.display()))),
            None
        );
        // A quoted .txt is refused with the first sentence.
        let refused = missing_program(&planned(format!("\"{}\"", txt.display()))).unwrap();
        assert!(refused.starts_with(NOT_STARTED), "{refused}");
        // The Python line is refused with the second, the whole line shown.
        let line = format!(r"{} scripts\uninstall.py", python.display());
        let refused = missing_program(&planned(line.clone())).unwrap();
        assert_eq!(refused, format!("{UNREADABLE} {line}"));
        assert!(!refused.contains(UNINSTALLER_MISSING));
    }

    #[test]
    fn a_missing_program_file_is_known_before_the_launch() {
        let plan_for = |exe: &str| UninstallPlan {
            argv: vec![exe.to_string(), "/S".to_string()],
            raw_args: None,
            quoted: false,
            is_msi: false,
            source: "UninstallString".to_string(),
            unattended: false,
            folders: Vec::new(),
            program: None,
        };
        let here = std::env::current_exe().unwrap();
        assert_eq!(
            missing_program(&plan_for(&here.display().to_string())),
            None
        );
        // Without its extension it is still found, as Windows finds it.
        let bare = here.with_extension("");
        assert_eq!(
            missing_program(&plan_for(&bare.display().to_string())),
            None
        );
        // A bare name is looked up at launch.
        assert_eq!(missing_program(&plan_for("MsiExec.exe")), None);

        let gone = std::env::temp_dir().join("oxidize no such uninstaller.exe");
        let gone = gone.display().to_string();
        assert_eq!(
            missing_program(&plan_for(&gone)),
            Some(format!("{UNINSTALLER_MISSING}: {gone}"))
        );
    }

    #[test]
    fn a_launcher_is_not_opened_for_a_program_whose_folder_is_gone() {
        let launcher = std::env::current_exe().unwrap();
        let line = |arg: &str| format!("\"{}\" {arg}", launcher.display());
        let gone = std::env::temp_dir().join("oxidize no such game");
        let why = |arg: &str, folder: &Path| {
            let mut p = program(&line(arg), None);
            p.install_location = Some(folder.display().to_string());
            missing_program(&plan(&p, false).unwrap())
        };
        let link = "launcher://uninstall/1";
        let failure = Failure::missing(&why(link, &gone).expect("it stays closed")).unwrap();
        assert_eq!(failure.kind, FailureKind::Missing);
        assert!(failure.why.contains("was not opened"), "{}", failure.why);
        // The folder is named, so one that has moved can be seen.
        let named = failure.why.contains(&gone.display().to_string());
        assert!(named, "{}", failure.why);
        // A game that is there still goes through its launcher.
        assert_eq!(why(link, &std::env::temp_dir()), None);
        // An uninstaller of its own runs also when the recorded folder is gone.
        assert_eq!(why("/S", &gone), None);
        assert_eq!(why("https://example.com/bye", &gone), None);
    }

    #[test]
    fn a_launcher_that_does_not_start_leads_on() {
        let kind = |code, hands_over| {
            let e = std::io::Error::from_raw_os_error(code);
            failure_of(&launch_error(e, "launcher.exe", hands_over)).map(|f| f.kind)
        };
        // 193: no program Windows can run.
        assert_eq!(kind(193, true), Some(FailureKind::NotStarted));
        assert_eq!(kind(193, false), None);
        assert_eq!(kind(2, true), Some(FailureKind::Missing));
        // Rights may be all it lacks, or it is being updated, or memory is short.
        for passing in [5, 32, 740, 1455] {
            assert_eq!(kind(passing, true), None, "{passing}");
        }
    }

    #[test]
    fn an_uninstaller_on_a_drive_that_is_not_there_is_not_missing() {
        let Some(letter) = ('D'..='Z').find(|l| !Path::new(&format!(r"{l}:\")).exists()) else {
            return;
        };
        let p = program(&format!("\"{letter}:\\Example\\uninstall.exe\""), None);
        let why = missing_program(&plan(&p, false).unwrap()).expect("a reason not to start");
        assert!(why.starts_with(OUT_OF_REACH), "{why}");
        assert_eq!(Failure::missing(&why), None);
    }

    #[test]
    fn a_planted_file_is_never_planned_checked_or_named_as_the_uninstaller() {
        let root = crate::backup::TestDir::new("oxidize_plan_planted_test");
        std::fs::create_dir_all(&*root).unwrap();
        let plant = root.join("Vendor.exe");
        std::fs::write(&plant, b"MZ").unwrap();
        let line = format!(
            "{} /S",
            root.join("Vendor App").join("uninst.exe").display()
        );
        for silent in [false, true] {
            let planned = plan(&program(&line, None), silent).unwrap();
            assert_ne!(Path::new(&planned.argv[0]), plant.as_path());
            // Without quotes and with nothing there, where its path ends cannot be told.
            assert_eq!(
                missing_program(&planned),
                Some(format!("{UNREADABLE} {}", planned.argv.join(" ")))
            );
        }
        // The scan sees the same: no program, so neither the planted file nor a folder of it.
        assert_eq!(system::command_exe(&line), None);
        // A quoted line is read as it always was.
        let quoted = format!(
            "\"{}\" /S",
            root.join("Vendor App").join("uninst.exe").display()
        );
        let planned = plan(&program(&quoted, None), false).unwrap();
        assert_eq!(
            planned.argv,
            [
                root.join("Vendor App")
                    .join("uninst.exe")
                    .display()
                    .to_string(),
                "/S".to_string()
            ]
        );
    }

    #[test]
    fn the_arguments_are_handed_over_and_shown_as_the_line_wrote_them() {
        let line =
            r#""C:\Apps\Example App\setup.exe" /f1"C:\Program Files\App\uninst.iss" PROP="a b" """#;
        let planned = plan(&program(line, None), false).unwrap();
        assert_eq!(
            planned.argv,
            [
                r"C:\Apps\Example App\setup.exe",
                r"/f1C:\Program Files\App\uninst.iss",
                "PROP=a b",
                ""
            ]
        );
        assert_eq!(
            planned.raw_args.as_deref(),
            Some(r#"/f1"C:\Program Files\App\uninst.iss" PROP="a b" """#)
        );
        assert_eq!(planned.display(), line);
        // A script keeps the quoting that guards its interpreter.
        let script = plan(
            &program(r#""C:\Apps\App\remove.cmd" PROP="a b""#, None),
            false,
        )
        .unwrap();
        assert_eq!(script.raw_args, None);
        assert_eq!(script.argv, [r"C:\Apps\App\remove.cmd", "PROP=a b"]);
    }

    #[test]
    fn a_command_that_names_no_program_is_shown_as_recorded() {
        let p = program(r#""" C:\Apps\App\setup.exe"#, None);
        let err = plan(&p, false).unwrap_err();
        assert_eq!(
            err.to_string(),
            r#"uninstall command parsed to nothing: "" C:\Apps\App\setup.exe"#
        );
    }

    #[test]
    fn only_a_known_quiet_command_counts_as_unattended() {
        let other = program(r"C:\Apps\App\uninstall.exe", None);
        assert!(!plan(&other, true).unwrap().unattended);
        let quiet = program(
            r"C:\Apps\App\uninstall.exe",
            Some(r"C:\Apps\App\uninstall.exe /S"),
        );
        assert!(plan(&quiet, true).unwrap().unattended);
        assert!(!unins_uninstaller(r"C:\Apps\unins.exe"));
        assert!(!unins_uninstaller(r"C:\Apps\uninstaller.exe"));
        assert!(unins_uninstaller(r"C:\Apps\unins001.exe /LOG"));
    }

    /// The flag that install system sets in the uninstallers it writes and leaves off in installers.
    const STAMP_UNINSTALL_FLAG: u32 = 1;

    /// A made-up program file with a stamp, given by its flags, at each offset.
    fn stamped_file(
        name: &str,
        stamps: &[(u32, usize)],
    ) -> (std::path::PathBuf, crate::backup::TestCleanup) {
        let root =
            std::env::temp_dir().join(format!("oxidize-test-run-{}-{name}", std::process::id()));
        let exe = root.join(r"Quillmark Notes\uninstall\helper.exe");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        let mut bytes = vec![0u8; 2048];
        bytes[..2].copy_from_slice(b"MZ");
        for &(flags, at) in stamps {
            bytes[at..at + 4].copy_from_slice(&flags.to_le_bytes());
            bytes[at + 4..at + 20].copy_from_slice(STAMP);
        }
        std::fs::write(&exe, bytes).unwrap();
        (exe, crate::backup::TestCleanup(vec![root]))
    }

    #[test]
    fn a_stamped_uninstaller_gets_its_silent_switch() {
        let (exe, _cleanup) = stamped_file("stamp_switch", &[(STAMP_UNINSTALL_FLAG, 512)]);
        let path = exe.to_string_lossy().to_string();
        let p = program(&format!("\"{path}\" _?=C:\\Apps\\Quillmark"), None);
        let silent = plan(&p, true).unwrap();
        assert!(silent.unattended);
        assert_eq!(silent.argv, [path.as_str(), "/S", r"_?=C:\Apps\Quillmark"]);
        assert_eq!(
            silent.display(),
            format!("\"{path}\" /S _?=C:\\Apps\\Quillmark")
        );
        let asked = plan(&p, false).unwrap();
        assert!(!asked.unattended);
        assert_eq!(asked.argv, [path.as_str(), r"_?=C:\Apps\Quillmark"]);
        // A quiet command still wins.
        let quiet = program(&format!("\"{path}\""), Some(r"C:\Apps\Quillmark\quiet.exe"));
        assert_eq!(
            plan(&quiet, true).unwrap().argv,
            [r"C:\Apps\Quillmark\quiet.exe"]
        );
    }

    #[test]
    fn a_stamped_installer_named_as_the_uninstaller_gets_the_switch_too() {
        // The first stamp lacks the uninstall flag; the flagged one embedded after it is off the 512-byte grid.
        let (exe, _cleanup) = stamped_file(
            "stamp_installer",
            &[(0, 1024), (STAMP_UNINSTALL_FLAG, 1300)],
        );
        let path = exe.to_string_lossy().to_string();
        let p = program(&format!("\"{path}\" _?=C:\\Apps\\Quillmark"), None);
        let silent = plan(&p, true).unwrap();
        assert!(silent.unattended);
        assert_eq!(silent.argv, [path.as_str(), "/S", r"_?=C:\Apps\Quillmark"]);
        let quiet = program(&format!("\"{path}\""), Some(r"C:\Apps\Quillmark\quiet.exe"));
        assert_eq!(
            plan(&quiet, true).unwrap().argv,
            [r"C:\Apps\Quillmark\quiet.exe"]
        );
    }

    #[test]
    fn a_stray_stamp_gets_no_switch() {
        let (exe, _cleanup) = stamped_file("stamp_stray", &[(STAMP_UNINSTALL_FLAG, 700)]);
        let path = exe.to_string_lossy().to_string();
        let silent = plan(&program(&format!("\"{path}\""), None), true).unwrap();
        assert!(!silent.unattended);
        assert_eq!(silent.argv, [path.as_str()]);
        assert!(!stamped_uninstaller(r#""C:\Apps\Quillmark\gone.exe""#));
    }

    #[test]
    fn the_stamped_copy_in_temp_counts_as_the_uninstaller() {
        let temp = Path::new(r"C:\Users\someone\AppData\Local\Temp");
        for exe in [
            r"~nsuA.tmp\Un_A.exe",
            r"~nsuB.tmp\Au_.exe",
            r"~nsu.tmp\Un_C.exe",
        ] {
            assert!(temp_uninstaller_in(&temp.join(exe), temp), "{exe}");
        }
        for exe in [
            r"quillmark\runner.exe",
            r"cache\Un_Archive.exe",
            r"Au_.exe.bak",
        ] {
            assert!(!temp_uninstaller_in(&temp.join(exe), temp), "{exe}");
        }
        let elsewhere = Path::new(r"C:\Apps\~nsuA.tmp\Un_A.exe");
        assert!(!temp_uninstaller_in(elsewhere, temp));
    }

    #[test]
    fn recognises_product_guids() {
        assert!(looks_like_guid("{2D7E0D49-1A2B-3C4D-5E6F-708192A3B4C5}"));
        assert!(!looks_like_guid("Corvane Glide"));
        assert!(!looks_like_guid("{too-short}"));
    }

    /// `cmd.exe /c <line>`, with the folders it may delete.
    fn cmd_plan(line: &str, folders: Vec<std::path::PathBuf>) -> UninstallPlan {
        UninstallPlan {
            argv: vec![system::system32("cmd.exe"), "/c".into(), line.into()],
            raw_args: None,
            quoted: true,
            is_msi: false,
            source: "test".into(),
            unattended: true,
            folders,
            program: None,
        }
    }

    /// A stand-in uninstaller that runs `line` from a batch file in `root`, so no quoting is in the way.
    fn script_plan(root: &Path, line: &str, folders: Vec<std::path::PathBuf>) -> UninstallPlan {
        let script = root.join("uninstall.cmd");
        std::fs::write(&script, format!("@echo off\r\n{line}\r\n")).unwrap();
        cmd_plan(&script.display().to_string(), folders)
    }

    /// The uninstaller as someone clicking through it runs it.
    fn run(plan: &UninstallPlan) -> Result<Ran> {
        start(plan, Stdio::null(), Stdio::null(), None, String::new)
    }

    /// Make `entry` this test thread's protected list, kept in `root`.
    fn list_with(root: &Path, entry: &Path) {
        let file = root.join(r"list\Oxidize\protected.txt");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, entry.display().to_string()).unwrap();
        crate::clean::protect::use_test_list(&file);
    }

    #[test]
    fn the_uninstaller_does_not_start_while_its_folder_holds_a_listed_entry() {
        let root = crate::backup::TestDir::new("oxidize_protect_uninstaller_stop_test");
        let install = root.join("Lumen");
        let keep = install.join("Projects");
        std::fs::create_dir_all(&keep).unwrap();
        list_with(&root, &keep);
        let marker = root.join("ran.txt");
        let line = format!("echo ran> \"{}\"", marker.display());
        for unattended in [true, false] {
            let mut plan = script_plan(&root, &line, vec![install.clone()]);
            plan.unattended = unattended;
            let err = run(&plan).unwrap_err();
            let stop = err
                .downcast_ref::<ProtectedStop>()
                .expect("a stop of its own");
            // A dry run names the same stop with the same sentence.
            assert_eq!(stop_for(&plan).as_ref(), Some(stop));
            assert!(stop.0.contains(&keep.display().to_string()), "{}", stop.0);
            assert!(stop.0.contains("decision"), "{}", stop.0);
            assert!(!marker.exists(), "the uninstaller started");
        }
        // A data folder found at any confidence stops it the same way.
        let plan = script_plan(&root, &line, vec![root.join("Other"), keep.clone()]);
        assert!(run(&plan).unwrap_err().is::<ProtectedStop>());
        assert!(!marker.exists());
        // With nothing listed in its folders it runs.
        let plan = script_plan(&root, &line, vec![root.join("Other")]);
        let ran = run(&plan).unwrap();
        assert!(ran.ended && ran.said == "finished", "{ran:?}");
        assert!(marker.exists());
    }

    #[test]
    fn a_link_in_its_folder_into_a_listed_folder_keeps_the_uninstaller_from_starting() {
        let root = crate::backup::TestDir::new("oxidize_protect_link_inside_test");
        let install = root.join("Lumen");
        let keep = root.join(r"Elsewhere\Lumen Library");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(keep.join("Books")).unwrap();
        list_with(&root, &keep);
        // The library was moved out of the program's folder and a junction left behind.
        let link = install.join("Library");
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&keep)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let marker = root.join("ran.txt");
        let plan = script_plan(
            &root,
            &format!("echo ran> \"{}\"", marker.display()),
            vec![install.clone()],
        );
        let err = run(&plan).unwrap_err();
        let stop = err
            .downcast_ref::<ProtectedStop>()
            .expect("a stop of its own");
        assert!(stop.0.contains(&link.display().to_string()), "{}", stop.0);
        assert!(stop.0.contains(&keep.display().to_string()), "{}", stop.0);
        assert!(!marker.exists(), "the uninstaller started");
        assert_eq!(stop_for(&plan).as_ref(), Some(stop));
        // A link to a folder off the list is no stop.
        std::fs::remove_dir(&link).unwrap();
        let other = root.join("Other");
        std::fs::create_dir_all(&other).unwrap();
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&other)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert!(run(&plan).unwrap().ended);
        assert!(marker.exists());
    }

    #[test]
    fn the_uninstallers_own_folder_is_checked_when_no_install_folder_is_recorded() {
        let root = crate::backup::TestDir::new("oxidize_protect_own_folder_test");
        let install = root.join("Quill");
        let keep = install.join("Projects");
        std::fs::create_dir_all(&keep).unwrap();
        list_with(&root, &keep);
        let marker = root.join("ran.txt");
        let uninstaller = install.join("uninst.cmd");
        std::fs::write(
            &uninstaller,
            format!("@echo off\r\necho ran> \"{}\"\r\n", marker.display()),
        )
        .unwrap();
        // No folder recorded, no program to scan: only the command tells where it works.
        let plan = UninstallPlan {
            argv: vec![uninstaller.display().to_string()],
            raw_args: None,
            quoted: true,
            is_msi: false,
            source: "test".into(),
            unattended: true,
            folders: Vec::new(),
            program: None,
        };
        let err = run(&plan).unwrap_err();
        let stop = err
            .downcast_ref::<ProtectedStop>()
            .expect("a stop of its own");
        assert!(stop.0.contains(&keep.display().to_string()), "{}", stop.0);
        assert!(!marker.exists(), "the uninstaller started");
        // The folder NSIS's `_?=` names is checked the same way; a folder of Windows never is.
        let named = cmd_plan("exit 0", Vec::new());
        let mut named_too = named.clone();
        named_too.argv.push(format!("_?={}", install.display()));
        assert!(stop_for(&named_too).is_some());
        assert!(stop_for(&named).is_none());
    }

    #[test]
    fn a_dry_run_names_the_stop_of_a_listed_entry_that_cannot_be_read() {
        let root = crate::backup::TestDir::new("oxidize_protect_unreadable_entry_test");
        // A name longer than Windows allows: a look at it fails with another error than "not found".
        let unreadable = root.join("x".repeat(300));
        list_with(&root, &unreadable);
        let marker = root.join("ran.txt");
        // No known folder: only the note of the entries before the start can stop it.
        let plan = cmd_plan(&format!("echo ran> \"{}\"", marker.display()), Vec::new());
        let stop = stop_for(&plan).expect("the dry run names the stop");
        assert!(stop.0.contains("cannot be read"), "{}", stop.0);
        let err = run(&plan).unwrap_err();
        assert_eq!(err.downcast_ref::<ProtectedStop>(), Some(&stop));
        assert!(!marker.exists(), "the uninstaller started");
    }

    #[test]
    fn a_quoted_install_folder_is_read_as_the_folder() {
        let root = crate::backup::TestDir::new("oxidize_protect_quoted_folder_test");
        let install = root.join("Lumen");
        std::fs::create_dir_all(&install).unwrap();
        list_with(&root, &root.join("Elsewhere"));
        let mut p = program("uninst.exe", None);
        p.install_location = Some(format!("\"{}\"", install.display()));
        let folder = crate::scanner::recorded_install_folder(&p).expect("the folder");
        assert_eq!(folder, install);
        assert!(protected_stop(&[folder]).is_none());
    }

    #[test]
    fn an_uninstaller_that_deletes_the_list_itself_is_named_after_it() {
        let root = crate::backup::TestDir::new("oxidize_protect_list_gone_test");
        let keep = root.join("Saves");
        std::fs::create_dir_all(&keep).unwrap();
        list_with(&root, &keep);
        // It deletes the list's own folder; the next look would read no list at all.
        let folder = root.join(r"list\Oxidize");
        let plan = script_plan(
            &root,
            &format!("rmdir /s /q \"{}\"", folder.display()),
            Vec::new(),
        );
        let err = run(&plan).unwrap_err();
        let gone = err
            .downcast_ref::<ProtectedGone>()
            .expect("an error of its own");
        assert_eq!(gone.0, [folder.join("protected.txt").display().to_string()]);
        assert!(keep.exists());
    }

    #[test]
    fn a_listed_folder_the_uninstaller_deleted_is_named() {
        let root = crate::backup::TestDir::new("oxidize_protect_uninstaller_gone_test");
        let keep = root.join("Elsewhere");
        std::fs::create_dir_all(&keep).unwrap();
        list_with(&root, &keep);
        // No scan ties the folder to the program, and the uninstaller deletes it.
        let plan = script_plan(
            &root,
            &format!("rmdir /s /q \"{}\"", keep.display()),
            Vec::new(),
        );
        let err = run(&plan).unwrap_err();
        let gone = err
            .downcast_ref::<ProtectedGone>()
            .expect("an error of its own");
        assert_eq!(gone.0, [keep.display().to_string()]);
        assert!(err.to_string().contains(&keep.display().to_string()));
    }

    /// A stand-in uninstaller that hands over: it starts a second process and ends at once; the second deletes `folder` a moment later, then writes `done`. Both are batch files, so no quoting is in the way.
    fn handing_over(root: &Path, folder: &Path, done: &Path) -> UninstallPlan {
        let second = root.join("second.cmd");
        std::fs::write(
            &second,
            format!(
                "@echo off\r\nping -n 3 127.0.0.1 >nul\r\nrmdir /s /q \"{}\"\r\necho done> \"{}\"\r\n",
                folder.display(),
                done.display()
            ),
        )
        .unwrap();
        let first = root.join("first.cmd");
        std::fs::write(
            &first,
            format!(
                "@echo off\r\nstart \"\" /b cmd /c \"{}\"\r\n",
                second.display()
            ),
        )
        .unwrap();
        cmd_plan(&first.display().to_string(), Vec::new())
    }

    /// Wait as `wait_for_completion` does, the second process standing in for the uninstaller's copy.
    fn until_written(done: &Path) -> Done {
        wait::until_done(
            || false,
            || Some(!done.exists()),
            Duration::from_secs(60),
            Duration::from_millis(100),
        )
    }

    #[test]
    fn a_listed_folder_a_second_process_deletes_after_the_first_ended_is_named() {
        let root = crate::backup::TestDir::new("oxidize_protect_handover_test");
        let keep = root.join("Keep");
        std::fs::create_dir_all(keep.join("inner")).unwrap();
        list_with(&root, &keep);
        let done = root.join("done.txt");
        // The entry goes first, the folder a moment later: the first look still finds it.
        let ran = run(&handing_over(&root, &keep, &done)).unwrap();
        assert!(ran.ended, "{ran:?}");
        let err = ran.gone(|| until_written(&done)).unwrap_err();
        let gone = err
            .downcast_ref::<ProtectedGone>()
            .expect("an error of its own");
        assert_eq!(gone.0, [keep.display().to_string()]);
        assert!(!keep.exists());
    }

    #[test]
    fn a_folder_off_the_list_a_second_process_deletes_is_no_stop() {
        let root = crate::backup::TestDir::new("oxidize_protect_handover_free_test");
        let keep = root.join("Keep");
        let other = root.join("Other");
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        list_with(&root, &keep);
        let done = root.join("done.txt");
        let ran = run(&handing_over(&root, &other, &done)).unwrap();
        assert!(ran.gone(|| until_written(&done)).unwrap());
        assert!(!other.exists() && keep.exists());
    }

    #[test]
    fn a_wait_that_runs_out_says_so_and_is_no_success() {
        let root = crate::backup::TestDir::new("oxidize_protect_wait_out_test");
        let keep = root.join("Keep");
        std::fs::create_dir_all(&keep).unwrap();
        list_with(&root, &keep);
        // The first process is still running at the end of its wait.
        let plan = cmd_plan("ping -n 6 127.0.0.1 >nul", Vec::new());
        let ran = start(
            &plan,
            Stdio::null(),
            Stdio::null(),
            Some(Duration::from_millis(300)),
            || "was still running".to_string(),
        )
        .unwrap();
        assert!(!ran.ended);
        let err = ran.gone(|| panic!("not waited for")).unwrap_err();
        assert!(err.to_string().contains("may still be running"), "{err}");
        assert!(err.to_string().contains("only up to"), "{err}");
        // Its copy is still running at the end of the wait for it.
        let ran = run(&cmd_plan("exit 0", Vec::new())).unwrap();
        let out = || {
            wait::until_done(
                || false,
                || Some(true),
                Duration::from_millis(300),
                Duration::ZERO,
            )
        };
        let err = ran.gone(out).unwrap_err();
        assert_eq!(err.to_string(), STILL_RUNNING);
        assert_eq!(end_of(&err), End::StillRunning);
    }

    #[test]
    fn the_end_of_a_run_is_read_from_the_type_of_its_error() {
        let gone = anyhow::Error::new(ProtectedGone(vec![r"C:\Keep".to_string()]));
        assert_eq!(end_of(&gone), End::ListedGone);
        assert_eq!(end_of(&gone.context("removing Paint")), End::ListedGone);
        assert_eq!(end_of(&anyhow::Error::new(StillRunning)), End::StillRunning);
        // A wait that cannot be told puts StillRunning on the error of try_wait as a context.
        let unread =
            anyhow::Error::new(std::io::Error::other("try_wait failed")).context(StillRunning);
        assert_eq!(end_of(&unread), End::StillRunning);
        let stop = anyhow::Error::new(ProtectedStop("not started".to_string()));
        assert_eq!(end_of(&stop), End::NotStarted);
        // Words alone are no end of their own.
        assert_eq!(end_of(&anyhow::anyhow!("{STILL_RUNNING}")), End::Ran);
        assert_eq!(end_of(&anyhow::anyhow!("access denied")), End::Ran);
    }

    #[test]
    fn every_way_to_an_uninstaller_goes_through_start_and_looks_again() {
        // One place starts an uninstaller's process.
        let own = include_str!("uninstall.rs");
        let body = own.split("#[cfg(test)]").next().unwrap();
        assert_eq!(body.matches("Command::new(").count(), 1);
        // Every caller of `start` is one of these, and the flow behind it asks `gone`.
        let call = concat!("uninstall::", "start(");
        for (file, source, starts) in [
            ("complete.rs", include_str!("complete.rs"), 1),
            ("commands.rs", include_str!("commands.rs"), 2),
            ("mcp/machine.rs", include_str!("mcp/machine.rs"), 1),
            ("mcp.rs", include_str!("mcp.rs"), 0),
            ("oxidize-gui.rs", include_str!("bin/oxidize-gui.rs"), 1),
        ] {
            let body = source.split("#[cfg(test)]").next().unwrap();
            assert_eq!(body.matches(call).count(), starts, "{file}");
        }
        for (file, source) in [
            ("complete.rs", include_str!("complete.rs")),
            ("commands.rs", include_str!("commands.rs")),
            ("mcp.rs", include_str!("mcp.rs")),
            ("oxidize-gui.rs", include_str!("bin/oxidize-gui.rs")),
        ] {
            let body = source.split("#[cfg(test)]").next().unwrap();
            assert!(body.contains(".gone(||"), "{file} never looks again");
        }
        for old in ["run_for(", "run_with(", "uninstall::run("] {
            for source in [
                include_str!("complete.rs"),
                include_str!("commands.rs"),
                include_str!("mcp/machine.rs"),
                include_str!("bin/oxidize-gui.rs"),
            ] {
                assert!(!source.contains(old), "{old}");
            }
        }
    }
}
