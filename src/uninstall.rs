//! Running a program's own registered uninstaller.
//!
//! The command is built as an explicit argument vector, never through
//! `cmd.exe`. MSI products go through a synchronous `msiexec /x`, which has a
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
/// A quoted program that is there, but no kind of file Oxidize starts.
pub const NOT_STARTED: &str = "the uninstall entry names a file Oxidize does not start";
/// A line whose program cannot be told; the whole line follows it.
pub const UNREADABLE: &str =
    "The uninstall command could not be read with certainty, so nothing was started.";

mod launch;
mod wait;

pub use wait::Done;

#[derive(Debug, Clone)]
pub struct UninstallPlan {
    /// `argv[0]` is the executable.
    pub argv: Vec<String>,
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
    pub fn display(&self) -> String {
        self.argv
            .iter()
            .map(|a| {
                if a.contains(' ') {
                    format!("\"{a}\"")
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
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
            (None, None) => bail!("no uninstall command recorded for this program"),
        }
    } else {
        let u = program
            .uninstall_string
            .clone()
            .context("no uninstall command recorded for this program")?;
        (u, "UninstallString".to_string())
    };

    let expanded = util::expand_env_vars(&raw);
    let quoted = expanded.trim_start().starts_with('"');
    let mut argv = util::split_uninstall_command(&expanded);
    if argv.first().is_none_or(|exe| exe.trim().is_empty()) {
        bail!("uninstall command parsed to nothing: {raw}");
    }
    // The switch goes right after the program, since `_?=` has to stay last.
    if stamped
        && !argv[1..]
            .iter()
            .any(|a| a.eq_ignore_ascii_case(STAMPED_SILENT))
    {
        argv.insert(1, STAMPED_SILENT.to_string());
    }
    let unattended =
        silent && (program.quiet_uninstall_string.is_some() || unins_uninstaller(&raw) || stamped);
    Ok(UninstallPlan {
        argv,
        quoted,
        is_msi: false,
        source,
        unattended,
        folders: Vec::new(),
        program: Some(Box::new(program.clone())),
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

/// The folders an uninstaller works in by its command alone, also where no install folder is recorded: its own folder and the one NSIS's `_?=` names; never a folder of Windows.
fn command_folders(plan: &UninstallPlan) -> Vec<std::path::PathBuf> {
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

/// The uninstaller took an entry of the protected list. An error of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedGone(pub Vec<String>);

impl std::fmt::Display for ProtectedGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The uninstaller deleted what the protected list names: {}.",
            self.0.join(", ")
        )
    }
}

impl std::error::Error for ProtectedGone {}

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

/// Why the uninstaller of `plan` is not started because of the protected list, read now: what the run stops with, and what a dry run names. The folders it may delete are looked for now, also where no scan went before.
pub fn stop_for(plan: &UninstallPlan) -> Option<ProtectedStop> {
    let mut folders = plan.folders.clone();
    folders.extend(command_folders(plan));
    if let Some(program) = &plan.program {
        folders.extend(uninstaller_folders(program));
    }
    protected_stop(&folders).or_else(|| {
        crate::clean::protect::load_for_removal()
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

/// After the uninstaller: every listed entry that was there before and is gone now.
fn check_after(before: &[(String, crate::clean::protect::FileId)]) -> Result<()> {
    let gone = crate::clean::protect::gone_since(before);
    if gone.is_empty() {
        Ok(())
    } else {
        Err(ProtectedGone(gone).into())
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
    let (exe, args) = plan.argv.split_first().expect("plan argv is never empty");
    if let Some(missing) = missing_program(plan) {
        bail!(missing);
    }
    let before = listed_before(plan)?;
    let running: Vec<u32> = system::process_tree().iter().map(|p| p.0).collect();
    let mut child = Command::new(exe)
        .args(args)
        .stdin(stdin)
        .stdout(stdout)
        .spawn()
        .map_err(|e| launch_error(e, exe))?;
    let started = Started {
        pid: Some(child.id()),
        running,
    };
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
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
    Ok(Ran {
        before,
        started,
        ..Ran::of(status, plan.is_msi, still_running)
    })
}

/// The uninstaller's first process, and the processes that ran before it started: what counts as the uninstaller while the wait looks for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Started {
    pid: Option<u32>,
    running: Vec<u32>,
}

/// Why the uninstaller is not started, known before anything runs: its file
/// is really not there, it is no kind of file Oxidize starts, or where its
/// program ends cannot be told (`launch::launch`). Bare names are left to the
/// search path.
pub fn missing_program(plan: &UninstallPlan) -> Option<String> {
    let exe = plan.argv.first()?;
    if !Path::new(exe).is_absolute() {
        return None;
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
        launch::Launch::Missing => Some(format!("{UNINSTALLER_MISSING}: {exe}")),
        launch::Launch::OtherKind => Some(format!("{NOT_STARTED}: {exe}")),
        launch::Launch::Unreadable => Some(format!("{UNREADABLE} {}", plan.argv.join(" "))),
    }
}

fn launch_error(e: std::io::Error, exe: &str) -> anyhow::Error {
    if e.raw_os_error() == Some(740) {
        anyhow::anyhow!(NEEDS_ADMIN)
    } else if e.kind() == std::io::ErrorKind::NotFound {
        anyhow::anyhow!("{UNINSTALLER_MISSING}: {exe}")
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
                before: Vec::new(),
                started: Started::default(),
            },
            None => Ran {
                said: running(),
                ended: false,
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
            before,
            started: Started::default(),
        }
    }

    /// What counts as the uninstaller while the wait looks for it.
    pub fn started(&self) -> &Started {
        &self.started
    }

    /// Whether the program is gone, once the uninstaller is done: `done` waits for that, and is asked only when its first process ended. Then the protected list is looked at again: an entry gone since the start ends the run with `ProtectedGone`, and a wait that ran out is no success.
    pub fn gone(&self, done: impl FnOnce() -> Done) -> Result<bool> {
        let done = if self.ended { done() } else { Done::Running };
        match wait::after(done, crate::clean::protect::gone_since(&self.before)) {
            wait::After::Done(gone) => Ok(gone),
            wait::After::ListedGone(gone) => Err(ProtectedGone(gone).into()),
            wait::After::StillRunning => bail!(STILL_RUNNING),
        }
    }
}

/// Is the program's Uninstall key still there?
pub fn still_installed(program: &Program) -> bool {
    registry::key_exists(program.source.hive, &program.uninstall_subpath())
}

/// After the launched process exits, an EXE uninstaller may still be running as a detached copy, and go on deleting after its entry is gone. Wait while a process that looks like the uninstaller is alive, up to `max`, whether the entry is there or not. `msiexec /x` returns once it is done.
pub fn wait_for_completion(
    program: &Program,
    plan: &UninstallPlan,
    max: Duration,
    started: &Started,
) -> Done {
    if plan.is_msi {
        return wait::until_done(|| still_installed(program), || false, max, Duration::ZERO);
    }
    // A drive root as the install folder would hold every program on the drive.
    let install_dir = crate::scanner::recorded_install_folder(program)
        .or_else(|| {
            program
                .install_location
                .as_deref()
                .map(util::expand_env_vars)
                .map(std::path::PathBuf::from)
        })
        .filter(|p| p.components().count() > 2);
    let me = std::process::id();
    // A running process is only ours if it runs from the program's own folder or is the uninstaller's copy of itself in %TEMP%. Matching on the file name alone waits for any unrelated program that happens to share it: a Steam game uninstalls through `steam.exe`, which runs the whole time, and every Squirrel app uninstalls through `Update.exe`. A process the uninstaller started counts whatever it is; one that ran before it started, a tray icon of the program or Oxidize itself, does not.
    let alive = || {
        let tree = system::process_tree();
        let parents: std::collections::HashMap<u32, u32> = tree
            .iter()
            .filter_map(|(pid, parent, _)| parent.map(|p| (*pid, p)))
            .collect();
        tree.iter().any(|(pid, _, exe)| {
            *pid != me
                && (started
                    .pid
                    .is_some_and(|root| wait::descends(*pid, root, &parents))
                    || (!started.running.contains(pid)
                        && exe.as_deref().is_some_and(|exe| {
                            install_dir
                                .as_deref()
                                .is_some_and(|d| system::path_under(exe, d))
                                || is_temp_uninstaller(exe)
                        })))
        })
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
            assert_eq!(
                missing_program(&planned),
                Some(format!("{UNINSTALLER_MISSING}: {}", planned.argv[0]))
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
            quoted: true,
            is_msi: false,
            source: "test".into(),
            unattended: true,
            folders,
            program: None,
        }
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
            let mut plan = cmd_plan(&line, vec![install.clone()]);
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
        let plan = cmd_plan(&line, vec![root.join("Other"), keep.clone()]);
        assert!(run(&plan).unwrap_err().is::<ProtectedStop>());
        assert!(!marker.exists());
        // With nothing listed in its folders it runs.
        let plan = cmd_plan(&line, vec![root.join("Other")]);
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
        let plan = cmd_plan(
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
    fn a_listed_folder_the_uninstaller_deleted_is_named() {
        let root = crate::backup::TestDir::new("oxidize_protect_uninstaller_gone_test");
        let keep = root.join("Elsewhere");
        std::fs::create_dir_all(&keep).unwrap();
        list_with(&root, &keep);
        // No scan ties the folder to the program, and the uninstaller deletes it.
        let plan = cmd_plan(&format!("rmdir /s /q \"{}\"", keep.display()), Vec::new());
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
            || !done.exists(),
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
                || true,
                Duration::from_millis(300),
                Duration::ZERO,
            )
        };
        assert_eq!(ran.gone(out).unwrap_err().to_string(), STILL_RUNNING);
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
