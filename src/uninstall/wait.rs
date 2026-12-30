//! When an uninstaller is done, and what the second look at the protected list makes of a run: plain functions, the PC given as closures.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How the wait for an uninstaller to be done ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    /// Its entry is gone and nothing that looks like it runs any more.
    Gone,
    /// Nothing that looks like it runs, and its entry is still there.
    Registered,
    /// The time ran out while something that looks like it still ran, or while the running processes could not be read.
    Running,
}

/// Wait while something that looks like the uninstaller runs (`alive`), up to `max`, then tell by `registered` whether its entry is still there. `alive` is None when the running processes cannot be read: the wait goes on then, and ends as `Running` at `max`. An entry that is gone ends no wait: a copy of the uninstaller in the temp folder can go on deleting after it.
pub fn until_done(
    registered: impl Fn() -> bool,
    alive: impl Fn() -> Option<bool>,
    max: Duration,
    pause: Duration,
) -> Done {
    let start = Instant::now();
    // A list that cannot be read tells nothing, so the wait goes on.
    while alive() != Some(false) {
        if start.elapsed() >= max {
            return Done::Running;
        }
        std::thread::sleep(pause);
    }
    if registered() {
        Done::Registered
    } else {
        Done::Gone
    }
}

/// Was a list of the running processes read? This process always runs, so a list without its own id `me` was not, even when the reading gave no error.
pub fn was_read(mut pids: impl Iterator<Item = u32>, me: u32) -> bool {
    pids.any(|pid| pid == me)
}

/// Did the process `pid`, started at `start`, run before the uninstaller started, by the list of ids and start times read then? Windows gives ids out again, so the id alone does not tell. With no list, nothing is known to have run, so a process in the program's folder counts as the uninstaller's.
pub fn ran_before(before: Option<&[(u32, u64)]>, pid: u32, start: u64) -> bool {
    before.is_some_and(|b| b.contains(&(pid, start)))
}

/// Is `dir` more than the root of a drive or a share, read as Windows writes paths? A root holds every program on it.
pub fn below_root(dir: &Path) -> bool {
    let d = dir.to_string_lossy().replace('/', "\\");
    let (rest, share) = if let Some(rest) = d.strip_prefix(r"\\?\UNC\") {
        (rest, true)
    } else if let Some(rest) = d.strip_prefix(r"\\?\") {
        (rest, false)
    } else if let Some(rest) = d.strip_prefix(r"\\") {
        (rest, true)
    } else {
        (d.as_str(), false)
    };
    let parts = rest.split('\\').filter(|p| !p.is_empty()).count();
    parts > if share { 2 } else { 1 }
}

/// The places an uninstaller and its helpers run from, and how a file is told to lie in one.
pub struct Places<'a> {
    /// The program's install folder as recorded.
    pub install: Option<&'a Path>,
    /// The uninstaller's own folders, by its command.
    pub command: &'a [PathBuf],
    /// The folders of the files the command names, as `named_folders` gives them.
    pub named: &'a [PathBuf],
    /// The package caches, where each setup has a folder of its own.
    pub package_caches: &'a [PathBuf],
    /// The temp folders.
    pub temp: &'a [PathBuf],
    /// The Windows folder.
    pub windows: &'a Path,
    /// Does a file lie in a folder, as Windows reads both.
    pub under: &'a dyn Fn(&Path, &Path) -> bool,
    /// Is a file the uninstaller's copy of itself in the temp folder.
    pub temp_copy: &'a dyn Fn(&Path) -> bool,
}

impl Places<'_> {
    /// Does a running process count as the uninstaller, by its `file` (None when it cannot be read), whether it `descends` from the uninstaller and whether it `ran_before` the start? One that ran before never counts, since Windows gives ids out again. One in the install folder or the uninstaller's copy in temp counts. One it started counts when its file lies where an uninstaller's helpers run: the install folder, its own folders, the package cache, temp or Windows, but not the shell; one whose file cannot be read counts. A browser it opened runs from elsewhere and does not.
    pub fn counts(&self, file: Option<&Path>, descends: bool, ran_before: bool) -> bool {
        if ran_before {
            return false;
        }
        let Some(file) = file else {
            return descends;
        };
        let lies_in = |dir: &Path| below_root(dir) && (self.under)(file, dir);
        if self.install.is_some_and(lies_in) || (self.temp_copy)(file) {
            return true;
        }
        descends
            && (self.command.iter().any(|d| lies_in(d))
                || self.package_caches.iter().any(|d| lies_in(d))
                || self.named.iter().any(|d| lies_in(d))
                || self.temp.iter().any(|d| (self.under)(file, d))
                || (lies_in(self.windows) && !is_shell(file)))
    }
}

/// The folders of the files a command names in full in its arguments, such as the setup an InstallShield line hands to `rundll32` as `file,entry`.
pub fn named_folders(args: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for arg in args {
        let arg = arg.trim().trim_matches('"');
        for path in [arg, arg.split(',').next().unwrap_or(arg)] {
            if let Some(folder) = file_folder(path).filter(|f| !out.contains(f)) {
                out.push(folder);
            }
        }
    }
    out
}

/// The folder of `path` when it names a file in full: a drive or a share, and a last name with an extension that holds a letter; never a root.
fn file_folder(path: &str) -> Option<PathBuf> {
    let b = path.as_bytes();
    let drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    if !drive && !path.starts_with(r"\\") {
        return None;
    }
    let (folder, name) = path.rsplit_once(['\\', '/'])?;
    let (_, ext) = name.rsplit_once('.')?;
    let file = (1..=4).contains(&ext.len())
        && ext.chars().all(|c| c.is_ascii_alphanumeric())
        && ext.chars().any(|c| c.is_ascii_alphabetic());
    (file && below_root(Path::new(folder))).then(|| PathBuf::from(folder))
}

/// The shell, `explorer.exe`, which stays when an uninstaller starts it and no shell ran.
pub fn is_shell(file: &Path) -> bool {
    let name = file.to_string_lossy();
    let base = name.rsplit(['\\', '/']).next().unwrap_or_default();
    base.eq_ignore_ascii_case("explorer.exe")
}

/// Does the process `pid` descend from `root`, which may have ended? A copy the uninstaller started, and what that copy started, counts as it. `parents` maps a process to the one that started it; a chain too long is a loop. The walk ends at an ancestor `stop` names: the shell, which an uninstaller may restart, and a process that ran before the start, whose dead parent may have had the uninstaller's id.
pub fn descends(
    pid: u32,
    root: u32,
    parents: &std::collections::HashMap<u32, u32>,
    stop: impl Fn(u32) -> bool,
) -> bool {
    let mut at = pid;
    for _ in 0..64 {
        match parents.get(&at) {
            Some(&parent) if parent == root => return true,
            Some(&parent) if parent != at && !stop(parent) => at = parent,
            _ => return false,
        }
    }
    false
}

/// The parent of each process of the uninstaller seen so far, kept from one look to the next: what one of them started still descends from the uninstaller after it ended.
#[derive(Debug, Default)]
pub struct Family(std::collections::HashMap<u32, u32>);

impl Family {
    /// The parents of the `running` processes, and of the uninstaller's processes that ended since; a running process keeps its own, as its id may be another's now.
    pub fn parents(
        &self,
        mut running: std::collections::HashMap<u32, u32>,
    ) -> std::collections::HashMap<u32, u32> {
        for (&pid, &parent) in &self.0 {
            running.entry(pid).or_insert(parent);
        }
        running
    }

    /// Keep `parent` as the parent of `pid`, a process of the uninstaller.
    pub fn note(&mut self, pid: u32, parent: u32) {
        self.0.insert(pid, parent);
    }
}

/// What the second look at the protected list makes of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum After {
    /// The uninstaller is done; true when its entry is gone.
    Done(bool),
    /// These entries, there before it started, are gone: the run ends here.
    ListedGone(Vec<String>),
    /// The wait ran out, so the list was looked at only up to then.
    StillRunning,
}

/// The run once it is `done`, given the listed entries that are `gone` since before it started. An entry that is gone outweighs everything else.
pub fn after(done: Done, gone: Vec<String>) -> After {
    if !gone.is_empty() {
        return After::ListedGone(gone);
    }
    match done {
        Done::Gone => After::Done(true),
        Done::Registered => After::Done(false),
        Done::Running => After::StillRunning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const PAUSE: Duration = Duration::from_millis(1);

    #[test]
    fn an_entry_that_goes_first_ends_no_wait_while_a_copy_still_runs() {
        // The entry is gone at the first look; a copy runs for three more looks.
        let looks = Cell::new(0);
        let alive = || {
            looks.set(looks.get() + 1);
            Some(looks.get() <= 3)
        };
        let done = until_done(|| false, alive, Duration::from_secs(5), PAUSE);
        assert_eq!(done, Done::Gone);
        assert_eq!(looks.get(), 4, "the wait ended while the copy ran");
    }

    #[test]
    fn a_wait_that_runs_out_is_still_running_whatever_the_entry_says() {
        for registered in [true, false] {
            let done = until_done(
                || registered,
                || Some(true),
                Duration::from_millis(20),
                PAUSE,
            );
            assert_eq!(done, Done::Running);
        }
    }

    #[test]
    fn nothing_running_tells_by_the_entry() {
        let max = Duration::from_secs(5);
        assert_eq!(
            until_done(|| true, || Some(false), max, PAUSE),
            Done::Registered
        );
        assert_eq!(until_done(|| false, || Some(false), max, PAUSE), Done::Gone);
    }

    #[test]
    fn what_the_uninstaller_started_counts_as_it() {
        // 10 is the uninstaller, gone now; 11 its copy; 12 what the copy started; 20 another program.
        let parents = std::collections::HashMap::from([(11, 10), (12, 11), (20, 1), (30, 30)]);
        assert!(descends(11, 10, &parents, |_| false));
        assert!(descends(12, 10, &parents, |_| false));
        assert!(!descends(20, 10, &parents, |_| false));
        assert!(!descends(30, 10, &parents, |_| false));
        assert!(!descends(10, 10, &parents, |_| false));
    }

    #[test]
    fn what_a_copy_started_still_counts_after_the_copy_ended() {
        use std::collections::HashMap;
        // 10 is the uninstaller; its copy 11 started the helper 12, then ended.
        let mut family = Family::default();
        let first = family.parents(HashMap::from([(11, 10), (12, 11), (20, 1)]));
        for pid in [11, 12, 20] {
            if descends(pid, 10, &first, |_| false) {
                family.note(pid, first[&pid]);
            }
        }
        let later = family.parents(HashMap::from([(12, 11), (20, 1)]));
        assert!(descends(12, 10, &later, |_| false));
        assert!(!descends(20, 10, &later, |_| false));
        // A helper the ended helper started, one look later, counts too.
        family.note(12, later[&12]);
        let last = family.parents(HashMap::from([(13, 12)]));
        assert!(descends(13, 10, &last, |_| false));
        // An id of the family that another running process has now keeps that process's own parent.
        let reused = family.parents(HashMap::from([(11, 4), (14, 11)]));
        assert!(!descends(14, 10, &reused, |_| false));
        // A walk still ends where `stop` says.
        assert!(!descends(12, 10, &later, |pid| pid == 11));
    }

    #[test]
    fn a_listed_entry_that_went_ends_the_run_whatever_else_holds() {
        let keep = vec![r"C:\Keep".to_string()];
        for done in [Done::Gone, Done::Registered, Done::Running] {
            assert_eq!(after(done, keep.clone()), After::ListedGone(keep.clone()));
        }
        assert_eq!(after(Done::Gone, Vec::new()), After::Done(true));
        assert_eq!(after(Done::Registered, Vec::new()), After::Done(false));
        assert_eq!(after(Done::Running, Vec::new()), After::StillRunning);
    }

    #[test]
    fn a_list_that_is_never_read_waits_to_the_limit_and_is_still_running() {
        let looks = Cell::new(0);
        let unread = || {
            looks.set(looks.get() + 1);
            None
        };
        let done = until_done(|| false, unread, Duration::from_millis(30), PAUSE);
        assert_eq!(done, Done::Running);
        assert!(looks.get() > 1, "the wait gave up at the first look");
    }

    #[test]
    fn a_list_read_again_after_a_while_decides_then() {
        // Three looks read nothing, the fourth finds nothing running.
        let looks = Cell::new(0);
        let alive = || {
            looks.set(looks.get() + 1);
            (looks.get() > 3).then_some(false)
        };
        let done = until_done(|| true, alive, Duration::from_secs(5), PAUSE);
        assert_eq!(done, Done::Registered);
        assert_eq!(
            looks.get(),
            4,
            "an unread list was taken for nothing running"
        );
    }

    #[test]
    fn a_list_without_this_process_was_not_read() {
        assert!(!was_read([4, 8, 120].into_iter(), 77));
        assert!(!was_read(std::iter::empty(), 77));
        assert!(was_read([77].into_iter(), 77));
        assert!(was_read([4, 77, 120].into_iter(), 77));
    }

    #[test]
    fn with_no_list_from_before_the_start_nothing_ran_before() {
        assert!(!ran_before(None, 50, 1000));
        assert!(ran_before(Some(&[(50, 1000), (60, 900)]), 50, 1000));
        assert!(!ran_before(Some(&[(60, 900)]), 50, 1000));
    }

    /// `under` as Windows reads it, for paths written the Windows way: case and separators do not matter.
    fn under(p: &Path, dir: &Path) -> bool {
        let norm = |x: &Path| {
            x.to_string_lossy()
                .to_lowercase()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_string()
        };
        let (p, d) = (norm(p), norm(dir));
        !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
    }

    fn temp_copy(p: &Path) -> bool {
        under(p, Path::new(TEMP)) && p.to_string_lossy().to_lowercase().ends_with(".tmp")
    }

    const TEMP: &str = r"C:\Users\Ann\AppData\Local\Temp";

    /// Asks whether `file` counts, for an uninstaller of a program in `install` whose command lies in `command`.
    fn counts(
        install: Option<&str>,
        command: &[&str],
        file: Option<&str>,
        descends: bool,
        before: bool,
    ) -> bool {
        counts_with(install, command, &[], TEMP, file, descends, before)
    }

    /// `counts` with the folders of the files the command names and the temp folder given.
    fn counts_with(
        install: Option<&str>,
        command: &[&str],
        named: &[PathBuf],
        temp: &str,
        file: Option<&str>,
        descends: bool,
        before: bool,
    ) -> bool {
        let command: Vec<PathBuf> = command.iter().map(PathBuf::from).collect();
        let temp = [PathBuf::from(temp)];
        let caches = [
            PathBuf::from(r"C:\ProgramData\Package Cache"),
            PathBuf::from(r"C:\Users\Ann\AppData\Local\Package Cache"),
        ];
        let places = Places {
            install: install.map(Path::new),
            command: &command,
            named,
            package_caches: &caches,
            temp: &temp,
            windows: Path::new(r"C:\Windows"),
            under: &under,
            temp_copy: &temp_copy,
        };
        places.counts(file.map(Path::new), descends, before)
    }

    const QUILL: &str = r"C:\Program Files\Quill";
    const QUILL_UNINST: &[&str] = &[r"C:\Program Files\Quill"];

    #[test]
    fn a_browser_the_uninstaller_opened_does_not_count() {
        for browser in [
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Users\Ann\AppData\Local\Programs\Opera\opera.exe",
            r"C:\Users\Ann\AppData\Local\Google\Chrome\Application\chrome.exe",
        ] {
            assert!(
                !counts(Some(QUILL), QUILL_UNINST, Some(browser), true, false),
                "{browser}"
            );
        }
    }

    #[test]
    fn what_windows_and_the_temp_folder_run_for_the_uninstaller_counts() {
        for helper in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\SysWOW64\rundll32.exe",
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Users\Ann\AppData\Local\Temp\{5F1A}\Au_.exe",
            r"C:\Users\Ann\AppData\Local\Temp\nsx41.tmp\helper.exe",
        ] {
            assert!(
                counts(Some(QUILL), QUILL_UNINST, Some(helper), true, false),
                "{helper}"
            );
        }
        // Not started by it, a process in Windows or temp is someone else's.
        assert!(!counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(r"C:\Windows\System32\cmd.exe"),
            false,
            false
        ));
    }

    #[test]
    fn the_shell_does_not_count() {
        for shell in [r"C:\Windows\explorer.exe", r"C:\WINDOWS\EXPLORER.EXE"] {
            assert!(
                !counts(Some(QUILL), QUILL_UNINST, Some(shell), true, false),
                "{shell}"
            );
        }
    }

    #[test]
    fn a_process_whose_file_cannot_be_read_counts_when_it_descends() {
        assert!(counts(Some(QUILL), QUILL_UNINST, None, true, false));
        assert!(!counts(Some(QUILL), QUILL_UNINST, None, false, false));
    }

    #[test]
    fn an_old_process_whose_dead_parent_had_the_uninstallers_number_does_not_count() {
        // 10 is the uninstaller now; 50 ran before it started, its parent was an older 10.
        let parents = std::collections::HashMap::from([(50, 10), (11, 10)]);
        let before = [(50u32, 1000u64)];
        for file in [
            r"C:\Program Files\Quill\tray.exe",
            r"C:\Users\Ann\AppData\Local\Temp\x.tmp",
            r"C:\Windows\System32\cmd.exe",
        ] {
            let old = counts(
                Some(QUILL),
                QUILL_UNINST,
                Some(file),
                descends(50, 10, &parents, |_| false),
                ran_before(Some(&before), 50, 1000),
            );
            assert!(!old, "{file}");
        }
        let new = counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(r"C:\Windows\System32\cmd.exe"),
            descends(11, 10, &parents, |_| false),
            ran_before(Some(&before), 11, 2000),
        );
        assert!(new);
    }

    #[test]
    fn a_helper_beside_the_uninstaller_counts_with_no_install_folder_recorded() {
        let quill = &[r"D:\Tools\Quill"];
        assert!(counts(
            None,
            quill,
            Some(r"D:\Tools\Quill\helper.exe"),
            true,
            false
        ));
        assert!(!counts(
            None,
            quill,
            Some(r"D:\Tools\Other\helper.exe"),
            true,
            false
        ));
    }

    #[test]
    fn a_second_setup_in_the_package_cache_counts() {
        let bundle = &[r"C:\ProgramData\Package Cache\{A1}"];
        let second = r"C:\ProgramData\Package Cache\{B2}\second_setup.exe";
        assert!(counts(None, bundle, Some(second), true, false));
        assert!(!counts(None, bundle, Some(second), false, false));
    }

    #[test]
    fn an_uninstaller_in_the_root_of_a_drive_does_not_take_the_drive_along() {
        let browser = r"D:\Browser\browser.exe";
        assert!(!counts(None, &[r"D:\"], Some(browser), true, false));
        assert!(!counts(Some(r"D:\"), &[r"D:\"], Some(browser), true, false));
        assert!(!counts(
            None,
            &[r"\\nas\apps\"],
            Some(r"\\nas\apps\Browser\browser.exe"),
            true,
            false
        ));
        // Not started by it, a process in a recorded root is no more the program's.
        assert!(!counts(Some(r"D:\"), &[], Some(browser), false, false));
    }

    #[test]
    fn a_root_is_told_from_a_folder_below_it() {
        for root in [
            r"D:\",
            "D:",
            r"\\nas\apps",
            r"\\nas\apps\",
            r"\\?\C:\",
            r"\\?\UNC\nas\apps",
        ] {
            assert!(!below_root(Path::new(root)), "{root}");
        }
        for dir in [
            r"D:\Tools",
            r"C:\Program Files\Quill\",
            r"\\nas\apps\Quill",
            r"\\?\C:\Quill",
        ] {
            assert!(below_root(Path::new(dir)), "{dir}");
        }
    }

    #[test]
    fn the_programs_own_processes_count_also_when_not_started_by_it() {
        // A copy left in the install folder, or in temp, started by its first copy that ended.
        assert!(counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(r"C:\Program Files\Quill\unins000.exe"),
            false,
            false
        ));
        assert!(counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(r"C:\Users\Ann\AppData\Local\Temp\is-1.tmp"),
            false,
            false
        ));
        // One that ran before the start, a tray icon of the program, never does.
        assert!(!counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(r"C:\Program Files\Quill\tray.exe"),
            false,
            true
        ));
    }

    #[test]
    fn a_new_process_with_an_old_number_counts() {
        // 50 ran before and ended; Windows gave its number to a helper the uninstaller started.
        let before = [(50u32, 1000u64)];
        let parents = std::collections::HashMap::from([(50, 10)]);
        let helper = r"C:\Windows\System32\cmd.exe";
        let new = ran_before(Some(&before), 50, 2000);
        assert!(!new, "a new process was taken for the old one");
        let descends = descends(50, 10, &parents, |_| false);
        assert!(counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(helper),
            descends,
            new
        ));
    }

    #[test]
    fn a_cmd_started_from_a_restarted_shell_does_not_count() {
        // The uninstaller 10 restarted explorer.exe 20; the user opened cmd.exe 30 from it.
        let parents = std::collections::HashMap::from([(20, 10), (30, 20)]);
        let shell = |pid: u32| pid == 20;
        assert!(!descends(30, 10, &parents, shell));
        assert!(descends(20, 10, &parents, shell));
        let cmd = r"C:\Windows\System32\cmd.exe";
        let descends = descends(30, 10, &parents, shell);
        assert!(!counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(cmd),
            descends,
            false
        ));
    }

    #[test]
    fn a_child_of_an_old_process_does_not_count() {
        // 50 ran before, its dead parent had the uninstaller's number 10; 60 is its new child.
        let before = [(50u32, 1000u64)];
        let parents = std::collections::HashMap::from([(50, 10), (60, 50)]);
        let old = |pid: u32| ran_before(Some(&before), pid, 1000);
        assert!(!descends(60, 10, &parents, old));
        let child = r"C:\Windows\System32\notepad.exe";
        let descends = descends(60, 10, &parents, old);
        let new = ran_before(Some(&before), 60, 3000);
        assert!(!counts(
            Some(QUILL),
            QUILL_UNINST,
            Some(child),
            descends,
            new
        ));
    }

    #[test]
    fn a_temp_folder_in_the_root_of_a_drive_still_counts() {
        let helper = r"R:\nsq2.tmp\helper.exe";
        let temp = r"R:\";
        assert!(counts_with(
            Some(QUILL),
            QUILL_UNINST,
            &[],
            temp,
            Some(helper),
            true,
            false
        ));
    }

    const CTOR: &str = r"C:\PROGRA~1\COMMON~1\INSTAL~1\Driver\Intel32\Ctor.dll,LaunchSetup";
    const SETUP: &str = r"C:\Program Files\InstallShield Installation Information\{8A1F}\setup.exe";

    #[test]
    fn the_setup_an_installshield_line_names_counts() {
        let args: Vec<String> = [CTOR, SETUP, "-l0x9", "-removeonly"]
            .map(String::from)
            .to_vec();
        let named = named_folders(&args);
        let info = PathBuf::from(r"C:\Program Files\InstallShield Installation Information\{8A1F}");
        assert!(named.contains(&info), "{named:?}");
        assert!(counts_with(
            None,
            &[],
            &named,
            TEMP,
            Some(SETUP),
            true,
            false
        ));
        // What the setup opens elsewhere in Program Files does not.
        let browser = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        assert!(!counts_with(
            None,
            &[],
            &named,
            TEMP,
            Some(browser),
            true,
            false
        ));
    }

    #[test]
    fn only_files_named_in_full_give_a_folder() {
        let args: Vec<String> = [
            "/S",
            "-removeonly",
            r"_?=C:\Program Files\Quill",
            r"C:\Program Files\Quill 1.2",
            "setup.exe",
            r"D:\uninst.log",
            r#""C:\Tools\Quill\uninst.dat""#,
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(named_folders(&args), vec![PathBuf::from(r"C:\Tools\Quill")]);
    }

    #[test]
    fn a_setup_in_the_users_own_package_cache_counts() {
        let second = r"C:\Users\Ann\AppData\Local\Package Cache\{C3}\setup.exe";
        assert!(counts(None, &[], Some(second), true, false));
    }
}
