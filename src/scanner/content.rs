//! What a folder holds besides the program's own, by the names in it. Everything here reads only names and numbers, so each rule runs without Windows.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::model::Confidence;

use super::rules::{is_version, GENERIC_PUBLISHER_WORDS};

/// Folder names that say what is in them is made anew by the program that runs: logs, caches, crash reports and updates. A word too many here costs a person's file, so nothing that can hold work is on it: no data, shared, common, settings, backup or projects.
const MADE_ANEW: &[&str] = &[
    "cache",
    "caches",
    "crash",
    "crashdumps",
    "crashes",
    "crashpad",
    "crashreport",
    "crashreports",
    "log",
    "logs",
    "update",
    "updates",
];

/// What a program appends to its own name for the folder of its installer.
const HELPERS: &[&str] = &["installer", "setup", "uninstaller", "updater"];

/// Endings of files that are written anew whenever the program runs, and that nobody keeps work in.
const LOG_KINDS: &[&str] = &["dmp", "etl", "log", "tmp"];

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// The ending of a file name in lower case, empty when it has none.
pub(super) fn ending(name: &str) -> String {
    name.rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map(|(_, end)| end.to_lowercase())
        .unwrap_or_default()
}

/// Is `word` one a program gives its helpers, as "Uninstall Corvane Glide"?
pub(super) fn helper_word(word: &str) -> bool {
    word.len() >= 6 && HELPERS.iter().any(|h| h.starts_with(word))
}

/// Is a folder of this name made anew by whatever program runs?
pub(crate) fn made_anew(name: &str) -> bool {
    MADE_ANEW.contains(&squash(name).as_str())
}

/// Is a file of this name of a kind like a log?
pub(super) fn like_a_log(name: &str) -> bool {
    LOG_KINDS.contains(&ending(name).as_str())
}

/// Is `name` the program's whole name `own` with only a helper's or a made-anew word after it, `BrightwayPlayerInstaller` or "Corvane Glide Logs"?
pub(super) fn own_with_helper(name: &str, own: &str) -> bool {
    let (name, own) = (squash(name), squash(own));
    own.len() >= 4
        && name
            .strip_prefix(&own)
            .is_some_and(|rest| HELPERS.contains(&rest) || MADE_ANEW.contains(&rest))
}

/// Is the brand the publisher's whole name, given as its words without the company form: "corvane" for "Corvane Software", "brightway" for "Bright Way B.V."? For "Orange Tree Software" the brand "orange" is only the first word of a longer name, and many others share it.
pub(super) fn brand_is_whole_name(brand: &str, words: &[String]) -> bool {
    let mut core = match words {
        [the, rest @ ..] if the == "the" && !rest.is_empty() => rest,
        _ => words,
    };
    let brand = squash(brand);
    loop {
        if core.concat() == brand {
            return true;
        }
        match core {
            [rest @ .., last]
                if !rest.is_empty()
                    && (GENERIC_PUBLISHER_WORDS.contains(&last.as_str()) || last.len() <= 2) =>
            {
                core = rest;
            }
            _ => return false,
        }
    }
}

/// Kinds that hold a person's work wherever they lie: office documents, photos, films and sound. A program ships some of them too, and is asked about for it.
const PERSONS_KINDS: &[&str] = &[
    "aac", "aiff", "avi", "cr2", "csv", "doc", "docm", "docx", "dng", "flac", "heic", "jpeg",
    "jpg", "key", "m4a", "m4v", "mkv", "mov", "mp3", "mp4", "mpeg", "mpg", "nef", "numbers", "odg",
    "odp", "ods", "odt", "ogg", "opus", "pages", "pdf", "ppt", "pptm", "pptx", "psd", "raw", "rtf",
    "tif", "tiff", "wav", "webm", "wma", "wmv", "xls", "xlsm", "xlsx",
];

/// Kinds that hold drawings, models or packed work. In a data folder they are as clearly a person's as those above. No pictures a program draws its own window with, and no kinds logs are packed in.
const WORK_KINDS: &[&str] = &[
    "7z", "ai", "blend", "cdr", "dwg", "dxf", "epub", "indd", "kra", "rar", "skp", "stl", "xcf",
    "zip",
];

/// Is a file of this name of a kind that holds a person's work?
pub(crate) fn persons_kind(name: &str) -> bool {
    PERSONS_KINDS.contains(&ending(name).as_str())
}

/// Kinds a program writes for its own settings, and nobody keeps work in. Databases are not here: many programs keep a person's notes or library in one.
const SETTINGS_KINDS: &[&str] = &["cfg", "conf", "config", "ini"];

/// Kinds that hold settings or work alike. Such a file counts as settings only by its name.
const EITHER_KINDS: &[&str] = &["json", "toml", "xml", "yaml", "yml"];

/// The names under which a file of `EITHER_KINDS` holds settings.
const SETTINGS_NAMES: &[&str] = &[
    "config",
    "configuration",
    "manifest",
    "options",
    "preferences",
    "prefs",
    "settings",
];

/// The program files themselves: started or loaded, never written by a person.
const PROGRAM_KINDS: &[&str] = &["dll", "exe", "manifest", "mui", "ocx", "sys"];

/// The names of the plain texts every program ships.
const SHIPPED_TEXTS: &[&str] = &["copying", "eula", "licence", "license", "readme"];

/// How far apart files are created that one installer writes in one go.
const ONE_GO: Duration = Duration::from_secs(31);

/// One file in the install folder, by its path below it with `\\` between the parts.
#[derive(Debug, Clone)]
pub(crate) struct FileSeen {
    pub path: String,
    pub size: u64,
    pub created: Option<SystemTime>,
    pub modified: Option<SystemTime>,
}

/// The files of an install folder that were shipped with the program, as they were: size, created, changed.
pub(crate) type Shipped = HashMap<String, (u64, SystemTime, SystemTime)>;

/// What a look into an install folder found.
#[derive(Debug, Clone, Default)]
pub(crate) struct InstallLook {
    /// What may be a person's, by path below the folder.
    pub persons: BTreeSet<String>,
    /// Why the folder is asked about whatever is in it, in the words of the reason.
    pub stays_open: Option<String>,
    /// The one of `persons` that was changed last: a manual that came with the program is older than what a person made.
    pub latest: Option<String>,
    /// Programs in it whose name says nothing of this one. Only told, as many a program ships such a one.
    pub tools: BTreeSet<String>,
    /// The one of `tools` that was changed last.
    pub latest_tool: Option<String>,
    pub shipped: Shipped,
}

impl InstallLook {
    /// Why the folder is asked about, or None when it holds nothing of a person's.
    pub fn reason(&self) -> Option<String> {
        self.stays_open.clone().or_else(|| {
            (!self.persons.is_empty()).then(|| {
                let what = self.latest.as_ref().or_else(|| self.persons.first());
                let what = one_and_more(what, self.persons.len() + self.tools.len());
                format!("the folder holds {what}, which may be your own")
            })
        })
    }

    /// What a sentence names of a person's files: the one changed last, and how many more.
    pub fn named(&self) -> Option<String> {
        let one = self.latest.as_ref().or_else(|| self.persons.first())?;
        Some(one_and_more(Some(one), self.persons.len()))
    }

    /// `reason` with what this look adds to it, and the grade: a person's file makes a sure folder one that is asked about, a program of another name is only told.
    pub fn told(&self, conf: Confidence, reason: String) -> (Confidence, String) {
        match (self.reason(), conf) {
            (Some(why), Confidence::High) => (Confidence::Medium, why),
            (Some(why), _) if reason.contains(&why) => (conf, reason),
            (Some(why), _) => (conf, format!("{reason}; {why}")),
            (None, _) if self.tools.is_empty() => (conf, reason),
            (None, _) => {
                let one = self.latest_tool.as_ref().or_else(|| self.tools.first());
                let what = one_and_more(one, self.tools.len());
                (
                    conf,
                    format!("{reason}; it also holds {what}, which may be your own"),
                )
            }
        }
    }

    /// The programs in it that are only told, by whole path.
    pub fn tools_in<'a>(&'a self, dir: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        self.tools.iter().map(|f| dir.join(f))
    }

    /// A person's files by whole path, `dir` the folder looked into.
    pub fn files_in<'a>(&'a self, dir: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        self.persons.iter().map(|f| dir.join(f))
    }

    /// All that speaks against taking the folder whole.
    pub fn names(&self) -> impl Iterator<Item = String> + '_ {
        self.persons.iter().chain(&self.stays_open).cloned()
    }

    /// This look and an earlier one, the more careful answer of the two.
    pub fn with_earlier(mut self, earlier: &InstallLook) -> InstallLook {
        self.persons.extend(earlier.persons.iter().cloned());
        self.stays_open = self.stays_open.or_else(|| earlier.stays_open.clone());
        self.latest = self.latest.or_else(|| earlier.latest.clone());
        self.tools.extend(earlier.tools.iter().cloned());
        self.latest_tool = self.latest_tool.or_else(|| earlier.latest_tool.clone());
        self.shipped
            .extend(earlier.shipped.iter().map(|(k, v)| (k.clone(), *v)));
        self
    }
}

/// The folder part of `path` in lower case, empty for a file right in the install folder.
fn folder_of(path: &str) -> String {
    path.rsplit_once('\\')
        .map(|(dir, _)| dir.to_lowercase())
        .unwrap_or_default()
}

/// Which of `files` in a folder where a program only keeps its data are a person's: those of a kind that can hardly be anything else. Settings, databases and what lies in a cache are what such a folder is for.
pub(super) fn clearly_a_persons(files: &[FileSeen]) -> InstallLook {
    let in_cache = |path: &str| {
        folder_of(path)
            .split('\\')
            .any(|part| made_anew(part) || squash(part).contains("cache"))
    };
    let mut look = InstallLook::default();
    look.persons = files
        .iter()
        .filter(|f| persons_kind(&f.path) || WORK_KINDS.contains(&ending(&f.path).as_str()))
        .filter(|f| !in_cache(&f.path))
        .map(|f| f.path.clone())
        .collect();
    look.latest = changed_last(files, &look.persons);
    look
}

/// Which of `files` may be a person's: all but the kinds programs write for themselves and what was shipped with the program. `own_folders` are the folders below the install folder, in lower case, that the program's entries name, the install folder itself as "". `is_own` says whether a file's name is the program's. `installed_on` says whether a time lies on the day the program's entry records for its install; without that record it is never so. `whose` says whose a program file is by its name, and [`proving`] which of them tell when the installer wrote; `recorded` says that the program's entry records this folder. `earlier` is what an earlier look knew as shipped.
pub(crate) fn persons_files(
    files: &[FileSeen],
    own_folders: &BTreeSet<String>,
    is_own: impl Fn(&str) -> bool,
    installed_on: impl Fn(SystemTime) -> bool,
    whose: impl Fn(&str) -> Whose,
    recorded: bool,
    earlier: &Shipped,
) -> InstallLook {
    let programs: Vec<&FileSeen> = files
        .iter()
        .filter(|f| matches!(ending(&f.path).as_str(), "exe" | "dll"))
        .filter(|f| own_folders.contains(&folder_of(&f.path)))
        .collect();
    // An installer that writes for longer leaves no gap between its first and its last program file. A copy to another drive looks the same and takes a person's files along, so only the recorded day of the install counts.
    let mut all: Vec<SystemTime> = files.iter().filter_map(|f| f.created).collect();
    all.sort();
    let without_a_gap = |from: SystemTime, to: SystemTime| {
        let (a, b) = (
            all.partition_point(|t| *t < from),
            all.partition_point(|t| *t <= to),
        );
        all[a..b]
            .windows(2)
            .all(|w| w[1].duration_since(w[0]).is_ok_and(|gap| gap <= ONE_GO))
    };
    let one_install = |from: SystemTime, to: SystemTime| {
        installed_on(from) && installed_on(to) && without_a_gap(from, to)
    };
    // Gone since an earlier look, the program is still known by its own name.
    let is_known = |path: &str| whose(path) == Whose::Programs;
    let known =
        programs.iter().any(|f| is_known(&f.path)) || earlier.keys().any(|path| is_known(path));
    // Where no program is known as its own, all of them tell in the folder the entry records.
    let programs = if recorded && !known {
        programs
    } else {
        proving(programs, &whose, recorded, one_install)
    };
    let newest = programs.iter().filter_map(|f| f.modified).max();
    let mut made: Vec<SystemTime> = programs.iter().filter_map(|f| f.created).collect();
    made.sort();
    let runs: Vec<(SystemTime, SystemTime)> = made
        .windows(2)
        .map(|w| (w[0], w[1]))
        .filter(|(from, to)| one_install(*from, *to))
        .collect();
    let in_one_go = |at: SystemTime| {
        let i = made.partition_point(|m| *m < at);
        let near = |m: &SystemTime| {
            at.duration_since(*m)
                .or_else(|e| Ok::<_, ()>(e.duration()))
                .is_ok_and(|apart| apart <= ONE_GO)
        };
        made.get(i).is_some_and(near)
            || (i > 0 && near(&made[i - 1]))
            || runs.iter().any(|(from, to)| (*from..=*to).contains(&at))
    };
    let first_level: BTreeSet<String> = files
        .iter()
        .filter(|f| !f.path.contains('\\'))
        .map(|f| f.path.to_lowercase())
        .collect();
    let mut look = InstallLook::default();
    for f in files {
        let end = ending(&f.path);
        let times = f.created.zip(f.modified);
        let shipped = times.filter(|&(created, modified)| {
            earlier.get(&f.path) == Some(&(f.size, created, modified))
                || kept_by_installer(&f.path.to_lowercase(), &first_level, own_folders)
                || (newest.is_some_and(|n| modified <= n) && in_one_go(created))
        });
        if PERSONS_KINDS.contains(&end.as_str()) {
            look.persons.insert(f.path.clone());
        } else if let Some((created, modified)) = shipped {
            look.shipped
                .insert(f.path.clone(), (f.size, created, modified));
        } else if !written_by_programs(&f.path, &end, own_folders, &is_own) {
            look.persons.insert(f.path.clone());
        }
    }
    look.latest = changed_last(files, &look.persons);
    look
}

/// The one of `names` that was changed last.
fn changed_last(files: &[FileSeen], names: &BTreeSet<String>) -> Option<String> {
    files
        .iter()
        .filter(|f| names.contains(&f.path))
        .max_by_key(|f| f.modified)
        .map(|f| f.path.clone())
}

/// `one`, and how many more of `all` there are.
fn one_and_more(one: Option<&String>, all: usize) -> String {
    let one = one.map(String::as_str).unwrap_or_default();
    match all {
        0 | 1 => one.to_string(),
        n => format!("{one} and {} more", n - 1),
    }
}

/// Parts of the names of programs that many a program ships beside its own.
const SHIPPED_PROGRAMS: &[&str] = &[
    "crash", "helper", "install", "launcher", "redist", "setup", "unins", "update",
];

/// Whose a program file is, by its name.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Whose {
    /// The program's own, or a helper's.
    Programs,
    /// A program of another name.
    Another,
    /// A library that says neither.
    Unsaid,
}

/// Whose the program file at `path` is; `is_own` tells whether a name is that of the program that is scanned for.
pub(super) fn whose_program(path: &str, is_own: impl Fn(&str) -> bool) -> Whose {
    if is_strange_program(path, &is_own) {
        Whose::Another
    } else if ending(path) == "exe" || is_own(path.rsplit('\\').next().unwrap_or_default()) {
        Whose::Programs
    } else {
        Whose::Unsaid
    }
}

/// Those of `programs` that tell when the installer wrote. A program of another name, and what came together with it, tells that only when one of the program's own came in the same go; `one_install` says whether nothing paused between two times on the day of the install. In a folder that is not `recorded` one of another name never does.
fn proving(
    mut programs: Vec<&FileSeen>,
    whose: impl Fn(&str) -> Whose,
    recorded: bool,
    one_install: impl Fn(SystemTime, SystemTime) -> bool,
) -> Vec<&FileSeen> {
    let any = |go: &[&FileSeen], is: Whose| go.iter().any(|f| whose(&f.path) == is);
    programs.sort_by_key(|f| f.created);
    let together = |a: &&FileSeen, b: &&FileSeen| match (a.created, b.created) {
        (Some(a), Some(b)) => {
            b.duration_since(a).is_ok_and(|apart| apart <= ONE_GO) || one_install(a, b)
        }
        _ => false,
    };
    programs
        .chunk_by(together)
        .filter(|go| !any(go, Whose::Another) || any(go, Whose::Programs))
        .flatten()
        .copied()
        .filter(|f| recorded || whose(&f.path) != Whose::Another)
        .collect()
}

/// Is this a program whose name says neither the one that is scanned for, as `is_own` tells, nor a helper?
pub(super) fn is_strange_program(path: &str, is_own: impl Fn(&str) -> bool) -> bool {
    let name = path.rsplit('\\').next().unwrap_or_default();
    ending(name) == "exe" && !is_helper(name) && !is_own(name)
}

/// Does the file name of a program say that it only helps another, such as its installer?
pub(super) fn is_helper(name: &str) -> bool {
    let stem = squash(name.rsplit_once('.').map_or(name, |(stem, _)| stem));
    SHIPPED_PROGRAMS.iter().any(|h| stem.contains(h))
}

/// `look` with its program files only told. In a folder no entry proves to be the program's own a helper in a subfolder is no person's file, but a program whose name says neither this one, as `is_own` tells, nor a helper may be.
pub(super) fn with_programs_told(
    mut look: InstallLook,
    files: &[FileSeen],
    is_own: impl Fn(&str) -> bool,
) -> InstallLook {
    look.persons
        .retain(|f| !PROGRAM_KINDS.contains(&ending(f).as_str()));
    look.latest = changed_last(files, &look.persons);
    look.tools = files
        .iter()
        .filter(|f| is_strange_program(&f.path, &is_own))
        .map(|f| f.path.clone())
        .collect();
    look.latest_tool = changed_last(files, &look.tools);
    look
}

/// Is `path`, in lower case, a record an installer or a runtime keeps for itself beside the program, known by its whole name and by what lies with it? `first_level` are the files right in the install folder.
fn kept_by_installer(
    path: &str,
    first_level: &BTreeSet<String>,
    own_folders: &BTreeSet<String>,
) -> bool {
    // The list `unins000.exe` works from, written last.
    let uninstall_list = path
        .strip_suffix(".dat")
        .or_else(|| path.strip_suffix(".msg"))
        .filter(|stem| {
            stem.strip_prefix("unins")
                .is_some_and(|n| n.len() == 3 && n.chars().all(|c| c.is_ascii_digit()))
        })
        .is_some_and(|stem| first_level.contains(&format!("{stem}.exe")));
    // An updater that keeps each version in a folder of its own, and the packages they came from.
    let updater = || {
        first_level.contains("update.exe")
            && own_folders
                .iter()
                .any(|f| f.starts_with("app-") && !f.contains('\\'))
    };
    let updaters = path == ".dead"
        || path.strip_prefix(r"packages\").is_some_and(|name| {
            !name.contains('\\')
                && (matches!(name, "releases" | ".betaid") || name.ends_with(".nupkg"))
        });
    let compiled = path.ends_with(".pyc")
        && folder_of(path)
            .rsplit('\\')
            .next()
            .is_some_and(|f| f == "__pycache__");
    uninstall_list || (updaters && updater()) || compiled
}

/// Is this file of a kind programs write for themselves, by its name and the folder it lies in?
fn written_by_programs(
    path: &str,
    end: &str,
    own_folders: &BTreeSet<String>,
    is_own: impl Fn(&str) -> bool,
) -> bool {
    let name = path.rsplit('\\').next().unwrap_or(path);
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let folder = folder_of(path);
    LOG_KINDS.contains(&end)
        || SETTINGS_KINDS.contains(&end)
        || (EITHER_KINDS.contains(&end)
            && (SETTINGS_NAMES.contains(&squash(stem).as_str()) || is_own(stem)))
        // One that was put into another folder may be a person's own tool.
        || (PROGRAM_KINDS.contains(&end) && own_folders.contains(&folder))
        || (matches!(end, "" | "htm" | "html" | "md" | "txt")
            && SHIPPED_TEXTS.contains(&squash(stem).as_str()))
        || folder.split('\\').any(made_anew)
}

/// Is `folder` a version folder of the program: named with `version`, which the program's entry records, or like the one that is, `app-1.0.8` beside `app-1.0.9`? `folders` are all folders beside it.
pub(super) fn version_folder(folder: &str, version: &str, folders: &[String]) -> bool {
    // The version has to be a number of several parts: "2024" is a name people give.
    let split = |name: &str| {
        let at = name.find(|c: char| c.is_ascii_digit())?;
        let (head, tail) = name.split_at(at);
        (is_version(tail) && tail.split('.').filter(|p| !p.is_empty()).count() >= 3)
            .then(|| (head.to_lowercase(), tail.to_string()))
    };
    let recorded = |tail: &str| {
        let same =
            |a: &str, b: &str| a == b || a.strip_prefix(b).is_some_and(|r| r.starts_with('.'));
        !version.is_empty() && (same(tail, version) || same(version, tail))
    };
    let Some((head, _)) = split(folder) else {
        return false;
    };
    folders
        .iter()
        .filter_map(|f| split(f))
        .any(|(h, tail)| h == head && recorded(&tail))
}

/// What a sentence names of `names`: the first, and how many more.
pub(super) fn first_and_more<'a>(mut names: impl ExactSizeIterator<Item = &'a String>) -> String {
    let first = names.next().map(String::as_str).unwrap_or_default();
    match names.len() {
        0 => first.to_string(),
        more => format!("{first} and {more} more"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_a_data_folder_only_what_is_clearly_a_persons_counts() {
        let named = |path: &str| {
            let file = FileSeen {
                path: path.to_string(),
                size: 1,
                created: None,
                modified: None,
            };
            !clearly_a_persons(&[file]).persons.is_empty()
        };
        for path in [
            "plan.odt",
            r"Drafts\alps.JPG",
            "house.dwg",
            r"voice\memo.m4a",
            "trip.mp4",
            "letters.zip",
        ] {
            assert!(named(path), "{path}");
        }
        for path in [
            "settings.json",
            "library.db",
            "notes.sqlite",
            "state.dat",
            "today.log",
            "icon.png",
            "tool.exe",
            r"Cache\cover.jpg",
            r"User\GPUCache\cover.jpg",
            r"updates\next.zip",
        ] {
            assert!(!named(path), "{path}");
        }
    }

    #[test]
    fn only_what_is_made_anew_is_a_plain_name() {
        for name in [
            "Logs",
            "log",
            "Crash Reports",
            "crash_reports",
            "Cache",
            "Updates",
        ] {
            assert!(made_anew(name), "{name}");
        }
        for name in [
            "Data", "Shared", "Common", "Settings", "Backup", "Projects", "R", "", "Logs 2",
            "Catalogs", "bin", "Player",
        ] {
            assert!(!made_anew(name), "{name}");
        }
        assert!(like_a_log("glide.LOG"));
        for name in ["letter.txt", "log", ".log", "glide.log.odt", "settings.ini"] {
            assert!(!like_a_log(name), "{name}");
        }
    }

    #[test]
    fn a_helper_folder_carries_the_whole_name() {
        assert!(own_with_helper(
            "BrightwayPlayerInstaller",
            "Brightway Player"
        ));
        assert!(own_with_helper("Corvane Glide Logs", "Corvane Glide"));
        for name in [
            "Corvane Glide",
            "Corvane Glide Pro",
            "Corvane Installer",
            "Installer",
        ] {
            assert!(!own_with_helper(name, "Corvane Glide"), "{name}");
        }
    }

    #[test]
    fn a_first_word_is_not_the_publishers_whole_name() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        for (brand, publisher) in [
            ("corvane", "corvane"),
            ("corvane", "corvane software"),
            ("brightway", "bright way b v"),
            ("corvane", "the corvane group"),
        ] {
            assert!(brand_is_whole_name(brand, &words(publisher)), "{publisher}");
        }
        for (brand, publisher) in [
            ("orange", "orange tree software"),
            ("orange", "orange tree"),
            ("tree", "orange tree"),
            ("corvane", ""),
        ] {
            assert!(
                !brand_is_whole_name(brand, &words(publisher)),
                "{publisher}"
            );
        }
    }

    #[test]
    fn the_sentence_names_the_first_and_counts_the_rest() {
        let names = |n: usize| (0..n).map(|i| format!("Quill {i}")).collect::<Vec<_>>();
        assert_eq!(first_and_more(names(1).iter()), "Quill 0");
        assert_eq!(first_and_more(names(3).iter()), "Quill 0 and 2 more");
    }

    const START: u64 = 1_700_000_000;

    /// A file by its path, created and changed so many seconds after the program was built.
    fn file(path: &str, created: u64, modified: u64) -> FileSeen {
        let at = |s| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(START + s));
        FileSeen {
            path: path.to_string(),
            size: 7,
            created: at(created),
            modified: at(modified),
        }
    }

    fn look_with(files: &[FileSeen], folders: &[&str], earlier: &Shipped) -> InstallLook {
        let own = folders.iter().map(|f| f.to_string()).collect();
        look_on_day(files, &own, 0, earlier)
    }

    /// As `look_with`, with the install recorded so many days after the first.
    fn look_on_day(
        files: &[FileSeen],
        own: &BTreeSet<String>,
        day: u64,
        earlier: &Shipped,
    ) -> InstallLook {
        let since = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        let on_day = |t: SystemTime| (since(t) - START) / DAY == day;
        persons_files(
            files,
            own,
            |stem| squash(stem) == "quillmark",
            on_day,
            |path| whose_program(path, |name| squash(name).contains("quillmark")),
            true,
            earlier,
        )
    }

    fn persons(files: &[FileSeen]) -> Vec<String> {
        let look = look_with(files, &[""], &Shipped::new());
        look.persons.into_iter().collect()
    }

    /// Installed at 1000, built at 0.
    fn program() -> FileSeen {
        file("quillmark.exe", 1000, 0)
    }

    const DAY: u64 = 86_400;

    #[test]
    fn the_uninstallers_own_list_is_not_a_persons() {
        let list = file("unins000.dat", 1000, 1005);
        let uninstaller = file("unins000.exe", 1000, 1000);
        assert!(persons(&[program(), uninstaller.clone(), list.clone()]).is_empty());
        // Without the uninstaller of that number, elsewhere, or by another name it is anybody's.
        assert_eq!(persons(&[program(), list]), ["unins000.dat"]);
        for path in [r"saves\unins000.dat", "unins1.dat", "uninstall.dat"] {
            let f = file(path, 1000, 1005);
            assert_eq!(persons(&[program(), uninstaller.clone(), f]), [path]);
        }
    }

    #[test]
    fn an_install_that_took_long_is_one_go_while_it_never_paused() {
        let mut files = vec![program()];
        files.extend((1..10).map(|i| file(&format!(r"data\{i}.pak"), 1000 + i * 30, 0)));
        files.push(file(r"plugins\sea.dll", 1290, 0));
        files.push(file("uninstall.exe", 1300, 0));
        assert!(persons(&files).is_empty());
        // What came after its last file, or was changed since, is not the installer's.
        files.push(file("late.qmk", 1340, 0));
        files.push(file(r"data\mine.qmk", 1100, 5));
        assert_eq!(persons(&files), [r"data\mine.qmk", "late.qmk"]);
        // A pause before the last program file, and nothing far from one is known.
        let paused = [
            program(),
            file(r"data\1.pak", 1100, 0),
            file("uninstall.exe", 1200, 0),
        ];
        assert_eq!(persons(&paused), [r"data\1.pak"]);
    }

    #[test]
    fn a_program_folder_copied_elsewhere_keeps_what_a_person_saved_in_it() {
        // Copied at 5000 to 5300 with a save from 3000, updated at 9000.
        let mut files = vec![file("quillmark.exe", 5000, 0)];
        files.extend((1..10).map(|i| file(&format!(r"data\{i}.pak"), 5000 + i * 30, 0)));
        files.push(file(r"saves\world.sav", 5150, 3000));
        files.push(file("uninstall.exe", 5300, 0));
        files.push(file("engine.dll", 9000, 8000));
        let own = [String::new()].into();
        let look = look_on_day(&files, &own, 1, &Shipped::new());
        assert!(look.persons.contains(r"saves\world.sav"), "{look:?}");
    }

    #[test]
    fn what_an_updater_keeps_for_itself_is_not_a_persons() {
        let late = |path| file(path, 5 * DAY, 5 * DAY);
        let kept = [
            late(r"packages\.betaId"),
            late(r"packages\RELEASES"),
            late(r"packages\quillmark-1.0.9-full.nupkg"),
            late(".dead"),
        ];
        let with = |more: FileSeen, own: &[&str]| {
            let mut files = vec![program(), file("Update.exe", 1000, 0), more];
            files.extend(kept.iter().cloned());
            look_with(&files, own, &Shipped::new()).persons
        };
        let own = ["", "app-1.0.9"];
        assert!(with(program(), &own).is_empty());
        assert_eq!(with(late(r"packages\plan.qmk"), &own).len(), 1);
        // Without a folder for the version it is another kind of program.
        assert_eq!(with(program(), &[""]).len(), 4);
        // Compiled anew whenever a script runs.
        assert!(persons(&[program(), late(r"lib\__pycache__\core.cpython-312.pyc")]).is_empty());
        let script = r"lib\__pycache__\mine.py";
        assert_eq!(persons(&[program(), late(script)]), [script]);
    }

    #[test]
    fn a_persons_file_in_the_install_folder_is_found() {
        let plan = file(r"My Projects\plan.odt", 5 * DAY, 5 * DAY);
        assert_eq!(persons(&[program(), plan]), [r"My Projects\plan.odt"]);
        // Older than the program, and created with it: a document is a person's whatever its dates.
        let old = file(r"My Projects\plan.odt", 1000, 0);
        assert_eq!(persons(&[program(), old]), [r"My Projects\plan.odt"]);
        // Photos that were copied keep the old date of change.
        let photo = file(r"Trip\sea.jpg", 9 * DAY, 0);
        assert_eq!(persons(&[program(), photo]), [r"Trip\sea.jpg"]);
        // Saves of a game, notes, and a kind nobody knows.
        for path in [
            "save1.dat",
            "world.sav",
            "notes.txt",
            "drawing.qmk",
            "library.db",
            "list.json",
            "noending",
        ] {
            assert_eq!(persons(&[program(), file(path, 5 * DAY, 5 * DAY)]), [path]);
        }
    }

    #[test]
    fn what_came_with_the_program_is_not_a_persons() {
        let shipped = [
            program(),
            file(r"help\index.html", 1010, 0),
            file(r"icons\open.ico", 990, 0),
            file(r"lang\de.pak", 1031, 0),
            file(r"plugins\spell.dll", 1002, 0),
        ];
        assert!(persons(&shipped).is_empty());
        // Changed since, or created at another time: not known as shipped.
        for f in [
            file(r"help\index.html", 1010, 5),
            file(r"help\index.html", 1032, 0),
        ] {
            assert_eq!(persons(&[program(), f]), [r"help\index.html"]);
        }
        let unread = FileSeen {
            created: None,
            ..file(r"help\index.html", 1010, 0)
        };
        assert_eq!(persons(&[program(), unread]), [r"help\index.html"]);
    }

    #[test]
    fn a_program_that_updated_itself_makes_no_older_file_its_own() {
        // The program file was replaced on day 9, the person's drawing is from day 5.
        let files = [
            file("quillmark.exe", 9 * DAY, 9 * DAY),
            file("drawing.qmk", 5 * DAY, 5 * DAY),
        ];
        assert_eq!(persons(&files), ["drawing.qmk"]);
    }

    #[test]
    fn a_persons_own_tool_ships_nothing() {
        let files = [
            program(),
            file(r"My Tools\setup.exe", 5 * DAY, 5 * DAY),
            file(r"My Tools\drawing.qmk", 5 * DAY, 4 * DAY),
        ];
        assert_eq!(
            persons(&files),
            [r"My Tools\drawing.qmk", r"My Tools\setup.exe"]
        );
        // The same folder, named by the program's own entry.
        let look = look_with(&files, &["", "my tools"], &Shipped::new());
        assert!(look.persons.is_empty());
    }

    #[test]
    fn a_tool_put_beside_the_program_later_ships_nothing() {
        let late = |path| file(path, 300 * DAY, 200 * DAY);
        let own = ["drawing.blend", "notes.db"];
        let mut files = vec![program(), file("sea.pak", 1010, 0)];
        files.extend(own.map(late));
        assert_eq!(persons(&files), own);
        // Neither the tool nor the library that came with it speaks for them.
        files.extend(["mytool.exe", "mytool.dll"].map(late));
        assert_eq!(persons(&files), own);
        // Where the program itself came in the same go, all of it did.
        files.push(late("quillmark.dll"));
        assert!(persons(&files).is_empty());
    }

    #[test]
    fn a_program_of_another_name_from_the_same_install_ships_as_any() {
        let all = [
            program(),
            file("sea.pak", 1025, 0),
            file("render.exe", 1050, 0),
            file("view.exe", 1075, 0),
            file("view.pak", 1100, 0),
        ];
        // On the day of the install a long write between them is one go too.
        assert!(persons(&all).is_empty());
        // Any other day what no pause parts from the program's own is known by the programs alone.
        let own = [String::new()].into();
        let close = [
            program(),
            file("render.exe", 1030, 0),
            file("view.exe", 1060, 0),
            file("view.pak", 1090, 0),
        ];
        let look = look_on_day(&close, &own, 9, &Shipped::new());
        assert!(look.persons.is_empty(), "{look:?}");
        // A library alone may be an update's.
        let update = [
            program(),
            file("engine.dll", 9 * DAY, 8 * DAY),
            file("engine.pak", 9 * DAY, 8 * DAY),
        ];
        assert!(persons(&update).is_empty());
        // A program whose files all have other names is known by them.
        let other = [file("qm.exe", 1000, 0), file("qm.pak", 1010, 0)];
        assert!(persons(&other).is_empty());
    }

    #[test]
    fn logs_and_settings_alone_are_the_programs() {
        let late = |path| file(path, 5 * DAY, 6 * DAY);
        let files = [
            program(),
            late("quillmark.log"),
            late("quillmark.ini"),
            late("settings.json"),
            late("quillmark.json"),
            late(r"cache\f_0001"),
            late(r"Crash Reports\one.bin"),
            late("README.txt"),
            late("LICENSE"),
        ];
        assert!(persons(&files).is_empty());
        // A photo in a cache may be the only copy.
        assert_eq!(
            persons(&[program(), late(r"cache\sea.jpg")]),
            [r"cache\sea.jpg"]
        );
    }

    #[test]
    fn without_a_program_file_only_what_was_known_before_is_shipped() {
        let help = file(r"help\index.html", 1010, 0);
        assert_eq!(persons(std::slice::from_ref(&help)), [r"help\index.html"]);
        let first = look_with(&[program(), help.clone()], &[""], &Shipped::new());
        let after = |f: FileSeen| look_with(&[f], &[""], &first.shipped).persons;
        assert!(after(help.clone()).is_empty());
        for changed in [
            file(r"help\index.html", 1010, 1),
            file(r"help\index.html", 1011, 0),
            FileSeen {
                size: 8,
                ..help.clone()
            },
            FileSeen {
                modified: None,
                ..help
            },
        ] {
            assert_eq!(after(changed).len(), 1);
        }
    }

    #[test]
    fn the_more_careful_of_two_looks_holds() {
        let first = look_with(
            &[program(), file("notes.txt", DAY, DAY)],
            &[""],
            &Shipped::new(),
        );
        let second = look_with(&[program()], &[""], &first.shipped);
        assert_eq!(second.reason(), None);
        let both = second.with_earlier(&first);
        assert!(both.reason().unwrap().contains("notes.txt"));
    }

    #[test]
    fn a_version_folder_is_named_like_the_one_the_entry_records() {
        let folders = ["app-1.0.8", "app-1.0.9", "2024", "2024.1.7", "packages"].map(String::from);
        let own = |f: &str, version: &str| version_folder(f, version, &folders);
        assert!(own("app-1.0.9", "1.0.9"));
        assert!(own("app-1.0.8", "1.0.9"));
        assert!(own("app-1.0.9", "1.0.9.0"));
        for (folder, version) in [
            ("2024", "2024"),
            ("2024.1.7", "1.0.9"),
            ("packages", "1.0.9"),
            ("app-1.0.9", "2.0.0"),
            ("app-1.0.9", ""),
        ] {
            assert!(!own(folder, version), "{folder} {version}");
        }
    }
}
