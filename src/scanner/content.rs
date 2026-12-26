//! What a folder holds besides the program's own, by the names in it. Everything here reads only names and numbers, so each rule runs without Windows.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime};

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

/// Is a folder of this name made anew by whatever program runs?
pub(super) fn made_anew(name: &str) -> bool {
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
    pub shipped: Shipped,
}

impl InstallLook {
    /// Why the folder is asked about, or None when it holds nothing of a person's.
    pub fn reason(&self) -> Option<String> {
        self.stays_open.clone().or_else(|| {
            (!self.persons.is_empty()).then(|| {
                let what = first_and_more(self.persons.iter());
                format!("the install folder holds {what}, which may be your own")
            })
        })
    }

    /// All that speaks against taking the folder whole.
    pub fn names(&self) -> impl Iterator<Item = String> + '_ {
        self.persons.iter().chain(&self.stays_open).cloned()
    }

    /// This look and an earlier one, the more careful answer of the two.
    pub fn with_earlier(mut self, earlier: &InstallLook) -> InstallLook {
        self.persons.extend(earlier.persons.iter().cloned());
        self.stays_open = self.stays_open.or_else(|| earlier.stays_open.clone());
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

/// Which of `files` may be a person's: all but the kinds programs write for themselves and what was shipped with the program. `own_folders` are the folders below the install folder, in lower case, that the program's entries name, the install folder itself as "". `is_own` says whether a file's name is the program's. `earlier` is what an earlier look knew as shipped.
pub(crate) fn persons_files(
    files: &[FileSeen],
    own_folders: &BTreeSet<String>,
    is_own: impl Fn(&str) -> bool,
    earlier: &Shipped,
) -> InstallLook {
    let programs: Vec<&FileSeen> = files
        .iter()
        .filter(|f| matches!(ending(&f.path).as_str(), "exe" | "dll"))
        .filter(|f| own_folders.contains(&folder_of(&f.path)))
        .collect();
    let newest = programs.iter().filter_map(|f| f.modified).max();
    let mut made: Vec<SystemTime> = programs.iter().filter_map(|f| f.created).collect();
    made.sort();
    let in_one_go = |at: SystemTime| {
        let i = made.partition_point(|m| *m < at);
        let near = |m: &SystemTime| {
            at.duration_since(*m)
                .or_else(|e| Ok::<_, ()>(e.duration()))
                .is_ok_and(|apart| apart <= ONE_GO)
        };
        made.get(i).is_some_and(near) || (i > 0 && near(&made[i - 1]))
    };
    let mut look = InstallLook::default();
    for f in files {
        let end = ending(&f.path);
        let times = f.created.zip(f.modified);
        let shipped = times.filter(|&(created, modified)| {
            earlier.get(&f.path) == Some(&(f.size, created, modified))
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
    look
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
        persons_files(files, &own, |stem| squash(stem) == "quillmark", earlier)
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
