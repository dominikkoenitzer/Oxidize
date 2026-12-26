//! What a folder holds besides the program's own, by the names in it. Everything here reads only names and numbers, so each rule runs without Windows.

use super::rules::GENERIC_PUBLISHER_WORDS;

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
}
