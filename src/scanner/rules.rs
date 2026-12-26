//! Rules of proof that read only names and paths, so they are plain functions.

/// Lower-case letters and digits only.
fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// A version written as a word: `2023`, `2.1`, `v5`.
pub(super) fn is_version(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let bare = lower
        .strip_prefix('v')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(&lower);
    bare.starts_with(|c: char| c.is_ascii_digit())
        && bare.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// An architecture written as a word.
pub(super) fn is_arch(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "x64" | "x86" | "amd64" | "arm64" | "win32" | "win64" | "64bit" | "32bit"
    )
}

/// The versions a name carries, without a leading `v`; "64-bit" is no version.
fn versions(name: &str) -> Vec<String> {
    let mut lower = name.to_lowercase();
    for bits in ["64-bit", "32-bit", "64 bit", "32 bit"] {
        lower = lower.replace(bits, " ");
    }
    lower
        .split(|c: char| !(c.is_alphanumeric() || c == '.'))
        .map(|w| w.trim_matches('.'))
        .filter(|w| is_version(w))
        .map(|w| w.trim_start_matches('v').to_string())
        .collect()
}

/// The parts of a version without the zeros at its end: `2.1.0` is `2.1`.
fn parts(v: &str) -> Vec<&str> {
    let mut p: Vec<&str> = v.split('.').filter(|p| !p.is_empty()).collect();
    while p.len() > 1 && p.last().is_some_and(|l| l.chars().all(|c| c == '0')) {
        p.pop();
    }
    p
}

/// `short` names `long` or a part of it from the front: `2` and `2.1` name `2.1.3`.
fn leads(short: &str, long: &str) -> bool {
    let (s, l) = (parts(short), parts(long));
    s.len() <= l.len()
        && s.iter()
            .zip(&l)
            .all(|(a, b)| a.trim_start_matches('0') == b.trim_start_matches('0'))
}

/// Does a name that is the program's, give or take a version, carry no
/// version but the program's own? "Lumen 2024" is not "Lumen 2023", "Lumen 2"
/// is "Lumen 2.1.3". While another installed program shares the name, a name
/// without the program's own version is the other one's as much: a bare
/// "Lumen" for "Lumen 2023". `others` are the names of the installed programs
/// that share it; a name made of their words alone is theirs (see `names_another`).
/// `twin`: one of them has the program's name, versions and architectures
/// aside, so even the program's own name is no proof while that one carries it.
/// `kin` are those of them by the program's publisher or by none;
/// `publisher` are the publisher's words.
pub(super) fn version_is_own(
    name: &str,
    own: &str,
    name_in_use: bool,
    twin: bool,
    others: &[String],
    kin: &[String],
    publisher: &[String],
) -> bool {
    if shared_name(name, own, twin, others, kin, publisher) || other_arch(name, own) {
        return false;
    }
    if squash(name) == squash(own) {
        return true;
    }
    let (theirs, mine) = (versions(name), versions(own));
    if mine.is_empty() {
        return !name_in_use || theirs.is_empty();
    }
    let only_mine = theirs
        .iter()
        .all(|t| mine.iter().any(|m| leads(t, m) || leads(m, t)));
    let carries_mine = mine.iter().all(|m| theirs.iter().any(|t| leads(m, t)));
    only_mine && (!name_in_use || carries_mine)
}

/// The words of a name in lower case, a version without its leading `v` and
/// an architecture written one way: `x64` for `64-bit`, `amd64` or `win64`.
fn name_words(name: &str) -> Vec<String> {
    let mut lower = name.to_lowercase();
    for (bits, arch) in [
        ("64-bit", " x64 "),
        ("32-bit", " x86 "),
        ("64 bit", " x64 "),
        ("32 bit", " x86 "),
    ] {
        lower = lower.replace(bits, arch);
    }
    lower
        .split(|c: char| !(c.is_alphanumeric() || c == '.'))
        .map(|w| w.trim_matches('.'))
        .filter(|w| !w.is_empty())
        .map(|w| match w {
            "amd64" | "win64" | "64bit" => "x64".to_string(),
            "win32" | "32bit" => "x86".to_string(),
            _ if is_version(w) => w.trim_start_matches('v').to_string(),
            _ => w.to_string(),
        })
        .collect()
}

/// The words without the publisher's, unless nothing else is left.
fn without_publisher(words: Vec<String>, publisher: &[String]) -> Vec<String> {
    if words.iter().any(|w| !publisher.contains(w)) {
        words
            .into_iter()
            .filter(|w| !publisher.contains(w))
            .collect()
    } else {
        words
    }
}

/// Is `name` the program's own full name, the publisher's words aside on both sides?
fn is_own_name(name: &str, own: &str, publisher: &[String]) -> bool {
    let words = |n: &str| {
        let mut w = without_publisher(name_words(n), publisher);
        w.sort();
        w.dedup();
        w
    };
    squash(name) == squash(own) || (!words(name).is_empty() && words(name) == words(own))
}

/// Is `name`, while it is not the program's own name, made of the words of
/// another installed program's name alone? Then it names that program as much
/// as this one: the bare "Lumen" beside an installed "Lumen", "Lumen (x86)" or
/// "Lumen (de)", "Lumen 3.5" beside "Lumen 3.5". Of a program by the same
/// publisher or by none (`kin`), every word of the name, the publisher's
/// left out, has to stand in its name, which may have more; of one by another
/// publisher (`others`), the words have to be the same. `others` are the
/// installed programs' names that carry the program's.
pub(super) fn names_another(
    name: &str,
    own: &str,
    others: &[String],
    kin: &[String],
    publisher: &[String],
) -> bool {
    let bare =
        |n: &str| -> Vec<String> { name_words(n).into_iter().filter(|w| !is_arch(w)).collect() };
    let words = without_publisher(bare(name), publisher);
    // A name that holds every word of the program's own, the publisher's aside
    // and an architecture beside it or not, is its own here.
    let all = name_words(name);
    if words.is_empty()
        || squash(name) == squash(own)
        || without_publisher(name_words(own), publisher)
            .iter()
            .all(|w| all.contains(w))
    {
        return false;
    }
    let plain = |words: &[String]| {
        let mut w: Vec<String> = words.iter().filter(|w| !is_version(w)).cloned().collect();
        w.sort();
        w.dedup();
        w
    };
    let written = bare(name);
    // The same words as another publisher's program's name, versions to any precision.
    let same = |other: &String| {
        let theirs = bare(other);
        squash(name) == squash(other)
            || (plain(&written) == plain(&theirs)
                && written.iter().all(|w| holds_word(&theirs, w, true)))
    };
    // Every word in the name of a program of the publisher's, versions to any precision.
    let within = |other: &String| {
        let theirs = bare(other);
        squash(name) == squash(other) || words.iter().all(|w| holds_word(&theirs, w, true))
    };
    others.iter().any(same) || kin.iter().any(within)
}

/// Is `name` made of the words of `other` alone?
fn carried_by(name: &str, other: &str) -> bool {
    let words = name_words(name);
    let theirs = name_words(other);
    !words.is_empty()
        && (squash(name) == squash(other) || words.iter().all(|w| holds_word(&theirs, w, false)))
}

/// Does `theirs` hold the word, a version also written with zeros at its end
/// (`2.1` in `2.1.0`) or, `loose`, to any precision (`3.5` in `3.5.2`)?
fn holds_word(theirs: &[String], word: &str, loose: bool) -> bool {
    theirs.iter().any(|t| {
        t == word
            || (is_version(word)
                && is_version(t)
                && if loose {
                    leads(word, t) || leads(t, word)
                } else {
                    leads(word, t) && leads(t, word)
                })
    })
}

/// Does `name` carry an architecture and the program's name another one?
fn other_arch(name: &str, own: &str) -> bool {
    let archs =
        |n: &str| -> Vec<String> { name_words(n).into_iter().filter(|w| is_arch(w)).collect() };
    let (theirs, mine) = (archs(name), archs(own));
    !theirs.is_empty() && !mine.is_empty() && !theirs.iter().any(|a| mine.contains(a))
}

/// Does another installed program have the program's name, versions and
/// architectures aside: a second copy, one per user beside one per machine?
/// `publisher` are the publisher's words.
pub(super) fn twin_installed(own: &str, others: &[String], publisher: &[String]) -> bool {
    others.iter().any(|other| is_twin(own, other, publisher))
}

/// Words a per-user or per-machine copy adds to its name: "(User)", "for jdoe".
const COPY_WORDS: &[&str] = &[
    "user",
    "users",
    "machine",
    "msi",
    "per",
    "all",
    "wide",
    "current",
    "everyone",
    "peruser",
    "permachine",
    "allusers",
    "machinewide",
];

/// Words that say how a copy is built, packaged or released, not which program
/// it is: the packaging noise of `util::NOISE_WORDS`, and a preview's words.
const PACKAGE_WORDS: &[&str] = &[
    "version",
    "edition",
    "bit",
    "win",
    "windows",
    "setup",
    "installer",
    "install",
    "app",
    "application",
    "free",
    "pro",
    "professional",
    "plus",
    "premium",
    "update",
    "build",
    "release",
    "preview",
    "beta",
    "alpha",
    "insider",
    "insiders",
    "nightly",
    "canary",
];

/// Words of a language pack and languages written out: "Lumen - German Language Pack".
const LANGUAGE_WORDS: &[&str] = &[
    "language",
    "languages",
    "pack",
    "languagepack",
    "langpack",
    "mui",
    "english",
    "german",
    "deutsch",
    "french",
    "francais",
    "spanish",
    "espanol",
    "italian",
    "italiano",
    "portuguese",
    "dutch",
    "polish",
    "russian",
    "japanese",
    "chinese",
    "korean",
    "enu",
    "deu",
    "fra",
    "esn",
    "ita",
    "jpn",
    "kor",
    "chs",
    "cht",
    "ptb",
    "rus",
];

/// A language tag such as `en`, `de` or `us` in "en-US", or a language written out.
fn is_language(word: &str) -> bool {
    LANGUAGE_TAGS.contains(&word) || LANGUAGE_WORDS.contains(&word)
}

/// Is `other` the program's name, versions, architectures, languages, the
/// words of a copy, the packaging noise and the publisher's words aside? A
/// name made of the publisher's words alone keeps them: "Lumen" by Lumen Labs.
fn is_twin(own: &str, other: &str, publisher: &[String]) -> bool {
    let core = |name: &str| {
        let all = name_words(name);
        // "for jdoe": the account a per-user copy is for.
        let cut = all.iter().position(|w| w == "for").unwrap_or(all.len());
        let words: Vec<String> = all[..cut]
            .iter()
            .filter(|w| {
                !is_version(w)
                    && !is_arch(w)
                    && !is_language(w)
                    && !COPY_WORDS.contains(&w.as_str())
                    && !PACKAGE_WORDS.contains(&w.as_str())
            })
            .cloned()
            .collect();
        let mut words = without_publisher(words, publisher);
        words.sort();
        words.dedup();
        words
    };
    let mine = core(own);
    !mine.is_empty() && core(other) == mine
}

/// Language tags as a program's name carries them, `en`, `de` or the `us` of
/// "en-US"; two letters that are a word in names, such as `ai`, `go` or `lt`, are not among them.
const LANGUAGE_TAGS: &[&str] = &[
    "ar", "bg", "br", "ca", "ch", "cn", "cs", "da", "de", "el", "en", "es", "et", "eu", "fa", "fi",
    "fr", "gb", "gl", "he", "hk", "hr", "hu", "it", "ja", "jp", "ko", "kr", "lv", "mx", "nb", "nl",
    "nn", "no", "pl", "pt", "ro", "ru", "sk", "sl", "sr", "sv", "th", "tr", "tw", "uk", "us", "vi",
    "zh",
];

/// Does `name` prove nothing of this program because another installed
/// program carries it too: it is made of that one's words alone, or it is the
/// program's own name while a twin is installed and a namesake carries it.
pub(super) fn shared_name(
    name: &str,
    own: &str,
    twin: bool,
    others: &[String],
    kin: &[String],
    publisher: &[String],
) -> bool {
    names_another(name, own, others, kin, publisher)
        || (twin
            && is_own_name(name, own, publisher)
            && others
                .iter()
                .any(|o| is_twin(own, o, publisher) && carried_by(name, o)))
}

/// Is a folder's name the program's name cut down to one word by dropping the
/// publisher's words: `Photo` or `Photo Backup` for "Halvern Photo Studio" by
/// Halvern Studio? Of the name's words it carries the one left alone, a common
/// one, so such a folder needs the publisher's above it. All three are given
/// as words, versions and noise left out.
pub(super) fn cut_to_one_word(leaf: &[String], name: &[String], product: &[String]) -> bool {
    let [word] = product else {
        return false;
    };
    let mut carried: Vec<&String> = leaf.iter().filter(|w| name.contains(w)).collect();
    carried.dedup();
    name.len() > 1 && carried == [word]
}

/// Is `path` inside the install folder of another installed program? All
/// paths are keys: lower case, backslashes, no trailing separator. The
/// program's own folders inside such a folder are still its own.
pub(super) fn inside_other_install(path: &str, own: &[String], others: &[String]) -> bool {
    let under = |dir: &str, p: &str| p == dir || p.starts_with(&format!("{dir}\\"));
    others.iter().any(|other| {
        under(other, path)
            && !own
                .iter()
                .any(|o| o != other && under(other, o) && under(o, path))
    })
}

/// A path with each run of backslashes written once, as Windows reads it:
/// `c:\\program files\\lumen` is `c:\program files\lumen`. The two that open a
/// share or a `\\?\` path stay two.
pub(super) fn single_separators(p: &str) -> String {
    let (mut out, rest) = match p.strip_prefix("\\\\") {
        Some(rest) => (String::from("\\\\"), rest.trim_start_matches('\\')),
        None => (String::new(), p),
    };
    for c in rest.chars() {
        if !(c == '\\' && out.ends_with('\\')) {
            out.push(c);
        }
    }
    out
}

/// Words that say what a company does, not who it is. Many publishers share
/// them, and programs name their own folders with them (`Games`, `Tools`),
/// so the leading word of a publisher's name proves nothing when it is one.
pub(super) const GENERIC_PUBLISHER_WORDS: &[&str] = &[
    "apps",
    "code",
    "company",
    "computer",
    "computing",
    "corp",
    "corporation",
    "data",
    "design",
    "development",
    "digital",
    "electronics",
    "entertainment",
    "games",
    "gaming",
    "global",
    "group",
    "inc",
    "interactive",
    "international",
    "labs",
    "media",
    "mobile",
    "network",
    "networks",
    "online",
    "open",
    "productions",
    "project",
    "publishing",
    "security",
    "soft",
    "software",
    "solutions",
    "studio",
    "studios",
    "systems",
    "team",
    "technologies",
    "technology",
    "the",
    "tools",
];

/// Is a folder or key named after the publisher, as a proof: the whole
/// name, or its leading word when that word is not a generic one. `words`
/// are the publisher's words without its company form, in order.
pub(super) fn names_publisher(name: &str, words: &[String]) -> bool {
    let name = squash(name);
    if name.len() < 3 || words.is_empty() {
        return false;
    }
    if name == words.concat() {
        return true;
    }
    let lead = &words[0];
    lead.len() >= 4 && name == *lead && !GENERIC_PUBLISHER_WORDS.contains(&lead.as_str())
}

/// Does the brand name the publisher, as a proof: the rule of `names_publisher`,
/// or the whole name written apart with the generic words and the letters of a
/// dotted company form after it left out, `brightway` for "Bright Way B.V.". A
/// leading "The" is no word of the name. A piece of the name ("Nordlicht
/// Backup") or the start of a word ("Backupland") is not.
pub(super) fn brand_names_publisher(brand: &str, words: &[String]) -> bool {
    let words = match words {
        [the, rest @ ..] if the == "the" && !rest.is_empty() => rest,
        _ => words,
    };
    if names_publisher(brand, words) {
        return true;
    }
    let mut core = words;
    while let [rest @ .., last] = core {
        if !(GENERIC_PUBLISHER_WORDS.contains(&last.as_str()) || last.len() <= 2) {
            break;
        }
        core = rest;
    }
    core.len() > 1 && squash(brand) == core.concat()
}

/// Does a name carry the brand, given as its words: one of them starts with
/// it, or words written apart do once joined (`bright way` for `brightway`).
pub(super) fn carries_joined(words: &[String], brand: &str) -> bool {
    (0..words.len()).any(|i| words[i..].concat().starts_with(brand))
}

/// Does a file another program records, its uninstaller or its icon, tell
/// where that program is? Not in a folder of Windows (`msiexec`, `rundll32`),
/// not as a bare name or at a drive's root, and not when it is one of the
/// removed program's own files that the other entry repeats. Paths are keys.
pub(super) fn file_tells_folder(file: &str, own: &[String], in_windows: bool) -> bool {
    !in_windows
        && !own.iter().any(|o| o == file)
        && file
            .rsplit_once('\\')
            .is_some_and(|(dir, _)| dir.contains('\\'))
}

/// Removed program, the program that stays installed.
#[cfg(test)]
pub(super) const OTHER_COPY_ROWS: &[(&str, &str)] = &[
    ("Lumen (x64 en-US)", "Lumen (x64 de)"),
    ("Lumen (x64 en-US)", "Lumen (x86 de)"),
    ("Lumen (en)", "Lumen (de)"),
    ("Lumen", "Lumen (User Setup)"),
    ("Lumen", "Lumen 64-bit edition"),
    ("Lumen", "Lumen version 2.1"),
    ("Lumen", "Brightway Lumen"),
    ("Lumen Pro", "Lumen Home"),
    // A preview beside the release, a language pack, one per user beside one per machine.
    ("Lumen", "Lumen Preview"),
    ("Lumen Insiders", "Lumen"),
    ("Lumen", "Lumen Language Pack (de)"),
    ("Lumen", "Lumen - German Language Pack"),
    ("Lumen (Machine - MSI)", "Lumen (User)"),
    ("Lumen (per-user)", "Lumen (machine-wide)"),
    ("Lumen", "Lumen (current user)"),
    ("Brightway Lumen", "Lumen"),
    // A 32-bit copy, its architecture written three ways.
    ("Lumen", "Lumen x86"),
    ("Lumen", "Lumen 32-bit"),
    ("Lumen", "Lumen (32 bit)"),
    ("Lumen (64-bit)", "Lumen (32 bit)"),
    ("Lumen 2023 (x64)", "Lumen 2023 (32-bit)"),
];

/// Removed program, the program that stays: the removed one's full name is still its own.
#[cfg(test)]
pub(super) const OWN_NAME_ROWS: &[(&str, &str)] = &[
    ("Lumen 2", "Lumen 2.5"),
    ("Lumen Beta", "Lumen"),
    ("Lumen Pro 3", "Lumen 3"),
    ("Lumen 2023", "Lumen 2024"),
    ("Lumen", "Lumen.NET"),
    ("Lumen Preview", "Lumen"),
    ("Lumen (de)", "Lumen (en)"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_version_is_another_program() {
        assert!(!version_is_own(
            "Lumen 2024",
            "Lumen 2023",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 2024",
            "Lumen 2023",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen",
            "Lumen 2023",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2023",
            "Lumen 2023",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2023 x64",
            "Lumen 2023",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen2023",
            "Lumen 2023",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen",
            "Lumen 2023",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide 2.1",
            "Glide",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide v2.1",
            "Glide 2.1",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Glide 2.1",
            "Glide",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2023",
            "Lumen 2023 (64-bit)",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide 2.1",
            "Glide (64-bit)",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide 2.1",
            "Glide 32 bit",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2.1",
            "Lumen 2.1.0",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2",
            "Lumen 2.1.3",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2.1.3",
            "Lumen 2.1",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 2",
            "Lumen 2.1.3",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 2.2",
            "Lumen 2.1.3",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 20",
            "Lumen 2",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide x64",
            "Glide",
            false,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide x64",
            "Glide",
            true,
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own("Glide", "Glide", true, false, &[], &[], &[]));
    }

    #[test]
    fn the_bare_name_another_installed_program_carries_is_not_the_programs() {
        let own = |name: &str, own: &str, others: &[&str]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            version_is_own(
                name,
                own,
                !others.is_empty(),
                twin_installed(own, &others, &[]),
                &others,
                &others,
                &[],
            )
        };
        // Lumen Pro removed, Lumen installed.
        assert!(!own("Lumen", "Lumen Pro", &["Lumen"]));
        assert!(own("Lumen Pro", "Lumen Pro", &["Lumen"]));
        // Lumen (x64) removed, Lumen (x86) installed.
        assert!(!own("Lumen", "Lumen (x64)", &["Lumen (x86)"]));
        assert!(!own("Lumen x86", "Lumen (x64)", &["Lumen (x86)"]));
        assert!(!own("Lumen 32-bit", "Lumen (x64)", &["Lumen (x86)"]));
        assert!(!own("Lumen x86", "Lumen (64-bit)", &["Lumen (32-bit)"]));
        assert!(own("Lumen x64", "Lumen (x64)", &["Lumen (x86)"]));
        // Lumen 3 removed, Lumen 3.5 installed.
        assert!(!own("Lumen 3.5", "Lumen 3", &["Lumen 3.5"]));
        assert!(!own("Lumen v3.5", "Lumen 3", &["Lumen 3.5"]));
        assert!(own("Lumen 3", "Lumen 3", &["Lumen 3.5"]));
        // Lumen 2023 Pro removed, Lumen 2023 installed.
        assert!(!own("Lumen 2023", "Lumen 2023 Pro", &["Lumen 2023"]));
        assert!(!own("Lumen2023", "Lumen 2023 Pro", &["Lumen 2023"]));
        assert!(own("Lumen 2023 Pro", "Lumen 2023 Pro", &["Lumen 2023"]));
        // Lumen 2023 removed, Lumen 2024 installed: the own version still proves.
        assert!(own("Lumen 2023", "Lumen 2023", &["Lumen 2024"]));
        assert!(own("Lumen 2023 x64", "Lumen 2023", &["Lumen 2024"]));
        assert!(!own("Lumen 2024", "Lumen 2023", &["Lumen 2024"]));
        assert!(!own("Lumen", "Lumen 2023", &["Lumen 2024"]));
        // A name the other program does not carry is untouched.
        assert!(own("Glide x64", "Glide", &["Glide Studio"]));
    }

    #[test]
    fn a_name_beside_another_programs_is_read_with_its_architecture_and_version() {
        let own = |name: &str, own: &str, others: &[&str]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            let twin = twin_installed(own, &others, &[]);
            version_is_own(name, own, !others.is_empty(), twin, &others, &others, &[])
        };
        // An architecture the other program's name does not spell out, or one against the program's own.
        assert!(!own("Lumen x86", "Lumen (x64)", &["Lumen"]));
        assert!(!own("Lumen x64", "Lumen Pro", &["Lumen"]));
        assert!(!own("Lumen 2023 x64", "Lumen 2023 Pro", &["Lumen 2023"]));
        assert!(own("Glide x64", "Glide", &["Glide Studio"]));
        // A version written to another precision.
        assert!(!own("Lumen 3.5", "Lumen 3", &["Lumen 3.5.2"]));
        assert!(!own("Lumen 3.5.1", "Lumen 3", &["Lumen 3.5"]));
        assert!(!own("Lumen 2023.1", "Lumen 2023 Pro", &["Lumen 2023"]));
        // A name no other program has stays the program's.
        assert!(own("Lumen", "Lumen", &["Lumen Viewer"]));
        assert!(own(
            "Lumen 2023 x64",
            "Lumen 2023 (64-bit)",
            &["Lumen 2023 SDK"]
        ));
        // Every word of "Lumen 2023" stands in the SDK's name, so it is the SDK's as much.
        assert!(!own(
            "Lumen 2023",
            "Lumen 2023 (64-bit)",
            &["Lumen 2023 SDK"]
        ));
        // Only the twin itself caps the program's own name; an edition, `pro` being noise, is one.
        assert!(own(
            "Lumen 2023",
            "Lumen 2023",
            &["Lumen 2024", "Lumen 2023 Studio"]
        ));
        assert!(!own(
            "Lumen 2023",
            "Lumen 2023",
            &["Lumen 2024", "Lumen 2023 Pro"]
        ));
        assert!(!own("Lumen 2.1", "Lumen 2.1", &["Lumen 2.1.0"]));
        assert!(!own("Lumen", "Lumen", &["Lumen (User)"]));
        assert!(!own("Lumen", "Lumen", &["Lumen for jdoe"]));
    }

    #[test]
    fn an_app_id_of_another_installed_program_is_named_another() {
        let others = vec!["Lumen".to_string()];
        assert!(names_another("lumen", "Lumen Pro", &others, &others, &[]));
        assert!(!names_another(
            "lumen pro",
            "Lumen Pro",
            &others,
            &others,
            &[]
        ));
        assert!(!names_another(
            "lumenpro",
            "Lumen Pro",
            &others,
            &others,
            &[]
        ));
        assert!(!names_another("lumen", "Lumen Pro", &[], &[], &[]));
        assert!(!names_another("", "Lumen Pro", &others, &others, &[]));
    }

    #[test]
    fn a_folder_name_cut_down_to_one_word_is_found() {
        let w = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        // "Halvern Photo Studio" by Halvern Studio at D:\Photo.
        assert!(cut_to_one_word(
            &w("photo"),
            &w("halvern photo studio"),
            &w("photo")
        ));
        // "Halvern Photo" by Halvern at D:\Photo.
        assert!(cut_to_one_word(
            &w("photo"),
            &w("halvern photo"),
            &w("photo")
        ));
        // "Example Games" by Example at D:\Games.
        assert!(cut_to_one_word(
            &w("games"),
            &w("example games"),
            &w("games")
        ));
        // The whole name, or a name of one word, is not cut down.
        assert!(!cut_to_one_word(
            &w("halvern photo"),
            &w("halvern photo"),
            &w("photo")
        ));
        assert!(!cut_to_one_word(
            &w("photo studio"),
            &w("photo studio"),
            &w("photo studio")
        ));
        assert!(!cut_to_one_word(&w("lumen"), &w("lumen"), &w("lumen")));
        assert!(!cut_to_one_word(&[], &w("halvern photo"), &w("photo")));
        // Another word beside the one left is no word of the name either.
        assert!(cut_to_one_word(
            &w("old games"),
            &w("example games"),
            &w("games")
        ));
        assert!(cut_to_one_word(
            &w("photo studio"),
            &w("halvern photo"),
            &w("photo")
        ));
        assert!(cut_to_one_word(
            &w("photo backup"),
            &w("halvern photo studio"),
            &w("photo")
        ));
        // A publisher word too short to count as a token still makes the name longer.
        assert!(cut_to_one_word(&w("games"), &w("xy games"), &w("games")));
        assert!(!cut_to_one_word(
            &w("halvern photo backup"),
            &w("halvern photo"),
            &w("photo")
        ));
    }

    #[test]
    fn only_the_whole_publisher_or_its_leading_word_proves_a_brand() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        // "Backup Wizard" by Nordlicht Labs: `backup` is a word of the program's name.
        assert!(!brand_names_publisher("backup", &words("nordlicht labs")));
        assert!(!brand_names_publisher("backup", &words("nordlicht backup")));
        assert!(!brand_names_publisher("backup", &words("backupland")));
        assert!(!brand_names_publisher("light", &words("nordlicht labs")));
        assert!(!brand_names_publisher("nord", &words("nordlicht labs")));
        assert!(brand_names_publisher("nordlicht", &words("nordlicht labs")));
        assert!(brand_names_publisher(
            "nordlichtlabs",
            &words("nordlicht labs")
        ));
        // Written apart, with a generic word after it.
        assert!(brand_names_publisher(
            "brightway",
            &words("bright way software")
        ));
        assert!(brand_names_publisher("brightway", &words("brightway")));
        assert!(brand_names_publisher(
            "bright",
            &words("bright way software")
        ));
        assert!(!brand_names_publisher("games", &words("games workshop")));
        // A dotted company form leaves letters behind; a leading "The" is no word of the name.
        assert!(brand_names_publisher("brightway", &words("bright way b v")));
        // "Bright Way GmbH & Co. KG" as `company_words` leaves it.
        assert!(brand_names_publisher("brightway", &words("bright way kg")));
        assert!(brand_names_publisher("nordlicht", &words("the nordlicht")));
        assert!(!brand_names_publisher(
            "backup",
            &words("the nordlicht backup")
        ));
    }

    #[test]
    fn a_publisher_written_apart_carries_the_brand_joined() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        assert!(carries_joined(&words("bright way software"), "brightway"));
        assert!(carries_joined(&words("the bright way"), "brightway"));
        assert!(carries_joined(&words("brightway software"), "brightway"));
        assert!(carries_joined(&words("brightwaysoft"), "brightway"));
        assert!(!carries_joined(&words("halvern notes"), "brightway"));
        assert!(!carries_joined(&words("bright day software"), "brightway"));
        assert!(!carries_joined(&words("casanova player"), "nova"));
        assert!(!carries_joined(&[], "brightway"));
    }

    #[test]
    fn an_uninstaller_or_icon_tells_where_another_program_is() {
        let own = vec![r"c:\program files\lumen\uninst.exe".to_string()];
        let quill = r"c:\program files\lumen\plugins\quill\uninst.exe";
        assert!(file_tells_folder(quill, &own, false));
        assert!(file_tells_folder(
            r"c:\program files\lumen\plugins\quill\quill.ico",
            &own,
            false
        ));
        // The removed program's own uninstaller, repeated by another entry, says nothing.
        assert!(!file_tells_folder(
            r"c:\program files\lumen\uninst.exe",
            &own,
            false
        ));
        // Nor does a program of Windows, a bare name or a file at a drive's root.
        assert!(!file_tells_folder(
            r"c:\windows\system32\msiexec.exe",
            &own,
            true
        ));
        assert!(!file_tells_folder("msiexec.exe", &own, false));
        assert!(!file_tells_folder(r"d:\uninst.exe", &own, false));
    }

    #[test]
    fn a_twin_installed_caps_the_programs_own_name() {
        let own = |name: &str, own: &str, others: &[&str]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            let twin = twin_installed(own, &others, &[]);
            version_is_own(name, own, !others.is_empty(), twin, &others, &others, &[])
        };
        // One copy per user and one per machine.
        assert!(twin_installed("Lumen", &["Lumen".to_string()], &[]));
        assert!(!own("Lumen", "Lumen", &["Lumen"]));
        assert!(!own("lumen", "Lumen", &["Lumen"]));
        assert!(!own("Lumen", "Lumen", &["Lumen 5.2"]));
        assert!(!own("Lumen 2023", "Lumen 2023", &["Lumen 2023 (x64)"]));
        // A version or architecture the other copy lacks still sets the program apart.
        assert!(own("Lumen 2023", "Lumen 2023", &["Lumen 2024"]));
        assert!(own("Lumen x64", "Lumen (x64)", &["Lumen (x86)"]));
        // Another product that carries the name is no twin; an edition is one, `pro` being noise.
        assert!(!twin_installed("Lumen", &["Lumen Studio".to_string()], &[]));
        assert!(own("Lumen", "Lumen", &["Lumen Studio"]));
        assert!(twin_installed("Lumen", &["Lumen Pro".to_string()], &[]));
        assert!(!own("Lumen", "Lumen", &["Lumen Pro"]));
        assert!(own("Lumen", "Lumen", &[]));
    }

    /// Is `name` the removed program `own`'s, beside the installed `others`, all by Brightway?
    fn own_beside(name: &str, own: &str, others: &[&str]) -> bool {
        let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
        let publisher = vec!["brightway".to_string()];
        let twin = twin_installed(own, &others, &publisher);
        version_is_own(
            name,
            own,
            !others.is_empty(),
            twin,
            &others,
            &others,
            &publisher,
        )
    }

    #[test]
    fn another_copy_whose_name_is_not_nearly_equal_takes_the_proof() {
        for (removed, stays) in OTHER_COPY_ROWS {
            assert!(
                !own_beside("Lumen", removed, &[stays]),
                "Brightway\\Lumen for {removed} beside {stays}"
            );
        }
        for (removed, stays) in OWN_NAME_ROWS {
            assert!(
                own_beside(removed, removed, &[stays]),
                "{removed} beside {stays}"
            );
        }
        // `Lumen` beside Lumen.NET stays the program's own.
        assert!(own_beside("Lumen", "Lumen", &["Lumen.NET"]));
        assert!(!twin_installed(
            "Lumen",
            &["Lumen.NET".to_string()],
            &["brightway".to_string()]
        ));
        // Every word of the name stands in the other program's name.
        let others = vec!["Lumen (de)".to_string()];
        assert!(names_another("Lumen", "Lumen (en)", &others, &others, &[]));
        assert!(names_another(
            "Lumen",
            "Lumen Pro",
            &["Lumen Home".to_string()],
            &["Lumen Home".to_string()],
            &[]
        ));
        assert!(!names_another(
            "Lumen Pro",
            "Lumen Pro",
            &["Lumen Home".to_string()],
            &["Lumen Home".to_string()],
            &[]
        ));
        assert!(!names_another(
            "Lumen Studio",
            "Lumen",
            &["Lumen Viewer".to_string()],
            &["Lumen Viewer".to_string()],
            &[]
        ));
    }

    #[test]
    fn a_copy_named_by_its_publisher_alone_or_a_namesake_of_another_publisher() {
        let lumen_labs = vec!["lumen".to_string(), "labs".to_string()];
        let brightway = vec!["brightway".to_string()];
        let own = |name: &str, own: &str, others: &[&str], kin: &[&str], publisher: &[String]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            let kin: Vec<String> = kin.iter().map(|o| o.to_string()).collect();
            let twin = twin_installed(own, &others, publisher);
            version_is_own(name, own, true, twin, &others, &kin, publisher)
        };
        // "Lumen" by Lumen Labs, once per user and once per machine: still a twin.
        assert!(twin_installed("Lumen", &["Lumen".to_string()], &lumen_labs));
        assert!(!own("Lumen", "Lumen", &["Lumen"], &["Lumen"], &lumen_labs));
        assert!(!own(
            "Lumen",
            "Lumen",
            &["Lumen (64-bit)"],
            &["Lumen (64-bit)"],
            &lumen_labs
        ));
        // A namesake of another publisher takes only a name of its very words.
        assert!(own(
            "Lumen",
            "Lumen (x64)",
            &["Lumen Viewer"],
            &[],
            &brightway
        ));
        assert!(own(
            "Lumen",
            "Brightway Lumen",
            &["Lumen Viewer"],
            &[],
            &brightway
        ));
        assert!(!own(
            "Lumen",
            "Lumen (x64)",
            &["Lumen Viewer"],
            &["Lumen Viewer"],
            &brightway
        ));
        // The own full name, the publisher's words aside, stays the program's.
        assert!(own(
            "Lumen 2",
            "Brightway Lumen 2",
            &["Brightway Lumen 2.5"],
            &["Brightway Lumen 2.5"],
            &brightway
        ));
        assert!(own(
            "Brightway Lumen 2",
            "Brightway Lumen 2",
            &["Brightway Lumen 2.5"],
            &["Brightway Lumen 2.5"],
            &brightway
        ));
        // ... unless a copy carries it: Brightway Lumen beside Lumen.
        assert!(!own(
            "Lumen",
            "Brightway Lumen",
            &["Lumen"],
            &["Lumen"],
            &brightway
        ));
        // Two letters that are a word of a name are no language.
        for other in ["Lumen AI", "Lumen Go", "Lumen VR"] {
            assert!(
                !twin_installed("Lumen", &[other.to_string()], &brightway),
                "{other}"
            );
            assert!(
                own("Lumen", "Lumen", &[other], &[other], &brightway),
                "{other}"
            );
        }
        assert!(!twin_installed(
            "AutoCAD 2024 - English",
            &["AutoCAD LT 2024 - English".to_string()],
            &[]
        ));
    }

    #[test]
    fn a_folder_inside_another_programs_install_folder_is_no_proof() {
        let others = vec![r"c:\program files\brightway\lumen 2024".to_string()];
        let inside = r"c:\program files\brightway\lumen 2024\plugins";
        assert!(inside_other_install(inside, &[], &others));
        assert!(inside_other_install(
            r"c:\program files\brightway\lumen 2024",
            &[],
            &others
        ));
        assert!(!inside_other_install(
            r"c:\program files\brightway\lumen 2023",
            &[],
            &others
        ));
        assert!(!inside_other_install(
            r"c:\program files\brightway\lumen 20245",
            &[],
            &others
        ));
        // The program's own recorded folder inside the other's stays its own.
        let host = vec![r"c:\host".to_string()];
        assert!(!inside_other_install(
            r"c:\host\plugins\x\data",
            &[r"c:\host\plugins\x".to_string()],
            &host
        ));
        assert!(inside_other_install(
            r"c:\host\other",
            &[r"c:\host\plugins\x".to_string()],
            &host
        ));
        assert!(inside_other_install(
            r"c:\host\x",
            &[r"c:\host".to_string()],
            &host
        ));
    }

    #[test]
    fn a_path_with_doubled_separators_is_read_as_windows_reads_it() {
        assert_eq!(
            single_separators(r"c:\\program files\\lumen studio\\x.exe"),
            r"c:\program files\lumen studio\x.exe"
        );
        assert_eq!(
            single_separators(r"c:\program files\\\lumen"),
            r"c:\program files\lumen"
        );
        assert_eq!(single_separators(r"\\host\share\\a"), r"\\host\share\a");
        assert_eq!(single_separators(r"\\\\host\\share"), r"\\host\share");
        assert_eq!(single_separators(r"\\?\c:\a\\b"), r"\\?\c:\a\b");
        assert_eq!(single_separators(r"c:\a\b"), r"c:\a\b");
        // Such a path inside another program's folder is inside it.
        let others = vec![r"c:\program files\brightway\lumen studio".to_string()];
        let doubled = r"c:\\program files\\brightway\\lumen studio\\studio.exe";
        assert!(inside_other_install(
            &single_separators(doubled),
            &[],
            &others
        ));
    }

    #[test]
    fn a_piece_of_the_publishers_name_is_no_proof() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        let example = words("example games");
        assert!(!names_publisher("Games", &example));
        assert!(!names_publisher("Game", &example));
        assert!(!names_publisher("Exam", &example));
        assert!(names_publisher("Example", &example));
        assert!(names_publisher("Example Games", &example));
        assert!(names_publisher("ExampleGames", &example));
        let generic = words("games workshop");
        assert!(!names_publisher("Games", &generic));
        assert!(names_publisher("Games Workshop", &generic));
        assert!(names_publisher("Belko", &words("belko software")));
        assert!(names_publisher("BelkoSoftware", &words("belko software")));
    }
}
