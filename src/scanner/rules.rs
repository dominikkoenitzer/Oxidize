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
/// "Lumen" for "Lumen 2023".
pub(super) fn version_is_own(name: &str, own: &str, name_in_use: bool) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_version_is_another_program() {
        assert!(!version_is_own("Lumen 2024", "Lumen 2023", true));
        assert!(!version_is_own("Lumen 2024", "Lumen 2023", false));
        assert!(!version_is_own("Lumen", "Lumen 2023", true));
        assert!(version_is_own("Lumen 2023", "Lumen 2023", true));
        assert!(version_is_own("Lumen 2023 x64", "Lumen 2023", true));
        assert!(version_is_own("Lumen2023", "Lumen 2023", true));
        assert!(version_is_own("Lumen", "Lumen 2023", false));
        assert!(version_is_own("Glide 2.1", "Glide", false));
        assert!(version_is_own("Glide v2.1", "Glide 2.1", true));
        assert!(!version_is_own("Glide 2.1", "Glide", true));
        assert!(version_is_own("Lumen 2023", "Lumen 2023 (64-bit)", true));
        assert!(version_is_own("Glide 2.1", "Glide (64-bit)", false));
        assert!(version_is_own("Glide 2.1", "Glide 32 bit", false));
        assert!(version_is_own("Lumen 2.1", "Lumen 2.1.0", false));
        assert!(version_is_own("Lumen 2", "Lumen 2.1.3", false));
        assert!(version_is_own("Lumen 2.1.3", "Lumen 2.1", true));
        assert!(!version_is_own("Lumen 2", "Lumen 2.1.3", true));
        assert!(!version_is_own("Lumen 2.2", "Lumen 2.1.3", false));
        assert!(!version_is_own("Lumen 20", "Lumen 2", false));
        assert!(version_is_own("Glide x64", "Glide", false));
        assert!(version_is_own("Glide x64", "Glide", true));
        assert!(version_is_own("Glide", "Glide", true));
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
