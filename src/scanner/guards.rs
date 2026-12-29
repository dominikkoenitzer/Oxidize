//! Which folders no removal may take. Everything here reads only names, in the form `resolve_for_guard` gives: lower case, `\` between the parts, none at the end.

/// The folders Windows itself makes at the root of a drive.
const ROOT_NAMES: &[&str] = &[
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "windows",
];

/// The folders an account's profile holds, named as Windows makes them. Another account's own answer, where it moved one of them, can only be read while its settings are loaded.
const PROFILE_FOLDERS: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Pictures",
    "Music",
    "Videos",
    "OneDrive",
    "Saved Games",
    "Contacts",
    "Favorites",
    "Links",
    "Searches",
    "3D Objects",
    ".config",
    "AppData",
    r"AppData\Roaming",
    r"AppData\Local",
    r"AppData\LocalLow",
    r"AppData\Local\Temp",
    r"AppData\Local\Packages",
    r"AppData\Local\Programs",
];

/// Those of them a person keeps files in.
pub(crate) const PERSONS_FOLDERS: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Pictures",
    "Music",
    "Videos",
    "OneDrive",
];

/// The folder in an account's profile where Oxidize keeps the backups.
pub(super) const OWN_FOLDER: &str = r"AppData\Local\Oxidize";

/// The profile folder `profile` and the folders in it that are the account's.
pub(super) fn profile_folders(profile: &str) -> Vec<String> {
    let profile = profile.trim_end_matches(['\\', '/']);
    std::iter::once(profile.to_string())
        .chain(PROFILE_FOLDERS.iter().map(|f| format!(r"{profile}\{f}")))
        .collect()
}

/// A folder as an account's settings write it, `%USERPROFILE%\Documents`, read for the account with the profile `profile`. None when it is written with another variable, whose value is this process's and not that account's.
pub(crate) fn in_profile(text: &str, profile: &str) -> Option<String> {
    const VAR: &str = "%USERPROFILE%";
    let full = match text.get(..VAR.len()) {
        Some(head) if head.eq_ignore_ascii_case(VAR) => format!("{profile}{}", &text[VAR.len()..]),
        _ => text.to_string(),
    };
    // A name between two percent signs is a variable; what holds a separator is two folder names with a `%` each.
    let parts: Vec<&str> = full.split('%').collect();
    let names_variable = parts
        .get(1..parts.len().saturating_sub(1))
        .is_some_and(|names| {
            names
                .iter()
                .any(|n| !n.is_empty() && !n.contains(['\\', '/']))
        });
    (!full.is_empty() && !names_variable).then_some(full)
}

/// Is `s` a drive root, or a share root `\\server\share`?
pub(super) fn volume_root(s: &str) -> bool {
    s.len() <= 3 || share_root(s)
}

/// Is `s` a share root `\\server\share`?
pub(super) fn share_root(s: &str) -> bool {
    s.strip_prefix("\\\\")
        .is_some_and(|r| r.split('\\').filter(|part| !part.is_empty()).count() <= 2)
}

/// Is `s` named as Windows names one of its own folders, right at the root of a drive or a share?
fn named_as_a_root(s: &str) -> bool {
    s.rsplit_once('\\')
        .is_some_and(|(above, name)| ROOT_NAMES.contains(&name) && volume_root(above))
}

/// Does `dir` hold `other`, somewhere below it?
fn holds(dir: &str, other: &str) -> bool {
    other
        .strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// The folders to keep, as names.
#[derive(Default)]
pub(super) struct Kept {
    /// Nothing in or below these goes: the Windows folder and Oxidize's own.
    pub trees: Vec<String>,
    /// These folders themselves: this account's, and the ones Windows keeps for the machine.
    pub exact: Vec<String>,
    /// The other accounts' profiles and the folders in them.
    pub others: Vec<String>,
}

impl Kept {
    /// Is `s` itself a folder Windows or Oxidize keeps, a whole drive or one of `roots`? Such a folder recorded as an install folder says nothing of what is in it.
    pub fn is_kept(&self, s: &str, roots: &[String]) -> bool {
        volume_root(s)
            || self.trees.iter().any(|g| s == g || holds(g, s))
            || self.exact.iter().chain(roots).any(|g| s == g)
    }

    /// May `s` never go: is it a kept folder, or does it hold one anywhere below it?
    pub fn is_protected(&self, s: &str, roots: &[String]) -> bool {
        self.is_kept(s, roots)
            || named_as_a_root(s)
            || self.others.iter().any(|g| s == g)
            || self
                .trees
                .iter()
                .chain(&self.exact)
                .chain(&self.others)
                .chain(roots)
                .any(|g| holds(s, g))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = r"c:\users\mara";

    fn kept(more: &[&str]) -> Kept {
        let lower = |v: Vec<String>| v.iter().map(|s| s.to_lowercase()).collect::<Vec<_>>();
        let mut exact = lower(profile_folders(OWN));
        exact.extend(more.iter().map(|s| s.to_string()));
        Kept {
            trees: vec![
                r"c:\windows".to_string(),
                r"c:\users\mara\appdata\local\oxidize".to_string(),
            ],
            exact,
            others: lower(profile_folders(r"E:\Accounts\Ilse")),
        }
    }

    #[test]
    fn a_folder_that_holds_a_kept_folder_is_protected() {
        for held in [
            r"d:\lumen\documents",
            r"d:\lumen\desktop",
            r"d:\lumen\pictures",
            r"d:\lumen\cloud folder",
            r"d:\lumen\data\mara\documents",
        ] {
            let k = kept(&[held]);
            assert!(k.is_protected(r"d:\lumen", &[]), "{held}");
            assert!(k.is_protected(held, &[]), "{held}");
            // It is recorded as before: only what goes whole is asked more.
            assert!(!k.is_kept(r"d:\lumen", &[]), "{held}");
        }
        let k = kept(&[r"d:\lumen\data\documents"]);
        assert!(k.is_protected(r"d:\lumen\data", &[]));
        assert!(!k.is_protected(r"d:\lumen\bin", &[]));
        // A folder in a kept one is only a folder.
        assert!(!k.is_protected(r"d:\lumen\data\documents\lumen", &[]));
    }

    #[test]
    fn a_name_that_only_begins_alike_holds_nothing() {
        let k = kept(&[r"d:\lumenary\documents"]);
        assert!(!k.is_protected(r"d:\lumen", &[]));
        assert!(k.is_protected(r"d:\lumenary", &[]));
    }

    #[test]
    fn another_accounts_profile_is_protected_with_its_folders() {
        let k = kept(&[]);
        for s in [
            r"e:\accounts",
            r"e:\accounts\ilse",
            r"e:\accounts\ilse\documents",
            r"e:\accounts\ilse\appdata\local",
        ] {
            assert!(k.is_protected(s, &[]), "{s}");
        }
        assert!(!k.is_protected(r"e:\accounts\ilse\documents\lumen", &[]));
        assert!(!k.is_protected(r"e:\accounts\ilse\appdata\local\lumen", &[]));
        assert!(!k.is_protected(r"e:\accounts\ilsebill", &[]));
    }

    #[test]
    fn an_accounts_setting_is_read_for_that_account() {
        let read = |text| in_profile(text, r"E:\Accounts\Ilse");
        assert_eq!(
            read(r"%UserProfile%\Documents").as_deref(),
            Some(r"E:\Accounts\Ilse\Documents")
        );
        assert_eq!(
            read(r"D:\Lumen\Documents").as_deref(),
            Some(r"D:\Lumen\Documents")
        );
        assert_eq!(read(r"%APPDATA%\Templates"), None);
        assert_eq!(read(""), None);
        assert_eq!(read("äöüäöüäöü"), Some("äöüäöüäöü".to_string()));
    }

    #[test]
    fn a_percent_sign_in_a_folder_name_is_no_variable() {
        let read = |text| in_profile(text, r"E:\Accounts\Ilse");
        assert_eq!(
            read(r"D:\100% Ilse\Documents").as_deref(),
            Some(r"D:\100% Ilse\Documents")
        );
        assert_eq!(
            read(r"%USERPROFILE%\Docs 100%").as_deref(),
            Some(r"E:\Accounts\Ilse\Docs 100%")
        );
        assert_eq!(
            read(r"D:\100% Ilse\Docs 100%").as_deref(),
            Some(r"D:\100% Ilse\Docs 100%")
        );
        assert_eq!(read(r"D:\100% Ilse\%TEMP%\x"), None);
        assert_eq!(read(r"D:\Rates%TEMP%\Docs"), None);
    }

    #[test]
    fn a_folder_that_holds_a_whole_tree_is_protected() {
        let k = Kept {
            trees: vec![r"d:\portable\data\oxidize".to_string()],
            ..Kept::default()
        };
        assert!(k.is_protected(r"d:\portable", &[]));
        assert!(k.is_protected(r"d:\portable\data", &[]));
        assert!(k.is_protected(r"d:\portable\data\oxidize\backups\one", &[]));
        assert!(!k.is_protected(r"d:\portable\lumen", &[]));
    }

    #[test]
    fn a_root_of_windows_is_protected_on_every_drive() {
        let k = kept(&[]);
        for name in [
            "program files",
            "program files (x86)",
            "programdata",
            "users",
            "windows",
        ] {
            assert!(k.is_protected(&format!(r"d:\{name}"), &[]), "{name}");
            assert!(
                k.is_protected(&format!(r"\\server\share\{name}"), &[]),
                "{name}"
            );
            // Deeper down it is a folder like any other, and so is what lies in it.
            assert!(!k.is_protected(&format!(r"d:\lumen\{name}"), &[]), "{name}");
            assert!(!k.is_protected(&format!(r"d:\{name}\lumen"), &[]), "{name}");
        }
        assert!(!k.is_protected(r"d:\program files lumen", &[]));
    }

    #[test]
    fn a_folder_that_holds_a_scan_root_is_protected() {
        let roots = [r"d:\menus\programs".to_string()];
        let k = kept(&[]);
        assert!(k.is_protected(r"d:\menus\programs", &roots));
        assert!(k.is_protected(r"d:\menus", &roots));
        assert!(!k.is_protected(r"d:\menus\programs\lumen", &roots));
    }

    #[test]
    fn an_ordinary_install_folder_is_as_before() {
        let k = kept(&[]);
        for s in [
            r"c:\program files\lumen",
            r"d:\lumen",
            r"c:\users\mara\appdata\local\programs\lumen",
            r"c:\users\mara\appdata\local\oxidize tools",
            r"\\server\share\lumen",
        ] {
            assert!(!k.is_protected(s, &[]), "{s}");
        }
        for s in ["c:", "c:\\", r"\\server\share", r"c:\windows\system32"] {
            assert!(k.is_protected(s, &[]), "{s}");
        }
    }
}
