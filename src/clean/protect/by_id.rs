//! Telling many paths against the protected list by name and by file id, each folder's id looked up once: plain functions.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A volume serial number and a file index, as `rule::FileId`.
type Id = (u32, u64);

/// The ids of a listed entry that exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryIds {
    /// Its own id, then those of the folders above it that can be read, nearest first.
    pub chain: Vec<Id>,
    /// The id of the folder it lies in, when that can be read.
    pub folder: Option<Id>,
    /// Its last part as compared: lower case, no trailing dots or spaces.
    pub name: String,
}

/// One entry of the list as it is compared.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    /// As the user wrote it.
    pub written: String,
    /// Its key, as `protect::key_of` gives it.
    pub key: String,
    /// Its ids; None when it is not there, so its name alone counts; the reason when it cannot be checked.
    pub ids: Result<Option<EntryIds>, String>,
}

/// What is asked of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ask {
    /// A file goes: is it an entry, or inside one?
    File,
    /// A folder is entered and emptied: is it an entry, or inside one?
    Inside,
    /// A folder goes as a whole: is it an entry, inside one, or does it hold one?
    Whole,
}

/// What the list says of a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Told {
    Free,
    /// The entry, as written.
    Listed(String),
    /// Why it cannot be told.
    Unsure(String),
}

/// What the ids of a folder are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Chain {
    /// Its own id, then those of the folders above it that can be read, nearest first.
    Ids(Vec<Id>),
    /// It is not there.
    Gone,
    /// Its own id cannot be read, and why.
    Unreadable(String),
}

/// The last part of a path as compared: lower case, no trailing dots or spaces.
pub(crate) fn name_key(name: &str) -> String {
    name.to_lowercase().trim_end_matches(['.', ' ']).to_string()
}

/// An entry's ids from its look-ups, or why it cannot be checked; only "not found" counts as missing, and as administrator not even that when `drive_gone_as_admin` says its drive is not there.
pub(crate) fn entry_ids(
    written: &str,
    key: &str,
    chain: std::io::Result<Vec<Id>>,
    folder: Option<std::io::Result<Id>>,
    drive_gone_as_admin: impl FnOnce() -> bool,
) -> Result<Option<EntryIds>, String> {
    let unsure =
        |e: &std::io::Error| format!("the protected entry {written} cannot be checked ({e})");
    match chain {
        Ok(chain) => {
            let folder = match folder {
                Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(unsure(&e)),
                Some(found) => found.ok(),
                None => None,
            };
            Ok(Some(EntryIds {
                chain,
                folder,
                name: name_key(key.rsplit('\\').next().unwrap_or_default()),
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !drive_gone_as_admin() => Ok(None),
        Err(e) => Err(unsure(&e)),
    }
}

/// Is the key `p` strictly inside the key `dir`?
fn under(p: &str, dir: &str) -> bool {
    p.len() > dir.len() && p.starts_with(dir) && p.as_bytes()[dir.len()] == b'\\'
}

/// The list's answer for a path with key `key` and last part `name`, by name, then by the ids in `chain`: the folder's own for a folder, those of the folder it lies in for a file. A listed single file is known by its folder's id and its name, so no file's own id is needed.
pub(crate) fn tell(key: &str, name: &str, chain: &Chain, ask: Ask, entries: &[Entry]) -> Told {
    let ids = match chain {
        Chain::Ids(ids) => Some(ids.as_slice()),
        Chain::Gone => None,
        Chain::Unreadable(why) => {
            return Told::Unsure(format!(
                "it cannot be checked against the protected list ({why})"
            ))
        }
    };
    let name = name_key(name);
    for entry in entries {
        let k = entry.key.as_str();
        let holds = ask != Ask::Inside && under(k, key);
        if key == k || under(key, k) || holds {
            return Told::Listed(entry.written.clone());
        }
        match &entry.ids {
            Ok(Some(theirs)) => {
                let Some(ids) = ids else { continue };
                let inside = theirs.chain.first().is_some_and(|own| ids.contains(own));
                let by_id = match ask {
                    Ask::File => {
                        inside
                            || (theirs.folder.is_some()
                                && theirs.folder == ids.first().copied()
                                && theirs.name == name)
                    }
                    Ask::Inside => inside,
                    Ask::Whole => {
                        inside || ids.first().is_some_and(|own| theirs.chain.contains(own))
                    }
                };
                if by_id {
                    return Told::Listed(entry.written.clone());
                }
            }
            Ok(None) => {}
            Err(why) => return Told::Unsure(why.clone()),
        }
    }
    Told::Free
}

/// The id chains of folders, each folder's own id looked up once through `id_of`.
pub(crate) struct Folders<F> {
    id_of: F,
    known: HashMap<PathBuf, Chain>,
}

impl<F: FnMut(&Path) -> std::io::Result<Id>> Folders<F> {
    pub(crate) fn new(id_of: F) -> Self {
        Folders {
            id_of,
            known: HashMap::new(),
        }
    }

    /// The chain of `dir`; the folders above it come from the same store, and one that cannot be read is passed over.
    pub(crate) fn chain(&mut self, dir: &Path) -> &Chain {
        if !self.known.contains_key(dir) {
            let chain = match (self.id_of)(dir) {
                Ok(id) => {
                    let mut ids = vec![id];
                    let mut at = dir.parent();
                    while let Some(up) = at {
                        if let Chain::Ids(above) = self.chain(up) {
                            ids.extend_from_slice(above);
                            break;
                        }
                        at = up.parent();
                    }
                    Chain::Ids(ids)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Chain::Gone,
                Err(e) => Chain::Unreadable(e.to_string()),
            };
            self.known.insert(dir.to_path_buf(), chain);
        }
        &self.known[dir]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::{Error, ErrorKind};

    const DATA: Id = (7, 100);
    const DRIVE: Id = (7, 5);
    const KEEP: Id = (7, 101);
    const SUB: Id = (7, 102);

    fn listed(written: &str, ids: Option<EntryIds>) -> Entry {
        Entry {
            written: written.to_string(),
            key: written.to_lowercase(),
            ids: Ok(ids),
        }
    }

    /// `C:\Data`, listed.
    fn data() -> Entry {
        listed(
            r"C:\Data",
            Some(EntryIds {
                chain: vec![DATA, DRIVE],
                folder: Some(DRIVE),
                name: "data".into(),
            }),
        )
    }

    /// `C:\Data\Keep.txt`, a single file, listed.
    fn keep_file() -> Entry {
        listed(
            r"C:\Data\Keep.txt",
            Some(EntryIds {
                chain: vec![KEEP, DATA, DRIVE],
                folder: Some(DATA),
                name: "keep.txt".into(),
            }),
        )
    }

    #[test]
    fn a_listed_folder_reached_through_another_letter_is_told_by_its_id() {
        // `S:` is `subst S: C:\Data`: the same folder under another name.
        let entries = [data()];
        let root = Chain::Ids(vec![DATA]);
        let sub = Chain::Ids(vec![SUB, DATA]);
        let told =
            |key: &str, name: &str, chain: &Chain, ask: Ask| tell(key, name, chain, ask, &entries);
        let listed = Told::Listed(r"C:\Data".into());
        assert_eq!(
            told(r"s:\report.log", "report.log", &root, Ask::File),
            listed
        );
        assert_eq!(told(r"s:\sub", "sub", &sub, Ask::Inside), listed);
        assert_eq!(told(r"s:\sub\a.tmp", "a.tmp", &sub, Ask::File), listed);
        assert_eq!(told(r"s:\sub", "sub", &sub, Ask::Whole), listed);
        // Another folder of that drive is free.
        let other = Chain::Ids(vec![(7, 300), DRIVE]);
        assert_eq!(
            told(r"c:\temp\a.tmp", "a.tmp", &other, Ask::File),
            Told::Free
        );
    }

    #[test]
    fn a_listed_single_file_is_known_by_its_folders_id_and_its_name() {
        let entries = [keep_file()];
        // Reached through `S:`, which is `C:\Data`, in any case.
        let folder = Chain::Ids(vec![DATA]);
        for name in ["Keep.txt", "KEEP.TXT", "keep.txt."] {
            assert_eq!(
                tell(
                    &format!(r"s:\{}", name.to_lowercase()),
                    name,
                    &folder,
                    Ask::File,
                    &entries
                ),
                Told::Listed(r"C:\Data\Keep.txt".into()),
                "{name}"
            );
        }
        // A file of that name in another folder is another file.
        let elsewhere = Chain::Ids(vec![(7, 300), DRIVE]);
        assert_eq!(
            tell(
                r"c:\temp\keep.txt",
                "keep.txt",
                &elsewhere,
                Ask::File,
                &entries
            ),
            Told::Free
        );
    }

    #[test]
    fn a_file_beside_a_listed_file_goes_and_their_folder_stays_whole() {
        let entries = [keep_file()];
        let folder = Chain::Ids(vec![DATA]);
        assert_eq!(
            tell(r"s:\other.txt", "other.txt", &folder, Ask::File, &entries),
            Told::Free
        );
        // The folder is emptied around it, never removed as a whole.
        assert_eq!(tell(r"s:", "", &folder, Ask::Inside, &entries), Told::Free);
        assert_eq!(
            tell(r"s:", "", &folder, Ask::Whole, &entries),
            Told::Listed(r"C:\Data\Keep.txt".into())
        );
    }

    #[test]
    fn a_path_that_cannot_be_checked_is_unsure_and_a_missing_entry_counts_by_name() {
        let unreadable = Chain::Unreadable("Access is denied.".into());
        let told = tell(r"c:\temp\a.tmp", "a.tmp", &unreadable, Ask::File, &[data()]);
        assert!(
            matches!(told, Told::Unsure(ref why) if why.contains("Access is denied.")),
            "{told:?}"
        );
        let closed = Entry {
            ids: Err(r"the protected entry D:\Vault cannot be checked (Access is denied.)".into()),
            ..listed(r"D:\Vault", None)
        };
        let free = Chain::Ids(vec![(7, 300), DRIVE]);
        let told = tell(r"c:\temp\a.tmp", "a.tmp", &free, Ask::File, &[closed]);
        assert!(
            matches!(told, Told::Unsure(ref why) if why.contains(r"D:\Vault")),
            "{told:?}"
        );
        // An entry that is not there is told by its name alone.
        let gone = [listed(r"D:\Gone", None)];
        assert_eq!(
            tell(r"d:\gone\x", "x", &free, Ask::File, &gone),
            Told::Listed(r"D:\Gone".into())
        );
        assert_eq!(tell(r"c:\temp\x", "x", &free, Ask::File, &gone), Told::Free);
    }

    #[test]
    fn only_not_found_counts_as_missing_for_an_entry_and_its_folder() {
        let denied = || Error::new(ErrorKind::PermissionDenied, "Access is denied.");
        let gone = || Error::new(ErrorKind::NotFound, "not found");
        let ids = |folder| {
            entry_ids(
                r"C:\Data\Keep.txt",
                r"c:\data\keep.txt",
                Ok(vec![KEEP, DATA]),
                folder,
                || false,
            )
        };
        // A listed file whose folder cannot be read cannot be checked.
        let told = ids(Some(Err(denied())));
        assert!(
            matches!(told, Err(ref why) if why.contains(r"C:\Data\Keep.txt") && why.contains("denied")),
            "{told:?}"
        );
        assert_eq!(ids(Some(Ok(DATA))).unwrap().unwrap().folder, Some(DATA));
        assert_eq!(ids(Some(Ok(DATA))).unwrap().unwrap().name, "keep.txt");
        assert_eq!(ids(Some(Err(gone()))).unwrap().unwrap().folder, None);
        // The entry itself: missing is told by name, closed is unsure, and so is a drive an administrator cannot see.
        assert_eq!(
            entry_ids("D:\\Gone", "d:\\gone", Err(gone()), None, || false),
            Ok(None)
        );
        assert!(entry_ids("D:\\Vault", "d:\\vault", Err(denied()), None, || false).is_err());
        assert!(entry_ids("S:\\Keep", "s:\\keep", Err(gone()), None, || true).is_err());
    }

    #[test]
    fn each_folders_id_is_looked_up_once_for_all_the_files_in_it() {
        // 100 files in 10 folders below /data/cache; every folder up to the root once.
        let asked = Cell::new(0usize);
        let mut folders = Folders::new(|p: &Path| {
            asked.set(asked.get() + 1);
            Ok((7, p.as_os_str().len() as u64))
        });
        for folder in 0..10 {
            for file in 0..10 {
                let path = PathBuf::from(format!("/data/cache/f{folder}/file{file}.tmp"));
                let chain = folders.chain(path.parent().unwrap()).clone();
                assert!(
                    matches!(chain, Chain::Ids(ref ids) if ids.len() == 4),
                    "{chain:?}"
                );
            }
        }
        // f0..f9, /data/cache, /data and /.
        assert_eq!(asked.get(), 13);
    }

    #[test]
    fn a_folder_above_that_cannot_be_read_is_passed_over_and_a_gone_one_is_gone() {
        let mut folders = Folders::new(|p: &Path| match p.to_str().unwrap() {
            "/data/closed" => Err(Error::new(ErrorKind::PermissionDenied, "denied")),
            "/data/closed/gone" => Err(Error::new(ErrorKind::NotFound, "gone")),
            "/data/closed/open" => Ok((7, 3)),
            "/data" => Ok((7, 2)),
            "/" => Ok((7, 1)),
            other => panic!("{other}"),
        });
        assert_eq!(
            folders.chain(Path::new("/data/closed/open")),
            &Chain::Ids(vec![(7, 3), (7, 2), (7, 1)])
        );
        assert_eq!(folders.chain(Path::new("/data/closed/gone")), &Chain::Gone);
        assert!(matches!(
            folders.chain(Path::new("/data/closed")),
            Chain::Unreadable(_)
        ));
    }
}
