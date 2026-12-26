//! The protected lists read once, so that many paths are told as `verdict` tells one: by name and by file id.

use std::path::{Path, PathBuf};

use super::by_id::{self, Ask, Chain, Entry, Folders, Told};
use super::{file_id, id_chain, key_of, Protected, Verdict};
use crate::util;

type IdOf = fn(&Path) -> std::io::Result<super::FileId>;

/// How the note on an entry that cannot be checked ends.
const NOTE_END: &str = ", so files that could be in it are kept.";

/// The lists with the ids of their entries, read once; each folder's id is looked up once, a file's never.
pub struct Checker {
    entries: Vec<Entry>,
    /// Whether an entry exists, so that ids can tell anything.
    by_id: bool,
    folders: Folders<IdOf>,
}

impl Checker {
    /// The entries of `lists`, each once, with their ids looked up now.
    pub fn new(lists: &[&Protected]) -> Self {
        let mut entries: Vec<Entry> = Vec::new();
        for written in lists.iter().flat_map(|l| l.entries()) {
            let path = PathBuf::from(util::expand_env_vars(
                written.trim().trim_matches('"').trim(),
            ));
            let key = key_of(&path);
            if entries.iter().any(|e| e.key == key) {
                continue;
            }
            let chain = id_chain(&path);
            let folder = chain.as_ref().ok().and_then(|_| path.parent().map(file_id));
            // Run as administrator, a `subst` or mapped drive of the user's session is not there.
            let ids = by_id::entry_ids(written, &key, chain, folder, || {
                crate::safety::is_elevated() && !crate::system::volume_available(&path)
            });
            entries.push(Entry {
                written: written.clone(),
                key,
                ids,
            });
        }
        let by_id = entries.iter().any(|e| matches!(e.ids, Ok(Some(_))));
        Checker {
            entries,
            by_id,
            folders: Folders::new(file_id as IdOf),
        }
    }

    /// The note said once per run for each entry that cannot be checked, which keeps every file.
    pub fn notes(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter_map(|e| e.ids.as_ref().err())
            .map(|why| format!("{}{}{NOTE_END}", why[..1].to_uppercase(), &why[1..]))
            .collect()
    }

    /// Is `note` one of `notes`?
    pub fn is_note(note: &str) -> bool {
        note.starts_with("The protected entry ") && note.ends_with(NOTE_END)
    }

    /// What the lists say of deleting the file `path`, whose key is `key`.
    pub fn file(&mut self, path: &Path, key: &str) -> Verdict {
        self.tell(path, key, Ask::File)
    }

    /// What they say of entering the folder `path` to empty it: is it an entry, or inside one?
    pub fn inside(&mut self, path: &Path, key: &str) -> Verdict {
        self.tell(path, key, Ask::Inside)
    }

    /// What they say of removing the folder `path` as a whole.
    pub fn folder(&mut self, path: &Path, key: &str) -> Verdict {
        self.tell(path, key, Ask::Whole)
    }

    fn tell(&mut self, path: &Path, key: &str, ask: Ask) -> Verdict {
        if self.entries.is_empty() {
            return Verdict::Free;
        }
        let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let dir = if ask == Ask::File {
            full.parent()
        } else {
            Some(full.as_path())
        };
        let gone = Chain::Gone;
        let chain = match dir {
            Some(dir) if self.by_id => self.folders.chain(dir),
            _ => &gone,
        };
        let name = full
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        match by_id::tell(key, &name, chain, ask, &self.entries) {
            Told::Free => Verdict::Free,
            Told::Listed(entry) => Verdict::Listed(entry),
            Told::Unsure(why) => Verdict::Unsure(format!("{} is kept: {why}.", path.display())),
        }
    }
}
