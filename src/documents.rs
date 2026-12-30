//! A person's own documents in a program's data folder. No removal takes them with the rest: they are named by themselves, and go only when they were asked about by themselves.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result};

use crate::model::{Leftover, LeftoverKind};
use crate::{scanner, util};

/// One document a removal leaves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Document {
    pub path: PathBuf,
    pub bytes: u64,
    /// When it was last changed: a yes holds only for the file as it was named.
    pub modified: Option<SystemTime>,
}

/// What the removal does with one file or folder.
#[derive(Debug, Default)]
pub(crate) struct Split {
    /// What goes, each piece whole. The item itself when it holds no document.
    pub goes: Vec<(LeftoverKind, PathBuf)>,
    /// The documents that stay.
    pub stay: Vec<Document>,
}

/// Does `path` lie where programs keep their data: in the AppData of any account, or in ProgramData?
pub(crate) fn in_data_folder(path: &Path) -> bool {
    let under = |p: &Path| {
        p.components()
            .any(|c| c.as_os_str().eq_ignore_ascii_case("AppData"))
            || ["LOCALAPPDATA", "APPDATA", "ProgramData"]
                .iter()
                .filter_map(|name| scanner::env_dir(name))
                .any(|dir| crate::system::path_under(p, &dir))
    };
    under(path) || std::fs::canonicalize(path).is_ok_and(|real| under(&real))
}

/// Part `item` into what goes and the documents that stay. Read right before the removal, so a document that came after the question stays too. After a yes to its documents only those go: what else is there came after the first removal, and nobody was shown it.
pub(crate) fn split(item: &Leftover) -> Result<Split> {
    let path = PathBuf::from(&item.path);
    let whole = Split {
        goes: vec![(item.kind, path.clone())],
        stay: Vec::new(),
    };
    let is_path = matches!(item.kind, LeftoverKind::File | LeftoverKind::Directory);
    let Some(meta) = path.symlink_metadata().ok().filter(|_| is_path) else {
        return Ok(whole);
    };
    if meta.is_symlink() || !in_data_folder(&path) {
        return Ok(whole);
    }
    let mut parts = Split::default();
    if !meta.is_dir() {
        sort_file(path, &mut parts)?;
    } else if !sort_folder(&path, &mut parts)? && item.agreed.is_none() {
        return Ok(whole);
    }
    if let Some(agreed) = &item.agreed {
        let (goes, stay) = parts.stay.into_iter().partition(|d| agreed.contains(d));
        let goes: Vec<Document> = goes;
        parts.goes = goes
            .into_iter()
            .map(|d| (LeftoverKind::File, d.path))
            .collect();
        parts.stay = stay;
    }
    Ok(parts)
}

/// The folders of a Store app's data that hold nothing but caches and what is temporary, named one by one: `AC` and `LocalCache` as a whole are where a program in a package keeps its real data. A folder too many here costs a person's file.
fn is_app_cache(below: &[String]) -> bool {
    let below: Vec<&str> = below.iter().map(String::as_str).collect();
    match below.as_slice() {
        ["tempstate", ..] | ["localcache", "local", "temp", ..] => true,
        ["ac", "temp" | "inetcache" | "inetcookies" | "inethistory", ..] => true,
        ["ac" | "localcache", name, ..] => scanner::content::made_anew(name),
        _ => false,
    }
}

/// The documents of a person's in the data folder of a Store app, which Windows deletes with the app. A link is looked into, as an app that was moved to another drive keeps its data behind one. An error when anything cannot be read.
pub fn in_app_data(folder: &Path) -> Result<Vec<Document>> {
    let whole = std::fs::canonicalize(folder)
        .with_context(|| format!("{} could not be looked into", folder.display()))?;
    let mut found = Vec::new();
    let mut seen = BTreeSet::from([whole]);
    let mut open = vec![(folder.to_path_buf(), Vec::<String>::new())];
    while let Some((dir, below)) = open.pop() {
        let look = || format!("{} could not be looked into", dir.display());
        for entry in std::fs::read_dir(&dir).with_context(look)? {
            let entry = entry.with_context(look)?;
            let path = entry.path();
            let mut names = below.clone();
            names.push(entry.file_name().to_string_lossy().to_lowercase());
            let is_folder = !entry.file_type().with_context(look)?.is_file();
            if is_folder && is_app_cache(&names) {
                continue;
            }
            let there = || format!("{} could not be looked into", path.display());
            let meta = std::fs::metadata(&path).with_context(there)?;
            if meta.is_dir() {
                // Each folder once, however many links lead to it, so a circle ends.
                if seen.insert(std::fs::canonicalize(&path).with_context(there)?) {
                    open.push((path, names));
                }
            } else if scanner::content::persons_kind(&entry.file_name().to_string_lossy()) {
                found.push(Document {
                    path,
                    bytes: meta.len(),
                    modified: meta.modified().ok(),
                });
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Put one file where it belongs. Says whether it is a document.
fn sort_file(path: PathBuf, parts: &mut Split) -> Result<bool> {
    let meta = path
        .symlink_metadata()
        .with_context(|| format!("looking at {}", path.display()))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // Of a link only the link goes, never the file it leads to.
    let document = !meta.is_symlink() && scanner::content::persons_kind(&name);
    if document {
        parts.stay.push(Document {
            path,
            bytes: meta.len(),
            modified: meta.modified().ok(),
        });
    } else {
        parts.goes.push((LeftoverKind::File, path));
    }
    Ok(document)
}

/// Part what is in `dir`. Says whether there is a document in it; without one nothing is noted, as the folder goes whole.
fn sort_folder(dir: &Path, parts: &mut Split) -> Result<bool> {
    // What cannot be read may hold a document, so nothing of the item goes.
    let look = || {
        format!(
            "{} could not be looked into for documents of your own",
            dir.display()
        )
    };
    let mut here = Split::default();
    let mut any = false;
    for entry in std::fs::read_dir(dir).with_context(look)? {
        let entry = entry.with_context(look)?;
        let path = entry.path();
        if !entry.file_type().with_context(look)?.is_dir() {
            any |= sort_file(path, &mut here)?;
        } else if sort_folder(&path, &mut here)? {
            any = true;
        } else {
            here.goes.push((LeftoverKind::Directory, path));
        }
    }
    if any {
        parts.goes.extend(here.goes);
        parts.stay.extend(here.stay);
    }
    Ok(any)
}

/// The documents a removal of `items` leaves, each once. An item that cannot be read is left out: its removal says so.
pub fn in_items(items: &[Leftover]) -> Vec<Document> {
    let mut found = Vec::new();
    for item in items {
        add(&mut found, split(item).map(|s| s.stay).unwrap_or_default());
    }
    found
}

/// Add `more` to `found`, each document once: a list can name a folder and one inside it.
pub(crate) fn add(found: &mut Vec<Document>, more: Vec<Document>) {
    let mut known: BTreeSet<PathBuf> = found.iter().map(|d| d.path.clone()).collect();
    found.extend(more.into_iter().filter(|d| known.insert(d.path.clone())));
}

/// `items` with the yes to exactly these documents.
pub(crate) fn agree(items: Vec<Leftover>, documents: &[Document]) -> Vec<Leftover> {
    let agreed: Arc<BTreeSet<Document>> = Arc::new(documents.iter().cloned().collect());
    items
        .into_iter()
        .map(|mut item| {
            item.agreed = Some(agreed.clone());
            item
        })
        .collect()
}

/// The question before a Store app goes that takes these with it. Windows removes both, so there is no backup.
pub fn app_question(documents: &[Document]) -> Option<String> {
    let what = count_text(documents)?;
    let them = if documents.len() == 1 { "it" } else { "them" };
    Some(format!(
        "Windows deletes {what} with the app, permanently. Remove the app and {them}?"
    ))
}

pub fn bytes(documents: &[Document]) -> u64 {
    documents.iter().map(|d| d.bytes).sum()
}

/// "3 documents of your own (12.0 MB)", None when there is none.
pub fn count_text(documents: &[Document]) -> Option<String> {
    let noun = match documents.len() {
        0 => return None,
        1 => "document",
        _ => "documents",
    };
    Some(format!(
        "{} {noun} of your own ({})",
        documents.len(),
        util::human_size(bytes(documents))
    ))
}

/// The question that is only about them.
pub fn question(documents: &[Document], backup: bool) -> Option<String> {
    let what = count_text(documents)?;
    let them = if documents.len() == 1 { "it" } else { "them" };
    Some(if backup {
        format!("Remove {what} too? A backup of {them} is kept for restore.")
    } else {
        format!("Remove {what} too, permanently?")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_apps_documents_are_found_outside_its_cache_and_temp_folders() {
        let base = crate::backup::TestDir::new("oxidize_app_documents_test");
        let mine = [
            "LocalState/letter.docx",
            "LocalCache/Roaming/Quill/plan.odt",
            "LocalCache/Local/Quill/song.mp3",
            "RoamingState/photo.jpg",
            "AC/Quill/plan.odt",
            "LocalCache/LocalLow/Quill/plan.odt",
            "LocalCache/Quill/plan.odt",
            "LocalCache/tile.jpg",
        ];
        let not_mine = [
            "AC/INetCache/banner.jpg",
            "TempState/shot.jpg",
            "AC/Temp/tile.jpg",
            "LocalCache/Cache/tile.jpg",
            "LocalCache/Local/Temp/tile.jpg",
            "LocalState/state.db",
        ];
        for path in mine.iter().chain(&not_mine) {
            let file = base.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        let mut wanted: Vec<PathBuf> = mine
            .iter()
            .map(|p| {
                p.split('/')
                    .fold(base.to_path_buf(), |dir, part| dir.join(part))
            })
            .collect();
        wanted.sort();
        let found = in_app_data(&base).unwrap();
        let found: Vec<PathBuf> = found.into_iter().map(|d| d.path).collect();
        assert_eq!(found, wanted);
        assert!(in_app_data(&base.join("none")).is_err());
    }

    /// Make the folder `link` lead to `to`.
    fn junction(link: &Path, to: &Path) {
        let made = std::process::Command::new(crate::system::system32("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(to)
            .output()
            .unwrap();
        assert!(made.status.success());
    }

    #[test]
    fn an_apps_data_behind_a_link_is_looked_into() {
        let base = crate::backup::TestDir::new("oxidize_app_link_test");
        let (app, other) = (base.join("app"), base.join("other"));
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(other.join("LocalState")).unwrap();
        std::fs::write(other.join("LocalState").join("letter.docx"), "x").unwrap();
        junction(&app.join("LocalState"), &other.join("LocalState"));
        // A circle ends, and nothing is counted twice.
        junction(&app.join("again"), &app);
        junction(&other.join("LocalState").join("back"), &other);
        assert_eq!(in_app_data(&app).unwrap().len(), 1);
        // The whole folder as the link.
        let moved = base.join("moved");
        junction(&moved, &other);
        assert_eq!(in_app_data(&moved).unwrap().len(), 1);
        // One that leads nowhere can hide anything.
        let gone = base.join("gone");
        std::fs::create_dir_all(&gone).unwrap();
        junction(&app.join("lost"), &gone);
        std::fs::remove_dir(&gone).unwrap();
        assert!(in_app_data(&app).is_err());
    }
}
