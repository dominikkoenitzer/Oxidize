//! A person's own documents in a program's data folder. No removal takes them with the rest: they are named by themselves, and go only when they were asked about by themselves.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::model::{Leftover, LeftoverKind};
use crate::{scanner, util};

/// One document a removal leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub path: PathBuf,
    pub bytes: u64,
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
fn in_data_folder(path: &Path) -> bool {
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

/// Part `item` into what goes and the documents that stay. Read right before the removal, so a document that came after the question stays too.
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
    let none = BTreeSet::new();
    let agreed = item.agreed.as_deref().unwrap_or(&none);
    let mut parts = Split::default();
    if !meta.is_dir() {
        sort_file(path, agreed, &mut parts)?;
        return Ok(parts);
    }
    Ok(if sort_folder(&path, agreed, &mut parts)? {
        parts
    } else {
        whole
    })
}

/// Put one file where it belongs. Says whether it is a document.
fn sort_file(path: PathBuf, agreed: &BTreeSet<PathBuf>, parts: &mut Split) -> Result<bool> {
    let meta = path
        .symlink_metadata()
        .with_context(|| format!("looking at {}", path.display()))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // Of a link only the link goes, never the file it leads to.
    let document = !meta.is_symlink() && scanner::content::persons_kind(&name);
    if document && !agreed.contains(&path) {
        parts.stay.push(Document {
            path,
            bytes: meta.len(),
        });
    } else {
        parts.goes.push((LeftoverKind::File, path));
    }
    Ok(document)
}

/// Part what is in `dir`. Says whether there is a document in it; without one nothing is noted, as the folder goes whole.
fn sort_folder(dir: &Path, agreed: &BTreeSet<PathBuf>, parts: &mut Split) -> Result<bool> {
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
            any |= sort_file(path, agreed, &mut here)?;
        } else if sort_folder(&path, agreed, &mut here)? {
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
    let agreed: Arc<BTreeSet<PathBuf>> =
        Arc::new(documents.iter().map(|d| d.path.clone()).collect());
    items
        .into_iter()
        .map(|mut item| {
            item.agreed = Some(agreed.clone());
            item
        })
        .collect()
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
