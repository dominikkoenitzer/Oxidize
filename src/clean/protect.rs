//! Folders and files the cleaner never touches, set by the user.
//!
//! The list lives in `%LOCALAPPDATA%\Oxidize\protected.txt`, one path per
//! line. Lines starting with `#` are comments, and `%VAR%` references are
//! expanded when the list is read. A protected path is left alone with all it
//! holds, and a folder that holds one is never removed as a whole.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::util;

mod rule;

pub use rule::FileId;

/// The file name under `%LOCALAPPDATA%\Oxidize`.
pub const FILE_NAME: &str = "protected.txt";

const HEADER: &str = "\
# Folders and files `oxidize clean` never touches, one per line.
# %VAR% references such as %TEMP% are expanded.
";

/// The protected paths, as written and as compared.
#[derive(Debug, Clone, Default)]
pub struct Protected {
    /// Each entry as the user wrote it.
    entries: Vec<String>,
    /// The same, expanded and normalised for comparing.
    keys: Vec<String>,
    /// The lines of the file it was read from, in order, so a save keeps what the user wrote.
    lines: Vec<Line>,
}

/// One line of the file, as written.
#[derive(Debug, Clone)]
enum Line {
    /// A comment, a blank line, or a line that protects nothing.
    Kept(String),
    /// A line listing the entry with this key, in any spelling; it goes when the entry does.
    Entry { text: String, key: String },
}

/// Why an entry is not taken onto the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAdded {
    Empty,
    /// Already listed, perhaps written another way.
    Listed,
    /// It would protect everything on the drive.
    DriveRoot,
    /// Not a full path once `%VAR%` references are expanded, so it would
    /// name a different folder for every folder Oxidize runs from.
    NotFullPath,
}

impl Protected {
    pub fn new(entries: impl IntoIterator<Item = String>) -> Self {
        let mut p = Protected::default();
        for e in entries {
            p.add(&e);
        }
        p
    }

    /// The entries as written, in order.
    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add one entry. Returns false when it is not taken.
    pub fn add(&mut self, entry: &str) -> bool {
        self.try_add(entry).is_ok()
    }

    /// Add one entry, or say why it is not taken.
    pub fn try_add(&mut self, entry: &str) -> Result<(), NotAdded> {
        let (entry, key) = entry_and_key(entry)?;
        if self.keys.contains(&key) {
            return Err(NotAdded::Listed);
        }
        self.entries.push(entry.to_string());
        self.keys.push(key);
        Ok(())
    }

    /// Remove an entry as written. Returns false when it was not listed.
    pub fn remove(&mut self, entry: &str) -> bool {
        match self.entries.iter().position(|e| e == entry) {
            Some(i) => {
                self.entries.remove(i);
                let key = self.keys.remove(i);
                self.lines
                    .retain(|l| !matches!(l, Line::Entry { key: k, .. } if *k == key));
                true
            }
            None => false,
        }
    }

    /// Is `path` protected, or inside something protected?
    pub fn covers(&self, path: &Path) -> bool {
        // Nothing listed covers nothing, and asking Windows for the real
        // name of every file costs more than the delete.
        !self.keys.is_empty() && self.covers_key(&key_of(path))
    }

    /// `covers` for a path already turned into a key, so a walk through
    /// thousands of files does not ask Windows for each real name.
    pub fn covers_key(&self, key: &str) -> bool {
        self.keys.iter().any(|k| key == k || under(key, k))
    }

    /// The entry, as written, that covers `path`: the path itself or the
    /// nearest protected folder it is in. None when nothing listed covers it.
    pub fn covered_by(&self, path: &Path) -> Option<&str> {
        let p = key_of(path);
        self.keys
            .iter()
            .zip(&self.entries)
            .filter(|(k, _)| p == **k || under(&p, k))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, e)| e.as_str())
    }

    /// The entries, as written, that lie inside `path`. The rest of such a
    /// folder is cleaned, but it is never removed as a whole.
    pub fn inside(&self, path: &Path) -> Vec<&str> {
        let p = key_of(path);
        self.keys
            .iter()
            .zip(&self.entries)
            .filter(|(k, _)| under(k, &p))
            .map(|(_, e)| e.as_str())
            .collect()
    }

    /// Does `path` hold something protected, itself included? Such a folder
    /// is never removed as a whole.
    pub fn touches(&self, path: &Path) -> bool {
        let p = key_of(path);
        self.keys
            .iter()
            .any(|k| p == *k || under(&p, k) || under(k, &p))
    }

    /// The list as the file stores it: the lines read, then entries added since; a new list gets the header.
    pub fn to_file_text(&self) -> String {
        let mut text = String::new();
        if self.lines.is_empty() {
            text.push_str(HEADER);
        }
        let read = self.lines.iter().map(|l| match l {
            Line::Kept(text) | Line::Entry { text, .. } => text.as_str(),
        });
        let added = self
            .keys
            .iter()
            .zip(&self.entries)
            .filter(|(k, _)| {
                !self
                    .lines
                    .iter()
                    .any(|l| matches!(l, Line::Entry { key, .. } if key == *k))
            })
            .map(|(_, e)| e.as_str());
        for line in read.chain(added) {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    /// Read the list from the text of the file.
    pub fn from_file_text(text: &str) -> Self {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut p = Protected::default();
        for line in text.lines() {
            let trimmed = line.trim();
            let read = if trimmed.starts_with('#') {
                None
            } else {
                entry_and_key(trimmed).ok()
            };
            p.lines.push(match read {
                Some((entry, key)) => {
                    if !p.keys.contains(&key) {
                        p.entries.push(entry.to_string());
                        p.keys.push(key.clone());
                    }
                    Line::Entry {
                        text: line.to_string(),
                        key,
                    }
                }
                None => Line::Kept(line.to_string()),
            });
        }
        p
    }
}

/// An entry as it is listed, and its key; or why it protects nothing.
fn entry_and_key(entry: &str) -> Result<(&str, String), NotAdded> {
    // A list saved by an editor that writes a byte order mark starts
    // with one, and it would make the first folder a name nothing has.
    let entry = entry.trim_start_matches('\u{feff}');
    let entry = entry.trim().trim_matches('"').trim();
    if entry.is_empty() {
        return Err(NotAdded::Empty);
    }
    let path = util::expand_env_vars(entry);
    if !Path::new(&path).is_absolute() {
        return Err(NotAdded::NotFullPath);
    }
    let key = key_of(Path::new(&path));
    if key.len() <= 3 {
        // A drive root would protect everything on it; the list is for
        // folders, so such a line is ignored rather than honoured.
        return Err(NotAdded::DriveRoot);
    }
    Ok((entry, key))
}

/// `%LOCALAPPDATA%\Oxidize\protected.txt`.
#[cfg(not(test))]
pub fn file_path() -> Result<PathBuf> {
    let local = crate::scanner::env_dir("LOCALAPPDATA")
        .context("LOCALAPPDATA is not set to a full path")?;
    Ok(local.join("Oxidize").join(FILE_NAME))
}

#[cfg(test)]
thread_local! {
    static TEST_LIST: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// The tests never read or write the user's own list: each test thread has
/// its own, in a folder of the test run, missing until a test writes it.
#[cfg(test)]
pub fn file_path() -> Result<PathBuf> {
    let set = TEST_LIST.with(|t| t.borrow().clone());
    match set {
        Some(path) => Ok(path),
        None => {
            let id = format!("{:?}", std::thread::current().id());
            let id: String = id.chars().filter(|c| c.is_ascii_digit()).collect();
            Ok(crate::backup::test_path(&format!("protect_list_{id}"))
                .join("Oxidize")
                .join(FILE_NAME))
        }
    }
}

/// Make `path` the list this test thread reads.
#[cfg(test)]
pub(crate) fn use_test_list(path: &Path) {
    TEST_LIST.with(|t| *t.borrow_mut() = Some(path.to_path_buf()));
}

/// The user's list. A missing file is an empty list.
pub fn load() -> Result<Protected> {
    load_from(&file_path()?)
}

/// The list as a removal reads it, at the moment of the removal. A missing
/// file is an empty list. A file that cannot be read, or a line that names
/// no folder (a variable that is not set, no drive letter, a whole drive),
/// stops every removal; the error is one plain sentence naming the file.
pub fn load_for_removal() -> Result<Protected> {
    let path = file_path().context(
        "Nothing is removed: where the protected list is cannot be told, as LOCALAPPDATA is not set",
    )?;
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Protected::default()),
        Err(e) => anyhow::bail!(
            "Nothing is removed: the protected list {} cannot be read ({e}).",
            path.display()
        ),
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    for (n, line) in text.lines().enumerate() {
        let entry = line.trim().trim_start_matches('\u{feff}').trim();
        if entry.starts_with('#') || entry.trim_matches('"').trim().is_empty() {
            continue;
        }
        let why = rule::bad_line(&util::expand_env_vars(entry.trim_matches('"').trim())).or(
            match entry_and_key(entry) {
                Err(NotAdded::DriveRoot) => Some("is a whole drive"),
                Err(NotAdded::NotFullPath) => Some("is not a full path with a drive letter"),
                _ => None,
            },
        );
        if let Some(why) = why {
            anyhow::bail!(
                "Nothing is removed: line {} of the protected list {}, {entry}, {why}.",
                n + 1,
                path.display()
            );
        }
    }
    Ok(Protected::from_file_text(text))
}

/// `load_for_removal` with the list's own folder, which holds the list,
/// listed too: for cleaning and for a program's files and leftovers.
pub fn load_for_clean() -> Result<Protected> {
    let mut list = load_for_removal()?;
    if let Some(dir) = file_path().ok().as_deref().and_then(Path::parent) {
        list.add(&dir.display().to_string());
    }
    Ok(list)
}

/// What the protected list says of removing a path, read at that moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing listed is the path, inside it or holds it.
    Free,
    /// The entry, as written, that the path is, lies inside or holds.
    Listed(String),
    /// The path cannot be checked: one plain sentence says why.
    Unsure(String),
}

/// Is removing `path` free of the protected list, read now? Every entry that
/// exists is compared by volume and file id, so a junction, a link, a short
/// name, another case, a `\\?\` form, a share of this PC, a `subst` drive or
/// a mounted volume is the same folder; one that does not exist by its name.
/// The list's own folder counts as listed, unless `own_backups`: Oxidize
/// handling its backups folder, where only what the user listed counts.
pub fn verdict(path: &Path, own_backups: bool) -> Verdict {
    let list = match load_for_removal() {
        Ok(list) => list,
        Err(e) => return Verdict::Unsure(format!("{e:#}")),
    };
    let mut entries: Vec<String> = list.entries().to_vec();
    if !own_backups {
        if let Some(dir) = file_path().ok().as_deref().and_then(Path::parent) {
            entries.push(dir.display().to_string());
        }
    }
    verdict_among(path, &entries)
}

fn verdict_among(path: &Path, entries: &[String]) -> Verdict {
    if entries.is_empty() {
        return Verdict::Free;
    }
    let chain = match id_chain(path) {
        Ok(chain) => Some(chain),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Verdict::Unsure(format!(
                "{} is kept: it cannot be checked against the protected list ({e}).",
                path.display()
            ))
        }
    };
    let key = key_of(path);
    for written in entries {
        let entry = PathBuf::from(util::expand_env_vars(
            written.trim().trim_matches('"').trim(),
        ));
        let k = key_of(&entry);
        if key == k || under(&key, &k) || under(&k, &key) {
            return Verdict::Listed(written.clone());
        }
        match id_chain(&entry) {
            Ok(theirs) => {
                if chain
                    .as_deref()
                    .is_some_and(|c| rule::touches_by_id(c, &theirs))
                {
                    return Verdict::Listed(written.clone());
                }
            }
            // Run as administrator, a `subst` or mapped drive of the user's session is not there.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && !(crate::safety::is_elevated()
                        && !crate::system::volume_available(&entry)) => {}
            Err(e) => {
                return Verdict::Unsure(format!(
                    "{} is kept: the protected entry {written} cannot be checked ({e}).",
                    path.display()
                ))
            }
        }
    }
    Verdict::Free
}

/// Why removing `path` is refused, as one plain sentence; None when it is free.
pub fn refusal(path: &Path, own_backups: bool) -> Option<String> {
    match verdict(path, own_backups) {
        Verdict::Free => None,
        Verdict::Listed(entry) => Some(format!(
            "{} is kept: it is on the protected list, inside an entry of it or holds one ({entry}).",
            path.display()
        )),
        Verdict::Unsure(why) => Some(why),
    }
}

/// The entries of the list that exist now, by their ids, to see after an
/// uninstaller which of them it took. An unusable list is an error.
pub fn existing_entries() -> Result<Vec<(String, rule::FileId)>> {
    let list = load_for_removal()?;
    Ok(list
        .entries()
        .iter()
        .filter_map(|written| {
            let path = PathBuf::from(util::expand_env_vars(
                written.trim().trim_matches('"').trim(),
            ));
            file_id(&path).ok().map(|id| (written.clone(), id))
        })
        .collect())
}

/// Those of `before` that are gone now, or are another file by that name.
pub fn gone_since(before: &[(String, rule::FileId)]) -> Vec<String> {
    before
        .iter()
        .filter(|(written, id)| {
            let path = PathBuf::from(util::expand_env_vars(
                written.trim().trim_matches('"').trim(),
            ));
            file_id(&path).ok() != Some(*id)
        })
        .map(|(written, _)| written.clone())
        .collect()
}

/// The ids of `p` and of each folder above it that can be read, nearest first.
fn id_chain(p: &Path) -> std::io::Result<Vec<rule::FileId>> {
    let full = std::path::absolute(p)?;
    let mut chain = vec![file_id(&full)?];
    let mut at = full.parent();
    while let Some(dir) = at {
        if let Ok(id) = file_id(dir) {
            chain.push(id);
        }
        at = dir.parent();
    }
    Ok(chain)
}

/// The volume serial number and file index of what `p` names, links followed.
#[cfg(windows)]
fn file_id(p: &Path) -> std::io::Result<rule::FileId> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(p)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}

#[cfg(not(windows))]
fn file_id(p: &Path) -> std::io::Result<rule::FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(p)?;
    Ok((meta.dev() as u32, meta.ino()))
}

pub fn load_from(path: &Path) -> Result<Protected> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Protected::from_file_text(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Protected::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Write the user's list.
pub fn save(list: &Protected) -> Result<()> {
    save_to(list, &file_path()?)
}

pub fn save_to(list: &Protected, path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // Written beside the file and renamed over it, so a crash never leaves
    // half a list, which would leave the rest unprotected.
    let tmp = path.with_extension("txt.new");
    std::fs::write(&tmp, list.to_file_text())
        .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

/// A path the way it is compared: the real name where it exists, lower
/// case, backslashes, no `\\?\` prefix, and no trailing separators, dots or
/// spaces, which Windows ignores.
///
/// A path that does not exist (yet, or any more) takes the real name of the
/// deepest folder of it that does: the Recycle Bin remembers where a file
/// was, and a protected folder reached through a junction has to cover it
/// by either name.
pub fn key_of(path: &Path) -> String {
    // This machine's own admin share is read as the local folder before anything looks it up.
    let computer = std::env::var("COMPUTERNAME").ok();
    let written = path.to_string_lossy().to_lowercase().replace('/', "\\");
    let local = local_admin_share(&written, computer.as_deref()).map(PathBuf::from);
    let real = real_name(local.as_deref().unwrap_or(path));
    let s = real.to_string_lossy().to_lowercase().replace('/', "\\");
    let s = s
        .strip_prefix("\\\\?\\unc\\")
        .map(|rest| format!("\\\\{rest}"))
        .unwrap_or_else(|| s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string());
    // An entry written through this machine's own admin share names a local
    // folder; scanned paths never come that way, so it would cover nothing.
    let s = local_admin_share(&s, computer.as_deref()).unwrap_or(s);
    s.split('\\')
        .map(|part| part.trim_end_matches(['.', ' ']))
        .collect::<Vec<_>>()
        .join("\\")
        .trim_end_matches('\\')
        .to_string()
}

/// `\\host\x$\rest` as `x:\rest` when `host` is this machine: `localhost`,
/// `127.0.0.1` or its own name. `s` is already lower case with backslashes.
fn local_admin_share(s: &str, computer: Option<&str>) -> Option<String> {
    let rest = s.strip_prefix("\\\\")?;
    let (host, rest) = rest.split_once('\\')?;
    let (share, tail) = rest.split_once('\\').unwrap_or((rest, ""));
    let local = matches!(host, "localhost" | "127.0.0.1")
        || computer.is_some_and(|c| !c.is_empty() && c.eq_ignore_ascii_case(host));
    let drive = share
        .strip_suffix('$')
        .filter(|d| d.len() == 1 && d.as_bytes()[0].is_ascii_alphabetic())?;
    local.then(|| format!("{drive}:\\{tail}"))
}

/// `path` with the real name of its deepest existing part, and the rest
/// as written. Only a part that is not there is passed over; a part that
/// cannot be read for another reason ends the walk with the name as written,
/// and `verdict` counts such a path as one it cannot check.
fn real_name(path: &Path) -> PathBuf {
    let missing = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    match std::fs::canonicalize(path) {
        Ok(real) => return real,
        Err(e) if !missing(&e) => return path.to_path_buf(),
        Err(_) => {}
    }
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    let mut at = path;
    while let Some(parent) = at.parent() {
        match at.file_name() {
            Some(name) => rest.push(name),
            None => break,
        }
        match std::fs::canonicalize(parent) {
            Ok(real) => return rest.iter().rev().fold(real, |p, part| p.join(part)),
            Err(e) if !missing(&e) => break,
            Err(_) => {}
        }
        at = parent;
    }
    path.to_path_buf()
}

/// The key of `name` inside the folder whose key is `parent`.
pub fn child_key(parent: &str, name: &std::ffi::OsStr) -> String {
    let name = name.to_string_lossy().to_lowercase();
    format!("{parent}\\{}", name.trim_end_matches(['.', ' ']))
}

/// Is `p` strictly inside `dir`? Both are keys.
pub(crate) fn under(p: &str, dir: &str) -> bool {
    p.len() > dir.len() && p.starts_with(dir) && p.as_bytes()[dir.len()] == b'\\'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_through_this_machines_admin_share_covers_the_local_folder() {
        let p = Protected::new([r"\\localhost\C$\Work\Keep".to_string()]);
        assert!(p.covers(Path::new(r"C:\Work\Keep\inner.txt")));
        assert!(!p.covers(Path::new(r"C:\Work\Other")));
        assert_eq!(local_admin_share(r"\\server\c$\work", Some("my-pc")), None);
        assert_eq!(local_admin_share(r"\\localhost\share\work", None), None);
        assert_eq!(
            local_admin_share(r"\\my-pc\d$\x", Some("MY-PC")).as_deref(),
            Some(r"d:\x")
        );
    }

    #[test]
    fn a_protected_folder_covers_what_it_holds_and_nothing_beside_it() {
        let p = Protected::new([r"C:\Work\Keep".to_string()]);
        assert!(p.covers(Path::new(r"C:\Work\Keep")));
        assert!(p.covers(Path::new(r"c:/work/keep/inner/file.txt")));
        assert!(p.covers(Path::new(r"C:\Work\Keep\")));
        assert!(p.covers(Path::new(r"C:\Work\Keep.")));
        assert!(!p.covers(Path::new(r"C:\Work\Keeper")));
        assert!(!p.covers(Path::new(r"C:\Work")));
        // The folder above holds it, so it is never removed whole.
        assert!(p.touches(Path::new(r"C:\Work")));
        assert!(!p.touches(Path::new(r"C:\Other")));
    }

    #[test]
    fn a_check_names_the_entry_that_covers_a_path_and_no_look_alike() {
        // A folder is not protected because others that start like it are.
        let p = Protected::new([
            r"C:\T\wt-tools".to_string(),
            r"C:\T\wt.old".to_string(),
            r"C:\T\pw".to_string(),
            r"C:\T\pw\cache".to_string(),
        ]);
        assert_eq!(p.covered_by(Path::new(r"C:\T\wt")), None);
        assert_eq!(p.covered_by(Path::new(r"C:\T\wt\repo\node_modules")), None);
        assert_eq!(p.covered_by(Path::new(r"C:\T\pwx")), None);
        assert_eq!(
            p.covered_by(Path::new(r"c:/t/WT-tools/a")),
            Some(r"C:\T\wt-tools")
        );
        // The nearest folder answers, not the first one listed.
        assert_eq!(
            p.covered_by(Path::new(r"C:\T\pw\cache\x")),
            Some(r"C:\T\pw\cache")
        );
        assert_eq!(
            p.covered_by(Path::new(r"C:\T\pw\launch.mjs")),
            Some(r"C:\T\pw")
        );
        assert_eq!(p.inside(Path::new(r"C:\T")).len(), 4);
        assert_eq!(p.inside(Path::new(r"C:\T\pw")), [r"C:\T\pw\cache"]);
        assert!(p.inside(Path::new(r"C:\T\wt")).is_empty());
        assert!(Protected::default()
            .covered_by(Path::new(r"C:\T"))
            .is_none());
    }

    #[test]
    fn the_file_keeps_comments_out_and_expands_variables() {
        std::env::set_var("OXIDIZE_PROTECT_TEST", r"C:\Data");
        let p = Protected::from_file_text(
            "# comment\n\n%OXIDIZE_PROTECT_TEST%\\tools\n  \"C:\\Quoted Folder\"  \nC:\\\nC:\\Data\\tools\n",
        );
        assert_eq!(
            p.entries(),
            [r"%OXIDIZE_PROTECT_TEST%\tools", r"C:\Quoted Folder"]
        );
        assert!(p.covers(Path::new(r"C:\Data\tools\a")));
        assert!(p.covers(Path::new(r"C:\quoted folder")));
        // A drive root is not a folder to protect and would cover everything.
        assert!(!p.covers(Path::new(r"C:\Else")));
        let back = Protected::from_file_text(&p.to_file_text());
        assert_eq!(back.entries(), p.entries());
    }

    #[test]
    fn an_entry_that_is_not_a_full_path_protects_nothing() {
        let mut p = Protected::default();
        for entry in [
            r"Work\Keep",
            r"%OXIDIZE_PROTECT_NEVER_SET%\Keep",
            r"\Work\Keep",
            r"C:Work\Keep",
        ] {
            assert_eq!(p.try_add(entry), Err(NotAdded::NotFullPath), "{entry}");
        }
        assert!(p.is_empty());
        assert_eq!(p.try_add(r"C:\"), Err(NotAdded::DriveRoot));
        assert_eq!(p.try_add(r"C:\Work\Keep"), Ok(()));
        assert_eq!(p.try_add(r"c:\work\keep\"), Err(NotAdded::Listed));
        assert_eq!(p.try_add(" \"\" "), Err(NotAdded::Empty));
    }

    #[test]
    fn a_line_that_protects_nothing_is_kept_when_the_list_is_saved() {
        let mut p = Protected::from_file_text(
            "C:\\Keep\nWork\\Keep\n%OXIDIZE_PROTECT_NEVER_SET%\\Docs\nC:\\\n",
        );
        assert_eq!(p.entries(), [r"C:\Keep"]);
        let here = std::env::current_dir().unwrap();
        assert!(!p.covers(&here.join(r"Work\Keep\a.txt")));
        assert!(p.add(r"C:\Also"));
        assert!(p.remove(r"C:\Keep"));
        let saved = p.to_file_text();
        let lines: Vec<&str> = saved.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            lines,
            [
                r"Work\Keep",
                r"%OXIDIZE_PROTECT_NEVER_SET%\Docs",
                r"C:\",
                r"C:\Also"
            ]
        );
        assert_eq!(Protected::from_file_text(&saved).to_file_text(), saved);
    }

    #[test]
    fn a_save_keeps_the_users_own_comments_where_they_were() {
        let mut p = Protected::from_file_text("# build outputs\nC:\\Keep\n\n# games\nC:\\Games\n");
        assert!(p.add(r"C:\Also"));
        assert!(p.remove(r"C:\Keep"));
        assert_eq!(
            p.to_file_text(),
            "# build outputs\n\n# games\nC:\\Games\nC:\\Also\n"
        );
    }

    #[test]
    fn a_list_saved_unchanged_comes_back_line_for_line() {
        let text = format!(
            "{HEADER}# mine\n\nC:\\Keep\n  \"C:\\Quoted Folder\"  \nWork\\Keep\nc:\\keep\\\nC:\\\n"
        );
        let p = Protected::from_file_text(&text);
        assert_eq!(p.entries(), [r"C:\Keep", r"C:\Quoted Folder"]);
        assert_eq!(p.to_file_text(), text);
        // The header goes in once, not again on every save.
        let again = Protected::from_file_text(&p.to_file_text()).to_file_text();
        assert_eq!(again.matches(HEADER).count(), 1);
    }

    #[test]
    fn a_new_list_starts_with_the_header() {
        let mut p = Protected::default();
        assert!(p.add(r"C:\One"));
        assert_eq!(p.to_file_text(), format!("{HEADER}C:\\One\n"));
    }

    #[test]
    fn a_removed_entry_leaves_no_line_for_it_behind() {
        let mut p = Protected::from_file_text("C:\\Keep\nc:\\keep\\\nC:\\Other\n");
        assert!(p.remove(r"C:\Keep"));
        let saved = p.to_file_text();
        assert_eq!(saved, "C:\\Other\n");
        assert!(!Protected::from_file_text(&saved).covers(Path::new(r"C:\Keep\a.txt")));
    }

    #[test]
    fn a_list_saved_with_a_byte_order_mark_protects_its_first_folder() {
        let p = Protected::from_file_text("\u{feff}C:\\Keep\r\nC:\\Also\r\n");
        assert_eq!(p.entries(), [r"C:\Keep", r"C:\Also"]);
        assert!(p.covers(Path::new(r"C:\Keep\a.txt")));
        assert!(p.covers(Path::new(r"C:\Also\b.txt")));
        // A comment right after the mark stays a comment.
        let p = Protected::from_file_text("\u{feff}# mine\nC:\\Keep\n");
        assert_eq!(p.entries(), [r"C:\Keep"]);
    }

    #[test]
    fn a_path_that_is_gone_is_covered_by_the_real_name_of_its_folder() {
        let dir = crate::backup::TestDir::new("oxidize_protect_junction_test");
        let real = dir.join("real");
        std::fs::create_dir_all(real.join("keep")).unwrap();
        let link = dir.join("link");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .unwrap();
        assert!(made.status.success());
        // Protected by the junction's name, asked about by the real one,
        // for a file that is no longer there; and the other way round.
        let by_link = Protected::new([link.join("keep").display().to_string()]);
        assert!(by_link.covers(&real.join("keep").join("gone.txt")));
        assert!(by_link.covers(&real.join("keep").join("gone").join("deeper.txt")));
        let by_real = Protected::new([real.join("keep").display().to_string()]);
        assert!(by_real.covers(&link.join("keep").join("gone.txt")));
        assert!(!by_real.covers(&link.join("other.txt")));
    }

    #[test]
    fn the_list_is_saved_and_read_back() {
        let dir = crate::backup::TestDir::new("oxidize_protect_save_test");
        let file = dir.join("Oxidize").join(FILE_NAME);
        assert!(load_from(&file).unwrap().is_empty());
        let mut p = Protected::default();
        assert!(p.add(r"C:\One"));
        assert!(!p.add(r"c:\one\"));
        assert!(p.add(r"C:\Two"));
        assert!(p.remove(r"C:\One"));
        assert!(!p.remove(r"C:\One"));
        save_to(&p, &file).unwrap();
        assert_eq!(load_from(&file).unwrap().entries(), [r"C:\Two"]);
    }
}
