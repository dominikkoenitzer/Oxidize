//! Folders and files the cleaner never touches, set by the user.
//!
//! The list lives in `%LOCALAPPDATA%\Oxidize\protected.txt`, one path per
//! line. Lines starting with `#` are comments, and `%VAR%` references are
//! expanded when the list is read. A protected path is left alone with all it
//! holds, and a folder that holds one is never removed as a whole.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::util;

mod by_id;
mod check;
mod links;
mod rule;

pub use check::Checker;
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
    /// The keys of the entries `load_for_clean_from` put on it, which no user wrote.
    ours: Vec<String>,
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
    // A character Windows never allows in a path would stop every removal, so such a line is not added.
    if !Path::new(&path).is_absolute() {
        return Err(NotAdded::NotFullPath);
    }
    match rule::bad_line(&path) {
        Some(rule::WHOLE_DRIVE) => return Err(NotAdded::DriveRoot),
        Some(_) => return Err(NotAdded::NotFullPath),
        None => {}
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
    TEST_KNOWN.with(|t| *t.borrow_mut() = None);
}

#[cfg(test)]
thread_local! {
    /// The list a test finds where Windows keeps the local app data; None: the thread's own list.
    static TEST_KNOWN: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Make `path` the list this test thread finds where Windows keeps the local app data.
#[cfg(test)]
pub(crate) fn use_test_known_list(path: &Path) {
    TEST_KNOWN.with(|t| *t.borrow_mut() = Some(path.to_path_buf()));
}

/// This account's list where Windows keeps its local app data, which a changed LOCALAPPDATA does not move; None when Windows does not answer.
#[cfg(not(test))]
fn known_file_path() -> Option<PathBuf> {
    crate::system::known_folder(crate::system::Known::LocalAppData)
        .map(|local| local.join("Oxidize").join(FILE_NAME))
}

/// The second place is handed in like the first: a test reads its own list there, unless it sets another.
#[cfg(test)]
fn known_file_path() -> Option<PathBuf> {
    TEST_KNOWN
        .with(|t| t.borrow().clone())
        .or_else(|| file_path().ok())
}

/// This account's list where Windows keeps its local app data, when it is another file than `own`.
fn known_beside(own: &Path) -> Option<PathBuf> {
    known_file_path().filter(|known| key_of(known) != key_of(own))
}

/// The lists that hold beside `own`: this account's own where Windows keeps its local app data when that is another file, and those of the user signed in (`users_list_files`).
fn lists_beside(own: &Path) -> Vec<PathBuf> {
    known_beside(own)
        .into_iter()
        .chain(users_list_files())
        .collect()
}

/// Is the drive of `letter` mapped to a share, as Windows says?
#[cfg(windows)]
fn remote_letter(letter: char) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_REMOTE: u32 = 4;
    let root: Vec<u16> = format!("{letter}:\\")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) == DRIVE_REMOTE }
}

#[cfg(not(windows))]
fn remote_letter(_letter: char) -> bool {
    false
}

/// Run as administrator and not as the user signed in, a list of another account that lies on a network path is neither read nor written, as opening it would sign the administrator in to a machine the user chose: the sentence that stops, for the first of `lists` that does.
fn network_stop<'a>(lists: impl IntoIterator<Item = &'a Path>) -> Result<()> {
    if !crate::safety::is_elevated() || runs_as_session_user() == Some(true) {
        return Ok(());
    }
    for list in lists {
        if rule::on_network(&list.to_string_lossy(), remote_letter) {
            anyhow::bail!(
                "Nothing is removed: the protected list {} of another account lies on a network path, and opening it as administrator would sign in to that machine.",
                list.display()
            );
        }
    }
    Ok(())
}

/// The user's list. A missing file is an empty list.
pub fn load() -> Result<Protected> {
    load_from(&file_path()?)
}

/// The list as a removal reads it, at the moment of the removal. A missing
/// file is an empty list. A file that cannot be read, or a line that names
/// no folder (a variable that is not set, no drive letter, a whole drive),
/// stops every removal; the error is one plain sentence naming the file.
/// Run as another account than the one signed in, the signed-in user's list holds as well (`users_list`).
pub fn load_for_removal() -> Result<Protected> {
    load_for_removal_from(&removal_list_path()?)
}

/// Where the list is, or the sentence that stops every removal when that cannot be told.
fn removal_list_path() -> Result<PathBuf> {
    file_path().context(
        "Nothing is removed: where the protected list is cannot be told, as LOCALAPPDATA is not set",
    )
}

/// `load_for_removal` with the list kept in `path`: the window reads the file it shows.
pub fn load_for_removal_from(path: &Path) -> Result<Protected> {
    let path = path.to_path_buf();
    let mut list = read_own(&path)?;
    // A run with a changed LOCALAPPDATA reads the list where Windows keeps it as well.
    if let Some(known) = known_beside(&path) {
        for entry in read_own(&known)?.entries() {
            list.add(entry);
        }
    }
    for theirs in users_list(&path)? {
        for entry in theirs.entries() {
            list.add(entry);
        }
    }
    Ok(list)
}

/// A list of this account in `path`, as a removal reads it: a missing file is an empty list, one that cannot be read or a line that names no folder stops every removal.
fn read_own(path: &Path) -> Result<Protected> {
    match std::fs::read_to_string(path) {
        Ok(text) => checked(path, &text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Protected::default()),
        Err(e) => anyhow::bail!(
            "Nothing is removed: the protected list {} cannot be read ({e}).",
            path.display()
        ),
    }
}

/// The lists that hold beside the own one: the list Oxidize's own start as administrator handed over, and, when this process does not run as the user signed in to this session, that user's list as found in their folder. A handover only adds; the signed-in user's list is looked for all the same. Their `%VAR%`s would be read as this account's folders, so a line with one stops every removal; so does a list that cannot be read, or a signed-in user whose list cannot be found or who cannot be told.
fn users_list(own: &Path) -> Result<Vec<Protected>> {
    let same = runs_as_session_user();
    let handed = handed_over();
    let searched = if same == Some(true) {
        None
    } else {
        session_users_list()
    };
    // Before any look at them: comparing names asks the disk too.
    network_stop(handed.iter().chain(&searched).map(PathBuf::as_path))?;
    let same_file = |a: &Path, b: &Path| key_of(a) == key_of(b);
    let handed = handed.filter(|h| !same_file(h, own));
    let found_of = |r: &std::io::Result<String>| match r {
        Ok(text) => rule::Found::Read {
            variable: rule::names_variable(text),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => rule::Found::Missing,
        Err(_) => rule::Found::Unreadable,
    };
    let handed_read = handed.as_deref().map(std::fs::read_to_string);
    // The signed-in user's list is this account's own or the one handed over: read once.
    let searched = searched
        .filter(|p| !same_file(p, own) && !handed.as_deref().is_some_and(|h| same_file(p, h)));
    let searched_read = searched.as_deref().map(std::fs::read_to_string);
    let searched_found = match (&searched_read, same) {
        (Some(r), _) => Some(found_of(r)),
        // Found, but it is the own list or the handed one, already counted.
        (None, Some(false) | None) if session_users_list().is_some() => Some(rule::Found::Missing),
        _ => None,
    };
    let shown = |p: Option<&Path>| p.map(|p| p.display().to_string()).unwrap_or_default();
    let why = |r: Option<&std::io::Result<String>>| match r {
        Some(Err(e)) => format!(" ({e})"),
        _ => String::new(),
    };
    match rule::users_list(same, handed_read.as_ref().map(found_of), searched_found) {
        Ok((by_hand, by_search)) => {
            let mut lists = Vec::new();
            for (holds, place, read) in [
                (by_hand, handed.as_deref(), handed_read.as_ref()),
                (by_search, searched.as_deref(), searched_read.as_ref()),
            ] {
                if let (true, Some(place), Some(Ok(text))) = (holds, place, read) {
                    lists.push(checked(place, text)?);
                }
            }
            Ok(lists)
        }
        Err(rule::Refused::Unreadable) => {
            let (place, read) = match &handed_read {
                Some(Err(_)) => (handed.as_deref(), handed_read.as_ref()),
                _ => (searched.as_deref(), searched_read.as_ref()),
            };
            anyhow::bail!(
                "Nothing is removed: the protected list {} of the user signed in cannot be read{}.",
                shown(place),
                why(read)
            )
        }
        Err(rule::Refused::Variable) => {
            let place = match &handed_read {
                Some(Ok(text)) if rule::names_variable(text) => handed.as_deref(),
                _ => searched.as_deref(),
            };
            anyhow::bail!(
                "Nothing is removed: a line of the protected list {} names a variable, which this run as another account would read as its own folder.",
                shown(place)
            )
        }
        Err(rule::Refused::OtherAccount) => anyhow::bail!(OTHER_ACCOUNT),
        Err(rule::Refused::CannotTell) => anyhow::bail!(CANNOT_TELL),
    }
}

/// The stop when this run is another account and the signed-in user's list cannot be found.
const OTHER_ACCOUNT: &str = "Nothing is removed: this run is not the account signed in to Windows, and that user's protected list cannot be found.";

/// The stop when the account signed in cannot be told.
const CANNOT_TELL: &str = "Nothing is removed: the account signed in to Windows cannot be told, so neither can its protected list.";

/// The list the window's panel shows and changes, and this account's own beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelList {
    /// The list of the user signed in, which the panel shows and changes.
    pub shown: PathBuf,
    /// This account's own list when it is another file; its entries hold as well.
    pub own: Option<PathBuf>,
}

/// Which list the panel shows and changes: the one `users_list_path` gives, or in a run without a handover the one found for the user signed in; where neither can be told, the sentence that stops every removal.
pub fn panel_list() -> Result<PanelList> {
    let handed = handed_over();
    let found = session_users_list();
    let shown = match rule::shown_list(handed.is_some(), runs_as_session_user(), found.is_some()) {
        Ok(rule::Shown::Handed) => handed,
        Ok(rule::Shown::Found) => found,
        Ok(rule::Shown::Own) => None,
        Err(rule::Refused::OtherAccount) => anyhow::bail!(OTHER_ACCOUNT),
        Err(_) => anyhow::bail!(CANNOT_TELL),
    };
    network_stop(shown.as_deref())?;
    // Every removal reads this account's own list too, so where it cannot be told nothing is shown either.
    let own = removal_list_path()?;
    let shown = shown.unwrap_or_else(|| own.clone());
    let own = (key_of(&own) != key_of(&shown)).then_some(own);
    Ok(PanelList { shown, own })
}

/// Why the panel refuses `entry` for the list it shows: a `%VAR%` in another account's list would be read as this account's folder.
pub fn panel_refusal(shown_is_own: bool, entry: &str) -> Option<&'static str> {
    rule::variable_refused(shown_is_own, entry).then_some(
        "A path with a %VAR% would be read as this account's folder, so it is not put on the list of the user signed in.",
    )
}

/// The files a removal reads the list from: this account's own, then those of the user signed in that hold beside it.
pub fn list_files() -> Result<Vec<PathBuf>> {
    let own = removal_list_path()?;
    network_stop(users_list_files().iter().map(PathBuf::as_path))?;
    let mut files = vec![own.clone()];
    for file in lists_beside(&own) {
        if !files.iter().any(|f| key_of(f) == key_of(&file)) {
            files.push(file);
        }
    }
    Ok(files)
}

/// The sentence of the first line of the list in `path` that names no folder, as every removal says it; None when each line names one or the file is not there.
pub fn line_problem(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    checked(path, &text).err().map(|e| e.to_string())
}

/// A sentence for every line of the list in `path` that holds " #" and names nothing that is there, while the part before " #" is there; each line keeps its meaning.
pub fn note_problems(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let state = |p: &str| match std::fs::symlink_metadata(p) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    };
    text.lines()
        .enumerate()
        .filter_map(|(n, line)| {
            let entry = line.trim().trim_start_matches('\u{feff}').trim();
            if entry.starts_with('#') {
                return None;
            }
            let expanded = util::expand_env_vars(entry.trim_matches('"').trim());
            let before = rule::note_behind_path(&expanded, state)?;
            Some(format!(
                "Line {} of the protected list {}, {entry}, names nothing that is there, while {before} is: \" #\" and what follows are part of the path, as only a line that starts with # is a note.",
                n + 1,
                path.display()
            ))
        })
        .collect()
}

/// The list in `text`, read from `path`, or the sentence that stops every removal because a line of it names no folder.
fn checked(path: &Path, text: &str) -> Result<Protected> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (n, line) in text.lines().enumerate() {
        let Some(read) = rule::read_line(line, util::expand_env_vars) else {
            continue;
        };
        let entry = line.trim().trim_start_matches('\u{feff}').trim();
        let why = read.err().or(match entry_and_key(entry) {
            Err(NotAdded::DriveRoot) => Some("is a whole drive"),
            Err(NotAdded::NotFullPath) => Some("is not a full path with a drive letter"),
            _ => None,
        });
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

/// The user's list handed over by Oxidize's own start as administrator.
#[cfg(not(test))]
static HANDED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Take the user's list from the internal argument of Oxidize's own start as administrator. It only adds to what is kept; a process that is not elevated cannot have been started that way, so it refuses the argument.
#[cfg(not(test))]
pub fn hand_over(path: PathBuf) -> Result<()> {
    if !crate::safety::is_elevated() {
        anyhow::bail!("This internal argument is only for Oxidize's own start as administrator.");
    }
    if !path.is_absolute() {
        anyhow::bail!("Nothing is removed: the protected list handed over is not a full path.");
    }
    let _ = HANDED.set(path);
    Ok(())
}

#[cfg(not(test))]
fn handed_over() -> Option<PathBuf> {
    HANDED.get().cloned()
}

/// The list of the user whose run this is, to hand over to a run as administrator: the one handed over to this run, or this account's own.
pub fn users_list_path() -> Option<PathBuf> {
    handed_over().or_else(|| file_path().ok())
}

#[cfg(not(test))]
fn runs_as_session_user() -> Option<bool> {
    crate::system::runs_as_session_user()
}

#[cfg(not(test))]
fn session_users_list() -> Option<PathBuf> {
    crate::system::session_user_local_appdata().map(|d| d.join("Oxidize").join(FILE_NAME))
}

#[cfg(test)]
thread_local! {
    /// A test's run as another account: the list handed over, whether it runs as the signed-in user, that user's list.
    static TEST_ACCOUNT: std::cell::RefCell<(Option<PathBuf>, Option<bool>, Option<PathBuf>)> =
        const { std::cell::RefCell::new((None, Some(true), None)) };
}

/// Make this test thread run as another account, with these lists.
#[cfg(test)]
pub(crate) fn use_test_account(
    handed: Option<&Path>,
    same: Option<bool>,
    signed_in_list: Option<&Path>,
) {
    TEST_ACCOUNT.with(|t| {
        *t.borrow_mut() = (
            handed.map(Path::to_path_buf),
            same,
            signed_in_list.map(Path::to_path_buf),
        )
    });
}

#[cfg(test)]
fn handed_over() -> Option<PathBuf> {
    TEST_ACCOUNT.with(|t| t.borrow().0.clone())
}

#[cfg(test)]
fn runs_as_session_user() -> Option<bool> {
    TEST_ACCOUNT.with(|t| t.borrow().1)
}

#[cfg(test)]
fn session_users_list() -> Option<PathBuf> {
    TEST_ACCOUNT.with(|t| t.borrow().2.clone())
}

/// `load_for_removal` with the list's own folder, which holds the list,
/// listed too: for cleaning and for a program's files and leftovers.
pub fn load_for_clean() -> Result<Protected> {
    load_for_clean_from(&removal_list_path()?)
}

/// `load_for_clean` with the list kept in `path`, right before a clearing or cleaning starts.
pub fn load_for_clean_from(path: &Path) -> Result<Protected> {
    let mut list = load_for_removal_from(path)?;
    for file in std::iter::once(path.to_path_buf()).chain(lists_beside(path)) {
        if let Some(dir) = file.parent() {
            if list.add(&dir.display().to_string()) {
                list.ours.extend(list.keys.last().cloned());
            }
        }
    }
    Ok(list)
}

/// The entries of `list` without the folders `load_for_clean_from` adds: those of the user's.
pub fn users_entries(list: &Protected) -> Vec<&str> {
    let written = list.entries.iter().zip(&list.keys);
    written
        .filter(|(_, key)| !list.ours.contains(key))
        .map(|(entry, _)| entry.as_str())
        .collect()
}

/// The lists of the user signed in that hold beside the own one: the one handed over, and that user's own when this run is another account; their folders count as listed too.
fn users_list_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = handed_over().into_iter().collect();
    if runs_as_session_user() != Some(true) {
        files.extend(session_users_list());
    }
    files
}

/// How many entries of the folders an uninstaller may delete are looked at for links.
const LINK_WALK: usize = 500_000;

/// A link inside `folder` whose target is, holds or lies in an entry of the list, with the verdict on its target; a link to a folder off the list is looked through once, and a walk that cannot finish or an item it cannot read cannot tell. With no entry in a list that holds there is nothing to look for.
pub fn link_into_list(folder: &Path) -> Option<(PathBuf, Verdict)> {
    link_into_list_within(folder, LINK_WALK)
}

/// `link_into_list` looking at no more than `cap` entries.
fn link_into_list_within(folder: &Path, cap: usize) -> Option<(PathBuf, Verdict)> {
    link_into_list_read(folder, cap, read_folder)
}

/// The items of a folder with their kinds, as the look for links reads them; a file, such as a shortcut, has none.
fn read_folder(
    dir: &Path,
) -> std::io::Result<impl Iterator<Item = std::io::Result<(PathBuf, std::io::Result<links::Kind>)>>>
{
    let items = match std::fs::read_dir(dir) {
        Ok(items) => Some(items),
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory && is_file(dir) => None,
        Err(e) => return Err(e),
    };
    Ok(items.into_iter().flatten().map(|item| {
        item.map(|entry| {
            let kind = entry.file_type().map(|t| {
                if t.is_symlink() {
                    links::Kind::Link
                } else if t.is_dir() {
                    links::Kind::Folder
                } else {
                    links::Kind::Other
                }
            });
            (entry.path(), kind)
        })
    }))
}

/// Is `path` a file, links followed? One that cannot be looked at is none.
fn is_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}

/// `link_into_list_within` with the reading of a folder behind `read`. Without an entry in a list that holds there is no walk; a list that cannot be used cannot tell.
fn link_into_list_read<I>(
    folder: &Path,
    cap: usize,
    read: impl FnMut(&Path) -> std::io::Result<I>,
) -> Option<(PathBuf, Verdict)>
where
    I: IntoIterator<Item = std::io::Result<(PathBuf, std::io::Result<links::Kind>)>>,
{
    let entries = match load_for_removal() {
        Ok(list) => list.entries().len(),
        Err(e) => return Some((folder.to_path_buf(), Verdict::Unsure(format!("{e:#}")))),
    };
    let follow = |link: &Path| -> std::io::Result<(PathBuf, bool)> {
        let target = std::fs::canonicalize(link)?;
        let is_folder = std::fs::metadata(&target)?.is_dir();
        Ok((target, is_folder))
    };
    let kept = |target: &Path| match verdict(target, false) {
        Verdict::Free => None,
        found => Some(found),
    };
    match links::links_found(entries, || {
        links::links_within(folder, cap, read, follow, kept)
    }) {
        links::Links::Clear => None,
        links::Links::Into(link, found) => Some((link, found)),
        links::Links::CannotTell(gap) => Some((
            folder.to_path_buf(),
            Verdict::Unsure(links::gap_sentence(
                folder,
                &gap,
                crate::safety::is_elevated(),
            )),
        )),
    }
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
        let own = file_path().ok();
        let beside = own.as_deref().map_or_else(users_list_files, lists_beside);
        for file in own.into_iter().chain(beside) {
            if let Some(dir) = file.parent() {
                entries.push(dir.display().to_string());
            }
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
    // The list files it read are noted too: one that goes would read as an empty list at the next look.
    let own = removal_list_path()?;
    let files: Vec<String> = std::iter::once(own.clone())
        .chain(lists_beside(&own))
        .map(|p| p.display().to_string())
        .collect();
    let mut noted = Vec::new();
    for written in rule::to_note(list.entries(), &files) {
        match look_at(&written) {
            (rule::Look::There(id), _) => noted.push((written, id)),
            (rule::Look::Missing, _) => {}
            (rule::Look::CannotTell, e) => anyhow::bail!(
                "{written} cannot be read ({}), so whether the protected list still holds afterwards could not be told.",
                e.map(|e| e.to_string()).unwrap_or_default()
            ),
        }
    }
    Ok(noted)
}

/// A listed entry as written, looked at now, with the error when it could not be read.
fn look_at(written: &str) -> (rule::Look, Option<std::io::Error>) {
    let path = PathBuf::from(util::expand_env_vars(
        written.trim().trim_matches('"').trim(),
    ));
    match file_id(&path) {
        Ok(id) => (rule::look(Ok(id)), None),
        Err(e) => (
            rule::look(Err(e.kind() == std::io::ErrorKind::NotFound)),
            Some(e),
        ),
    }
}

/// What a second look at the entries noted `before` finds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Since {
    /// Gone now, or another file by that name.
    pub gone: Vec<String>,
    /// Not readable now, so whether they are still there cannot be told.
    pub unsure: Vec<String>,
}

/// Those of `before` that are gone now, and those that cannot be read now.
pub fn gone_since(before: &[(String, rule::FileId)]) -> Since {
    let mut since = Since::default();
    for (written, id) in before {
        match rule::gone_at(*id, look_at(written).0) {
            Some(true) => since.gone.push(written.clone()),
            Some(false) => {}
            None => since.unsure.push(written.clone()),
        }
    }
    since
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

/// Write the list into `path`. The file is written through its own handle, so it keeps its owner and rights and the user can still change it after a run as administrator; it is opened without sharing, so a removal that reads it meanwhile finds it unreadable and stops. The bytes go in the order of `rule::save_steps`, so a power cut leaves the old list, the new one, or a first line that names no folder; a failure after the first step leaves that line and says so. A link in place of the file or of its folder is refused with one sentence and nothing is written: both are checked on the opened handles, and the folder stays held until the write is done.
pub fn save_to(list: &Protected, path: &Path) -> Result<()> {
    use std::io::{Seek, Write};
    let dir = path
        .parent()
        .with_context(|| format!("{} has no folder", path.display()))?;
    let link = |at: rule::LinkAt| {
        let what = match at {
            rule::LinkAt::Folder => format!("the folder {}", dir.display()),
            rule::LinkAt::File => path.display().to_string(),
        };
        anyhow::anyhow!(
            "Nothing was written: {what} is a link, so the protected list could land somewhere else."
        )
    };
    // A link in the way also makes these fail with "already exists" or "access is denied": it is named as the link it is.
    let failed = |at: rule::LinkAt, place: &Path, doing: &str, e: std::io::Error| {
        if held::is_link(place) {
            link(at)
        } else {
            anyhow::Error::new(e).context(format!("{doing} {}", place.display()))
        }
    };
    std::fs::create_dir_all(dir).map_err(|e| failed(rule::LinkAt::Folder, dir, "creating", e))?;
    let folder =
        held::open_folder(dir).map_err(|e| failed(rule::LinkAt::Folder, dir, "opening", e))?;
    let in_folder = held::read(&folder).with_context(|| format!("reading {}", dir.display()))?;
    if in_folder.reparse {
        return Err(link(rule::LinkAt::Folder));
    }
    if held::is_link(path) {
        return Err(link(rule::LinkAt::File));
    }
    let mut file =
        held::open_file(path).map_err(|e| failed(rule::LinkAt::File, path, "opening", e))?;
    let opened = held::read(&file).with_context(|| format!("reading {}", path.display()))?;
    let file_held = rule::Held {
        reparse: opened.reparse,
        names: opened.names,
        here: rule::file_here(&opened.at, &in_folder.at, &path.to_string_lossy()),
    };
    rule::list_write(in_folder.reparse, file_held).map_err(link)?;
    let text = list.to_file_text();
    let steps = rule::save_steps(text.as_bytes());
    for (done, step) in steps.iter().enumerate() {
        let result = match step {
            rule::SaveStep::Write(at, bytes) => file
                .seek(std::io::SeekFrom::Start(*at))
                .and_then(|_| file.write_all(bytes)),
            rule::SaveStep::SetLen(len) => file.set_len(*len),
            rule::SaveStep::Sync => file.sync_all(),
        };
        if let Err(e) = result {
            let said = if rule::marked_after(&steps, done) {
                format!(
                    "Nothing is removed until the first line of the protected list {} is put right: the save stopped halfway and left that line naming no folder",
                    path.display()
                )
            } else {
                format!("writing {}", path.display())
            };
            return Err(anyhow::Error::new(e).context(said));
        }
    }
    drop(file);
    drop(folder);
    Ok(())
}

/// Handles on the list's folder and file that do not follow a link, and what they say.
mod held {
    use std::fs::File;
    use std::path::Path;

    /// What a handle says: a link opened as itself, how many names it has, and where it ends.
    pub(super) struct Info {
        pub reparse: bool,
        pub names: u32,
        /// The final path, every link above resolved.
        pub at: String,
    }

    /// Is `path` itself a link, as a look before or after an open?
    pub(super) fn is_link(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    }

    /// The folder itself, opened to list it and shared without delete, so neither it nor a folder above it can be renamed or deleted while the handle is open.
    #[cfg(windows)]
    pub(super) fn open_folder(dir: &Path) -> std::io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_LIST_DIRECTORY: u32 = 0x0001;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_SHARE_READ_WRITE: u32 = 1 | 2;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
    }

    /// The file itself, created when it is missing, never what a link points to, and shared with nobody.
    #[cfg(windows)]
    pub(super) fn open_file(path: &Path) -> std::io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// What the handle says about the folder or file it has open.
    #[cfg(windows)]
    pub(super) fn read(file: &File) -> std::io::Result<Info> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_NAME_NORMALIZED,
        };
        let handle = HANDLE(file.as_raw_handle());
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(handle, &mut info) }
            .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
        let mut buf = vec![0u16; 32_768];
        let n =
            unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Info {
            reparse: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
            names: info.nNumberOfLinks,
            at: String::from_utf16_lossy(&buf[..n]),
        })
    }

    #[cfg(not(windows))]
    pub(super) fn open_folder(dir: &Path) -> std::io::Result<File> {
        File::open(dir)
    }

    #[cfg(not(windows))]
    pub(super) fn open_file(path: &Path) -> std::io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    }

    #[cfg(not(windows))]
    pub(super) fn read(file: &File) -> std::io::Result<Info> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        let at = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        Ok(Info {
            reparse: false,
            names: if meta.is_dir() {
                1
            } else {
                meta.nlink() as u32
            },
            at: at.display().to_string(),
        })
    }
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
    fn a_list_for_a_clean_knows_the_users_entries_in_every_thread() {
        let root = crate::backup::TestDir::new("oxidize_users_entries_test");
        let file = root.join("Oxidize").join(FILE_NAME);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        use_test_list(&file);
        let own = file.parent().unwrap().display().to_string();
        let keep = root.join("Keep").display().to_string();
        // Oxidize's own folder counts as the user's only where the user wrote it.
        for lines in [vec![], vec![keep.clone()], vec![own, keep]] {
            std::fs::write(&file, lines.join("\r\n")).unwrap();
            let list = load_for_clean().unwrap();
            assert!(list.covers(&file));
            assert_eq!(users_entries(&list), lines);
            // The analysis asks in a thread of its own.
            std::thread::scope(|s| {
                let there = s.spawn(|| users_entries(&list) == lines);
                assert!(there.join().unwrap(), "{lines:?}");
            });
        }
    }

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
    fn a_note_behind_a_path_is_named_and_the_line_keeps_its_meaning() {
        let dir = crate::backup::TestDir::new("oxidize_protect_note_test");
        let saves = dir.join("Saves");
        std::fs::create_dir_all(&saves).unwrap();
        let file = dir.join("protected.txt");
        let line = format!("{} # my saves", saves.display());
        std::fs::write(&file, format!("# a note\n{line}\n")).unwrap();
        let said = note_problems(&file);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("Line 2 of the protected list"),
            "{said:?}"
        );
        assert!(said[0].contains(&line), "{said:?}");
        // The line still names the folder as written, so the one before " #" is not protected.
        let list = load_from(&file).unwrap();
        assert_eq!(list.entries(), [line.as_str()]);
        assert!(!list.covers(&saves));
        assert!(line_problem(&file).is_none());
        // A folder whose name holds " #" is named as it stands.
        std::fs::create_dir_all(Path::new(&line)).unwrap();
        assert!(note_problems(&file).is_empty());
        // A character Windows never allows: every such line is named, and the list stops every removal in plain words.
        let asks = format!("{} # keep?", saves.display());
        let quoted = format!("\"{}\" # mine", saves.display());
        std::fs::write(&file, format!("{asks}\n{quoted}\n")).unwrap();
        let said = note_problems(&file);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[0].starts_with("Line 1 ") && said[0].contains(&asks),
            "{said:?}"
        );
        assert!(
            said[1].starts_with("Line 2 ") && said[1].contains(&quoted),
            "{said:?}"
        );
        let stop = line_problem(&file).expect("the line stops every removal");
        assert!(
            stop.contains("holds a character Windows never allows in a path"),
            "{stop}"
        );
        assert!(stop.contains(&asks), "{stop}");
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

    /// A list file in `dir` with these lines.
    fn list_file(dir: &Path, name: &str, lines: &str) -> PathBuf {
        let file = dir.join(name).join("Oxidize").join(FILE_NAME);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, lines).unwrap();
        file
    }

    #[test]
    fn run_as_another_account_the_users_list_holds_too_or_nothing_is_removed() {
        let dir = crate::backup::TestDir::new("oxidize_protect_account_test");
        let own_keep = dir.join("AdminKeep");
        let user_keep = dir.join("UserKeep");
        let own = list_file(&dir, "admin", &format!("{}\n", own_keep.display()));
        use_test_list(&own);
        let user = list_file(&dir, "user", &format!("{}\n", user_keep.display()));
        let entries = || load_for_removal().map(|l| l.entries().to_vec());
        // Handed over by Oxidize's own start: both lists hold.
        use_test_account(Some(&user), Some(false), None);
        let both = entries().unwrap();
        assert!(both.contains(&own_keep.display().to_string()), "{both:?}");
        assert!(both.contains(&user_keep.display().to_string()), "{both:?}");
        // Read again at the moment of each removal.
        let later = dir.join("LaterKeep");
        std::fs::write(
            &user,
            format!("{}\n{}\n", user_keep.display(), later.display()),
        )
        .unwrap();
        assert!(entries().unwrap().contains(&later.display().to_string()));
        // A handed-over list that is not there is an empty one.
        use_test_account(
            Some(&dir.join(r"none\Oxidize\protected.txt")),
            Some(false),
            None,
        );
        assert_eq!(entries().unwrap(), [own_keep.display().to_string()]);
        // One that cannot be read stops every removal.
        let unreadable = dir.join(r"folder\Oxidize\protected.txt");
        std::fs::create_dir_all(&unreadable).unwrap();
        use_test_account(Some(&unreadable), Some(false), None);
        let e = entries().unwrap_err().to_string();
        assert!(
            e.starts_with("Nothing is removed") && e.contains("cannot be read"),
            "{e}"
        );
        // A variable would be read as this account's folder: refused.
        let with_var = list_file(&dir, "var", "%LOCALAPPDATA%\\Keep\n");
        use_test_account(Some(&with_var), Some(false), None);
        let e = entries().unwrap_err().to_string();
        assert!(e.contains("names a variable"), "{e}");
        // Started directly as another account: the signed-in user's list is found, or nothing goes.
        use_test_account(None, Some(false), Some(&user));
        assert!(entries()
            .unwrap()
            .contains(&user_keep.display().to_string()));
        use_test_account(
            None,
            Some(false),
            Some(&dir.join(r"gone\Oxidize\protected.txt")),
        );
        assert_eq!(entries().unwrap(), [own_keep.display().to_string()]);
        use_test_account(None, Some(false), None);
        assert!(entries()
            .unwrap_err()
            .to_string()
            .contains("not the account signed in"));
        // The signed-in user cannot be told: the same case.
        use_test_account(None, None, None);
        assert!(entries().is_err());
        // The same account: its own list as before.
        use_test_account(None, Some(true), None);
        assert_eq!(entries().unwrap(), [own_keep.display().to_string()]);
        // Another account that hands over its own list does not turn off the signed-in user's.
        use_test_account(Some(&own), Some(false), None);
        assert!(entries().is_err());
        use_test_account(Some(&own), Some(false), Some(&user));
        assert!(entries()
            .unwrap()
            .contains(&user_keep.display().to_string()));
        // Nor does a handover of a list that is not there.
        let none = dir.join(r"nowhere\Oxidize\protected.txt");
        use_test_account(Some(&none), Some(false), Some(&user));
        assert!(entries()
            .unwrap()
            .contains(&user_keep.display().to_string()));
    }

    #[test]
    fn run_as_another_account_the_signed_in_users_list_folder_is_kept_too() {
        let dir = crate::backup::TestDir::new("oxidize_protect_account_folder_test");
        let own = list_file(&dir, "admin", "");
        use_test_list(&own);
        let user = list_file(&dir, "user", "");
        let users_folder = user.parent().unwrap().to_path_buf();
        use_test_account(None, Some(false), Some(&user));
        assert!(matches!(verdict(&users_folder, false), Verdict::Listed(_)));
        assert!(load_for_clean()
            .unwrap()
            .covers(&users_folder.join("backups")));
        // The same account: only its own folder, as before.
        use_test_account(None, Some(true), Some(&user));
        assert_eq!(verdict(&users_folder, false), Verdict::Free);
    }

    #[test]
    fn the_list_where_windows_keeps_the_local_app_data_holds_beside_the_own() {
        let dir = crate::backup::TestDir::new("oxidize_protect_known_list_test");
        let own_keep = dir.join("OwnKeep");
        let known_keep = dir.join("KnownKeep");
        let own = list_file(&dir, "changed", &format!("{}\n", own_keep.display()));
        let entries = || load_for_removal().map(|l| l.entries().to_vec());
        // A list of its own is read alone, never the list of the PC the test runs on.
        use_test_list(&own);
        assert_eq!(entries().unwrap(), [own_keep.display().to_string()]);
        assert_eq!(list_files().unwrap(), std::slice::from_ref(&own));
        // LOCALAPPDATA changed: the list where Windows keeps it holds as well, and its folder is kept.
        let known = list_file(&dir, "known", &format!("{}\n", known_keep.display()));
        use_test_known_list(&known);
        let both = entries().unwrap();
        assert!(both.contains(&own_keep.display().to_string()), "{both:?}");
        assert!(both.contains(&known_keep.display().to_string()), "{both:?}");
        assert_eq!(list_files().unwrap(), [own.clone(), known.clone()]);
        assert!(matches!(
            verdict(known.parent().unwrap(), false),
            Verdict::Listed(_)
        ));
        // Not there: the own list alone; there but not readable: nothing is removed.
        use_test_known_list(&dir.join(r"none\Oxidize\protected.txt"));
        assert_eq!(entries().unwrap(), [own_keep.display().to_string()]);
        let unreadable = dir.join(r"folder\Oxidize\protected.txt");
        std::fs::create_dir_all(&unreadable).unwrap();
        use_test_known_list(&unreadable);
        let e = entries().unwrap_err().to_string();
        assert!(e.starts_with("Nothing is removed"), "{e}");
        // The same file by two names is read once.
        use_test_known_list(&own);
        assert_eq!(entries().unwrap(), [own_keep.display().to_string()]);
    }

    #[test]
    fn a_link_to_a_folder_that_links_into_the_list_is_found_and_too_much_cannot_tell() {
        let dir = crate::backup::TestDir::new("oxidize_protect_link_walk_test");
        let keep = dir.join("Keep");
        let install = dir.join("Lumen");
        let unlisted = dir.join("Unlisted");
        for d in [&keep, &install, &unlisted] {
            std::fs::create_dir_all(d).unwrap();
        }
        let list = list_file(&dir, "list", &format!("{}\n", keep.display()));
        use_test_list(&list);
        let junction = |link: &Path, to: &Path| {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(to)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        };
        // Lumen\Shared leads to a folder off the list, which leads into Keep.
        junction(&install.join("Shared"), &unlisted);
        junction(&unlisted.join("Inner"), &keep);
        let found = link_into_list(&install);
        assert!(matches!(found, Some((_, Verdict::Listed(_)))), "{found:?}");
        // A walk that has to stop early cannot tell, and says so.
        for i in 0..5 {
            std::fs::create_dir_all(dir.join(format!("Big\\{i}"))).unwrap();
        }
        let found = link_into_list_within(&dir.join("Big"), 3);
        assert!(matches!(found, Some((_, Verdict::Unsure(_)))), "{found:?}");
        assert!(link_into_list_within(&dir.join("Big"), 10).is_none());
    }

    #[test]
    fn a_file_beside_the_programs_folders_has_no_inside_to_look_through() {
        let dir = crate::backup::TestDir::new("oxidize_protect_link_walk_file_test");
        let keep = dir.join("Keep");
        std::fs::create_dir_all(&keep).unwrap();
        let shortcut = dir.join("Lumen Launcher.lnk");
        std::fs::write(&shortcut, "L").unwrap();
        let folder = list_file(&dir, "folder", &format!("{}\n", keep.display()));
        let file = list_file(&dir, "file", &format!("{}\n", shortcut.display()));
        use_test_list(&folder);
        assert_eq!(link_into_list(&shortcut), None);
        // A listed file is still told by its own path.
        use_test_list(&file);
        assert!(matches!(verdict(&shortcut, false), Verdict::Listed(_)));
        // The same error for what is no file still cannot tell.
        let odd = |_: &Path| -> std::io::Result<Vec<_>> {
            Err(std::io::Error::from(std::io::ErrorKind::NotADirectory))
        };
        let found = link_into_list_read(&keep, LINK_WALK, odd);
        assert!(matches!(found, Some((_, Verdict::Unsure(_)))), "{found:?}");
    }

    #[test]
    fn without_an_entry_no_folder_is_walked_for_links_and_with_one_a_closed_one_stops() {
        let dir = crate::backup::TestDir::new("oxidize_protect_link_walk_entries_test");
        let install = dir.join("Lumen");
        let closed = install.join("Closed");
        let keep = dir.join("Keep");
        for d in [&closed, &keep] {
            std::fs::create_dir_all(d).unwrap();
        }
        for i in 0..3 {
            std::fs::write(install.join(format!("{i}.dll")), "").unwrap();
        }
        // The closed folder, as a run without the rights to read it sees it.
        let read = |d: &Path| {
            if d == closed {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            } else {
                read_folder(d)
            }
        };
        let none = dir.join(r"none\Oxidize\protected.txt");
        let empty = list_file(&dir, "empty", "");
        let one = list_file(&dir, "one", &format!("{}\n", keep.display()));
        let unusable = list_file(&dir, "unusable", "Work\\Keep\n");
        // (the lists, the file) -> the uninstaller starts, with a closed subfolder and with the limit passed.
        for (lists, file, starts) in [
            ("no list", &none, true),
            ("an empty list", &empty, true),
            ("one entry", &one, false),
            ("a list that cannot be used", &unusable, false),
        ] {
            use_test_list(file);
            let found = link_into_list_read(&install, LINK_WALK, read);
            assert_eq!(found.is_none(), starts, "{lists}, closed: {found:?}");
            let found = link_into_list_read(&install, 2, read_folder);
            assert_eq!(found.is_none(), starts, "{lists}, limit: {found:?}");
        }
        // With an entry the closed folder is named, and the way on when this run is not elevated.
        use_test_list(&one);
        let found = link_into_list_read(&install, LINK_WALK, read);
        let Some((_, Verdict::Unsure(why))) = found else {
            panic!("{found:?}");
        };
        assert!(why.starts_with(&closed.display().to_string()), "{why}");
        assert_eq!(
            why.contains("administrator"),
            !crate::safety::is_elevated(),
            "{why}"
        );
        // A list that cannot be used refuses with its own sentence.
        use_test_list(&unusable);
        let found = link_into_list_read(&install, LINK_WALK, read_folder);
        let Some((_, Verdict::Unsure(why))) = found else {
            panic!("{found:?}");
        };
        assert!(why.starts_with("Nothing is removed"), "{why}");
    }

    #[test]
    fn the_panel_shows_the_list_of_the_user_signed_in_and_names_the_own_beside_it() {
        let dir = crate::backup::TestDir::new("oxidize_protect_panel_list_test");
        let own = list_file(&dir, "admin", "");
        use_test_list(&own);
        let user = list_file(&dir, "user", "");
        let handed = list_file(&dir, "handed", "");
        let panel = |shown: &Path, own: Option<&Path>| PanelList {
            shown: shown.to_path_buf(),
            own: own.map(Path::to_path_buf),
        };
        // Oxidize's own start as administrator: the list handed over.
        use_test_account(Some(&handed), Some(false), Some(&user));
        assert_eq!(panel_list().unwrap(), panel(&handed, Some(&own)));
        // Another administrator's account without a handover: the one found for the user signed in.
        use_test_account(None, Some(false), Some(&user));
        assert_eq!(panel_list().unwrap(), panel(&user, Some(&own)));
        assert_eq!(list_files().unwrap(), [own.clone(), user.clone()]);
        // The user's own run: their list, nothing beside it.
        use_test_account(None, Some(true), Some(&user));
        assert_eq!(panel_list().unwrap(), panel(&own, None));
        assert_eq!(list_files().unwrap(), std::slice::from_ref(&own));
        // Neither can be told: the sentence of the stop.
        use_test_account(None, Some(false), None);
        assert_eq!(panel_list().unwrap_err().to_string(), OTHER_ACCOUNT);
        use_test_account(None, None, None);
        assert_eq!(panel_list().unwrap_err().to_string(), CANNOT_TELL);
        assert!(panel_refusal(false, r"%TEMP%\Keep").is_some());
        assert_eq!(panel_refusal(true, r"%TEMP%\Keep"), None);
    }

    #[test]
    fn a_link_in_place_of_the_list_is_refused_and_nothing_is_written() {
        let dir = crate::backup::TestDir::new("oxidize_protect_list_link_test");
        let file = list_file(&dir, "user", "");
        std::fs::remove_file(&file).unwrap();
        let elsewhere = dir.join("elsewhere.txt");
        std::fs::write(&elsewhere, "keep me\n").unwrap();
        std::fs::hard_link(&elsewhere, &file).unwrap();
        let list = Protected::new([r"C:\Keep".to_string()]);
        let e = save_to(&list, &file).unwrap_err().to_string();
        assert!(
            e.starts_with("Nothing was written:") && e.contains("is a link"),
            "{e}"
        );
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep me\n");
        // A junction in place of the file.
        std::fs::remove_file(&file).unwrap();
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&file)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let e = save_to(&list, &file).unwrap_err().to_string();
        assert!(e.contains("is a link"), "{e}");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    }

    #[test]
    fn a_link_in_place_of_the_lists_folder_is_refused_and_nothing_is_written() {
        let dir = crate::backup::TestDir::new("oxidize_protect_folder_link_test");
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let folder = dir.join("user").join("Oxidize");
        std::fs::create_dir_all(folder.parent().unwrap()).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&folder)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let list = Protected::new([r"C:\Keep".to_string()]);
        let e = save_to(&list, &folder.join(FILE_NAME))
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("Nothing was written: the folder"), "{e}");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
        // A junction whose target is gone fails at the folder's creation, and is named as the link it is.
        std::fs::remove_dir(&target).unwrap();
        let e = save_to(&list, &folder.join(FILE_NAME))
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("Nothing was written: the folder"), "{e}");
        assert!(!target.exists());
    }

    #[test]
    fn a_link_above_the_lists_folder_is_no_matter() {
        let dir = crate::backup::TestDir::new("oxidize_protect_link_above_test");
        let real = dir.join("real");
        std::fs::create_dir_all(real.join("user")).unwrap();
        let above = dir.join("above");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&above)
            .arg(&real)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let file = above.join("user").join("Oxidize").join(FILE_NAME);
        let list = Protected::new([r"C:\Keep".to_string()]);
        save_to(&list, &file).unwrap();
        let written = real.join("user").join("Oxidize").join(FILE_NAME);
        assert_eq!(load_from(&written).unwrap().entries(), [r"C:\Keep"]);
    }

    #[test]
    fn a_removal_that_reads_the_list_while_it_is_written_stops() {
        let dir = crate::backup::TestDir::new("oxidize_protect_write_share_test");
        let file = list_file(&dir, "user", "C:\\Keep\n");
        let held = held::open_file(&file).unwrap();
        let e = load_for_removal_from(&file).unwrap_err().to_string();
        assert!(
            e.starts_with("Nothing is removed: the protected list"),
            "{e}"
        );
        drop(held);
        assert_eq!(
            load_for_removal_from(&file).unwrap().entries(),
            [r"C:\Keep"]
        );
    }

    #[test]
    fn a_save_writes_into_the_same_file_so_its_owner_and_rights_stay() {
        let dir = crate::backup::TestDir::new("oxidize_protect_same_file_test");
        let file = list_file(&dir, "user", "C:\\One\nC:\\Two\nC:\\Three\n");
        let before = file_id(&file).unwrap();
        let mut list = load_from(&file).unwrap();
        assert!(list.remove(r"C:\Two"));
        save_to(&list, &file).unwrap();
        assert_eq!(file_id(&file).unwrap(), before);
        assert_eq!(
            load_from(&file).unwrap().entries(),
            [r"C:\One", r"C:\Three"]
        );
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
