//! Walking a folder for files the cleaner may delete, and deleting them.
//!
//! A walk never follows a link or a junction, never enters a protected
//! folder or a git repository, and counts every file it leaves with the
//! reason. The deletion
//! checks each file again right before it goes: still there, still old
//! enough, still not protected.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::protect::{self, Protected, Verdict};
use super::{Kept, KeptReason};

/// Which files of a walk qualify.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rule {
    /// Only files neither written nor created for at least this long.
    pub min_age: Option<Duration>,
    /// Only files with one of these extensions, lower case without the dot.
    pub extensions: Option<&'static [&'static str]>,
    /// Whether a file held open by another program is told apart before
    /// anything is deleted. Off where the files cannot be opened anyway.
    pub probe_in_use: bool,
}

/// A file or an emptied folder the cleaner would delete.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub path: PathBuf,
    pub bytes: u64,
    pub dir: bool,
    /// Where the walk found it, by real name: the real name of the folder
    /// it started in, then the names it went through.
    pub key: String,
}

impl Candidate {
    /// Is the path still the place the walk found? A folder on the way
    /// that has since been swapped for a junction leads somewhere else, and
    /// what is there was never looked at.
    fn still_where_found(&self) -> bool {
        protect::key_of(&self.path) == self.key
    }
}

/// What one walk found.
#[derive(Debug, Clone, Default)]
pub struct Walk {
    pub candidates: Vec<Candidate>,
    pub kept: Vec<Kept>,
    /// What to say of entries of the list that cannot be checked, when they kept something.
    pub unsure: Vec<String>,
}

impl Walk {
    pub fn files(&self) -> usize {
        self.candidates.iter().filter(|c| !c.dir).count()
    }

    pub fn bytes(&self) -> u64 {
        self.candidates.iter().map(|c| c.bytes).sum()
    }
}

/// What deleting a walk's candidates did.
#[derive(Debug, Clone, Default)]
pub struct Deleted {
    pub freed: u64,
    pub files: usize,
    pub kept: Vec<Kept>,
    /// What to say of entries of the list that cannot be checked, when they kept something.
    pub unsure: Vec<String>,
}

/// The time the file last changed in place: written or created, whichever
/// is later. A file unpacked from an archive keeps the old write time of
/// the archive's copy, but its creation time says when it arrived.
pub(super) fn last_change(meta: &fs::Metadata) -> Option<SystemTime> {
    let written = meta.modified().ok();
    let created = meta.created().ok();
    match (written, created) {
        (Some(w), Some(c)) => Some(w.max(c)),
        (w, c) => w.or(c),
    }
}

/// Is a file with this metadata old enough for the rule? A file whose times
/// cannot be read is not.
pub(super) fn old_enough(meta: &fs::Metadata, rule: &Rule, now: SystemTime) -> bool {
    let Some(min) = rule.min_age else {
        return true;
    };
    match last_change(meta) {
        Some(t) => now.duration_since(t).map(|age| age >= min).unwrap_or(false),
        None => false,
    }
}

/// The rule's age in whole days, for the reason a file stays.
fn days(rule: &Rule) -> u64 {
    rule.min_age.map(|d| d.as_secs() / 86_400).unwrap_or(0)
}

fn extension_fits(path: &Path, rule: &Rule) -> bool {
    match rule.extensions {
        None => true,
        Some(list) => path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| list.contains(&e.to_lowercase().as_str()))
            .unwrap_or(false),
    }
}

/// How an open for deletion went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Free,
    InUse,
    Denied,
}

/// Open the file for deletion without sharing it, and close it again at
/// once. Another program holding it open makes the open fail; nothing is
/// read or written.
#[cfg(windows)]
pub fn probe(path: &Path) -> Probe {
    const DELETE: u32 = 0x0001_0000;
    open_alone(path, DELETE)
}

/// [`probe`] for a file that goes without a backup. Write access is asked
/// too: a program file that runs or is loaded refuses it, though no
/// program holds it open. A read-only file is refused as well.
#[cfg(windows)]
pub fn probe_for_good(path: &Path) -> Probe {
    const DELETE: u32 = 0x0001_0000;
    const FILE_WRITE_DATA: u32 = 0x0002;
    open_alone(path, DELETE | FILE_WRITE_DATA)
}

#[cfg(windows)]
fn open_alone(path: &Path, access: u32) -> Probe {
    use std::os::windows::fs::OpenOptionsExt;
    // Opens the reparse point itself, never what it points to.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    match fs::OpenOptions::new()
        .access_mode(access)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(_) => Probe::Free,
        Err(e) => classify(&e),
    }
}

#[cfg(not(windows))]
pub fn probe(_path: &Path) -> Probe {
    Probe::Free
}

#[cfg(not(windows))]
pub fn probe_for_good(_path: &Path) -> Probe {
    Probe::Free
}

/// Sharing and lock violations mean another program has the file open.
fn classify(e: &std::io::Error) -> Probe {
    match e.raw_os_error() {
        Some(32) | Some(33) => Probe::InUse,
        _ => Probe::Denied,
    }
}

/// Walk `root`, a folder or a single file, under `rule`. `root` itself is
/// never a candidate: the folder stays, only what is in it goes.
pub fn walk(root: &Path, rule: &Rule, protected: &Protected, now: SystemTime) -> Walk {
    walk_except(root, rule, protected, now, None, &[])
}

/// [`walk`], passing over the folder whose key is `skip` and all it holds,
/// as if it were not there. The folders whose keys are in `busy` stay whole:
/// a program runs from them, and it needs its old files too.
pub fn walk_except(
    root: &Path,
    rule: &Rule,
    protected: &Protected,
    now: SystemTime,
    skip: Option<&str>,
    busy: &[String],
) -> Walk {
    let mut out = Walk::default();
    let Ok(meta) = fs::symlink_metadata(root) else {
        return out;
    };
    let root_key = protect::key_of(root);
    // By name and by file id, as a removal is told; each folder's id is looked up once.
    let mut check = protect::Checker::new(&[protected]);
    let told = if meta.is_dir() {
        check.inside(root, &root_key)
    } else {
        check.file(root, &root_key)
    };
    if protected.covers_key(&root_key) || told != Verdict::Free {
        // What cannot be checked stays, counted with what could not be read.
        let reason = match told {
            Verdict::Unsure(_) => KeptReason::Unreadable,
            _ => KeptReason::Protected,
        };
        add(&mut out.kept, reason, 1, 0);
        out.unsure = unsure_notes(&told, &check);
        return out;
    }
    if repository_above(root, &mut HashMap::new()).is_some() {
        add(&mut out.kept, KeptReason::Repository, 1, 0);
        return out;
    }
    if meta.is_file() {
        consider_file(root.to_path_buf(), root_key, &meta, rule, now, &mut out);
        return out;
    }
    if !meta.is_dir() || is_link(&meta) {
        return out;
    }
    if is_repository(root) {
        add(&mut out.kept, KeptReason::Repository, 1, 0);
        return out;
    }
    let mut unsure = false;
    // Folders are listed after their contents, deepest last in the list, so
    // reversing it later removes children before their parents.
    let mut stack = vec![(root.to_path_buf(), root_key)];
    let mut dirs = Vec::new();
    while let Some((dir, key)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                add(&mut out.kept, KeptReason::Unreadable, 1, 0);
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let child = protect::child_key(&key, &entry.file_name());
            if skip == Some(child.as_str()) {
                continue;
            }
            if protected.covers_key(&child) {
                add(&mut out.kept, KeptReason::Protected, 1, 0);
                continue;
            }
            if busy.contains(&child) {
                let bytes = crate::scanner::dir_size(&path);
                add(&mut out.kept, KeptReason::InUse, 1, bytes);
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_link(&meta) {
                continue;
            }
            let told = if meta.is_dir() {
                check.inside(&path, &child)
            } else {
                check.file(&path, &child)
            };
            match told {
                Verdict::Free => {}
                Verdict::Listed(_) => {
                    add(&mut out.kept, KeptReason::Protected, 1, 0);
                    continue;
                }
                Verdict::Unsure(_) => {
                    add(&mut out.kept, KeptReason::Unreadable, 1, 0);
                    unsure = true;
                    continue;
                }
            }
            if meta.is_dir() {
                if is_repository(&path) {
                    add(&mut out.kept, KeptReason::Repository, 1, 0);
                    continue;
                }
                if old_enough(&meta, rule, now) {
                    dirs.push((path.clone(), child.clone()));
                }
                stack.push((path, child));
            } else {
                consider_file(path, child, &meta, rule, now, &mut out);
            }
        }
    }
    for (dir, key) in dirs {
        out.candidates.push(Candidate {
            path: dir,
            bytes: 0,
            dir: true,
            key,
        });
    }
    if unsure {
        out.unsure = check.notes();
    }
    out
}

/// The notes on entries that cannot be checked, when `told` is unsure.
fn unsure_notes(told: &Verdict, check: &protect::Checker) -> Vec<String> {
    match told {
        Verdict::Unsure(_) => check.notes(),
        _ => Vec::new(),
    }
}

fn consider_file(
    path: PathBuf,
    key: String,
    meta: &fs::Metadata,
    rule: &Rule,
    now: SystemTime,
    out: &mut Walk,
) {
    if !extension_fits(&path, rule) {
        return;
    }
    let bytes = meta.len();
    if !old_enough(meta, rule, now) {
        add(&mut out.kept, KeptReason::Recent(days(rule)), 1, bytes);
        return;
    }
    if rule.probe_in_use {
        match probe(&path) {
            Probe::Free => {}
            Probe::InUse => {
                add(&mut out.kept, KeptReason::InUse, 1, bytes);
                return;
            }
            Probe::Denied => {
                add(&mut out.kept, KeptReason::AccessDenied, 1, bytes);
                return;
            }
        }
    }
    out.candidates.push(Candidate {
        path,
        bytes,
        dir: false,
        key,
    });
}

/// A git repository: a working tree, whose `.git` is a folder or, in a
/// linked worktree or a submodule, a file, or a bare repository. Its files
/// only work together, and an old one is often the one still needed, so it
/// is kept whole and never entered.
pub(super) fn is_repository(dir: &Path) -> bool {
    if fs::symlink_metadata(dir.join(".git")).is_ok() {
        return true;
    }
    let has = |name: &str, folder: bool| {
        fs::symlink_metadata(dir.join(name))
            .map(|m| m.is_dir() == folder)
            .unwrap_or(false)
    };
    has("HEAD", false) && has("objects", true) && has("refs", true)
}

/// The git repository `path` lies in, if one of the folders above it is
/// one. Answers are kept in `seen`, since files share their folders.
pub(super) fn repository_above(path: &Path, seen: &mut HashMap<PathBuf, bool>) -> Option<PathBuf> {
    path.ancestors()
        .skip(1)
        .find(|dir| {
            *seen
                .entry(dir.to_path_buf())
                .or_insert_with(|| is_repository(dir))
        })
        .map(Path::to_path_buf)
}

/// A symbolic link, a junction or another reparse point. Never followed,
/// never deleted.
pub(super) fn is_link(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// What a file or folder is to a proof that it may go without a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// A symbolic link or a junction: removing it removes only the link.
    Link,
    /// A reparse point that holds the data itself, such as a cloud
    /// placeholder, or a file kept offline, pinned or fetched on access.
    /// Its data may live elsewhere, so it is never proven and never entered.
    StandIn,
    Plain,
}

pub(super) fn kind(meta: &fs::Metadata) -> Kind {
    #[cfg(windows)]
    let attributes = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    };
    #[cfg(not(windows))]
    let attributes = 0;
    kind_of(attributes, meta.file_type().is_symlink())
}

/// `name_surrogate` is what the standard library calls a symbolic link: a
/// reparse point whose tag names another file, a junction included.
fn kind_of(attributes: u32, name_surrogate: bool) -> Kind {
    const REPARSE_POINT: u32 = 0x400;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const PINNED: u32 = 0x8_0000;
    const UNPINNED: u32 = 0x10_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    if name_surrogate {
        Kind::Link
    } else if attributes
        & (REPARSE_POINT | OFFLINE | RECALL_ON_OPEN | PINNED | UNPINNED | RECALL_ON_DATA_ACCESS)
        != 0
    {
        Kind::StandIn
    } else {
        Kind::Plain
    }
}

/// Delete the candidates of a walk. Files go first; a folder goes only when
/// it is empty afterwards.
pub fn delete(
    candidates: &[Candidate],
    rule: &Rule,
    protected: &Protected,
    now: SystemTime,
) -> Deleted {
    let mut out = Deleted::default();
    // The list is read again now, right before the files go; one that cannot
    // be used keeps every file.
    let now_listed = super::protect::load_for_clean().ok();
    // Both lists, by name and by file id, as a removal is told; each folder's id is looked up once.
    let lists: Vec<&Protected> = std::iter::once(protected).chain(&now_listed).collect();
    let mut check = protect::Checker::new(&lists);
    // A folder can become a repository after the walk, by a clone or an
    // init into it, so each file is checked against the folders above it.
    let mut seen = HashMap::new();
    let mut repositories = HashSet::new();
    for c in candidates.iter().filter(|c| !c.dir) {
        if now_listed.is_none() {
            add(&mut out.kept, KeptReason::Protected, 1, c.bytes);
            continue;
        }
        match check.file(&c.path, &protect::key_of(&c.path)) {
            Verdict::Free => {}
            Verdict::Listed(_) => {
                add(&mut out.kept, KeptReason::Protected, 1, c.bytes);
                continue;
            }
            // What cannot be checked stays, counted with what could not be read.
            told @ Verdict::Unsure(_) => {
                add(&mut out.kept, KeptReason::Unreadable, 1, c.bytes);
                if out.unsure.is_empty() {
                    out.unsure = unsure_notes(&told, &check);
                }
                continue;
            }
        }
        if let Some(repo) = repository_above(&c.path, &mut seen) {
            if repositories.insert(repo) {
                add(&mut out.kept, KeptReason::Repository, 1, 0);
            }
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&c.path) else {
            // Gone since the analysis: nothing to free, nothing to report.
            continue;
        };
        if is_link(&meta) || !meta.is_file() || !c.still_where_found() {
            continue;
        }
        let bytes = meta.len();
        if !old_enough(&meta, rule, now) {
            add(&mut out.kept, KeptReason::Recent(days(rule)), 1, bytes);
            continue;
        }
        match delete_file(&c.path, &meta) {
            Ok(()) => {
                out.freed += bytes;
                out.files += 1;
            }
            Err(e) => {
                let reason = match classify(&e) {
                    Probe::InUse => KeptReason::InUse,
                    _ => KeptReason::AccessDenied,
                };
                add(&mut out.kept, reason, 1, bytes);
            }
        }
    }
    for c in candidates.iter().filter(|c| c.dir).rev() {
        if now_listed.is_none() || check.folder(&c.path, &protect::key_of(&c.path)) != Verdict::Free
        {
            continue;
        }
        // Only an empty folder goes, and never through a link.
        if let Ok(meta) = fs::symlink_metadata(&c.path) {
            if meta.is_dir() && !is_link(&meta) && c.still_where_found() {
                let _ = fs::remove_dir(&c.path);
            }
        }
    }
    out
}

/// Delete one file. A read-only one has the flag taken off first, as
/// Windows' own cleanup does.
fn delete_file(path: &Path, meta: &fs::Metadata) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if meta.permissions().readonly() => {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            if fs::set_permissions(path, perms).is_err() {
                return Err(e);
            }
            fs::remove_file(path)
        }
        Err(e) => Err(e),
    }
}

/// Count `count` items and `bytes` under `reason`.
pub(super) fn add(kept: &mut Vec<Kept>, reason: KeptReason, count: usize, bytes: u64) {
    match kept.iter_mut().find(|k| k.reason == reason) {
        Some(k) => {
            k.count += count;
            k.bytes += bytes;
        }
        None => kept.push(Kept {
            reason,
            count,
            bytes,
        }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs::FileTimes;

    /// A fresh folder under the temp folder for one test, gone when the test ends.
    pub fn fixture(name: &str) -> crate::backup::TestDir {
        let root = crate::backup::TestDir::new(&format!("oxidize_clean_{name}"));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// Write a file of `len` bytes last changed `days` ago.
    pub fn file_aged(path: &Path, len: usize, days: u64) {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(path, vec![b'x'; len]).unwrap();
        age(path, days);
    }

    /// Set the write and creation time of a file or folder to `days` ago.
    pub fn age(path: &Path, days: u64) {
        use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let t = SystemTime::now() - Duration::from_secs(days * 86_400);
        let f = fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        f.set_times(FileTimes::new().set_modified(t).set_created(t))
            .unwrap();
    }

    /// Give a file one of the attributes `attrib` sets, by its letter: `O`
    /// for offline, `P` for pinned.
    pub fn mark(path: &Path, letter: char) {
        let done = std::process::Command::new(crate::system::system32("attrib.exe"))
            .arg(format!("+{letter}"))
            .arg(path)
            .output()
            .unwrap();
        assert!(done.status.success(), "attrib +{letter}");
    }

    fn week() -> Rule {
        Rule {
            min_age: Some(Duration::from_secs(7 * 86_400)),
            extensions: None,
            probe_in_use: true,
        }
    }

    fn kept(walk: &[Kept], reason: KeptReason) -> (usize, u64) {
        walk.iter()
            .find(|k| k.reason == reason)
            .map(|k| (k.count, k.bytes))
            .unwrap_or((0, 0))
    }

    #[test]
    fn only_files_unchanged_for_a_week_qualify() {
        let root = fixture("age");
        file_aged(&root.join("old.tmp"), 100, 8);
        file_aged(&root.join("new.tmp"), 7, 2);
        file_aged(&root.join("sub").join("old.log"), 50, 30);
        age(&root.join("sub"), 30);
        let walk = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert_eq!(walk.files(), 2);
        assert_eq!(walk.bytes(), 150);
        assert_eq!(kept(&walk.kept, KeptReason::Recent(7)), (1, 7));

        let done = delete(
            &walk.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!((done.files, done.freed), (2, 150));
        assert!(root.join("new.tmp").exists());
        assert!(!root.join("old.tmp").exists());
        // The folder was emptied and is old, so it went too.
        assert!(!root.join("sub").exists());
        // The root folder itself always stays.
        assert!(root.is_dir());
    }

    #[test]
    fn a_file_written_since_the_analysis_stays() {
        let root = fixture("rewritten");
        file_aged(&root.join("a.tmp"), 10, 10);
        let walk = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert_eq!(walk.files(), 1);
        fs::write(root.join("a.tmp"), "now").unwrap();
        let done = delete(
            &walk.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!(done.files, 0);
        assert_eq!(kept(&done.kept, KeptReason::Recent(7)).0, 1);
        assert!(root.join("a.tmp").exists());
    }

    #[test]
    fn a_file_another_program_holds_open_is_reported_and_kept() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = fixture("locked");
        file_aged(&root.join("held.tmp"), 40, 9);
        file_aged(&root.join("free.tmp"), 2, 9);
        // Read sharing only, the way a program keeps its log open.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(root.join("held.tmp"))
            .unwrap();
        let w = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert_eq!(kept(&w.kept, KeptReason::InUse), (1, 40));
        assert_eq!(w.files(), 1);

        // Opened only after the analysis: the deletion reports it the same.
        let all = Rule {
            probe_in_use: false,
            ..week()
        };
        let w = walk(&root, &all, &Protected::default(), SystemTime::now());
        assert_eq!(w.files(), 2);
        let done = delete(
            &w.candidates,
            &all,
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!(done.files, 1);
        assert_eq!(kept(&done.kept, KeptReason::InUse), (1, 40));
        assert!(root.join("held.tmp").exists());
        drop(held);
    }

    #[test]
    fn protected_folders_and_files_are_not_entered_or_deleted() {
        let root = fixture("protected");
        file_aged(&root.join("tools").join("script.py"), 10, 40);
        age(&root.join("tools"), 40);
        file_aged(&root.join("notes.md"), 10, 40);
        file_aged(&root.join("junk.tmp"), 10, 40);
        let protected = Protected::new([
            root.join("tools").display().to_string(),
            root.join("NOTES.MD").display().to_string(),
        ]);
        let w = walk(&root, &week(), &protected, SystemTime::now());
        assert_eq!(w.files(), 1);
        assert_eq!(kept(&w.kept, KeptReason::Protected).0, 2);
        assert!(w
            .candidates
            .iter()
            .all(|c| !c.path.starts_with(root.join("tools"))));

        // A list made before the folder was protected is checked again.
        let unprotected = walk(&root, &week(), &Protected::default(), SystemTime::now());
        let done = delete(
            &unprotected.candidates,
            &week(),
            &protected,
            SystemTime::now(),
        );
        assert_eq!(done.files, 1);
        assert!(root.join("tools").join("script.py").exists());
        assert!(root.join("notes.md").exists());
        assert!(!root.join("junk.tmp").exists());

        // A protected root is not walked at all.
        let whole = Protected::new([root.display().to_string()]);
        assert!(walk(&root, &week(), &whole, SystemTime::now())
            .candidates
            .is_empty());
    }

    #[test]
    fn the_cleaning_knows_a_listed_folder_and_a_listed_file_by_their_ids() {
        let root = fixture("by id");
        file_aged(&root.join("keep").join("a.log"), 10, 40);
        file_aged(&root.join("box").join("keep.txt"), 10, 40);
        file_aged(&root.join("box").join("other.txt"), 10, 40);
        age(&root.join("box"), 40);
        let list = Protected::new([
            root.join("keep").display().to_string(),
            root.join("box").join("KEEP.TXT").display().to_string(),
        ]);
        let mut check = protect::Checker::new(&[&list]);
        // Asked under a name the list does not know, as a `subst` letter is to an administrator.
        let (a, keep, other) = (
            root.join("keep").join("a.log"),
            root.join("box").join("keep.txt"),
            root.join("box").join("other.txt"),
        );
        assert!(matches!(check.file(&a, r"x:\a.log"), Verdict::Listed(_)));
        assert!(matches!(
            check.inside(&root.join("keep"), r"x:"),
            Verdict::Listed(_)
        ));
        assert!(matches!(
            check.file(&keep, r"x:\keep.txt"),
            Verdict::Listed(_)
        ));
        assert_eq!(check.file(&other, r"x:\other.txt"), Verdict::Free);
        assert!(matches!(
            check.folder(&root.join("box"), r"x:"),
            Verdict::Listed(_)
        ));
        assert_eq!(check.inside(&root.join("box"), r"x:"), Verdict::Free);

        // The cleaning itself: the listed file stays, its neighbour goes, their folder stays.
        let unprotected = walk(&root, &week(), &Protected::default(), SystemTime::now());
        let done = delete(&unprotected.candidates, &week(), &list, SystemTime::now());
        assert_eq!(done.files, 1);
        assert!(a.exists() && keep.exists() && root.join("box").exists());
        assert!(!other.exists());
    }

    #[test]
    fn a_folder_listed_through_a_junction_made_after_the_list_was_read_keeps_its_files() {
        let root = fixture("listed junction");
        file_aged(&root.join("Keep").join("save.dat"), 10, 40);
        file_aged(&root.join("junk.tmp"), 10, 40);
        let link = root.join("J");
        // Read while `J` is not there: the list's own key for it is its name alone.
        let list = Protected::new([link.display().to_string()]);
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(root.join("Keep"))
            .output()
            .unwrap();
        assert!(made.status.success());
        let w = walk(&root.join("Keep"), &week(), &list, SystemTime::now());
        assert!(w.candidates.is_empty(), "{:?}", w.candidates);
        let unprotected = walk(&root, &week(), &Protected::default(), SystemTime::now());
        let done = delete(&unprotected.candidates, &week(), &list, SystemTime::now());
        assert!(root.join("Keep").join("save.dat").exists());
        assert!(!root.join("junk.tmp").exists());
        assert_eq!(done.files, 1);
    }

    #[test]
    fn a_git_repository_is_kept_whole_however_old() {
        let root = fixture("repos");
        // A checkout, a linked worktree whose .git is a file, and a bare
        // repository, every file in them a month old.
        file_aged(&root.join(r"checkout\.git\HEAD"), 20, 30);
        file_aged(&root.join(r"checkout\.git\objects\pack\p.pack"), 300, 30);
        file_aged(&root.join(r"checkout\src\main.rs"), 40, 30);
        file_aged(&root.join(r"worktree\.git"), 10, 30);
        file_aged(&root.join(r"worktree\lib.rs"), 50, 30);
        file_aged(&root.join(r"bare.git\HEAD"), 20, 30);
        file_aged(&root.join(r"bare.git\objects\ab\cdef"), 60, 30);
        fs::create_dir_all(root.join(r"bare.git\refs\heads")).unwrap();
        for dir in ["checkout", "worktree", "bare.git"] {
            age(&root.join(dir), 30);
        }
        // Next to them, a plain folder and a loose file of the same age.
        file_aged(&root.join(r"plain\old.log"), 7, 30);
        age(&root.join("plain"), 30);
        file_aged(&root.join("junk.tmp"), 3, 30);

        let w = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert_eq!((w.files(), w.bytes()), (2, 10));
        assert_eq!(kept(&w.kept, KeptReason::Repository), (3, 0));
        let repos = ["checkout", "worktree", "bare.git"].map(|d| root.join(d));
        assert!(w
            .candidates
            .iter()
            .all(|c| repos.iter().all(|r| !c.path.starts_with(r))));
        assert_eq!(
            super::super::stays_text(&w.kept).unwrap(),
            "stays: 3 git repositories kept whole"
        );

        let done = delete(
            &w.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!((done.files, done.freed), (2, 10));
        assert!(!root.join("plain").exists());
        for file in [
            r"checkout\.git\HEAD",
            r"checkout\.git\objects\pack\p.pack",
            r"checkout\src\main.rs",
            r"worktree\.git",
            r"worktree\lib.rs",
            r"bare.git\HEAD",
            r"bare.git\objects\ab\cdef",
            r"bare.git\refs\heads",
        ] {
            assert!(root.join(file).exists(), "{file}");
        }

        // A walk that starts in a repository takes nothing from it.
        let inside = walk(
            &root.join("checkout"),
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert!(inside.candidates.is_empty());
        assert_eq!(kept(&inside.kept, KeptReason::Repository), (1, 0));
        // So does one that starts further down in it.
        let below = walk(
            &root.join(r"checkout\src"),
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert!(below.candidates.is_empty());
        assert_eq!(kept(&below.kept, KeptReason::Repository), (1, 0));

        // A folder that becomes a repository between the walk and the
        // deletion keeps its files.
        file_aged(&root.join(r"later\a.txt"), 5, 30);
        file_aged(&root.join(r"later\b.txt"), 5, 30);
        let w = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert_eq!(w.files(), 2);
        fs::create_dir(root.join(r"later\.git")).unwrap();
        let done = delete(
            &w.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!(done.files, 0);
        assert_eq!(kept(&done.kept, KeptReason::Repository), (1, 0));
        assert!(root.join(r"later\a.txt").exists());
        assert!(root.join(r"later\b.txt").exists());
    }

    #[test]
    fn an_extension_rule_takes_only_those_files() {
        let root = fixture("ext");
        file_aged(&root.join("app.dmp"), 30, 0);
        file_aged(&root.join("APP2.DMP"), 20, 0);
        file_aged(&root.join("readme.txt"), 5, 0);
        let rule = Rule {
            min_age: None,
            extensions: Some(&["dmp"]),
            probe_in_use: true,
        };
        let w = walk(&root, &rule, &Protected::default(), SystemTime::now());
        assert_eq!((w.files(), w.bytes()), (2, 50));
    }

    #[test]
    fn a_junction_is_neither_followed_nor_deleted() {
        let root = fixture("junction");
        let outside = fixture("junction_target");
        file_aged(&outside.join("keep.txt"), 10, 40);
        let link = root.join("link");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&*outside)
            .output()
            .unwrap();
        assert!(made.status.success());
        let w = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert!(w.candidates.is_empty(), "{:?}", w.candidates);
        delete(
            &w.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert!(outside.join("keep.txt").exists());
    }

    #[test]
    fn a_folder_swapped_for_a_junction_after_the_walk_leads_nowhere() {
        let root = fixture("swapped");
        let elsewhere = fixture("swapped_target");
        file_aged(&root.join(r"sub\old.tmp"), 10, 40);
        file_aged(&elsewhere.join("old.tmp"), 10, 40);
        fs::create_dir_all(elsewhere.join("empty")).unwrap();
        fs::create_dir_all(root.join(r"sub\empty")).unwrap();
        let w = walk(&root, &week(), &Protected::default(), SystemTime::now());
        assert_eq!(w.files(), 1);

        // Between the analysis and the cleaning, `sub` becomes a junction
        // to a folder that holds a file of the same name.
        fs::remove_dir_all(root.join("sub")).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(root.join("sub"))
            .arg(&*elsewhere)
            .output()
            .unwrap();
        assert!(made.status.success());
        let done = delete(
            &w.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!(done.files, 0);
        assert!(elsewhere.join("old.tmp").exists());
        assert!(elsewhere.join("empty").exists());
    }

    #[test]
    fn a_read_only_file_is_deleted_too() {
        let root = fixture("readonly");
        let path = root.join("ro.tmp");
        file_aged(&path, 3, 10);
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();
        let w = walk(&root, &week(), &Protected::default(), SystemTime::now());
        let done = delete(
            &w.candidates,
            &week(),
            &Protected::default(),
            SystemTime::now(),
        );
        assert_eq!(done.files, 1);
        assert!(!path.exists());
    }

    #[test]
    fn only_a_name_surrogate_counts_as_a_link() {
        // A symbolic link or a junction: the tag names another file.
        assert_eq!(kind_of(0x400, true), Kind::Link);
        // A cloud placeholder or another reparse point that is the data.
        assert_eq!(kind_of(0x400, false), Kind::StandIn);
        // Offline, recalled on open, pinned, unpinned, recalled on access.
        for attributes in [0x1000, 0x4_0000, 0x8_0000, 0x10_0000, 0x40_0000] {
            assert_eq!(kind_of(attributes | 0x20, false), Kind::StandIn);
        }
        assert_eq!(kind_of(0x20, false), Kind::Plain);
        assert_eq!(kind_of(0x10, false), Kind::Plain);
    }
}
