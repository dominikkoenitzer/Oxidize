//! Reversible removal. Each removal run gets a folder under
//! `%LOCALAPPDATA%\Oxidize\backups\<program> (n)` with:
//!
//! * `registry\*.reg`: keys exported with `reg.exe export` and validated
//!   before the delete is allowed;
//! * `files\<Drive>\<original path>`: quarantined files and folders, moved
//!   there rather than deleted;
//! * `tasks\*.xml`: scheduled task definitions;
//! * `manifest.json`: what was removed and how to put it back, which is what
//!   `oxidize restore` reads.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::exit::Failure;
use crate::model::{Hive, LeftoverKind};
use crate::system::{self, TaskInfo};

pub const MANIFEST: &str = "manifest.json";

/// How to undo one removal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Undo {
    /// `reg import` the file.
    RegImport {
        file: PathBuf,
        /// The key it was exported from, `HKEY_...\subpath`. Restore
        /// imports nothing outside it. Older manifests have none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// Move a quarantined path back to where it was.
    MoveBack {
        from: PathBuf,
        to: PathBuf,
        /// Set until the move is known to be whole, and kept when the delete stopped partway,
        /// so part of the original may have stayed where it was. Older manifests have none and read as a whole move.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        partial: bool,
    },
    /// Re-create a task from its XML.
    TaskImport { name: String, file: PathBuf },
    /// Put an entry back on the `Path` variable, where it was.
    PathAdd {
        hive: Hive,
        entry: String,
        #[serde(default)]
        index: Option<usize>,
    },
    /// Write a string value back with the type it had. An expandable value
    /// written back as a plain string stops expanding `%VAR%`.
    ValueWrite {
        hive: Hive,
        subpath: String,
        name: String,
        data: String,
        #[serde(default = "reg_sz")]
        vtype: u32,
    },
    /// Write a value back with its original type and bytes.
    RawValueWrite {
        hive: Hive,
        subpath: String,
        name: String,
        vtype: u32,
        bytes: Vec<u8>,
    },
}

/// Manifests that predate the type field only ever held `REG_SZ`.
fn reg_sz() -> u32 {
    winreg::enums::RegType::REG_SZ as u32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub kind: LeftoverKind,
    /// The display path shown at removal time.
    pub path: String,
    pub undo: Undo,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Manifest {
    pub program: String,
    /// The time it was made, in a backup of a version that kept it; empty since.
    pub created: String,
    /// One higher than in any backup before it. Zero where `created` holds the time.
    #[serde(default)]
    pub seq: u64,
    pub entries: Vec<ManifestEntry>,
    /// Set once everything in it was put back: to `RESTORED`, or to the time by a version that kept it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored: Option<String>,
    /// The entries, by position, whose copy a restore moved back home. A copy
    /// that is gone counts as home only when its entry is listed here or in the notes beside it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub home: Vec<usize>,
}

pub struct BackupSession {
    root: PathBuf,
    manifest: Manifest,
    /// This run made the folder, so it may take it away again while it holds no entry.
    made: bool,
    /// Its name is among the used ones.
    noted: bool,
}

/// What a manifest says once everything in it was put back.
const RESTORED: &str = "yes";

/// One more than the highest count in any backup under `base`.
fn next_seq(base: &Path) -> u64 {
    let counts = fs::read_dir(base).into_iter().flatten().flatten();
    let highest = counts.map(|e| outline(&e.path()).seq).max();
    highest.unwrap_or(0).saturating_add(1)
}

impl BackupSession {
    pub fn new(program_label: &str) -> Result<BackupSession> {
        let base = backups_base()?;
        fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;
        let used = used_names()?;
        // Before anything is touched: a name that cannot be noted could be given again.
        open_used_names()?;
        let root = new_root(&base, &folder_name(program_label), &used)?;
        Ok(BackupSession {
            root,
            manifest: Manifest {
                program: program_label.to_string(),
                ..Manifest::default()
            },
            made: true,
            noted: false,
        })
    }

    /// Go on writing into the backup at `root`, so one restore puts back
    /// what both removals took.
    pub fn resume(root: &Path, program_label: &str) -> Result<BackupSession> {
        let there = |p: &Path| {
            system::entry_there(p).with_context(|| format!("looking at {}", p.display()))
        };
        let made = !there(root)?;
        let manifest = if there(&root.join(MANIFEST))? {
            read_manifest(root)?
        } else {
            fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
            Manifest {
                program: program_label.to_string(),
                ..Manifest::default()
            }
        };
        Ok(BackupSession {
            root: root.to_path_buf(),
            manifest,
            made,
            noted: false,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether anything went into it, so a restore has something to put back.
    pub fn has_entries(&self) -> bool {
        !self.manifest.entries.is_empty()
    }

    /// How many entries it holds, to take back with [`Self::forget_since`].
    pub fn entry_count(&self) -> usize {
        self.manifest.entries.len()
    }

    /// Take back the entries from `count` on, when what they back up was not removed.
    pub fn forget_since(&mut self, count: usize) -> Result<()> {
        if self.manifest.entries.len() <= count {
            return Ok(());
        }
        let forgotten: Vec<ManifestEntry> = self.manifest.entries.drain(count..).collect();
        // With no entry left the manifest goes too, so discard_if_unused can take the folder.
        if self.made && self.manifest.entries.is_empty() {
            let _ = fs::remove_file(self.root.join(MANIFEST));
        } else {
            write_manifest(&self.root, &self.manifest)?;
        }
        for entry in forgotten {
            if let Undo::RegImport { file, .. } | Undo::TaskImport { file, .. } = &entry.undo {
                let _ = fs::remove_file(file);
            }
        }
        Ok(())
    }

    /// Take away a folder this run made and wrote no entry to; only empty folders go, never a file.
    pub fn discard_if_unused(&self) {
        if self.made && !self.has_entries() {
            remove_empty_folders(&self.root);
        }
    }

    /// The backup's name as shown by `oxidize backups`.
    pub fn name(&self) -> String {
        self.root
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default()
    }

    fn record(&mut self, kind: LeftoverKind, path: &str, undo: Undo) -> Result<()> {
        self.write_entry(kind, path, undo)?;
        // The folder itself holds the name as long as it is there, so a failed note costs no entry.
        self.noted = self.noted || note_used(&self.name()).is_ok();
        Ok(())
    }

    /// Add an entry and write the manifest, without noting the name.
    fn write_entry(&mut self, kind: LeftoverKind, path: &str, undo: Undo) -> Result<()> {
        self.manifest.entries.push(ManifestEntry {
            kind,
            path: path.to_string(),
            undo,
        });
        // Counted at the first entry, not when the folder is made: two may be open at once.
        if self.manifest.seq == 0 && self.manifest.created.is_empty() {
            self.manifest.seq = self.root.parent().map_or(1, next_seq);
        }
        write_manifest(&self.root, &self.manifest)
    }

    /// Record, and take the entry back when it did not reach disk, so no later write carries it.
    fn record_or_forget(&mut self, kind: LeftoverKind, path: &str, undo: Undo) -> Result<()> {
        let written = self.record(kind, path, undo);
        if written.is_err() {
            self.manifest.entries.pop();
        }
        written
    }

    /// Export a key (with its subtree) to a validated `.reg` file. For a
    /// value-level leftover pass the containing key.
    pub fn backup_registry_key(
        &mut self,
        kind: LeftoverKind,
        display: &str,
        hive: Hive,
        subpath: &str,
    ) -> Result<PathBuf> {
        let dir = self.root.join("registry");
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

        let key = format!("{}\\{}", hive.short_name(), subpath);
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let out_file = dir.join(format!("{}_{:016x}.reg", sanitize(&key), hasher.finish()));
        if out_file.exists() {
            // Same key backed up twice in one run (a key and one of its
            // values, say): the first export already covers it.
            return Ok(out_file);
        }

        // Anything left behind by a failed export would be taken for a good
        // backup by the shortcut above on the next call.
        if let Err(e) = export_registry_key(hive, subpath, &out_file)
            .and_then(|()| validate_reg_file(&out_file, hive, subpath))
        {
            let _ = fs::remove_file(&out_file);
            return Err(e).with_context(|| format!("backing up {} to {}", key, out_file.display()));
        }
        // Without its entry the export would be taken for a good backup by the shortcut above.
        self.record_or_forget(
            kind,
            display,
            Undo::RegImport {
                file: out_file.clone(),
                key: Some(format!("{}\\{}", hive.full_name(), subpath)),
            },
        )
        .inspect_err(|_| {
            let _ = fs::remove_file(&out_file);
        })?;
        Ok(out_file)
    }

    /// Record one value with its type. Text stays readable in the manifest,
    /// anything else keeps its raw bytes.
    pub fn backup_value(
        &mut self,
        kind: LeftoverKind,
        display: &str,
        hive: Hive,
        subpath: &str,
        name: &str,
        value: &winreg::RegValue,
    ) -> Result<()> {
        let vtype = value.vtype.clone() as u32;
        // Text only when it writes back the same bytes; a lone surrogate would not.
        let text = crate::registry::as_text(value).filter(|t| {
            let back: Vec<u8> = t
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            value.bytes[..] == back[..] || value.bytes[..] == back[..back.len() - 2]
        });
        let undo = match text {
            Some(data) => Undo::ValueWrite {
                hive,
                subpath: subpath.to_string(),
                name: name.to_string(),
                data,
                vtype,
            },
            None => Undo::RawValueWrite {
                hive,
                subpath: subpath.to_string(),
                name: name.to_string(),
                vtype,
                bytes: value.bytes.to_vec(),
            },
        };
        self.record_or_forget(kind, display, undo)
    }

    pub fn backup_path_entry(
        &mut self,
        display: &str,
        hive: Hive,
        entry: &str,
        index: usize,
    ) -> Result<()> {
        self.record_or_forget(
            LeftoverKind::PathEntry,
            display,
            Undo::PathAdd {
                hive,
                entry: entry.to_string(),
                index: Some(index),
            },
        )
    }

    pub fn backup_task(&mut self, display: &str, task: &TaskInfo) -> Result<()> {
        let dir = self.root.join("tasks");
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut hasher = DefaultHasher::new();
        task.name.hash(&mut hasher);
        let out = dir.join(format!(
            "{}_{:016x}.xml",
            sanitize(task.name.trim_start_matches('\\')),
            hasher.finish()
        ));
        // An export already there belongs to an entry recorded before and stays.
        let fresh = !out.exists();
        system::export_task(task, &out)?;
        // Without its entry the export is a file nothing restores, so it goes too.
        self.record_or_forget(
            LeftoverKind::ScheduledTask,
            display,
            Undo::TaskImport {
                name: task.name.clone(),
                file: out.clone(),
            },
        )
        .inspect_err(|_| {
            if fresh {
                let _ = fs::remove_file(&out);
            }
        })
    }

    /// Move a file or folder into quarantine, keeping its path layout.
    /// Nothing the protected list keeps is moved.
    pub fn quarantine(&mut self, kind: LeftoverKind, original: &Path) -> Result<PathBuf> {
        if let Some(why) = crate::clean::protect::refusal(original, false) {
            bail!(why);
        }
        let dest = self.quarantine_dest(original);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }

        let display = original.display().to_string();
        let count = self.entry_count();
        // Written before the rename, so a cut right after it still names the copy.
        self.note_move(kind, &display, &dest, original)?;
        let moved = if rename(original, &dest) {
            Ok(())
        } else {
            // When the rename fails the entry waits for a whole copy, so a half one is never named.
            let _ = self.forget_since(count);
            copy_then_remove(original, &dest, || {
                self.note_move(kind, &display, &dest, original)
            })
        };
        if let Err(e) = moved {
            if e.downcast_ref::<PartialMove>().is_none() {
                // Nothing was taken, so an entry written for it goes again.
                let _ = self.forget_since(count);
                return Err(e);
            }
            // Part of the original is gone and the copy is the only whole
            // version, which the entry already says.
            self.noted = self.noted || note_used(&self.name()).is_ok();
            return Err(e).context("partially removed");
        }
        if let Some(Undo::MoveBack { partial, .. }) =
            self.manifest.entries.last_mut().map(|e| &mut e.undo)
        {
            *partial = false;
        }
        // Without its manifest entry the item is gone as far as restore is
        // concerned, so a failure here has to put it back where it was.
        if let Err(e) = write_manifest(&self.root, &self.manifest) {
            // Moved back, the entry is taken back; still in quarantine, it stays partial.
            if move_path(&dest, original).is_ok() {
                let _ = self.forget_since(count);
            } else if let Some(Undo::MoveBack { partial, .. }) =
                self.manifest.entries.last_mut().map(|e| &mut e.undo)
            {
                *partial = true;
            }
            return Err(e);
        }
        self.noted = self.noted || note_used(&self.name()).is_ok();
        Ok(dest)
    }

    /// Write the entry of a move as partial, right before anything of the original is taken.
    fn note_move(
        &mut self,
        kind: LeftoverKind,
        display: &str,
        dest: &Path,
        original: &Path,
    ) -> Result<()> {
        let undo = Undo::MoveBack {
            from: dest.to_path_buf(),
            to: original.to_path_buf(),
            partial: true,
        };
        let written = self.write_entry(kind, display, undo);
        if written.is_err() {
            self.manifest.entries.pop();
        }
        written
    }

    /// `C:\ProgramData\Foo` becomes `<backup>\files\C\ProgramData\Foo`, and
    /// `\\server\share\Foo` becomes `<backup>\files\UNC\server\share\Foo`: under a
    /// folder of its own, so a server with a one-letter name is never read
    /// back as a drive.
    fn quarantine_dest(&self, original: &Path) -> PathBuf {
        let mut dest = self.root.join("files");
        let s = original.to_string_lossy();
        let rel = if let Some(unc) = s
            .strip_prefix(r"\\")
            .filter(|rest| !rest.starts_with(['?', '.']))
        {
            dest.push("UNC");
            unc.to_string()
        } else if s.len() >= 2 && s.as_bytes()[1] == b':' {
            dest.push(&s[0..1]);
            s[2..].trim_start_matches(['\\', '/']).to_string()
        } else {
            s.trim_start_matches(['\\', '/']).to_string()
        };
        dest.push(rel);
        dest
    }
}

/// Removes `dir` and the folders under it while nothing else is inside; links are not followed.
pub(crate) fn remove_empty_folders(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                remove_empty_folders(&entry.path());
            }
        }
    }
    let _ = fs::remove_dir(dir);
}

/// Makes the folder of a new backup: `name` with the first number that is free. A name a backup had
/// before is not free: whoever noted it, to restore or delete that backup, would hit this one. The
/// first has a number too, or the program's name alone would be its exact name and pick the oldest.
fn new_root(base: &Path, name: &str, used: &HashSet<String>) -> Result<PathBuf> {
    let mut n = 1u64;
    loop {
        let name = format!("{name} ({n})");
        n += 1;
        if used.contains(&name_hash(&name)) {
            continue;
        }
        let root = base.join(name);
        match fs::create_dir(&root) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            made => made.with_context(|| format!("creating {}", root.display()))?,
        }
        return Ok(root);
    }
}

/// The names backups had, beside the backups folder. It holds hashes: a deleted backup leaves no program's name behind.
const USED_NAMES: &str = "used-backup-names.txt";

/// FNV-1a of the name in lower case, as Windows takes `A` and `a` for one folder. Two names that share a hash only skip a number.
fn name_hash(name: &str) -> String {
    let hash = name
        .to_lowercase()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
    format!("{hash:016x}")
}

fn used_names() -> Result<HashSet<String>> {
    let file = backups_base()?.with_file_name(USED_NAMES);
    match fs::read(&file) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_string)
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", file.display())),
    }
}

/// The file of the used names, made when missing, open to add one.
fn open_used_names() -> Result<fs::File> {
    let file = backups_base()?.with_file_name(USED_NAMES);
    let open = || {
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::OpenOptions::new().create(true).append(true).open(&file)
    };
    open().with_context(|| format!("writing {}", file.display()))
}

/// Adds `name` to the used ones. A line feed goes first, so a line a crash cut short spoils no other.
fn note_used(name: &str) -> Result<()> {
    let hash = name_hash(name);
    if used_names()?.contains(&hash) {
        return Ok(());
    }
    let line = format!("\n{hash}\n");
    open_used_names()?
        .write_all(line.as_bytes())
        .context("noting a backup's name")
}

/// `%LOCALAPPDATA%\Oxidize\backups`.
#[cfg(not(test))]
pub fn backups_base() -> Result<PathBuf> {
    let local = crate::scanner::env_dir("LOCALAPPDATA")
        .context("LOCALAPPDATA is not set to a full path")?;
    Ok(local.join("Oxidize").join("backups"))
}

/// The tests make and restore backups of their own. They go to a folder of
/// this test run, never among the real ones, where a run that fails halfway
/// would leave them listed for the user to restore.
///
/// Each test runs on its own thread and gets its own folder, so one test's
/// `TestCleanup` never removes the folder while another test creates a backup.
#[cfg(test)]
pub fn backups_base() -> Result<PathBuf> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static TEST: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    let test = TEST.with(|n| *n);
    Ok(std::env::temp_dir()
        .join(format!("oxidize-test-run-{}-{test}", std::process::id()))
        .join("backups"))
}

/// Removes a test's folders when it ends, passed or failed, and its backups folder once empty.
#[cfg(test)]
pub(crate) struct TestCleanup(pub Vec<PathBuf>);

#[cfg(test)]
impl Drop for TestCleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_dir_all(path);
        }
        if let Ok(base) = backups_base() {
            let _ = fs::remove_file(base.with_file_name(USED_NAMES));
            let _ = fs::remove_dir(&base);
            if let Some(run) = base.parent() {
                let _ = fs::remove_dir(run);
            }
        }
    }
}

/// `<name>_<process id>` in TEMP: a test's name for this run, so two runs at once never share it.
#[cfg(test)]
pub(crate) fn test_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{name}_{}", std::process::id()))
}

/// A test's own folder at `test_path`, removed when the test ends, passed or failed.
#[cfg(test)]
pub(crate) struct TestDir(PathBuf);

#[cfg(test)]
impl TestDir {
    /// Clears the path; the test creates the folder when it needs it.
    pub(crate) fn new(name: &str) -> TestDir {
        let path = test_path(name);
        let _ = fs::remove_dir_all(&path);
        TestDir(path)
    }
}

#[cfg(test)]
impl std::ops::Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One existing backup folder.
#[derive(Debug, Clone, Serialize)]
pub struct BackupInfo {
    /// Stable id for scripts: the folder name, which is unique and which
    /// `oxidize restore <id>` takes as an exact match.
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub program: String,
    /// The time it was made, or empty: only older versions kept it.
    pub created: String,
    #[serde(skip)]
    pub seq: u64,
    pub items: usize,
    pub size_bytes: u64,
    /// Not null once everything in it was put back.
    pub restored: Option<String>,
    /// It holds something this version cannot read: an entry of a later one, or a manifest that is damaged or gone.
    pub unreadable: bool,
}

/// What a backup that is `unreadable` holds, in the words every place uses.
pub const UNREADABLE: &str = "something this version of Oxidize cannot read";

/// Refuse to restore a backup that cannot be read whole: half of it put back would pass for all.
pub fn check_readable(info: &BackupInfo) -> Result<()> {
    if info.unreadable {
        bail!(
            "{} holds {UNREADABLE}, so nothing was restored; a newer version may read it",
            info.name
        );
    }
    Ok(())
}

/// What the list shows of a manifest.
#[derive(Default)]
struct Outline {
    program: String,
    created: String,
    seq: u64,
    items: usize,
    restored: Option<String>,
}

/// Read field by field, so one entry of a later version does not hide the rest. What is not there stays empty.
fn outline(dir: &Path) -> Outline {
    let Some(json) = fs::read(dir.join(MANIFEST))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return Outline::default();
    };
    let text = |key: &str| json[key].as_str().map(str::to_string);
    Outline {
        program: text("program").unwrap_or_default(),
        created: text("created").unwrap_or_default(),
        seq: json["seq"].as_u64().unwrap_or(0),
        items: json["entries"].as_array().map_or(0, Vec::len),
        restored: text("restored"),
    }
}

/// Whether the folder holds a file at any depth; one that cannot be looked into counts as if it did.
fn holds_anything(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |entries| {
        entries.into_iter().any(|e| {
            e.map_or(true, |e| {
                !e.file_type().is_ok_and(|t| t.is_dir()) || holds_anything(&e.path())
            })
        })
    })
}

/// Every backup, newest first.
pub fn list_backups() -> Result<Vec<BackupInfo>> {
    list(true)
}

/// Every backup, newest first, for callers that show no size: `size_bytes` is 0, as no file is weighed.
pub fn list_backups_unsized() -> Result<Vec<BackupInfo>> {
    list(false)
}

fn list(weigh: bool) -> Result<Vec<BackupInfo>> {
    let base = backups_base()?;
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&base) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let seen = outline(&path);
        out.push(BackupInfo {
            program: seen.program,
            created: seen.created,
            seq: seen.seq,
            items: seen.items,
            restored: seen.restored,
            unreadable: read_manifest(&path).is_err() && holds_anything(&path),
            size_bytes: if weigh {
                crate::scanner::dir_size(&path)
            } else {
                0
            },
            id: name.clone(),
            name,
            path,
        });
    }
    sort_newest_first(&mut out);
    Ok(out)
}

/// Newest first by the count in the manifest. Those of versions without the
/// count come after, by the time they hold, then by name.
fn sort_newest_first(backups: &mut [BackupInfo]) {
    let time = |b: &BackupInfo| chrono::DateTime::parse_from_rfc3339(&b.created).ok();
    backups.sort_by(|a, b| {
        (b.seq.cmp(&a.seq))
            .then_with(|| time(b).cmp(&time(a)))
            .then_with(|| b.name.cmp(&a.name))
    });
}

/// Write a backup's manifest. It goes beside the real file and is renamed
/// over it: a manifest half written by a crash would take every earlier
/// entry down with it.
pub(crate) fn write_manifest(dir: &Path, manifest: &Manifest) -> Result<()> {
    let json = serde_json::to_string_pretty(manifest)?;
    let tmp = dir.join("manifest.json.new");
    fs::write(&tmp, json).context("writing manifest")?;
    fs::rename(&tmp, dir.join(MANIFEST)).context("replacing manifest")?;
    Ok(())
}

/// Beside the manifest from a restore until it records them: each entry it moved home, one a line.
const HOME_NOTES: &str = "home.new";

/// Open the notes a restore writes after each move, so one cut off before [`record_home`] still knows what went home.
pub fn home_notes(dir: &Path) -> Result<fs::File> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(HOME_NOTES))
        .context("noting a restore")?;
    // A line an earlier run cut off is closed as no number, so it never reads as another one.
    if !fs::read(dir.join(HOME_NOTES)).is_ok_and(|b| b.is_empty() || b.ends_with(b"\n")) {
        file.write_all(b"-\n").context("noting a restore")?;
    }
    Ok(file)
}

/// The entries a restore moved home and never recorded, as it was cut off.
pub fn noted_home(dir: &Path) -> Vec<usize> {
    let bytes = fs::read(dir.join(HOME_NOTES)).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let whole = text.rfind('\n').map_or("", |end| &text[..end]);
    whole
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

/// Note in a backup's manifest which entries a restore moved back home.
pub fn record_home(dir: &Path, entries: &[usize]) -> Result<()> {
    // Also what an earlier run noted, which this one may not have moved again.
    let noted = noted_home(dir);
    if !entries.is_empty() || !noted.is_empty() {
        let mut manifest = read_manifest(dir)?;
        manifest.home.extend_from_slice(entries);
        manifest.home.extend(noted);
        manifest.home.sort_unstable();
        manifest.home.dedup();
        write_manifest(dir, &manifest)?;
    }
    // Each note is in the manifest now.
    let _ = fs::remove_file(dir.join(HOME_NOTES));
    Ok(())
}

/// Note in a backup's manifest that everything in it was put back.
pub fn mark_restored(dir: &Path) -> Result<()> {
    let mut manifest = read_manifest(dir)?;
    manifest.restored = Some(RESTORED.to_string());
    write_manifest(dir, &manifest)
}

pub fn read_manifest(dir: &Path) -> Result<Manifest> {
    let text = fs::read_to_string(dir.join(MANIFEST))
        .with_context(|| format!("no manifest in {}", dir.display()))?;
    serde_json::from_str(&text).context("reading manifest")
}

/// Resolve a backup by exact name, or by a unique substring of its name or
/// program.
pub fn find_backup(name: &str) -> Result<BackupInfo> {
    pick_backup(&list_backups()?, name)
}

fn pick_backup(all: &[BackupInfo], name: &str) -> Result<BackupInfo> {
    // As a part of a name, an empty one would match every backup.
    if name.trim().is_empty() {
        return Err(Failure::usage("give a name; an empty one would match everything").into());
    }
    if let Some(b) = all.iter().find(|b| b.name.eq_ignore_ascii_case(name)) {
        return Ok(b.clone());
    }
    let needle = name.to_lowercase();
    let hits: Vec<&BackupInfo> = all
        .iter()
        .filter(|b| {
            b.name.to_lowercase().contains(&needle) || b.program.to_lowercase().contains(&needle)
        })
        .collect();
    match hits.len() {
        0 => Err(Failure::not_found(format!("no backup matches \"{name}\"")).into()),
        1 => Ok(hits[0].clone()),
        n => Err(Failure::ambiguous(format!(
            "\"{name}\" matches {n} backups; use the full name from `oxidize backups`"
        ))
        .into()),
    }
}

/// The publisher an earlier removal of `program` recorded: the uninstall
/// entry it exported names it. The newest backup that has one wins.
pub fn recorded_publisher(program: &str) -> Option<String> {
    let wanted = crate::util::significant_tokens(program);
    if wanted.is_empty() {
        return None;
    }
    list_backups_unsized().ok()?.into_iter().find_map(|b| {
        if b.unreadable || crate::util::significant_tokens(&b.program) != wanted {
            return None;
        }
        let entries = fs::read_dir(b.path.join("registry")).ok()?;
        entries.flatten().find_map(|e| {
            let bytes = fs::read(e.path()).ok()?;
            uninstall_publisher(&system::decode_utf16_or_utf8(&bytes))
        })
    })
}

/// `"Publisher"="..."` in an exported uninstall entry.
fn uninstall_publisher(reg: &str) -> Option<String> {
    let mut in_uninstall = false;
    for line in reg.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_uninstall = line
                .to_ascii_lowercase()
                .contains(r"\currentversion\uninstall\");
            continue;
        }
        if !in_uninstall {
            continue;
        }
        if let Some(rest) = line.strip_prefix("\"Publisher\"=\"") {
            let value = rest.strip_suffix('"')?;
            let value = value.replace("\\\"", "\"").replace("\\\\", "\\");
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

pub fn delete_backup(info: &BackupInfo) -> Result<()> {
    let base = backups_base()?;
    if !info.path.starts_with(&base) {
        bail!("refusing to delete outside the backups folder");
    }
    // The backups folder is Oxidize's own; only what the user listed counts.
    if let Some(why) = crate::clean::protect::refusal(&info.path, true) {
        bail!(why);
    }
    // Its folder held the name; an older backup's date does that by itself.
    if info.created.is_empty() {
        let _ = note_used(&info.name);
    }
    fs::remove_dir_all(&info.path).with_context(|| format!("deleting {}", info.path.display()))
}

/// `reg.exe export <ROOT\subpath> <out_file> /y /reg:64`, with a watchdog
/// because `reg export` occasionally hangs.
fn export_registry_key(hive: Hive, subpath: &str, out_file: &Path) -> Result<()> {
    let key_arg = format!("{}\\{}", hive.short_name(), subpath);
    let mut cmd = Command::new(system::system32("reg.exe"));
    cmd.arg("export")
        .arg(&key_arg)
        .arg(out_file)
        .arg("/y")
        .arg("/reg:64");

    let status = run_with_timeout(cmd, Duration::from_secs(30))
        .with_context(|| format!("running reg export for {key_arg}"))?;
    if !status.success() {
        bail!(
            "reg export of {key_arg} failed ({}); the key may be missing or unreadable",
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "terminated".to_string())
        );
    }
    Ok(())
}

/// `reg.exe import <file>`.
pub fn import_registry_file(file: &Path) -> Result<()> {
    let mut cmd = Command::new(system::system32("reg.exe"));
    cmd.arg("import").arg(file).arg("/reg:64");
    let status = run_with_timeout(cmd, Duration::from_secs(60))
        .with_context(|| format!("running reg import for {}", file.display()))?;
    if !status.success() {
        bail!("reg import of {} failed", file.display());
    }
    Ok(())
}

fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<std::process::ExitStatus> {
    let mut child = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("spawning child process")?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("process timed out after {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A real `.reg` v5 backup of the expected key: UTF-16 LE BOM, the version
/// header, and the `[HKEY_...\subpath]` section.
fn validate_reg_file(path: &Path, hive: Hive, subpath: &str) -> Result<()> {
    let bytes = fs::read(path).context("reading backup file")?;
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xFE {
        bail!("missing UTF-16 LE byte-order mark");
    }
    let text = system::decode_utf16_or_utf8(&bytes).to_lowercase();
    if !text.contains("windows registry editor version 5.00") {
        bail!("missing 'Windows Registry Editor Version 5.00' header");
    }
    let section = format!("[{}\\{}]", hive.full_name(), subpath).to_lowercase();
    let at_line_start = text
        .match_indices(&section)
        .any(|(i, _)| i == 0 || text.as_bytes()[i - 1] == b'\n');
    if !at_line_start {
        bail!(
            "backup does not contain the section [{}\\{}]",
            hive.full_name(),
            subpath
        );
    }
    Ok(())
}

/// Does the `.reg` file at `path` write only into `key` and below it, and
/// is `key` one a removal could have taken? A backup sits in the user's own
/// folder and can be restored as administrator, so a file that writes
/// anywhere else, deletes keys, or stands for a key every program shares is
/// refused before `reg import` sees it. Without a recorded key (an older
/// backup) the file's first section is taken for it.
pub fn reg_file_in_scope(path: &Path, key: Option<&str>) -> Result<()> {
    let bytes = fs::read(path).context("reading backup file")?;
    let text = system::decode_utf16_or_utf8(&bytes);
    if !text
        .to_lowercase()
        .contains("windows registry editor version 5.00")
    {
        bail!("not a registry export");
    }
    // `reg import` ends a line at a carriage return alone too, and reads a section up to its bracket.
    let opened: Vec<&str> = text
        .split(['\r', '\n'])
        .filter_map(|l| l.trim().strip_prefix('['))
        .collect();
    let names_a_key = |l: &str| {
        l.to_lowercase()
            .trim_start_matches(|c: char| !c.is_alphanumeric())
            .starts_with("hk")
    };
    if let Some(line) = opened.iter().find(|l| !l.ends_with(']') && names_a_key(l)) {
        bail!("the export holds a line that is no whole section: [{line}");
    }
    let sections: Vec<&str> = opened.iter().filter_map(|l| l.strip_suffix(']')).collect();
    let Some(first) = sections.first() else {
        bail!("the export holds no key");
    };
    let root = key.unwrap_or(first).to_lowercase();
    let sub = ["hkey_current_user\\", "hkey_local_machine\\"]
        .iter()
        .find_map(|h| root.strip_prefix(h));
    let Some(sub) = sub else {
        bail!("{root} is in neither hive a removal takes from");
    };
    // Windows reads the name only up to a NUL.
    if sub.contains('\0') {
        bail!("the name of the key holds a NUL");
    }
    if crate::registry::is_shared_root_key(sub) {
        bail!("{root} is a key every program shares");
    }
    // In a file that reads whole as `reg export` writes it, a line that names no key is a line of a text.
    let exported = crate::restore::reads_as_export(&text, &root);
    for section in &sections {
        let s = section.to_lowercase();
        if exported && !names_a_key(section) {
            continue;
        }
        if s.starts_with('-') {
            bail!("the export deletes [{section}]");
        }
        if s != root && !s.starts_with(&format!("{root}\\")) {
            bail!("the export writes [{section}], outside {root}");
        }
    }
    Ok(())
}

/// A move whose copy is complete but whose source could only be partly
/// deleted. The copy at `to` is then the one whole version left and is kept.
#[derive(Debug)]
pub struct PartialMove {
    pub from: PathBuf,
    pub to: PathBuf,
    pub error: std::io::Error,
}

impl std::fmt::Display for PartialMove {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} was only partly removed ({}); the full copy is kept at {}",
            self.from.display(),
            self.error,
            self.to.display()
        )
    }
}

impl std::error::Error for PartialMove {}

/// Move a file or folder. `rename` cannot cross volumes, so quarantining
/// something on `D:` falls back to copy then delete, and the copy is rolled
/// back if the original will not go. Restore takes the same route home.
///
/// A delete that fails partway (a locked file inside a folder) has already
/// taken part of the original, so the copy is kept and a [`PartialMove`] is
/// returned instead.
pub fn move_path(from: &Path, to: &Path) -> Result<()> {
    if rename(from, to) {
        return Ok(());
    }
    copy_then_remove(from, to, || Ok(()))
}

/// The rename a move tries first, which fails across drives.
fn rename(from: &Path, to: &Path) -> bool {
    #[cfg(all(test, windows))]
    hooks::moving(from);
    #[cfg(all(test, windows))]
    {
        if hooks::rename_refused() {
            return false;
        }
    }
    // A rename replaces a file at `to`, which is another copy's.
    if !matches!(fs::symlink_metadata(to), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return false;
    }
    fs::rename(from, to).is_ok()
}

/// The rest of a move whose rename failed: copy, run `before_remove` once the copy is whole, then delete the original.
fn copy_then_remove(
    from: &Path,
    to: &Path,
    before_remove: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let to_was_there = fs::symlink_metadata(to).is_ok();
    // What is there already is another copy's, so nothing of it is written over.
    if to_was_there && lands_on_a_file(from, to) {
        bail!(
            "{} already holds something where {} has a file, so nothing was moved",
            to.display(),
            from.display()
        );
    }
    if let Err(e) = copy_recursive(from, to) {
        // A copy that stopped halfway is no copy; left there it would stand in for the original.
        if !to_was_there {
            let _ = remove_path(to);
        }
        return Err(anyhow::Error::new(e))
            .with_context(|| format!("copying {} to {}", from.display(), to.display()));
    }
    if let Err(e) = before_remove() {
        if !to_was_there {
            let _ = remove_path(to);
        }
        return Err(e);
    }
    #[cfg(all(test, windows))]
    hooks::deleting(from);
    if let Err(e) = remove_path(from) {
        if !still_whole(from, to) {
            return Err(anyhow::Error::new(PartialMove {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
                error: e,
            }));
        }
        let _ = remove_path(to);
        return Err(anyhow::Error::new(e))
            .with_context(|| format!("removing {} (copy rolled back)", from.display()));
    }
    Ok(())
}

/// Would anything of `from` land on something at `to` that is not a folder? What at `to` cannot be read counts as if it would.
fn lands_on_a_file(from: &Path, to: &Path) -> bool {
    let Ok(here) = fs::symlink_metadata(from) else {
        return false;
    };
    let there = match fs::symlink_metadata(to) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(there) => there,
    };
    if !(here.is_dir() && there.is_dir()) {
        return true;
    }
    fs::read_dir(from).map_or(true, |entries| {
        entries.into_iter().any(|e| {
            e.map_or(true, |e| {
                lands_on_a_file(&e.path(), &to.join(e.file_name()))
            })
        })
    })
}

/// Everything in the copy is still at the original. Anything missing, or
/// anything that cannot be read, counts as a delete that got started.
pub(crate) fn still_whole(original: &Path, copy: &Path) -> bool {
    if fs::symlink_metadata(original).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(copy) else {
        return false;
    };
    if !meta.is_dir() {
        return true;
    }
    let Ok(entries) = fs::read_dir(copy) else {
        return false;
    };
    entries.into_iter().all(|entry| match entry {
        Ok(entry) => still_whole(&original.join(entry.file_name()), &entry.path()),
        Err(_) => false,
    })
}

/// Delete `p`, of a link only the link, also when what it leads to is gone.
pub fn remove_path(p: &Path) -> std::io::Result<()> {
    let kind = fs::symlink_metadata(p)?.file_type();
    if kind.is_dir() {
        fs::remove_dir_all(p)
    } else if is_folder_link(&kind) {
        fs::remove_dir(p)
    } else {
        fs::remove_file(p)
    }
}

/// A junction, or a symbolic link made for a folder: Windows removes it as a folder.
#[cfg(windows)]
fn is_folder_link(kind: &fs::FileType) -> bool {
    use std::os::windows::fs::FileTypeExt;
    kind.is_symlink_dir()
}

#[cfg(not(windows))]
fn is_folder_link(_kind: &fs::FileType) -> bool {
    false
}

/// Delete a file or folder that has no backup: all of a folder, or none of
/// it. Each file in it is opened alone and marked for deletion before any
/// of it goes, so a file another program has open, or a program file that
/// runs, keeps the whole folder. Links inside go as links.
///
/// Once the files go, there is no way back: a file made in the folder after
/// it was listed, or a mark that cannot be taken back, leaves the folder
/// partly gone, and the error says so.
#[cfg(windows)]
pub fn remove_whole(p: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(p)?;
    if let Some(why) = crate::clean::protect::refusal(p, false) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            why,
        ));
    }
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return remove_path(p);
    }
    let (mut dirs, mut marked) = (Vec::new(), Vec::new());
    if let Err(e) = hold(p, &mut dirs, &mut marked) {
        // A file whose mark stays goes when it is closed.
        let mut stuck = None;
        for f in &marked {
            if let Err(u) = mark(f, false) {
                stuck = stuck.or(Some(u));
            }
        }
        return Err(match stuck {
            // Both reasons: what is gone, and why the delete stopped.
            Some(u) => {
                let gone = partly_gone(u);
                std::io::Error::new(gone.kind(), format!("{gone}; the delete stopped: {e}"))
            }
            None => e,
        });
    }
    let mut gone = !marked.is_empty();
    // Closing the last handle deletes each file.
    drop(marked);
    // A folder comes after everything in it, so the last one held goes first.
    while let Some(d) = dirs.pop() {
        match mark(&d, true) {
            Ok(()) => gone = true,
            Err(e) if gone => return Err(partly_gone(e)),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn partly_gone(e: std::io::Error) -> std::io::Error {
    std::io::Error::new(e.kind(), format!("part of the folder is gone already: {e}"))
}

#[cfg(not(windows))]
pub fn remove_whole(p: &Path) -> std::io::Result<()> {
    remove_path(p)
}

/// Test seams in the whole delete and in a move. Each test runs on its own thread.
#[cfg(all(test, windows))]
pub(crate) mod hooks {
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    type Hook = Box<dyn Fn(&Path)>;

    thread_local! {
        static BEFORE_OPEN: RefCell<Option<Hook>> = RefCell::new(None);
        static NO_POSIX: Cell<bool> = const { Cell::new(false) };
        static NO_UNMARK: Cell<bool> = const { Cell::new(false) };
        static BEFORE_MOVE: RefCell<Option<Hook>> = RefCell::new(None);
        static NO_RENAME: Cell<bool> = const { Cell::new(false) };
        static BEFORE_DELETE: RefCell<Option<Hook>> = RefCell::new(None);
    }

    /// Act as if every move crossed drives: no rename, a copy and then a delete.
    pub(crate) fn refuse_rename() {
        NO_RENAME.with(|c| c.set(true));
    }

    pub(super) fn rename_refused() -> bool {
        NO_RENAME.with(Cell::get)
    }

    /// Run `f` on each original right before a move deletes it; a panic there cuts the run off.
    pub(crate) fn before_delete(f: impl Fn(&Path) + 'static) {
        BEFORE_DELETE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn deleting(from: &Path) {
        BEFORE_DELETE.with(|h| {
            if let Some(f) = h.borrow().as_ref() {
                f(from);
            }
        });
    }

    /// Run `f` on each path right before it is moved; a panic there cuts the run off.
    pub(crate) fn before_move(f: impl Fn(&Path) + 'static) {
        BEFORE_MOVE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn moving(from: &Path) {
        BEFORE_MOVE.with(|h| {
            if let Some(f) = h.borrow().as_ref() {
                f(from);
            }
        });
    }

    /// Run `f` on each folder right before it is opened for deletion.
    pub(crate) fn before_open(f: impl Fn(&Path) + 'static) {
        BEFORE_OPEN.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    /// Act as a file system without POSIX delete.
    pub(crate) fn refuse_posix() {
        NO_POSIX.with(|c| c.set(true));
    }

    pub(super) fn posix_refused() -> bool {
        NO_POSIX.with(Cell::get)
    }

    /// Make every take-back of a mark fail.
    pub(crate) fn refuse_unmark() {
        NO_UNMARK.with(|c| c.set(true));
    }

    pub(super) fn unmark_refused() -> bool {
        NO_UNMARK.with(Cell::get)
    }

    pub(super) fn opening(dir: &Path) {
        BEFORE_OPEN.with(|h| {
            if let Some(f) = h.borrow().as_ref() {
                f(dir);
            }
        });
    }
}

/// Open the folder `dir` and everything in it for deletion, each folder
/// before what it holds, and mark every file. Stops at the first that will
/// not open or take the mark.
#[cfg(windows)]
fn hold(dir: &Path, dirs: &mut Vec<fs::File>, marked: &mut Vec<fs::File>) -> std::io::Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        #[cfg(test)]
        hooks::opening(&d);
        // Read sharing lets the folder be listed; a program working in it
        // holds it without delete sharing, and the open fails.
        let held = open_for_delete(&d, 1)?;
        // Held without delete sharing, it can no longer be swapped for a link.
        real_folder(&held, (d == dir).then_some(dir))?;
        dirs.push(held);
        for entry in fs::read_dir(&d)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                stack.push(path);
                continue;
            }
            let file = open_for_delete(&path, 0)?;
            mark(&file, true)?;
            marked.push(file);
        }
    }
    Ok(())
}

/// Refuse a held folder that is a link or no folder, and the top folder
/// when the handle leads to another place than the path `top`.
#[cfg(windows)]
fn real_folder(held: &fs::File, top: Option<&Path>) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_NAME_NORMALIZED,
    };
    let handle = HANDLE(held.as_raw_handle());
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    if info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0
        || info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(std::io::Error::other(
            "the folder changed while it was being deleted",
        ));
    }
    let Some(top) = top else {
        return Ok(());
    };
    let mut buf = vec![0u16; 32_768];
    let n = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(std::io::Error::last_os_error());
    }
    if same_place(&String::from_utf16_lossy(&buf[..n]), &long_name(top)?) {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "the path to the folder goes through a link",
        ))
    }
}

/// `p` as a full path with its short 8.3 names spelled out.
#[cfg(windows)]
fn long_name(p: &Path) -> std::io::Result<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    let full = std::path::absolute(p)?;
    let wide: Vec<u16> = full
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 32_768];
    let n = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buf[..n]))
}

/// Whether two full paths name the same place, with or without the `\\?\`
/// prefix, in any case.
#[cfg(windows)]
fn same_place(a: &str, b: &str) -> bool {
    fn plain(s: &str) -> String {
        let s = s.replace('/', r"\");
        let s = match s.strip_prefix(r"\\?\UNC\") {
            Some(rest) => format!(r"\\{rest}"),
            None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_string(),
        };
        s.trim_end_matches('\\').to_lowercase()
    }
    plain(a) == plain(b)
}

/// Open `path` itself for deletion, never what a link points to.
#[cfg(windows)]
fn open_for_delete(path: &Path, share: u32) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Mark an open file or folder to go when it is closed, read-only or not,
/// or take the mark back. A program file that runs refuses the mark.
/// Where the file system has no POSIX delete, such as FAT, the plain mark
/// is used, and a read-only file refuses it.
#[cfg(windows)]
fn mark(file: &fs::File, delete: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{FileDispositionInfoEx, SetFileInformationByHandle};
    const DELETE: u32 = 0x1;
    const POSIX_SEMANTICS: u32 = 0x2;
    const IGNORE_READONLY_ATTRIBUTE: u32 = 0x10;
    let handle = HANDLE(file.as_raw_handle());
    let flags: u32 = if delete {
        DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
    } else {
        0
    };
    #[cfg(test)]
    if !delete && hooks::unmark_refused() {
        return Err(std::io::Error::from_raw_os_error(5));
    }
    #[cfg(test)]
    if hooks::posix_refused() {
        return plain_mark(handle, delete);
    }
    let posix = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&flags as *const u32).cast(),
            4,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF));
    // The codes for a request the file system does not know.
    match posix {
        Err(e) if matches!(e.raw_os_error(), Some(87 | 50 | 1)) => plain_mark(handle, delete),
        other => other,
    }
}

/// The mark every file system knows. The file goes when its last handle
/// closes, and the mark can be taken back until then.
#[cfg(windows)]
fn plain_mark(handle: windows::Win32::Foundation::HANDLE, delete: bool) -> std::io::Result<()> {
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
    unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else if meta.file_type().is_symlink() {
        // Copying a link copies what it points to, which the removal never took.
        return Err(std::io::Error::other(format!(
            "{} is a link",
            src.display()
        )));
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
    }
    Ok(())
}

/// The name of a program's backup folder. Windows takes some names for a device, whatever follows a dot.
fn folder_name(program: &str) -> String {
    let name = sanitize(program);
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.trim_end().to_ascii_uppercase();
    let port = |p: &str| {
        let n = stem.strip_prefix(p).unwrap_or_default();
        n.chars().count() == 1 && n.contains(|c| "0123456789\u{b9}\u{b2}\u{b3}".contains(c))
    };
    let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str());
    if device || port("COM") || port("LPT") {
        return format!("_{name}");
    }
    name
}

/// Replace characters that are invalid in Windows file names, bound length.
fn sanitize(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    if out.chars().count() > 80 {
        out = out.chars().take(80).collect();
    }
    // Windows drops a folder name's trailing space, so a path built on to the name as written misses.
    out = out.trim_matches([' ', '.']).to_string();
    if out.is_empty() {
        out.push_str("item");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_invalid_chars() {
        assert_eq!(sanitize(r"HKLM\SOFTWARE\App:1"), "HKLM_SOFTWARE_App_1");
        assert_eq!(sanitize(""), "item");
    }

    #[test]
    fn validates_a_real_reg_export() {
        let content =
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\SOFTWARE\\OxidizeTest]\r\n\"x\"=\"y\"\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in content.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let dir = TestDir::new("oxidize_validate_test");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("export.reg");
        fs::write(&path, &bytes).unwrap();

        assert!(validate_reg_file(&path, Hive::CurrentUser, r"SOFTWARE\OxidizeTest").is_ok());
        assert!(validate_reg_file(&path, Hive::CurrentUser, r"SOFTWARE\Other").is_err());
    }

    #[test]
    fn an_entry_whose_manifest_write_failed_is_not_written_later() {
        let root = test_path("oxidize_failed_record_test");
        let _ = fs::remove_dir_all(&root);
        let mut cleanup = TestCleanup(vec![root.clone()]);
        fs::create_dir_all(&root).unwrap();
        let (a, b) = (root.join("a.txt"), root.join("b.txt"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        let mut session = BackupSession::new("Oxidize Failed Record Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());
        // A folder where the manifest's temporary file goes makes the write fail.
        let block = session.root().join("manifest.json.new");
        fs::create_dir_all(&block).unwrap();
        session.quarantine(LeftoverKind::File, &a).unwrap_err();
        assert_eq!(fs::read_to_string(&a).unwrap(), "a");
        fs::remove_dir(&block).unwrap();
        session.quarantine(LeftoverKind::File, &b).unwrap();
        let entries = read_manifest(session.root()).unwrap().entries;
        assert_eq!(entries.len(), 1, "{entries:?}");
    }

    #[test]
    fn a_backup_whose_manifest_cannot_be_looked_at_is_not_begun_anew() {
        let root = TestDir::new("oxidize_resume_unread_test");
        let circle = crate::system::tests::circle(&root);
        assert!(BackupSession::resume(&circle, "Example").is_err());
        // The manifest itself as a link that leads nowhere.
        let (kept, nowhere) = (root.join("kept"), root.join("nowhere"));
        fs::create_dir_all(&kept).unwrap();
        crate::system::tests::junction_unchecked(&kept.join(MANIFEST), &nowhere);
        assert!(BackupSession::resume(&kept, "Example").is_err());
        // One that is not there begins one.
        let fresh = root.join("fresh");
        assert!(!BackupSession::resume(&fresh, "Example")
            .unwrap()
            .has_entries());
        assert!(fresh.is_dir());
    }

    #[test]
    fn a_link_to_a_folder_that_is_gone_is_removed_as_a_link() {
        let root = TestDir::new("oxidize_remove_link_test");
        let (link, to) = (root.join("link"), root.join("to"));
        fs::create_dir_all(&to).unwrap();
        fs::write(to.join("kept.txt"), "x").unwrap();
        // While its folder is there, only the link goes.
        junction(&link, &to);
        remove_path(&link).unwrap();
        assert!(!link.is_symlink() && to.join("kept.txt").exists());
        junction(&link, &to);
        fs::remove_dir_all(&to).unwrap();
        remove_path(&link).unwrap();
        assert!(!link.is_symlink());
    }

    #[test]
    fn a_task_whose_manifest_write_failed_leaves_no_export_behind() {
        let root = test_path("oxidize_failed_task_record_test");
        let _ = fs::remove_dir_all(&root);
        let mut cleanup = TestCleanup(vec![root.clone()]);
        fs::create_dir_all(&root).unwrap();
        let xml = root.join("Updater");
        fs::write(&xml, "<Task/>").unwrap();
        let task = system::TaskInfo {
            name: r"\OxidizeTest\Updater".to_string(),
            file: xml,
            command: None,
            exe: None,
        };
        let mut session = BackupSession::new("Oxidize Failed Task Record Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());
        let exports = |session: &BackupSession| -> Vec<PathBuf> {
            fs::read_dir(session.root().join("tasks"))
                .map(|d| d.flatten().map(|e| e.path()).collect())
                .unwrap_or_default()
        };
        let block = session.root().join("manifest.json.new");
        fs::create_dir_all(&block).unwrap();
        session.backup_task(&task.name, &task).unwrap_err();
        assert!(exports(&session).is_empty(), "{:?}", exports(&session));
        fs::remove_dir(&block).unwrap();
        // Written, the export stays with its entry.
        session.backup_task(&task.name, &task).unwrap();
        assert_eq!(exports(&session).len(), 1);
        let entries = read_manifest(session.root()).unwrap().entries;
        assert_eq!(entries.len(), 1, "{entries:?}");
        // A second failed write keeps the export the first entry restores from.
        fs::create_dir_all(&block).unwrap();
        session.backup_task(&task.name, &task).unwrap_err();
        fs::remove_dir(&block).unwrap();
        assert_eq!(exports(&session).len(), 1);
    }

    #[test]
    fn a_value_whose_manifest_write_failed_is_not_written_later() {
        let root = test_path("oxidize_failed_value_record_test");
        let _ = fs::remove_dir_all(&root);
        let mut cleanup = TestCleanup(vec![root.clone()]);
        fs::create_dir_all(&root).unwrap();
        let b = root.join("b.txt");
        fs::write(&b, "b").unwrap();
        let mut session = BackupSession::new("Oxidize Failed Value Record Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());
        let value = winreg::RegValue {
            bytes: vec![0x41, 0, 0, 0].into(),
            vtype: winreg::enums::RegType::REG_SZ,
        };
        let block = session.root().join("manifest.json.new");
        fs::create_dir_all(&block).unwrap();
        session
            .backup_value(
                LeftoverKind::RegistryValue,
                r"HKCU\SOFTWARE\OxidizeTest : v",
                Hive::CurrentUser,
                r"SOFTWARE\OxidizeTest",
                "v",
                &value,
            )
            .unwrap_err();
        fs::remove_dir(&block).unwrap();
        session.quarantine(LeftoverKind::File, &b).unwrap();
        let entries = read_manifest(session.root()).unwrap().entries;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(matches!(entries[0].undo, Undo::MoveBack { .. }));
    }

    #[test]
    fn a_string_value_that_is_not_valid_text_keeps_its_bytes() {
        let mut cleanup = TestCleanup(Vec::new());
        let mut session = BackupSession::new("Oxidize Raw String Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());
        let bytes = vec![0x41, 0, 0x00, 0xD8, 0x42, 0, 0, 0, 0x7F];
        let value = winreg::RegValue {
            bytes: bytes.clone().into(),
            vtype: winreg::enums::RegType::REG_SZ,
        };
        session
            .backup_value(
                LeftoverKind::RegistryValue,
                r"HKCU\SOFTWARE\OxidizeTest : v",
                Hive::CurrentUser,
                r"SOFTWARE\OxidizeTest",
                "v",
                &value,
            )
            .unwrap();
        let entries = read_manifest(session.root()).unwrap().entries;
        match &entries[0].undo {
            Undo::RawValueWrite { bytes: kept, .. } => assert_eq!(kept, &bytes),
            other => panic!("unexpected undo: {other:?}"),
        }
    }

    #[test]
    fn a_manifest_without_a_type_reads_as_reg_sz() {
        let json = r#"{"program":"X","created":"now","entries":[{"kind":"RegistryValue",
            "path":"HKCU\\Run : X","undo":{"ValueWrite":{"hive":"CurrentUser",
            "subpath":"SOFTWARE","name":"X","data":"y"}}}]}"#;
        let m: Manifest = serde_json::from_str(json).unwrap();
        match &m.entries[0].undo {
            Undo::ValueWrite { vtype, .. } => assert_eq!(*vtype, reg_sz()),
            other => panic!("unexpected undo: {other:?}"),
        }
    }

    /// A backup of `program` that holds one entry, as a removal leaves it.
    fn made(program: &str) -> BackupSession {
        let mut session = BackupSession::new(program).unwrap();
        let undo = Undo::TaskImport {
            name: "x".into(),
            file: "x".into(),
        };
        session
            .record(LeftoverKind::ScheduledTask, "x", undo)
            .unwrap();
        session
    }

    fn listed_names() -> Vec<String> {
        list_backups()
            .unwrap()
            .into_iter()
            .map(|b| b.name)
            .collect()
    }

    #[test]
    fn a_listing_for_names_alone_weighs_no_file() {
        let _cleanup = TestCleanup(vec![backups_base().unwrap()]);
        let root = test_path("oxidize_backup_unsized");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let _gone = TestCleanup(vec![root.clone()]);
        for program in ["Oxidize Unsized A", "Oxidize Unsized B"] {
            let file = root.join(format!("{program}.ini"));
            fs::write(&file, "x=1").unwrap();
            let mut session = BackupSession::new(program).unwrap();
            session.quarantine(LeftoverKind::File, &file).unwrap();
        }
        let weighed = list_backups().unwrap();
        let named = list_backups_unsized().unwrap();
        let key = |b: &BackupInfo| (b.id.clone(), b.program.clone(), b.items, b.unreadable);
        let keys = |all: &[BackupInfo]| all.iter().map(key).collect::<Vec<_>>();
        assert_eq!(keys(&named), keys(&weighed));
        assert_eq!(weighed.len(), 2);
        assert!(weighed.iter().all(|b| b.size_bytes > 0), "{weighed:#?}");
        assert!(named.iter().all(|b| b.size_bytes == 0), "{named:#?}");

        // The two callers that read only names take the listing that weighs nothing.
        let body = |source: &str, from: &str| {
            let source = source.replace("\r\n", "\n");
            let source = source.split("\nmod tests").next().unwrap();
            let from = &source[source.find(from).unwrap()..];
            from[..from.find("\n}\n").unwrap()].to_string()
        };
        for f in [
            body(include_str!("backup.rs"), "pub fn recorded_publisher("),
            body(include_str!("clean.rs"), "pub fn removed_programs("),
        ] {
            assert!(f.contains("list_backups_unsized()"), "{f}");
            assert!(!f.contains("list_backups()"), "{f}");
        }
    }

    #[test]
    fn a_backup_carries_no_date() {
        let _cleanup = TestCleanup(vec![backups_base().unwrap()]);
        let session = made("Oxidize Dateless Test");
        mark_restored(session.root()).unwrap();
        assert_eq!(session.name(), "Oxidize Dateless Test (1)");
        let info = list_backups().unwrap().remove(0);
        assert!(info.restored.is_some());
        let manifest = fs::read_to_string(session.root().join(MANIFEST)).unwrap();
        let json = serde_json::to_string(&info).unwrap();
        // The path holds the test's process id, which may read like a year.
        let json = json.replace(&std::process::id().to_string(), "");
        let year = chrono::Local::now().format("%Y").to_string();
        for text in [&manifest, &json] {
            assert!(!text.contains(&year), "{text}");
        }
    }

    #[test]
    fn dateless_backups_list_newest_first_and_before_the_dated_ones() {
        let base = backups_base().unwrap();
        let _cleanup = TestCleanup(vec![base.clone()]);
        // As versions with a date in the name wrote it.
        let old = base.join("2099-01-02 120000 Oxidize Order B");
        fs::create_dir_all(&old).unwrap();
        let text = r#"{"program":"Oxidize Order B","created":"2099-01-02T12:00:00+01:00",
            "entries":[],"restored":"2099-01-03T12:00:00+01:00"}"#;
        fs::write(old.join(MANIFEST), text).unwrap();
        for program in ["Oxidize Order B", "Oxidize Order A", "Oxidize Order B"] {
            made(program);
        }
        assert_eq!(
            listed_names(),
            [
                "Oxidize Order B (2)",
                "Oxidize Order A (1)",
                "Oxidize Order B (1)",
                "2099-01-02 120000 Oxidize Order B",
            ]
        );
        let found = find_backup("2099-01-02 120000 oxidize order b").unwrap();
        assert_eq!(found.created, "2099-01-02T12:00:00+01:00");
        assert_eq!(found.restored.as_deref(), Some("2099-01-03T12:00:00+01:00"));
    }

    #[test]
    fn a_backup_with_something_this_version_cannot_read_never_lists_as_empty() {
        let base = backups_base().unwrap();
        let _cleanup = TestCleanup(vec![base.clone()]);
        let known =
            r#"{"kind":"File","path":"C:\\a","undo":{"MoveBack":{"from":"C:\\b","to":"C:\\a"}}}"#;
        let later = r#"{"kind":"Shortcut","path":"C:\\c","undo":{"Shortcut":{"to":"C:\\d"}}}"#;
        let whole = format!(
            r#"{{"program":"Oxidize Later","created":"","seq":7,"entries":[{known},{later}]}}"#
        );
        let make = |name: &str, manifest: Option<&str>, copy: bool| {
            let dir = base.join(name);
            fs::create_dir_all(dir.join("files")).unwrap();
            if copy {
                fs::write(dir.join("files").join("a.txt"), "a").unwrap();
            }
            if let Some(text) = manifest {
                fs::write(dir.join(MANIFEST), text).unwrap();
            }
        };
        make("Oxidize Later (1)", Some(&whole), true);
        make("Oxidize Torn (1)", Some(&whole[..whole.len() / 2]), true);
        make("Oxidize Lost (1)", None, true);
        // As a run killed before its first entry leaves it.
        fs::create_dir_all(base.join("Oxidize Empty (1)").join("files")).unwrap();
        made("Oxidize Whole");

        let all = list_backups().unwrap();
        let seen = |name: &str| {
            let b = all.iter().find(|b| b.name == name).unwrap();
            // Through the JSON a script reads.
            let json = serde_json::to_value(b).unwrap();
            (b.program.clone(), b.items, json["unreadable"].clone())
        };
        assert_eq!(
            seen("Oxidize Later (1)"),
            ("Oxidize Later".to_string(), 2, true.into())
        );
        assert_eq!(seen("Oxidize Torn (1)").2, true);
        assert_eq!(seen("Oxidize Lost (1)").2, true);
        assert_eq!(seen("Oxidize Empty (1)").2, false);
        assert_eq!(
            seen("Oxidize Whole (1)"),
            ("Oxidize Whole".to_string(), 1, false.into())
        );
        // The one made last stands first, also after one of a later version.
        assert_eq!(all[0].name, "Oxidize Whole (1)");
    }

    #[test]
    fn a_backups_name_is_never_given_again() {
        let _cleanup = TestCleanup(vec![backups_base().unwrap()]);
        let program = "Oxidize Number Test";
        assert_eq!(made(program).name(), "Oxidize Number Test (1)");
        assert_eq!(made(program).name(), "Oxidize Number Test (2)");
        // Deleted here, or by hand in Explorer.
        delete_backup(&find_backup("Oxidize Number Test (2)").unwrap()).unwrap();
        assert_eq!(made(program).name(), "Oxidize Number Test (3)");
        fs::remove_dir_all(backups_base().unwrap()).unwrap();
        assert_eq!(made(program).name(), "Oxidize Number Test (4)");
        assert_eq!(
            made(&program.to_uppercase()).name(),
            "OXIDIZE NUMBER TEST (5)"
        );
        // A program that is called like a numbered backup.
        assert_eq!(
            made("Oxidize Number Test (2)").name(),
            "Oxidize Number Test (2) (1)"
        );
    }

    #[test]
    fn a_programs_name_finds_its_only_backup_and_never_picks_one_of_several() {
        let _cleanup = TestCleanup(vec![backups_base().unwrap()]);
        let program = "Oxidize Bare Name Test";
        let first = made(program).name();
        assert_eq!(find_backup(program).unwrap().name, first);
        made(program);
        let err = find_backup(program).unwrap_err();
        assert_eq!(crate::exit::outcome(&err).code, "ambiguous");
        assert_eq!(find_backup(&first).unwrap().name, first);
    }

    fn read_only(file: &Path, on: bool) {
        let mut rights = fs::metadata(file).unwrap().permissions();
        rights.set_readonly(on);
        fs::set_permissions(file, rights).unwrap();
    }

    #[test]
    fn a_names_file_that_turns_read_only_costs_no_entry() {
        let root = test_path("oxidize_names_file_test");
        let mut cleanup = TestCleanup(vec![root.clone(), backups_base().unwrap()]);
        made("Oxidize Names File Test");
        let mut session = BackupSession::new("Oxidize Names File Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());
        let names = backups_base().unwrap().with_file_name(USED_NAMES);
        read_only(&names, true);

        // The copy in the backup is the only whole version of a folder that went in part.
        let (src, held) = folder_with_a_locked_file(&root);
        let moved = session.quarantine(LeftoverKind::Directory, &src);
        let kept = read_manifest(session.root());
        read_only(&names, false);
        drop(held);
        moved.unwrap_err();
        let kept = kept.unwrap().entries;
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(matches!(kept[0].undo, Undo::MoveBack { partial: true, .. }));

        // The name is noted when the backup goes, so no other backup gets it.
        delete_backup(&find_backup(&session.name()).unwrap()).unwrap();
        assert_eq!(
            made("Oxidize Names File Test").name(),
            "Oxidize Names File Test (3)"
        );
    }

    #[test]
    fn a_names_file_that_cannot_be_written_refuses_the_backup_at_its_start() {
        let base = backups_base().unwrap();
        let _cleanup = TestCleanup(vec![base.clone()]);
        made("Oxidize Names Refused Test");
        let names = base.with_file_name(USED_NAMES);
        read_only(&names, true);
        let begun = BackupSession::new("Oxidize Names Refused Test").map(|s| s.name());
        read_only(&names, false);
        assert!(begun.is_err(), "{begun:?}");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
    }

    #[test]
    fn two_backups_open_at_once_are_listed_by_their_first_entry() {
        let _cleanup = TestCleanup(vec![backups_base().unwrap()]);
        let mut a = BackupSession::new("Oxidize Open A").unwrap();
        let mut b = BackupSession::new("Oxidize Open B").unwrap();
        for session in [&mut b, &mut a] {
            let undo = Undo::TaskImport {
                name: "x".into(),
                file: "x".into(),
            };
            session
                .record(LeftoverKind::ScheduledTask, "x", undo)
                .unwrap();
        }
        assert_eq!(listed_names(), [a.name(), b.name()]);
    }

    #[test]
    fn a_name_nothing_was_kept_under_stays_free() {
        let _cleanup = TestCleanup(vec![backups_base().unwrap()]);
        for _ in 0..2 {
            let session = BackupSession::new("Oxidize Unused Test").unwrap();
            assert_eq!(session.name(), "Oxidize Unused Test (1)");
            session.discard_if_unused();
            assert!(!session.root().exists());
        }
    }

    #[test]
    fn a_program_named_like_a_device_or_a_folder_above_gets_a_folder_of_its_own() {
        let base = backups_base().unwrap();
        let _cleanup = TestCleanup(vec![base.clone()]);
        for program in ["CON", "nul.txt", "Com1 .old", "LPT\u{b9}", "..", ". ."] {
            let session = made(program);
            assert_eq!(session.root().parent(), Some(base.as_path()), "{program}");
            assert!(listed_names().contains(&session.name()), "{program}");
            assert_eq!(read_manifest(session.root()).unwrap().program, program);
        }
    }

    #[test]
    fn another_tests_guard_never_takes_the_backups_folder_from_a_new_backup() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let _cleanup = TestCleanup(Vec::new());
        // Another test ending over and over, as many do while this one runs.
        let stop = Arc::new(AtomicBool::new(false));
        let other = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    drop(TestCleanup(Vec::new()));
                }
            })
        };
        let mut failed = Vec::new();
        for _ in 0..500 {
            match BackupSession::new("Oxidize Shared Folder Test") {
                Ok(session) => {
                    let _ = fs::remove_dir_all(session.root());
                }
                Err(e) => failed.push(format!("{e:#}")),
            }
        }
        stop.store(true, Ordering::Relaxed);
        other.join().unwrap();
        assert_eq!(failed.first(), None, "{} of 500 failed", failed.len());
    }

    #[test]
    fn a_long_name_cut_after_a_space_still_takes_a_backup() {
        let root = test_path("oxidize_long_name_test");
        let _ = fs::remove_dir_all(&root);
        let mut cleanup = TestCleanup(vec![root.clone()]);
        fs::create_dir_all(&root).unwrap();
        let file = root.join("leftover.txt");
        fs::write(&file, "kept").unwrap();

        // The 80th character is a space, so the cut name ends in one.
        let label = format!("Oxidize Long Name Test{} more words", "x".repeat(57));
        let mut session = BackupSession::new(&label).unwrap();
        cleanup.0.push(session.root().to_path_buf());

        let dest = session.quarantine(LeftoverKind::File, &file).unwrap();
        assert_eq!(fs::read_to_string(dest).unwrap(), "kept");
        assert!(session.root().join(MANIFEST).exists());
        assert!(!session.name().ends_with([' ', '.']));
    }

    /// A folder whose last file is held open without delete sharing: rename
    /// and the delete both fail on it, the delete only after the first file
    /// is gone.
    fn folder_with_a_locked_file(root: &Path) -> (PathBuf, fs::File) {
        use std::os::windows::fs::OpenOptionsExt;
        let _ = fs::remove_dir_all(root);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "first").unwrap();
        fs::write(src.join("z.txt"), "last").unwrap();
        // Read sharing so the copy can read it, no delete sharing.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(src.join("z.txt"))
            .unwrap();
        (src, held)
    }

    #[test]
    fn a_move_that_fails_partway_keeps_the_copy() {
        // Declared before the held file, so it is closed when the guard runs.
        let root = TestDir::new("oxidize_partial_move_test");
        let (src, held) = folder_with_a_locked_file(&root);
        let dst = root.join("dst");

        let err = move_path(&src, &dst).unwrap_err();
        assert!(err.downcast_ref::<PartialMove>().is_some(), "{err:#}");
        // Part of the original is gone, so the copy is the only full one.
        assert!(!src.join("a.txt").exists());
        assert_eq!(fs::read_to_string(dst.join("a.txt")).unwrap(), "first");
        assert_eq!(fs::read_to_string(dst.join("z.txt")).unwrap(), "last");

        drop(held);
    }

    #[test]
    fn a_move_that_deletes_nothing_rolls_the_copy_back() {
        use std::os::windows::fs::OpenOptionsExt;
        // Declared before the held file, so it is closed when the guard runs.
        let root = TestDir::new("oxidize_untouched_move_test");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("only.txt"), "only").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(src.join("only.txt"))
            .unwrap();
        let dst = root.join("dst");

        let err = move_path(&src, &dst).unwrap_err();
        assert!(err.downcast_ref::<PartialMove>().is_none(), "{err:#}");
        assert!(src.join("only.txt").exists());
        assert!(!dst.exists());

        drop(held);
    }

    #[test]
    fn a_folder_with_a_file_held_open_is_not_deleted_at_all() {
        // Declared before the held file, so it is closed when the guard runs.
        let root = TestDir::new("oxidize_whole_locked_test");
        let (src, held) = folder_with_a_locked_file(&root);
        remove_whole(&src).unwrap_err();
        assert_eq!(fs::read_to_string(src.join("a.txt")).unwrap(), "first");
        drop(held);

        // Open with delete sharing, as most programs open files.
        let shared = fs::File::open(src.join("z.txt")).unwrap();
        remove_whole(&src).unwrap_err();
        assert!(src.join("a.txt").exists() && src.join("z.txt").exists());
        drop(shared);

        remove_whole(&src).unwrap();
        assert!(!src.exists());
    }

    #[test]
    fn a_folder_a_program_runs_from_is_not_deleted_at_all() {
        let root = TestDir::new("oxidize_whole_running_test");
        let src = root.join("src");
        fs::create_dir_all(src.join("data")).unwrap();
        fs::write(src.join(r"data\a.txt"), "first").unwrap();
        let exe = src.join("quill.exe");
        fs::copy(crate::system::system32("PING.EXE"), &exe).unwrap();
        let mut child = std::process::Command::new(&exe)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let result = remove_whole(&src);
        child.kill().unwrap();
        child.wait().unwrap();
        result.unwrap_err();
        assert_eq!(
            fs::read_to_string(src.join(r"data\a.txt")).unwrap(),
            "first"
        );
        assert!(exe.exists());
    }

    #[test]
    fn a_whole_folder_goes_with_read_only_files_and_links_left_unfollowed() {
        let root = TestDir::new("oxidize_whole_test");
        let src = root.join("src");
        let outside = root.join("outside");
        fs::create_dir_all(src.join(r"a\b")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("kept.txt"), "kept").unwrap();
        let locked = src.join(r"a\b\locked.txt");
        fs::write(&locked, "read only").unwrap();
        let mut perms = fs::metadata(&locked).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&locked, perms).unwrap();
        let made = std::process::Command::new(crate::system::system32("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(src.join(r"a\link"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(made.status.success());

        remove_whole(&src).unwrap();
        assert!(!src.exists());
        assert_eq!(
            fs::read_to_string(outside.join("kept.txt")).unwrap(),
            "kept"
        );
    }

    fn junction(link: &Path, target: &Path) {
        let made = std::process::Command::new(crate::system::system32("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success());
    }

    #[test]
    fn a_folder_swapped_for_a_link_during_the_delete_is_not_followed() {
        let root = TestDir::new("oxidize_whole_swap_test");
        let src = root.join("src");
        let outside = root.join("outside");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), "first").unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("kept.txt"), "kept").unwrap();
        // After `src` is listed, `sub` turns into a link to `outside`.
        let swap = outside.clone();
        hooks::before_open(move |d| {
            if d.ends_with("sub") && !d.is_symlink() {
                fs::remove_dir(d).unwrap();
                junction(d, &swap);
            }
        });

        remove_whole(&src).unwrap_err();
        assert_eq!(
            fs::read_to_string(outside.join("kept.txt")).unwrap(),
            "kept"
        );
        assert_eq!(fs::read_to_string(src.join("a.txt")).unwrap(), "first");
    }

    #[test]
    fn a_file_link_in_a_folder_is_not_copied_as_what_it_points_to() {
        let root = TestDir::new("oxidize_copy_link_test");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let outside = root.join("outside.txt");
        fs::write(&outside, "the user's own").unwrap();
        if std::os::windows::fs::symlink_file(&outside, src.join("config.ini")).is_err() {
            // Making a file link needs Developer Mode or administrator.
            return;
        }
        let dst = root.join("dst");
        let _ = copy_recursive(&src, &dst);
        assert!(fs::read_to_string(dst.join("config.ini")).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "the user's own");
    }

    #[test]
    fn a_folder_reached_through_a_link_is_not_deleted() {
        let root = TestDir::new("oxidize_whole_through_test");
        let real = root.join("real");
        fs::create_dir_all(real.join("src")).unwrap();
        fs::write(real.join(r"src\a.txt"), "first").unwrap();
        junction(&root.join("link"), &real);

        remove_whole(&root.join(r"link\src")).unwrap_err();
        assert_eq!(
            fs::read_to_string(real.join(r"src\a.txt")).unwrap(),
            "first"
        );
    }

    #[test]
    fn without_posix_delete_a_whole_folder_still_goes() {
        let root = TestDir::new("oxidize_whole_plain_test");
        let src = root.join("src");
        fs::create_dir_all(src.join(r"a\b")).unwrap();
        fs::write(src.join("top.txt"), "top").unwrap();
        fs::write(src.join(r"a\b\deep.txt"), "deep").unwrap();
        hooks::refuse_posix();

        remove_whole(&src).unwrap();
        assert!(!src.exists());
    }

    #[test]
    fn without_posix_delete_a_folder_with_a_file_held_open_stays_whole() {
        // Declared before the held file, so it is closed when the guard runs.
        let root = TestDir::new("oxidize_whole_plain_locked_test");
        let (src, held) = folder_with_a_locked_file(&root);
        hooks::refuse_posix();

        remove_whole(&src).unwrap_err();
        assert_eq!(fs::read_to_string(src.join("a.txt")).unwrap(), "first");
        drop(held);
    }

    #[test]
    fn without_posix_delete_a_read_only_file_keeps_the_folder_whole() {
        let root = TestDir::new("oxidize_whole_plain_read_only_test");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "first").unwrap();
        let locked = src.join("z.txt");
        fs::write(&locked, "read only").unwrap();
        let mut perms = fs::metadata(&locked).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&locked, perms.clone()).unwrap();
        hooks::refuse_posix();

        remove_whole(&src).unwrap_err();
        assert_eq!(fs::read_to_string(src.join("a.txt")).unwrap(), "first");
        assert!(locked.exists());
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&locked, perms).unwrap();
    }

    #[test]
    fn a_mark_that_cannot_be_taken_back_is_reported() {
        // Declared before the held file, so it is closed when the guard runs.
        let root = TestDir::new("oxidize_whole_unmark_test");
        let (src, held) = folder_with_a_locked_file(&root);
        hooks::refuse_unmark();

        let err = remove_whole(&src).unwrap_err();
        assert!(err.to_string().contains("gone already"), "{err}");
        assert!(!src.join("a.txt").exists());
        assert!(src.join("z.txt").exists());
        drop(held);
    }

    #[test]
    fn a_mark_that_cannot_be_taken_back_keeps_why_the_delete_stopped() {
        // Declared before the held file, so it is closed when the guard runs.
        let root = TestDir::new("oxidize_whole_unmark_reason_test");
        let (src, held) = folder_with_a_locked_file(&root);
        hooks::refuse_unmark();

        let err = remove_whole(&src).unwrap_err();
        let held_open = std::io::Error::from_raw_os_error(32).to_string();
        assert!(err.to_string().contains("gone already"), "{err}");
        assert!(err.to_string().contains(&held_open), "{err}");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        drop(held);
    }

    #[test]
    fn a_file_made_after_the_folder_was_listed_is_reported_as_partly_gone() {
        let root = TestDir::new("oxidize_whole_late_test");
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), "first").unwrap();
        fs::write(src.join(r"sub\f.txt"), "inner").unwrap();
        // After `src` is listed, a program writes a new file into it.
        let late = src.join("late.txt");
        let write = late.clone();
        hooks::before_open(move |d| {
            if d.ends_with("sub") {
                fs::write(&write, "late").unwrap();
            }
        });

        let err = remove_whole(&src).unwrap_err();
        assert!(err.to_string().contains("gone already"), "{err}");
        assert!(!src.join("a.txt").exists());
        assert_eq!(fs::read_to_string(&late).unwrap(), "late");
    }

    #[test]
    fn the_same_place_is_found_under_any_spelling() {
        assert!(same_place(r"\\?\C:\Users\Ann\Temp\", "c:/users/ann/temp"));
        assert!(same_place(r"\\?\UNC\server\share\x", r"\\server\share\x"));
        assert!(!same_place(r"\\?\D:\dev\x", r"C:\dev\x"));
    }

    #[test]
    fn a_partial_quarantine_is_recorded_and_reported() {
        let root = test_path("oxidize_partial_quarantine_test");
        // Declared before the held file, so it is closed when the guard runs.
        let mut cleanup = TestCleanup(vec![root.clone()]);
        let (src, held) = folder_with_a_locked_file(&root);
        let mut session = BackupSession::new("Oxidize Partial Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());

        let err = session
            .quarantine(LeftoverKind::Directory, &src)
            .unwrap_err();
        assert!(format!("{err:#}").contains("partially removed"), "{err:#}");
        let manifest = read_manifest(session.root()).unwrap();
        assert_eq!(manifest.entries.len(), 1);
        match &manifest.entries[0].undo {
            Undo::MoveBack { from, to, partial } => {
                assert!(partial);
                assert_eq!(to, &src);
                assert!(from.join("a.txt").exists());
                assert!(from.join("z.txt").exists());
            }
            other => panic!("unexpected undo: {other:?}"),
        }

        drop(held);
    }

    #[test]
    fn a_move_across_drives_cut_off_while_it_deletes_is_in_the_manifest() {
        let root = TestDir::new("oxidize_cut_delete_test");
        let mut cleanup = TestCleanup(Vec::new());
        let src = root.join("app");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "first").unwrap();
        fs::write(src.join("z.txt"), "last").unwrap();
        let mut session = BackupSession::new("Oxidize Cut Delete Test").unwrap();
        cleanup.0.push(session.root().to_path_buf());
        // The delete took one file, then the power went.
        hooks::refuse_rename();
        hooks::before_delete(|from| {
            fs::remove_file(from.join("a.txt")).unwrap();
            panic!("cut off");
        });
        let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session.quarantine(LeftoverKind::Directory, &src)
        }));
        assert!(cut.is_err());
        assert!(!src.join("a.txt").exists() && src.join("z.txt").exists());
        let manifest = read_manifest(session.root()).unwrap();
        assert_eq!(manifest.entries.len(), 1);
        match &manifest.entries[0].undo {
            Undo::MoveBack { from, to, partial } => {
                assert!(partial);
                assert_eq!(to, &src);
                assert_eq!(fs::read_to_string(from.join("a.txt")).unwrap(), "first");
            }
            other => panic!("unexpected undo: {other:?}"),
        }
        let listed = list_backups().unwrap();
        let info = listed.iter().find(|b| b.path == session.root()).unwrap();
        assert!(!info.unreadable && info.items == 1, "{info:?}");
    }

    #[test]
    fn the_publisher_comes_from_an_exported_uninstall_entry() {
        let reg = "Windows Registry Editor Version 5.00\r\n\r\n\
            [HKEY_CURRENT_USER\\SOFTWARE\\Example\\Settings]\r\n\
            \"Publisher\"=\"Not This One\"\r\n\r\n\
            [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\quillmark]\r\n\
            \"DisplayName\"=\"Quillmark\"\r\n\
            \"Publisher\"=\"Quill \\\"&\\\" Ink Ltd\"\r\n";
        assert_eq!(
            uninstall_publisher(reg).as_deref(),
            Some("Quill \"&\" Ink Ltd")
        );
        assert_eq!(
            uninstall_publisher("[HKEY_CURRENT_USER\\Software]\r\n"),
            None
        );
    }

    #[test]
    fn a_copy_that_stops_halfway_is_not_left_behind() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = test_path("oxidize_halfway_copy_test");
        let _cleanup = TestCleanup(vec![root.clone()]);
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "first").unwrap();
        fs::write(src.join("z.txt"), "last").unwrap();
        // No sharing at all: the rename fails on it, and so does the copy, after `a.txt`.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(src.join("z.txt"))
            .unwrap();
        let dst = root.join("dst");

        let err = move_path(&src, &dst).unwrap_err();
        assert!(err.downcast_ref::<PartialMove>().is_none(), "{err:#}");
        assert!(!dst.exists());
        assert_eq!(fs::read_to_string(src.join("a.txt")).unwrap(), "first");
        // A folder that was there before the copy is not the copy's to take.
        let earlier = root.join("earlier");
        fs::create_dir_all(&earlier).unwrap();
        fs::write(earlier.join("kept.txt"), "kept").unwrap();
        move_path(&src, &earlier).unwrap_err();
        assert_eq!(
            fs::read_to_string(earlier.join("kept.txt")).unwrap(),
            "kept"
        );
        drop(held);
        assert_eq!(fs::read_to_string(src.join("z.txt")).unwrap(), "last");
    }

    #[test]
    fn a_move_never_writes_over_a_file_already_at_its_place() {
        let root = test_path("oxidize_move_over_test");
        let _cleanup = TestCleanup(vec![root.clone()]);
        let _ = fs::remove_dir_all(&root);
        let (src, earlier) = (root.join("app"), root.join("copy"));
        let a_bin = |dir: &Path| dir.join("cache").join("a.bin");
        fs::create_dir_all(src.join("cache")).unwrap();
        fs::write(a_bin(&src), "new").unwrap();
        fs::write(src.join("settings.ini"), "x=1").unwrap();
        // The copy an earlier entry keeps of the folder inside, before the program wrote it anew.
        fs::create_dir_all(earlier.join("cache")).unwrap();
        fs::write(a_bin(&earlier), "inner").unwrap();

        move_path(&src, &earlier).unwrap_err();
        assert_eq!(fs::read_to_string(a_bin(&earlier)).unwrap(), "inner");
        assert_eq!(fs::read_to_string(a_bin(&src)).unwrap(), "new");
        assert_eq!(fs::read_to_string(src.join("settings.ini")).unwrap(), "x=1");
        // A file by itself neither.
        move_path(&a_bin(&src), &a_bin(&earlier)).unwrap_err();
        assert_eq!(fs::read_to_string(a_bin(&earlier)).unwrap(), "inner");
        assert_eq!(fs::read_to_string(a_bin(&src)).unwrap(), "new");
    }

    #[test]
    fn manifest_round_trips() {
        let m = Manifest {
            program: "X".into(),
            created: String::new(),
            seq: 7,
            restored: None,
            home: Vec::new(),
            entries: vec![ManifestEntry {
                kind: LeftoverKind::PathEntry,
                path: "PATH entry C:\\x".into(),
                undo: Undo::PathAdd {
                    hive: Hive::CurrentUser,
                    entry: "C:\\x".into(),
                    index: Some(0),
                },
            }],
        };
        let json = serde_json::to_string(&m).unwrap();
        let back: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!((back.entries.len(), back.seq), (1, 7));
    }

    #[test]
    fn a_move_back_written_before_partial_moves_were_marked_reads_as_whole() {
        let old = r#"{"MoveBack":{"from":"C:\\B\\files\\C\\Foo","to":"C:\\Foo"}}"#;
        let undo: Undo = serde_json::from_str(old).unwrap();
        assert!(matches!(undo, Undo::MoveBack { partial: false, .. }));
        // A whole move is written as before; only a partial one carries the mark.
        assert_eq!(serde_json::to_string(&undo).unwrap(), old);
        let partial = Undo::MoveBack {
            from: r"C:\B\files\C\Foo".into(),
            to: r"C:\Foo".into(),
            partial: true,
        };
        let json = serde_json::to_string(&partial).unwrap();
        assert!(json.contains(r#""partial":true"#), "{json}");
        let back: Undo = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, Undo::MoveBack { partial: true, .. }));
    }

    fn info(name: &str, program: &str, created: &str) -> BackupInfo {
        BackupInfo {
            id: name.to_string(),
            name: name.to_string(),
            path: PathBuf::from(name),
            program: program.to_string(),
            created: created.to_string(),
            seq: 0,
            items: 1,
            size_bytes: 0,
            restored: None,
            unreadable: false,
        }
    }

    #[test]
    fn backups_list_newest_first() {
        let mut all = vec![
            info(
                "2026-10-09 080000 Example Player",
                "Example Player",
                "2026-10-09T08:00:00+02:00",
            ),
            info("no manifest", "", ""),
            info(
                "2026-10-10 120000 Example Player (10)",
                "Example Player",
                "2026-10-10T12:00:00.9+02:00",
            ),
            info(
                "2026-10-10 120000 Example Player (9)",
                "Example Player",
                "2026-10-10T12:00:00.5+02:00",
            ),
            // An hour later in UTC, though the local stamp reads earlier.
            info(
                "2026-10-25 020000 Example Tool",
                "Example Tool",
                "2026-10-25T02:30:00+01:00",
            ),
            info(
                "2026-10-25 024500 Example Tool",
                "Example Tool",
                "2026-10-25T02:45:00+02:00",
            ),
        ];
        sort_newest_first(&mut all);
        let names: Vec<&str> = all.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "2026-10-25 020000 Example Tool",
                "2026-10-25 024500 Example Tool",
                "2026-10-10 120000 Example Player (10)",
                "2026-10-10 120000 Example Player (9)",
                "2026-10-09 080000 Example Player",
                "no manifest",
            ]
        );
    }

    #[test]
    fn a_backup_id_picks_exactly_that_backup() {
        let all = vec![
            info("2026-10-10 120000 Example Player (2)", "Example Player", ""),
            info("2026-10-10 120000 Example Player", "Example Player", ""),
        ];
        for b in &all {
            assert_eq!(b.id, b.name);
            assert_eq!(pick_backup(&all, &b.id).unwrap().name, b.name);
        }
        let err = pick_backup(&all, "Example Player").unwrap_err();
        assert_eq!(crate::exit::outcome(&err).code, "ambiguous");
        let err = pick_backup(&all, "Nothing").unwrap_err();
        assert_eq!(crate::exit::outcome(&err).code, "not_found");

        // Without a date the first one has a number as well, so the program's name alone never picks the oldest.
        let all = vec![
            info("Example Player (12)", "Example Player", ""),
            info("Example Player (2)", "Example Player", ""),
            info("Example Player (1)", "Example Player", ""),
        ];
        for b in &all {
            let typed = b.name.to_uppercase();
            assert_eq!(pick_backup(&all, &typed).unwrap().name, b.name);
        }
        for part in ["Example", "Example Player", "Example Player (", "2)"] {
            let err = pick_backup(&all, part).unwrap_err();
            assert_eq!(crate::exit::outcome(&err).code, "ambiguous", "{part}");
        }
        let err = pick_backup(&all, "Example Player (3)").unwrap_err();
        assert_eq!(crate::exit::outcome(&err).code, "not_found");

        let json = serde_json::to_value(&all[0]).unwrap();
        for field in [
            "id",
            "name",
            "path",
            "program",
            "created",
            "items",
            "size_bytes",
            "restored",
        ] {
            assert!(json.get(field).is_some(), "{field}");
        }
    }

    #[test]
    fn an_empty_name_picks_no_backup() {
        let all = vec![info(
            "2026-10-10 120000 Example Player",
            "Example Player",
            "",
        )];
        for name in ["", "  "] {
            let err = pick_backup(&all, name).unwrap_err();
            assert_eq!(crate::exit::outcome(&err).code, "usage", "{name:?}");
        }
    }
}
