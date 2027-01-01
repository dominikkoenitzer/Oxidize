//! Undo a removal from its backup manifest.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use winreg::RegValue;

use crate::backup::{self, BackupInfo, Undo};
use crate::model::{environment_key, Hive};
use crate::{registry, system};

use now::Compared;

mod now;
mod share;

/// Result for one manifest entry.
#[derive(Debug, Clone)]
pub struct RestoreItem {
    pub path: String,
    pub result: Result<(), String>,
    /// Set when the entry stays because something else is there now: its place in the backup, to name in `replace`.
    pub differs: Option<usize>,
}

/// Put back everything in the backup. Entries are restored in reverse order
/// of removal, so a folder comes back before the shortcut that pointed at it.
/// `dry_run` only lists what would happen. Everything is compared with what is
/// there now before anything is written, and what is different stays.
pub fn restore(info: &BackupInfo, dry_run: bool) -> Result<Vec<RestoreItem>> {
    restore_replacing(info, dry_run, &BTreeSet::new())
}

/// `restore`, writing the entries in `replace` also over what is different now. Only a person's yes to a question that names the entry puts it there.
pub fn restore_replacing(
    info: &BackupInfo,
    dry_run: bool,
    replace: &BTreeSet<usize>,
) -> Result<Vec<RestoreItem>> {
    backup::check_readable(info)?;
    let manifest = backup::read_manifest(&info.path)?;
    // Also what a restore cut off before its end noted as home.
    let gone_home: HashSet<usize> = manifest
        .home
        .iter()
        .copied()
        .chain(backup::noted_home(&info.path))
        .collect();
    let copies_home = copies(&manifest.entries, gone_home.iter().copied());
    // A backup restored whole before entries were recorded counts as all home.
    // A copy that lay inside one an earlier restore moved home went home with it.
    let came_home = |i: usize| {
        manifest.restored.is_some()
            || gone_home.contains(&i)
            || went_along(&copies_home, &manifest.entries[i].undo)
    };
    let mut moved_home = Vec::new();
    let mut copies_moved = HashSet::new();
    let mut notes = None;
    let mut out = Vec::new();
    // Compared before the first write: one entry may write into the key of another.
    let ready: Vec<Result<Compared>> = manifest
        .entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            stays_inside(&info.path, &entry.undo)?;
            check(&entry.undo, came_home(i), dry_run)?;
            Ok(now::compare(&entry.undo))
        })
        .collect();
    for ((i, entry), ready) in manifest.entries.iter().enumerate().zip(ready).rev() {
        // A copy inside one this run moved home went home with it.
        let home = came_home(i) || went_along(&copies_moved, &entry.undo);
        // A partial copy that fills in what its folder lacks puts back a copy of an entry inside it too, also when it stops after.
        let fills = !dry_run
            && ready.is_ok()
            && matches!(&entry.undo, Undo::MoveBack { from, to, partial: true } if missing_part(from, to));
        let mut differs = None;
        let result = match ready {
            Err(e) => Err(e),
            Ok(Compared::Differs(why)) if !replace.contains(&i) => {
                differs = Some(i);
                Err(anyhow::anyhow!(why))
            }
            Ok(Compared::NotYet(why)) => Err(anyhow::anyhow!(why)),
            Ok(Compared::Same) => Ok(()),
            Ok(_) if dry_run => Ok(()),
            Ok(_) => undo(&entry.undo, home),
        };
        if !dry_run && result.is_ok() && matches!(entry.undo, Undo::MoveBack { .. }) {
            moved_home.push(i);
            copies_moved.extend(copies(&manifest.entries, [i]));
            // Noted at once, so a run cut off before its end still knows; one that cannot be noted is recorded at the end.
            let _ = note(&mut notes, &info.path, i);
        }
        if fills {
            copies_moved.extend(copies(&manifest.entries, [i]));
        }
        out.push(RestoreItem {
            path: entry.path.clone(),
            result: result.map_err(|e| format!("{e:#}")),
            differs,
        });
    }
    // Listed as restored from now on, so its old item count does not read
    // as something still waiting in it. A partial restore stays unmarked.
    if !dry_run {
        drop(notes);
        let _ = backup::record_home(&info.path, &moved_home);
    }
    if !dry_run && out.iter().all(|i| i.result.is_ok()) {
        let _ = backup::mark_restored(&info.path);
        // What went home leaves the folders it sat in behind, empty.
        prune_empty_dirs(&info.path.join("files"));
    }
    Ok(out)
}

/// Does `text` read whole as `reg export` writes the key `root`, with no section outside it?
pub(crate) fn reads_as_export(text: &str, root: &str) -> bool {
    now::reads_as_export(text, root)
}

/// Note entry `i` as home, right after its copy moved.
fn note(notes: &mut Option<fs::File>, dir: &Path, i: usize) -> Result<()> {
    use std::io::Write;
    let file = match notes {
        Some(file) => file,
        None => notes.insert(backup::home_notes(dir)?),
    };
    // One write; a line still torn by a cut is closed when the notes are opened next.
    file.write_all(format!("{i}\n").as_bytes())
        .context("noting a restore")
}

/// Where in the backup the copies of the entries in `moved` lay, as `norm` writes it.
fn copies(
    entries: &[backup::ManifestEntry],
    moved: impl IntoIterator<Item = usize>,
) -> HashSet<String> {
    moved
        .into_iter()
        .filter_map(|j| match entries.get(j).map(|e| &e.undo) {
            Some(Undo::MoveBack { from, .. }) => Some(norm(from)),
            _ => None,
        })
        .collect()
}

/// Was the copy `action` moves back inside one of the copies in `moved`, which went home whole?
fn went_along(moved: &HashSet<String>, action: &Undo) -> bool {
    let Undo::MoveBack { from, .. } = action else {
        return false;
    };
    let inner = norm(from);
    // Each folder it lies in, looked up once: a large backup holds thousands of copies.
    inner
        .match_indices('\\')
        .any(|(at, _)| moved.contains(&inner[..at]))
}

/// Remove `dir` and the folders below it that hold nothing, deepest first.
/// A folder with anything in it stays, and links are never followed: the
/// type is read from the entry itself, never from what it points at, and a
/// junction or a symbolic link is not a folder by that reading.
fn prune_empty_dirs(dir: &Path) {
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return;
    }
    // Each entry answers the same question first, so a file or a link
    // inside is left as it is.
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            prune_empty_dirs(&entry.path());
        }
    }
    let _ = fs::remove_dir(dir);
}

/// An entry may only take its copy out of this backup and only put it back
/// where that copy came from. The manifest is a plain file in the user's
/// folder, and a restore can run as administrator: an entry pointing
/// anywhere else is refused, not followed.
fn stays_inside(root: &Path, action: &Undo) -> Result<()> {
    match action {
        Undo::RegImport { file, key } => {
            if !within(root, root, file) {
                anyhow::bail!("refused: {} is not part of this backup", file.display());
            }
            if file.exists() {
                backup::reg_file_in_scope(file, key.as_deref()).context("refused")?;
            }
        }
        Undo::TaskImport { file, .. } => {
            if !within(root, root, file) {
                anyhow::bail!("refused: {} is not part of this backup", file.display());
            }
        }
        Undo::MoveBack { from, to, .. } => {
            if !within(root, &root.join("files"), from) {
                anyhow::bail!("refused: {} is not part of this backup", from.display());
            }
            let origin = origin_of(root, from);
            if origin.as_deref().map(norm) != Some(norm(to)) {
                anyhow::bail!(
                    "refused: the copy at {} did not come from {}",
                    from.display(),
                    to.display()
                );
            }
            // The name first: the protected-folder check would reach through the share to answer.
            // A folder that only holds a kept one may go home: an earlier removal took it.
            if admin_share(to) || crate::scanner::is_kept_folder(to) {
                anyhow::bail!("refused: {} is a protected folder", to.display());
            }
        }
        Undo::PathAdd { .. } | Undo::ValueWrite { .. } | Undo::RawValueWrite { .. } => {}
    }
    Ok(())
}

/// `\\host\x$\...` with `host` this machine: an administrative share, which
/// reaches a local folder by a name the protected-folder check does not know.
fn admin_share(p: &Path) -> bool {
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    let s = p.to_string_lossy();
    // Only a path that starts with two separators can name a host.
    let unc = s.starts_with(['\\', '/']) && s[1..].starts_with(['\\', '/', '?']);
    let own = if unc && !computer.is_empty() {
        own_addresses(&computer)
    } else {
        &[]
    };
    share::is_admin_share(&s, &computer, own)
}

/// The addresses this machine's own name resolves to, which Windows answers
/// from the machine itself.
fn own_addresses(computer: &str) -> &'static [std::net::IpAddr] {
    use std::net::ToSocketAddrs;
    static OWN: std::sync::OnceLock<Vec<std::net::IpAddr>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        (computer, 0)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|a| a.ip()).collect())
            .unwrap_or_default()
    })
}

fn norm(p: &Path) -> String {
    p.to_string_lossy()
        .to_lowercase()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string()
}

/// `p` lies below `dir`, a folder of the backup at `root`, written plainly,
/// with no `..` that could climb out and no folder on the way from `root`
/// that leads somewhere else or cannot be looked at.
fn within(root: &Path, dir: &Path, p: &Path) -> bool {
    use std::path::Component;
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let (d, s) = (norm(dir), norm(p));
    if !(s.len() > d.len() && s.starts_with(&format!("{d}\\"))) {
        return false;
    }
    // The item itself may be a link (a junction was quarantined as one), but
    // the folders holding it are the backup's own. One that is gone went with
    // what it held, and leads nowhere.
    let top = norm(root);
    p.ancestors()
        .skip(1)
        .take_while(|a| norm(a) != top)
        .all(|a| match fs::symlink_metadata(a) {
            Ok(m) => m.is_dir(),
            Err(_) => matches!(system::entry_there(a), Ok(false)),
        })
}

/// Is there anything at `p`, a link at its end not followed? A place that cannot be looked at is an error, never empty.
fn there(p: &Path) -> Result<bool> {
    system::entry_there(p).with_context(|| format!("looking at {}", p.display()))
}

/// Where a quarantined copy came from: `<backup>\files\C\ProgramData\Foo`
/// was `C:\ProgramData\Foo`, and `<backup>\files\UNC\server\share\Foo` was
/// `\\server\share\Foo`. The reverse of the quarantine's own naming. Backups
/// made before the `UNC` folder put a share straight under `files`, and are
/// still read that way.
fn origin_of(root: &Path, from: &Path) -> Option<std::path::PathBuf> {
    let files = norm(&root.join("files"));
    let s = from.to_string_lossy().replace('/', "\\");
    let prefix = format!("{files}\\");
    if !s.to_lowercase().starts_with(&prefix) {
        return None;
    }
    // Lower case can change a name's length (`İ`), so the prefix is measured in `s` itself.
    let mut lowered = 0;
    let cut = s.char_indices().find_map(|(at, c)| {
        if lowered == prefix.len() {
            return Some(at);
        }
        lowered += c.to_lowercase().map(char::len_utf8).sum::<usize>();
        None
    })?;
    let rest = &s[cut..];
    let (first, tail) = rest.split_once('\\').unwrap_or((rest, ""));
    if first.is_empty() {
        return None;
    }
    if first.eq_ignore_ascii_case("UNC") && !tail.is_empty() {
        return Some(format!(r"\\{tail}").into());
    }
    let first_is_drive = first.len() == 1 && first.as_bytes()[0].is_ascii_alphabetic();
    Some(if first_is_drive {
        format!("{first}:\\{tail}").into()
    } else {
        format!(r"\\{first}\{tail}").into()
    })
}

/// What a dry run can say without writing anything: the pieces the undo needs
/// are still there. A dry run that reports "would restore" for an entry whose
/// quarantined copy is gone is worse than no dry run at all. The real run asks
/// the same first, but goes on where a part can go back.
fn check(action: &Undo, came_home: bool, dry_run: bool) -> Result<()> {
    match action {
        Undo::RegImport { file, .. } | Undo::TaskImport { file, .. } => {
            if file.exists() {
                Ok(())
            } else {
                anyhow::bail!("the backup file is missing: {}", file.display())
            }
        }
        // The same answers the real run gives: a copy with something new in
        // its place stays where it is, and one already home is fine.
        Undo::MoveBack { from, to, partial } => match (there(from)?, there(to)?) {
            (true, true) if *partial && missing_part(from, to) => match made_anew(from, to)? {
                n if n > 0 && dry_run => anyhow::bail!(MADE_ANEW),
                // The real run puts back what is missing, then stops where the rest of the copy may not go.
                _ if dry_run => copy_may_go(from),
                _ => Ok(()),
            },
            (true, true) if *partial && nothing_taken(from, to)? => {
                if dry_run {
                    copy_may_go(from)
                } else {
                    Ok(())
                }
            }
            (true, true) => anyhow::bail!("already exists: {}", to.display()),
            (false, false) => {
                anyhow::bail!("the quarantined copy is missing: {}", from.display())
            }
            (false, true) if !came_home => anyhow::bail!(
                "the quarantined copy is missing, and what is at {} did not come from it",
                to.display()
            ),
            _ => Ok(()),
        },
        Undo::PathAdd { .. } | Undo::ValueWrite { .. } => Ok(()),
        Undo::RawValueWrite { vtype, .. } => reg_type(*vtype)
            .map(|_| ())
            .with_context(|| format!("unknown registry value type {vtype}")),
    }
}

/// Why the protected list keeps the rest of a copy where it is, as the real run asks before it removes it.
fn copy_may_go(from: &Path) -> Result<()> {
    match crate::clean::protect::refusal(from, true) {
        Some(why) => anyhow::bail!(why),
        None => Ok(()),
    }
}

fn undo(action: &Undo, came_home: bool) -> Result<()> {
    match action {
        Undo::RegImport { file, key } => {
            backup::import_registry_file(file)?;
            now::unmark_service(file, key.as_deref())
                .context("taking the mark for deletion off the service")
        }
        Undo::MoveBack { from, to, partial } => move_back(from, to, *partial, came_home),
        Undo::TaskImport { name, file } => system::import_task(name, file),
        Undo::PathAdd { hive, entry, index } => path_add(*hive, entry, *index),
        Undo::ValueWrite {
            hive,
            subpath,
            name,
            data,
            vtype,
        } => {
            let vtype =
                reg_type(*vtype).with_context(|| format!("unknown registry value type {vtype}"))?;
            let bytes: Vec<u8> = data
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            registry::write_raw(
                *hive,
                subpath,
                name,
                &RegValue {
                    bytes: bytes.into(),
                    vtype,
                },
            )
            .with_context(|| format!("writing {}\\{subpath} : {name}", hive.short_name()))
        }
        Undo::RawValueWrite {
            hive,
            subpath,
            name,
            vtype,
            bytes,
        } => {
            let vtype =
                reg_type(*vtype).with_context(|| format!("unknown registry value type {vtype}"))?;
            registry::write_raw(
                *hive,
                subpath,
                name,
                &RegValue {
                    bytes: bytes.clone().into(),
                    vtype,
                },
            )
            .with_context(|| format!("writing {}\\{subpath} : {name}", hive.short_name()))
        }
    }
}

/// The registry type discriminants, as stored in the manifest.
fn reg_type(vtype: u32) -> Option<winreg::enums::RegType> {
    use winreg::enums::RegType::*;
    Some(match vtype {
        0 => REG_NONE,
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        5 => REG_DWORD_BIG_ENDIAN,
        6 => REG_LINK,
        7 => REG_MULTI_SZ,
        8 => REG_RESOURCE_LIST,
        9 => REG_FULL_RESOURCE_DESCRIPTOR,
        10 => REG_RESOURCE_REQUIREMENTS_LIST,
        11 => REG_QWORD,
        _ => return None,
    })
}
fn move_back(from: &Path, to: &Path, partial: bool, came_home: bool) -> Result<()> {
    let taken = there(to)?;
    if !there(from)? {
        // Restoring the same backup twice: the first run moved this one home,
        // which is the state the caller wanted. Only then: a copy that is gone
        // with something else standing at its place did not come home, and
        // saying "restored" would hide that it is lost.
        if taken {
            if came_home {
                return Ok(());
            }
            anyhow::bail!(
                "the quarantined copy is missing, and what is at {} did not come from it",
                to.display()
            );
        }
        anyhow::bail!("quarantined copy is missing: {}", from.display());
    }
    if partial && taken && missing_part(from, to) {
        put_back_missing(from, to)?;
        // What is left in the copy is what the delete never took, unless a file was made anew since.
        let differ = made_anew(from, to)?;
        if differ > 0 {
            anyhow::bail!(MADE_ANEW);
        }
        if let Some(why) = crate::clean::protect::refusal(from, true) {
            anyhow::bail!(why);
        }
        return backup::remove_path(from)
            .with_context(|| format!("removing the rest of {}", from.display()));
    }
    if partial && taken && nothing_taken(from, to)? {
        if let Some(why) = crate::clean::protect::refusal(from, true) {
            anyhow::bail!(why);
        }
        return backup::remove_path(from)
            .with_context(|| format!("removing the copy at {}", from.display()));
    }
    if taken {
        anyhow::bail!("already exists: {}", to.display());
    }
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    backup::move_path(from, to)
        .with_context(|| format!("moving {} back to {}", from.display(), to.display()))
}

/// The folder a partial move left behind still lacks something its copy
/// holds. Once it is whole again, by a reinstall or a restore, it is not
/// the copy's to fill.
fn missing_part(from: &Path, to: &Path) -> bool {
    // A link is not a folder by this reading, so neither side is followed.
    let dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    dir(from) && dir(to) && !backup::still_whole(to, from)
}

/// A move cut off before its delete took anything: all of the copy is still where it was, file for file the same.
fn nothing_taken(from: &Path, to: &Path) -> Result<bool> {
    let (Ok(copy), Ok(home)) = (fs::symlink_metadata(from), fs::symlink_metadata(to)) else {
        return Ok(false);
    };
    if copy.is_file() && home.is_file() {
        return same_bytes(from, to).with_context(|| format!("reading {}", to.display()));
    }
    Ok(
        copy.is_dir()
            && home.is_dir()
            && backup::still_whole(to, from)
            && made_anew(from, to)? == 0,
    )
}

/// Said when only a part of a folder could go back.
const MADE_ANEW: &str =
    "what was missing goes back, but some files there are different now, so the backup keeps its own";

/// How many files of the copy have another one in their place now. The copy may be the only one of what they held.
fn made_anew(from: &Path, to: &Path) -> Result<usize> {
    let reading = |p: &Path| format!("reading {}", p.display());
    let mut differ = 0;
    for entry in fs::read_dir(from).with_context(|| reading(from))? {
        let entry = entry.with_context(|| reading(from))?;
        let copy_is = entry.file_type().with_context(|| reading(from))?;
        let (copy, home) = (entry.path(), to.join(entry.file_name()));
        let there = match fs::symlink_metadata(&home) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            there => there.with_context(|| reading(&home))?,
        };
        if copy_is.is_dir() && there.is_dir() {
            differ += made_anew(&copy, &home)?;
        } else if copy_is.is_symlink() && there.file_type().is_symlink() {
            differ += usize::from(fs::read_link(&copy).ok() != fs::read_link(&home).ok());
        } else {
            let same = copy_is.is_file()
                && there.is_file()
                && same_bytes(&copy, &home).with_context(|| reading(&home))?;
            differ += usize::from(!same);
        }
    }
    Ok(differ)
}

/// Do two files hold the same?
fn same_bytes(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let (mut a, mut b) = (fs::File::open(a)?, fs::File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut one, mut two) = (vec![0; 64 * 1024], vec![0; 64 * 1024]);
    loop {
        let n = a.read(&mut one)?;
        if n == 0 {
            return Ok(true);
        }
        if b.read_exact(&mut two[..n]).is_err() || one[..n] != two[..n] {
            return Ok(false);
        }
    }
}

/// Move each item of the copy that is not at the target back into it.
/// Anything already there stays as it is.
fn put_back_missing(from: &Path, to: &Path) -> Result<()> {
    let reading = |p: &Path| format!("reading {}", p.display());
    for entry in fs::read_dir(from).with_context(|| reading(from))? {
        let entry = entry.with_context(|| reading(from))?;
        let copy_is_dir = entry.file_type().with_context(|| reading(from))?.is_dir();
        let (copy, home) = (entry.path(), to.join(entry.file_name()));
        match fs::symlink_metadata(&home) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                backup::move_path(&copy, &home).with_context(|| {
                    format!("moving {} back to {}", copy.display(), home.display())
                })?;
            }
            Err(e) => return Err(e).with_context(|| reading(&home)),
            Ok(m) if m.is_dir() && copy_is_dir => put_back_missing(&copy, &home)?,
            Ok(_) => {}
        }
    }
    Ok(())
}

fn path_add(hive: Hive, entry: &str, index: Option<usize>) -> Result<()> {
    let key = environment_key(hive);
    // Exactly as it was recorded: the backup holds the strings the removal
    // actually took out, and two entries for one folder that differ only by a
    // trailing slash are two entries, both of which belong back.
    let entries = system::path_entries(hive);
    if entries.iter().any(|e| e.eq_ignore_ascii_case(entry)) {
        return Ok(());
    }
    // A Path that is gone entirely still gets its entry back, as the type the
    // entry itself calls for.
    let (current, vtype) = match registry::read_raw(hive, key, "Path") {
        Some(raw) => {
            let text = <String as winreg::types::FromRegValue>::from_reg_value(&raw)
                .context("decoding Path")?;
            let vtype = raw.vtype;
            (text, vtype)
        }
        None if entry.contains('%') => (String::new(), winreg::enums::RegType::REG_EXPAND_SZ),
        None => (String::new(), winreg::enums::RegType::REG_SZ),
    };
    let joined = path_with_entry(&current, entry, index);
    let bytes: Vec<u8> = joined
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    registry::write_raw(
        hive,
        key,
        "Path",
        &RegValue {
            bytes: bytes.into(),
            vtype,
        },
    )
    .context("writing Path")?;
    // Without this, running shells keep the Path that is missing the entry.
    system::broadcast_environment_change();
    Ok(())
}

/// `Path` with `entry` back in its place, since the order decides which of two programs of one name runs.
fn path_with_entry(current: &str, entry: &str, index: Option<usize>) -> String {
    // Every segment the removal kept stays, a blank one included.
    let mut parts: Vec<&str> = match current {
        "" => Vec::new(),
        _ => current.split(';').collect(),
    };
    put_back(&mut parts, entry, index);
    parts.join(";")
}

/// Insert a `Path` entry at its recorded position among the non-blank segments, or after the last one.
pub(crate) fn put_back<'a>(parts: &mut Vec<&'a str>, entry: &'a str, index: Option<usize>) {
    let filled: Vec<usize> = (0..parts.len())
        .filter(|&i| !parts[i].trim().is_empty())
        .collect();
    let at = match index.and_then(|i| filled.get(i)) {
        Some(&slot) => slot,
        None => filled.last().map_or(0, |&last| last + 1),
    };
    parts.insert(at, entry);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::BackupSession;
    use crate::model::LeftoverKind;

    /// A fresh folder for one test, for its `cleanup` to remove.
    fn fixture(name: &str) -> std::path::PathBuf {
        let root = backup::test_path(&format!("oxidize_restore_{name}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn listed(session: &BackupSession) -> BackupInfo {
        backup::list_backups()
            .unwrap()
            .into_iter()
            .find(|b| b.path == session.root())
            .unwrap()
    }

    /// The fixtures go first, so a junction left in the backup points at nothing.
    fn cleanup(session: &BackupSession, fixtures: &[&Path]) -> backup::TestCleanup {
        let mut folders: Vec<_> = fixtures.iter().map(|f| f.to_path_buf()).collect();
        folders.push(session.root().to_path_buf());
        backup::TestCleanup(folders)
    }

    /// Where the backup keeps its copy of `origin`.
    fn copy_of(session: &BackupSession, origin: &Path) -> std::path::PathBuf {
        let s = origin.to_string_lossy();
        session
            .root()
            .join("files")
            .join(&s[..1])
            .join(s[2..].trim_matches('\\'))
    }

    /// Put an entry into the backup's manifest by hand, the way an edited
    /// manifest would hold it.
    fn add_entry(session: &BackupSession, undo: Undo) {
        let mut manifest = backup::read_manifest(session.root()).unwrap_or_default();
        manifest.entries.push(backup::ManifestEntry {
            kind: LeftoverKind::File,
            path: "planted".into(),
            undo,
        });
        fs::write(
            session.root().join(backup::MANIFEST),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    fn junction(link: &Path, target: &Path) {
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success());
    }

    fn planted_result(session: &BackupSession) -> String {
        restore(&listed(session), false)
            .unwrap()
            .into_iter()
            .find(|i| i.path == "planted")
            .unwrap()
            .result
            .unwrap_err()
    }

    /// A `.reg` export as `reg export` writes it: UTF-16 with a byte order
    /// mark.
    fn reg_file(path: &Path, sections: &[&str]) {
        let mut text = "Windows Registry Editor Version 5.00\r\n\r\n".to_string();
        for s in sections {
            text.push_str(&format!("[{s}]\r\n\"Planted\"=\"yes\"\r\n\r\n"));
        }
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(path, bytes).unwrap();
    }

    /// Take `entry` out of `before` as a clean does, then put it back as a restore does.
    fn removed_and_restored(before: &str, entry: &str) -> String {
        let trimmed: Vec<&str> = before
            .split(';')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .collect();
        let index = trimmed
            .iter()
            .position(|e| crate::system::same_path_entry(e, entry))
            .unwrap();
        let after: Vec<&str> = before
            .split(';')
            .filter(|e| !crate::system::same_path_entry(e, entry))
            .collect();
        path_with_entry(&after.join(";"), trimmed[index], Some(index))
    }

    #[test]
    fn a_path_entry_comes_back_to_its_place_with_every_segment_kept() {
        assert_eq!(
            removed_and_restored(r"C:\a; ;C:\b;C:\c", r"C:\c"),
            r"C:\a; ;C:\b;C:\c"
        );
        assert_eq!(
            removed_and_restored(r"C:\a;;C:\x;C:\b", r"C:\x"),
            r"C:\a;;C:\x;C:\b"
        );
        assert_eq!(removed_and_restored(r"C:\a;C:\b;", r"C:\b"), r"C:\a;C:\b;");
        assert_eq!(
            removed_and_restored(r"C:\a;C:\x;C:\b;", r"C:\x"),
            r"C:\a;C:\x;C:\b;"
        );
        assert_eq!(
            removed_and_restored(r"C:\a;C:\b;C:\c", r"C:\b"),
            r"C:\a;C:\b;C:\c"
        );

        // A blank segment beside the entry may land on its other side; nothing else moves.
        let entries = |path: &str| -> Vec<String> {
            path.split(';')
                .filter(|e| !e.trim().is_empty())
                .map(str::to_string)
                .collect()
        };
        let segments = |path: &str| -> Vec<String> {
            let mut all: Vec<String> = path.split(';').map(str::to_string).collect();
            all.sort();
            all
        };
        for before in [
            r"C:\a; ;C:\b;C:\c",
            r"C:\a;;C:\x;C:\b",
            r"C:\x;C:\a;;C:\b",
            r"C:\a;C:\b;",
            r"; ;C:\a;;C:\b; ;",
        ] {
            for entry in entries(before) {
                let after = removed_and_restored(before, &entry);
                assert_eq!(entries(&after), entries(before), "{entry} out of {before}");
                assert_eq!(
                    segments(&after),
                    segments(before),
                    "{entry} out of {before}"
                );
            }
        }
    }

    #[test]
    fn a_path_entry_with_no_place_goes_after_the_last_entry() {
        assert_eq!(
            path_with_entry(r"C:\a;C:\b;", r"C:\x", None),
            r"C:\a;C:\b;C:\x;"
        );
        assert_eq!(
            path_with_entry(r"C:\a; ;C:\b", r"C:\x", Some(7)),
            r"C:\a; ;C:\b;C:\x"
        );
        assert_eq!(path_with_entry("", r"C:\x", Some(2)), r"C:\x");
    }

    #[test]
    fn a_registry_export_writes_only_into_the_key_it_came_from() {
        let root = backup::TestDir::new("oxidize_restore_reg_scope");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("export.reg");
        let own = r"HKEY_CURRENT_USER\SOFTWARE\Example Vendor";
        reg_file(&file, &[own, &format!(r"{own}\Settings")]);
        assert!(backup::reg_file_in_scope(&file, Some(own)).is_ok());
        assert!(backup::reg_file_in_scope(&file, None).is_ok());

        for (sections, key) in [
            // One more section that writes an autostart.
            (
                vec![
                    own,
                    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                ],
                Some(own),
            ),
            // A key beside the recorded one that only starts like it.
            (
                vec![r"HKEY_CURRENT_USER\SOFTWARE\Example Vendor Two"],
                Some(own),
            ),
            // A section that deletes a key.
            (vec![own, r"-HKEY_CURRENT_USER\SOFTWARE\Other"], Some(own)),
            // A key every program shares, recorded or read from the file.
            (vec![r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft"], None),
            (
                vec![r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Policy"],
                Some(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft"),
            ),
            (vec![r"HKEY_CLASSES_ROOT\exefile"], None),
        ] {
            reg_file(&file, &sections);
            assert!(
                backup::reg_file_in_scope(&file, key).is_err(),
                "{sections:?} {key:?}"
            );
        }
    }

    #[test]
    fn a_text_value_with_a_line_in_brackets_is_no_section_of_its_own() {
        let root = backup::TestDir::new("oxidize_restore_reg_lines");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("export.reg");
        let own = r"HKEY_CURRENT_USER\SOFTWARE\Example Vendor";
        let write = |body: &str| {
            let text = format!("Windows Registry Editor Version 5.00\r\n\r\n[{own}]\r\n{body}");
            let mut bytes = vec![0xFF, 0xFE];
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            fs::write(&file, &bytes).unwrap();
        };
        // A text over lines is written as it is, so a line of it may read like a section.
        let notes = "\"Notes\"=\"one\r\n[two]\r\n[-three]\r\n\\\"[four]\\\"\r\n\"\r\n\"Path\"=\"C:\\\\\"\r\n\r\n";
        write(&format!(
            "{notes}[{own}\\Settings]\r\n\"Size\"=dword:00000002\r\n\r\n"
        ));
        assert!(backup::reg_file_in_scope(&file, Some(own)).is_ok());
        assert!(backup::reg_file_in_scope(&file, None).is_ok());

        let run = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        for planted in [
            // A section after the text still counts.
            format!("{notes}[HKEY_CURRENT_USER\\SOFTWARE\\Other]\r\n\"Size\"=dword:00000002\r\n"),
            // A line that names a key counts also inside a text.
            format!("\"Notes\"=\"one\r\n[{run}]\r\n\"\r\n"),
            format!("\"Notes\"=\"one\r\n[\t-\u{a0}{run}]\r\n\"\r\n"),
            // A file reg export would not write is read line by line, as before.
            format!("; \"\r\n[{run}]\r\n\"x\"=\"C:\\\\x.exe\"\r\n"),
        ] {
            write(&planted);
            assert!(
                backup::reg_file_in_scope(&file, Some(own)).is_err(),
                "{planted}"
            );
        }
    }

    /// A key of the test's own, gone again at the end.
    struct TestKey(String);

    impl TestKey {
        fn new(name: &str) -> Self {
            let sub = format!(r"Software\OxidizeTest{name}{}", std::process::id());
            let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
            hkcu.create_subkey(&sub).unwrap();
            TestKey(sub)
        }

        fn set(&self, name: &str, text: &str) {
            let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
            let (key, _) = hkcu.create_subkey(&self.0).unwrap();
            key.set_value(name, &text).unwrap();
        }

        fn get(&self, name: &str) -> Option<String> {
            registry::read_string(Hive::CurrentUser, &self.0, name)
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = registry::delete_key_tree(Hive::CurrentUser, &self.0);
        }
    }

    fn value_entry(key: &TestKey, name: &str, data: &str) -> Undo {
        Undo::ValueWrite {
            hive: Hive::CurrentUser,
            subpath: key.0.clone(),
            name: name.to_string(),
            data: data.to_string(),
            vtype: 1,
        }
    }

    #[test]
    fn an_export_that_passes_the_check_writes_only_its_own_key() {
        let root = backup::TestDir::new("oxidize_restore_reg_own");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("export.reg");
        let own = TestKey::new("Own");
        let full = format!(r"HKEY_CURRENT_USER\{}", own.0);
        let mut wrote = Vec::new();
        for (i, form) in [
            "[KEY]\r\nVALUE",
            "[KEY] x\r\nVALUE",
            "[KEY]x\r\nVALUE",
            "[KEY];x\r\nVALUE",
            "[KEY\r\nVALUE",
            "; x\r[KEY]\r\nVALUE",
            "; x\r[KEY]\rVALUE",
            "\"a\"=\"b\"\r[KEY]\r\nVALUE",
            "\"a\"=\"b\r[KEY]\r\nVALUE\"\r\n",
            "\"a\"=\"b\" [KEY]\r\nVALUE",
            "\"a\"=dword:00000001 [KEY]\r\nVALUE",
            "x[KEY]\r\nVALUE",
            "\u{feff}[KEY]\r\nVALUE",
            "\u{a0}[KEY]\r\nVALUE",
            "; x\u{b}[KEY]\r\nVALUE",
            "; x\u{c}[KEY]\r\nVALUE",
            "; x\u{85}[KEY]\r\nVALUE",
            "; x\u{2028}[KEY]\r\nVALUE",
            "; x\0[KEY]\r\nVALUE",
            "\0[KEY]\r\nVALUE",
            "[KEY]\0\r\nVALUE",
            "[\r\nKEY]\r\nVALUE",
            "[KEY]x]\r\nVALUE",
            "[KEY\0x]\r\nVALUE",
            "[KEY]\\x]\r\nVALUE",
        ]
        .into_iter()
        .enumerate()
        {
            let other = TestKey::new(&format!("Other{i}n"));
            let body = form
                .replace("KEY", &format!(r"HKEY_CURRENT_USER\{}", other.0))
                .replace("VALUE", "\"Size\"=\"1\"\r\n");
            let text = format!(
                "Windows Registry Editor Version 5.00\r\n\r\n[{full}]\r\n\"Size\"=\"1\"\r\n{body}"
            );
            let mut bytes = vec![0xFF, 0xFE];
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            fs::write(&file, &bytes).unwrap();
            let passes = backup::reg_file_in_scope(&file, Some(&full)).is_ok();
            let _ = backup::import_registry_file(&file);
            if passes && other.get("Size").is_some() {
                wrote.push(form);
            }
        }
        // The key a manifest names can be changed as well.
        for (tail, form) in ["]x", "]", "\0x", "]\\x", " ]x"].into_iter().enumerate() {
            let other = TestKey::new(&format!("Named{tail}n"));
            let named = format!(r"HKEY_CURRENT_USER\{}{form}", other.0);
            let _gone = TestKey(format!("{}{}", other.0, form.replace('\0', "")));
            let text = format!(
                "Windows Registry Editor Version 5.00\r\n\r\n[{named}]\r\n\"Size\"=\"1\"\r\n"
            );
            let mut bytes = vec![0xFF, 0xFE];
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            fs::write(&file, &bytes).unwrap();
            let passes = backup::reg_file_in_scope(&file, Some(&named)).is_ok();
            let _ = backup::import_registry_file(&file);
            if passes && other.get("Size").is_some() {
                wrote.push(form);
            }
        }
        assert!(own.get("Size").is_some());
        assert!(wrote.is_empty(), "{wrote:?}");
    }

    #[test]
    fn a_value_set_anew_stays_and_one_that_is_gone_comes_back() {
        let session = BackupSession::new("Oxidize Newer Value Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let key = TestKey::new("NewerValue");
        for (name, old) in [("Theme", "dark"), ("Gone", "back"), ("Kept", "as is")] {
            add_entry(&session, value_entry(&key, name, old));
        }
        key.set("Theme", "light");
        key.set("Kept", "as is");
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            let stays: Vec<_> = items
                .iter()
                .map(|i| (i.differs, i.result.is_ok()))
                .collect();
            // The last one removed comes first.
            assert_eq!(stays, [(None, true), (None, true), (Some(0), false)]);
            assert_eq!(key.get("Gone").is_some(), !dry_run);
        }
        assert_eq!(key.get("Theme").as_deref(), Some("light"));
        // What stayed waits in the backup.
        assert!(listed(&session).restored.is_none());
        let named = BTreeSet::from([0]);
        restore_replacing(&listed(&session), true, &named).unwrap();
        assert_eq!(key.get("Theme").as_deref(), Some("light"));
        let items = restore_replacing(&listed(&session), false, &named).unwrap();
        assert!(items.iter().all(|i| i.result.is_ok()));
        assert_eq!(key.get("Theme").as_deref(), Some("dark"));
    }

    #[test]
    fn the_key_of_a_program_installed_again_stays_as_it_is_set_up() {
        let session = BackupSession::new("Oxidize Newer Key Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let key = TestKey::new("NewerKey");
        let full = format!(r"HKEY_CURRENT_USER\{}", key.0);
        let file = session.root().join("registry").join("own.reg");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        // It holds one value: Planted, yes.
        reg_file(&file, &[&full]);
        add_entry(
            &session,
            Undo::RegImport {
                file,
                key: Some(full),
            },
        );
        for (name, text, stays) in [
            ("Welcome", "seen", true),
            ("Planted", "no", true),
            ("Planted", "yes", false),
        ] {
            key.set(name, text);
            for dry_run in [true, false] {
                let items = restore(&listed(&session), dry_run).unwrap();
                assert_eq!(items[0].differs.is_some(), stays, "{name} {text}");
            }
            assert_eq!(key.get(name).as_deref(), Some(text));
        }
        assert_eq!(key.get("Welcome").as_deref(), Some("seen"));
    }

    #[test]
    fn a_key_that_is_gone_comes_back() {
        let session = BackupSession::new("Oxidize Gone Key Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let key = TestKey::new("GoneKey");
        let full = format!(r"HKEY_CURRENT_USER\{}", key.0);
        let file = session.root().join("registry").join("own.reg");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        reg_file(&file, &[&full]);
        add_entry(
            &session,
            Undo::RegImport {
                file,
                key: Some(full),
            },
        );
        registry::delete_key_tree(Hive::CurrentUser, &key.0).unwrap();
        let items = restore(&listed(&session), false).unwrap();
        assert_eq!(items[0].result, Ok(()));
        assert_eq!(key.get("Planted").as_deref(), Some("yes"));
    }

    #[test]
    fn a_value_whose_key_is_gone_comes_back_with_its_key() {
        let session = BackupSession::new("Oxidize Gone Value Key Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let key = TestKey::new("GoneValueKey");
        let settings = format!(r"{}\Settings", key.0);
        let value = |name: &str, data: &str| Undo::ValueWrite {
            hive: Hive::CurrentUser,
            subpath: settings.clone(),
            name: name.to_string(),
            data: data.to_string(),
            vtype: 1,
        };
        add_entry(&session, value("Theme", "dark"));
        add_entry(&session, value("Size", "2"));
        assert!(registry::key_absent(Hive::CurrentUser, &settings));
        // What the dry run promises, the real run does.
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        let read = |name: &str| registry::read_string(Hive::CurrentUser, &settings, name);
        assert_eq!(read("Theme").as_deref(), Some("dark"));
        assert_eq!(read("Size").as_deref(), Some("2"));
        assert!(listed(&session).restored.is_some());
    }

    struct ServiceKey(String);

    impl Drop for ServiceKey {
        fn drop(&mut self) {
            let _ = registry::delete_key_tree(Hive::LocalMachine, &self.0);
        }
    }

    /// A made-up service whose backup holds `DeleteFlag` when `marked`. None without administrator rights, which a service key needs; CI has them.
    fn backed_up_service(
        name: &str,
        marked: bool,
        session: &BackupSession,
    ) -> Option<(ServiceKey, Undo)> {
        if !crate::safety::is_elevated() {
            assert!(std::env::var_os("CI").is_none(), "CI has to run this test");
            return None;
        }
        let name = format!("OxidizeTest{name}{}", std::process::id());
        let key = ServiceKey(format!(r"{}\{name}", system::SERVICES_KEY));
        let full = format!(r"HKEY_LOCAL_MACHINE\{}", key.0);
        let file = session.root().join("registry").join("own.reg");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let mark = if marked {
            "\"DeleteFlag\"=dword:00000001\r\n"
        } else {
            ""
        };
        let text = format!(
            "\u{feff}Windows Registry Editor Version 5.00\r\n\r\n[{full}]\r\n\
             \"Start\"=dword:00000004\r\n{mark}\r\n"
        );
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        fs::write(&file, bytes).unwrap();
        let import = Undo::RegImport {
            file,
            key: Some(full),
        };
        Some((key, import))
    }

    #[test]
    fn a_service_backed_up_with_its_mark_comes_back_without_it() {
        let session = BackupSession::new("Oxidize Marked Service Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let Some((key, import)) = backed_up_service("Marked", true, &session) else {
            return;
        };
        add_entry(&session, import);
        let items = restore(&listed(&session), false).unwrap();
        assert_eq!(items[0].result, Ok(()));
        let read = |value: &str| registry::read_u32(Hive::LocalMachine, &key.0, value);
        assert_eq!(read("Start"), Some(4));
        assert_eq!(read("DeleteFlag"), None);
    }

    #[test]
    fn a_service_backed_up_without_a_mark_comes_back_as_it_was() {
        let session = BackupSession::new("Oxidize Ordinary Service Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let Some((key, import)) = backed_up_service("Ordinary", false, &session) else {
            return;
        };
        add_entry(&session, import.clone());
        let items = restore(&listed(&session), false).unwrap();
        assert_eq!(items[0].result, Ok(()));
        let read = |value: &str| registry::read_u32(Hive::LocalMachine, &key.0, value);
        assert_eq!(read("Start"), Some(4));
        assert_eq!(read("DeleteFlag"), None);
        assert_eq!(now::compare(&import), Compared::Same);
    }

    #[test]
    fn a_restored_service_without_its_mark_is_nothing_to_do() {
        let session = BackupSession::new("Oxidize Unmarked Service Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let Some((key, import)) = backed_up_service("Unmarked", true, &session) else {
            return;
        };
        let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        let (there, _) = hklm.create_subkey(&key.0).unwrap();
        there.set_value("Start", &4u32).unwrap();
        assert_eq!(now::compare(&import), Compared::Same);
    }

    #[test]
    fn a_registry_export_planted_in_a_backup_is_never_imported() {
        let root = fixture("reg_planted");
        let session = BackupSession::new("Oxidize Planted Export Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        let recorded = r"HKEY_CURRENT_USER\SOFTWARE\Example Vendor";
        let target = format!(r"Software\OxidizePlantedExportTest{}", std::process::id());
        let file = session.root().join("registry").join("forged.reg");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        reg_file(&file, &[&format!(r"HKEY_CURRENT_USER\{target}")]);
        add_entry(
            &session,
            Undo::RegImport {
                file: file.clone(),
                key: Some(recorded.to_string()),
            },
        );
        let err = planted_result(&session);
        assert!(err.starts_with("refused:"), "{err}");
        let imported = !registry::key_absent(Hive::CurrentUser, &target);
        let _ = registry::delete_key_tree(Hive::CurrentUser, &target);
        assert!(!imported, "the planted key was written");
    }

    #[test]
    fn an_admin_share_is_known_by_every_name_that_reaches_it() {
        for p in [
            r"\\.\UNC\localhost\c$\Windows\x.dll",
            r"\\?\UNC\localhost\c$\Windows\x.dll",
            r"\\localhost.\c$\Windows\x.dll",
            r"\\pc.corp.example.invalid\c$\Windows\x.dll",
            r"\\192.0.2.7\admin$\x.dll",
            r"\\localhost\\c$\Windows\x.dll",
            r"\\.\UNC\\localhost\c$\Windows\x",
            r"\\.\.\UNC\localhost\c$\Windows\x",
            r"\??\UNC\localhost\c$\Windows\x",
        ] {
            assert!(admin_share(Path::new(p)), "{p}");
        }
        assert!(!admin_share(Path::new(r"\\fileserver.invalid\apps\x.dll")));
        assert!(!admin_share(Path::new(r"\\fileserver.invalid\apps$\x.dll")));
    }

    #[test]
    fn a_copy_is_never_put_back_through_an_admin_share() {
        let session = BackupSession::new("Oxidize Admin Share Test").unwrap();
        let _cleanup = cleanup(&session, &[]);
        let windir = std::env::var("windir").unwrap();
        let to = std::path::PathBuf::from(format!(
            r"\\localhost\{}$\{}\oxidize_planted.txt",
            &windir[..1],
            windir[3..].trim_matches('\\')
        ));
        let from = session
            .root()
            .join("files")
            .join("UNC")
            .join(to.to_string_lossy().trim_start_matches('\\'));
        fs::create_dir_all(from.parent().unwrap()).unwrap();
        fs::write(&from, "planted").unwrap();
        add_entry(
            &session,
            Undo::MoveBack {
                from: from.clone(),
                to: to.clone(),
                partial: false,
            },
        );
        let err = planted_result(&session);
        assert!(
            err.starts_with("refused:") && err.contains("protected"),
            "{err}"
        );
        assert!(from.exists());
    }

    #[test]
    fn a_copy_is_never_put_back_into_a_protected_folder() {
        let root = fixture("protected_place");
        let session = BackupSession::new("Oxidize Protected Place Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        // A copy laid out as if it came from the temp folder itself, which
        // is one of the folders Windows keeps.
        let temp = std::env::temp_dir();
        let temp = Path::new(temp.to_str().unwrap().trim_end_matches('\\'));
        let from = copy_of(&session, temp);
        fs::create_dir_all(&from).unwrap();
        add_entry(
            &session,
            Undo::MoveBack {
                from: from.clone(),
                to: temp.to_path_buf(),
                partial: false,
            },
        );
        let err = planted_result(&session);
        assert!(
            err.starts_with("refused:") && err.contains("protected"),
            "{err}"
        );
        assert!(from.exists());
    }

    #[test]
    fn a_junction_planted_in_the_backup_leads_nowhere() {
        let root = fixture("planted_junction");
        let outside = fixture("planted_target");
        fs::write(outside.join("x.txt"), "not the backup's").unwrap();
        let session = BackupSession::new("Oxidize Planted Junction Test").unwrap();
        let _cleanup = cleanup(&session, &[&outside, &root]);
        // `files\...\link` is a junction to a folder outside the backup; the
        // entry names a file "inside" it and its proper origin.
        let home = root.join("link");
        let link = copy_of(&session, &home);
        junction(&link, &outside);
        add_entry(
            &session,
            Undo::MoveBack {
                from: link.join("x.txt"),
                to: home.join("x.txt"),
                partial: false,
            },
        );
        let err = planted_result(&session);
        assert!(err.starts_with("refused:"), "{err}");
        assert_eq!(
            fs::read_to_string(outside.join("x.txt")).unwrap(),
            "not the backup's"
        );
        assert!(!home.join("x.txt").exists());
    }

    #[test]
    fn a_backup_whose_files_folder_is_a_junction_gives_nothing_back() {
        let root = fixture("files_junction");
        let outside = fixture("files_junction_target");
        let session = BackupSession::new("Oxidize Files Junction Test").unwrap();
        let _cleanup = cleanup(&session, &[&outside, &root]);
        let home = root.join("x.txt");
        let files = session.root().join("files");
        let from = copy_of(&session, &home);
        // The same layout as in a backup, in a folder that is not the backup's.
        let theirs = outside.join(from.strip_prefix(&files).unwrap());
        fs::create_dir_all(theirs.parent().unwrap()).unwrap();
        fs::write(&theirs, "not the backup's").unwrap();
        junction(&files, &outside);
        add_entry(
            &session,
            Undo::MoveBack {
                from,
                to: home.clone(),
                partial: false,
            },
        );
        let err = planted_result(&session);
        assert!(err.starts_with("refused:"), "{err}");
        assert_eq!(fs::read_to_string(&theirs).unwrap(), "not the backup's");
        assert!(!home.exists());
    }

    #[test]
    fn a_copy_behind_a_folder_that_cannot_be_looked_at_is_refused() {
        let root = fixture("way_unread");
        let session = BackupSession::new("Oxidize Way Unread Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        let home = root.join("CircleA").join("x.txt");
        let from = copy_of(&session, &home);
        system::tests::circle(&copy_of(&session, &root));
        add_entry(
            &session,
            Undo::MoveBack {
                from,
                to: home,
                partial: false,
            },
        );
        let err = planted_result(&session);
        assert!(err.starts_with("refused:"), "{err}");
    }

    #[test]
    fn a_quarantined_junction_whose_target_is_not_home_yet_comes_back() {
        let root = fixture("junction_and_target");
        let target = root.join("v1");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("app.ini"), "x=1").unwrap();
        let link = root.join("current");
        junction(&link, &target);
        let mut session = BackupSession::new("Oxidize Junction Target Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        for dir in [&target, &link] {
            session.quarantine(LeftoverKind::Directory, dir).unwrap();
        }
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        assert!(link.is_symlink());
        assert_eq!(fs::read_to_string(link.join("app.ini")).unwrap(), "x=1");
    }

    #[test]
    fn a_link_that_leads_nowhere_at_the_old_place_is_not_written_through() {
        let root = fixture("home_link");
        let nowhere = root.join("nowhere");
        fs::create_dir_all(&nowhere).unwrap();
        let file = root.join("settings.ini");
        fs::write(&file, "x=1").unwrap();
        let mut session = BackupSession::new("Oxidize Home Link Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        let copy = session.quarantine(LeftoverKind::File, &file).unwrap();
        junction(&file, &nowhere);
        fs::remove_dir(&nowhere).unwrap();
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            let err = items[0].result.clone().unwrap_err();
            assert!(err.contains("already exists"), "{err}");
        }
        assert!(file.is_symlink() && !nowhere.exists());
        assert_eq!(fs::read_to_string(&copy).unwrap(), "x=1");
    }

    #[test]
    fn a_copy_that_cannot_be_looked_at_is_not_called_restored() {
        let root = backup::TestDir::new("oxidize_restore_unread_copy");
        let to = root.join("App");
        fs::create_dir_all(&to).unwrap();
        let from = system::tests::circle(&root).join("App");
        // Recorded as home already, which only a copy that is gone can be.
        let err = move_back(&from, &to, false, true).unwrap_err();
        assert!(format!("{err:#}").contains("looking at"), "{err:#}");
        let undo = Undo::MoveBack {
            from,
            to,
            partial: false,
        };
        assert!(check(&undo, true, true).is_err());
    }

    #[test]
    fn clearing_a_restored_backup_never_follows_a_link() {
        let root = fixture("prune_link");
        let outside = fixture("prune_link_target");
        fs::create_dir_all(outside.join("keep")).unwrap();
        let file = root.join("settings.ini");
        fs::write(&file, "x=1").unwrap();
        let mut session = BackupSession::new("Oxidize Prune Link Test").unwrap();
        let _cleanup = cleanup(&session, &[&outside, &root]);
        session.quarantine(LeftoverKind::File, &file).unwrap();
        let link = session.root().join("files").join("link");
        junction(&link, &outside);

        let items = restore(&listed(&session), false).unwrap();
        assert!(items.iter().all(|i| i.result.is_ok()));
        // The empty folder behind the junction is not the backup's.
        assert!(outside.join("keep").is_dir());
    }

    #[test]
    fn a_folder_taken_after_one_inside_it_comes_back_with_it() {
        let root = fixture("nested");
        let app = root.join("app");
        fs::create_dir_all(app.join("cache")).unwrap();
        fs::write(app.join(r"cache\a.bin"), "inner").unwrap();
        fs::write(app.join("settings.ini"), "x=1").unwrap();
        let mut session = BackupSession::new("Oxidize Nested Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        // A list can name a folder after one inside it.
        session
            .quarantine(LeftoverKind::Directory, &app.join("cache"))
            .unwrap();
        session.quarantine(LeftoverKind::Directory, &app).unwrap();
        assert!(!app.exists());

        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        assert_eq!(
            fs::read_to_string(app.join(r"cache\a.bin")).unwrap(),
            "inner"
        );
        assert_eq!(fs::read_to_string(app.join("settings.ini")).unwrap(), "x=1");
        assert!(listed(&session).restored.is_some());
        let again = restore(&listed(&session), false).unwrap();
        assert!(again.iter().all(|i| i.result.is_ok()), "{again:?}");
    }

    #[test]
    fn a_backup_stuck_on_a_folder_inside_one_that_is_home_is_freed() {
        let root = fixture("nested_stuck");
        let app = root.join("app");
        fs::create_dir_all(app.join("cache")).unwrap();
        fs::write(app.join(r"cache\a.bin"), "inner").unwrap();
        let mut session = BackupSession::new("Oxidize Stuck Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        session
            .quarantine(LeftoverKind::Directory, &app.join("cache"))
            .unwrap();
        session.quarantine(LeftoverKind::Directory, &app).unwrap();
        // As an older version left it: all is home, only the outer folder is noted.
        assert!(restore(&listed(&session), false).is_ok());
        let mut manifest = backup::read_manifest(session.root()).unwrap();
        manifest.restored = None;
        manifest.home = vec![1];
        backup::write_manifest(session.root(), &manifest).unwrap();

        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        assert!(listed(&session).restored.is_some());
    }

    #[test]
    fn a_restore_cut_off_between_two_moves_finishes_the_next_time() {
        let root = fixture("cut");
        let (a, b) = (root.join("a.txt"), root.join("b.txt"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        let mut session = BackupSession::new("Oxidize Cut Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        session.quarantine(LeftoverKind::File, &a).unwrap();
        session.quarantine(LeftoverKind::File, &b).unwrap();
        // Restored last first: b goes home, then the run is cut off before a moves.
        let stop = copy_of(&session, &a);
        backup::hooks::before_move(move |p| assert_ne!(p, stop.as_path(), "cut off"));
        let info = listed(&session);
        let cut = std::panic::catch_unwind(|| restore(&info, false));
        backup::hooks::before_move(|_| {});
        assert!(cut.is_err());
        assert_eq!(fs::read_to_string(&b).unwrap(), "b");
        assert!(!a.exists());

        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        assert_eq!(fs::read_to_string(&a).unwrap(), "a");
        assert!(listed(&session).restored.is_some());
    }

    #[test]
    fn a_dry_run_over_a_large_backup_half_of_which_went_home_does_not_crawl() {
        let root = fixture("large");
        let session = BackupSession::new("Oxidize Large Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        fs::create_dir_all(session.root()).unwrap();
        let n = 20000;
        let entries = (0..n)
            .map(|i| {
                let to = root.join(format!("item-{i:05}.bin"));
                backup::ManifestEntry {
                    kind: LeftoverKind::File,
                    path: to.display().to_string(),
                    undo: Undo::MoveBack {
                        from: copy_of(&session, &to),
                        to,
                        partial: false,
                    },
                }
            })
            .collect();
        let manifest = backup::Manifest {
            program: "Oxidize Large Test".into(),
            seq: 1,
            entries,
            home: (0..n).step_by(2).collect(),
            ..backup::Manifest::default()
        };
        backup::write_manifest(session.root(), &manifest).unwrap();
        // The copies' folder is there, so the time goes to the restore's own work, not to looking for it.
        fs::create_dir_all(copy_of(&session, &root)).unwrap();
        let started = std::time::Instant::now();
        let items = restore(&listed(&session), true).unwrap();
        assert_eq!(items.len(), n);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(60), "{took:?}");
    }

    #[test]
    fn a_complete_restore_lists_the_backup_as_restored() {
        let root = fixture("complete");
        let file = root.join("settings.ini");
        fs::write(&file, "x=1").unwrap();
        let mut session = BackupSession::new("Oxidize Restored Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        session.quarantine(LeftoverKind::File, &file).unwrap();
        assert!(listed(&session).restored.is_none());

        // A dry run checks, and marks nothing.
        restore(&listed(&session), true).unwrap();
        assert!(listed(&session).restored.is_none());

        let items = restore(&listed(&session), false).unwrap();
        assert!(items.iter().all(|i| i.result.is_ok()));
        assert_eq!(fs::read_to_string(&file).unwrap(), "x=1");
        let info = listed(&session);
        assert!(info.restored.is_some());
        assert_eq!(info.items, 1);
        let json = serde_json::to_value(&info).unwrap();
        assert!(json["restored"].is_string());
        // The folders the copy sat in went with it; the manifest stays.
        assert!(!session.root().join("files").exists());
        assert!(session.root().join(backup::MANIFEST).exists());
    }

    /// A folder quarantined while one file in it was held open: the delete
    /// took the rest and stopped there. The handle comes back with it.
    fn partly_removed(name: &str) -> (std::path::PathBuf, BackupSession, backup::TestCleanup) {
        use std::os::windows::fs::OpenOptionsExt;
        let root = fixture(name);
        let app = root.join("app");
        fs::create_dir_all(app.join("sub")).unwrap();
        fs::write(app.join("a.txt"), "first").unwrap();
        fs::write(app.join(r"sub\b.txt"), "inner").unwrap();
        fs::write(app.join("z.txt"), "last").unwrap();
        let mut session = BackupSession::new(&format!("Oxidize Test {name}")).unwrap();
        let guard = cleanup(&session, &[&root]);
        // Read sharing so the copy can read it, no delete sharing.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(app.join("z.txt"))
            .unwrap();
        let err = session
            .quarantine(LeftoverKind::Directory, &app)
            .unwrap_err();
        drop(held);
        assert!(format!("{err:#}").contains("partially removed"), "{err:#}");
        assert!(!app.join("a.txt").exists() && app.join("z.txt").exists());
        (app, session, guard)
    }

    #[test]
    fn a_folder_that_was_only_partly_removed_comes_back_beside_what_changed() {
        let (app, session, _cleanup) = partly_removed("partly_removed");
        // What the delete never took was changed since, and stays as it is.
        fs::write(app.join("z.txt"), "changed").unwrap();

        let dry = restore(&listed(&session), true).unwrap();
        let items = restore(&listed(&session), false).unwrap();
        for said in [&dry[0].result, &items[0].result] {
            assert_eq!(said.as_ref().unwrap_err(), MADE_ANEW);
        }
        for (file, text) in [
            ("a.txt", "first"),
            (r"sub\b.txt", "inner"),
            ("z.txt", "changed"),
        ] {
            assert_eq!(fs::read_to_string(app.join(file)).unwrap(), text, "{file}");
        }
        // The backup holds the only copy of what the changed file was.
        assert!(listed(&session).restored.is_none());
        let copy = copy_of(&session, &app);
        assert_eq!(fs::read_to_string(copy.join("z.txt")).unwrap(), "last");
    }

    #[test]
    fn a_folder_inside_a_partly_removed_one_is_home_once_that_put_it_back() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = fixture("inside_partly");
        let app = root.join("app");
        fs::create_dir_all(app.join("sub")).unwrap();
        fs::write(app.join("a.txt"), "first").unwrap();
        fs::write(app.join(r"sub\b.txt"), "inner").unwrap();
        fs::write(app.join("z.txt"), "last").unwrap();
        let mut session = BackupSession::new("Oxidize Test inside partly").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        session
            .quarantine(LeftoverKind::Directory, &app.join("sub"))
            .unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(app.join("z.txt"))
            .unwrap();
        let err = session
            .quarantine(LeftoverKind::Directory, &app)
            .unwrap_err();
        drop(held);
        assert!(format!("{err:#}").contains("partially removed"), "{err:#}");
        fs::write(app.join("z.txt"), "changed").unwrap();

        // Newest first: the outer folder puts back what it lacks, the one inside it among that.
        let dry = restore(&listed(&session), true).unwrap();
        let items = restore(&listed(&session), false).unwrap();
        for said in [&dry, &items] {
            assert_eq!(said[0].result.as_ref().unwrap_err(), MADE_ANEW);
            assert!(said[1].result.is_ok(), "{said:?}");
        }
        assert_eq!(fs::read_to_string(app.join(r"sub\b.txt")).unwrap(), "inner");
        assert!(listed(&session).restored.is_none());
        let again = restore(&listed(&session), false).unwrap();
        assert!(again[1].result.is_ok(), "{again:?}");
    }

    #[test]
    fn a_partly_removed_folder_with_nothing_changed_comes_back_whole() {
        let (app, session, _cleanup) = partly_removed("partly_unchanged");
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        assert!(app.join("a.txt").exists());
        assert!(listed(&session).restored.is_some());
        assert!(!session.root().join("files").exists());
        let again = restore(&listed(&session), false).unwrap();
        assert!(again.iter().all(|i| i.result.is_ok()), "{again:?}");
    }

    #[test]
    fn a_dry_run_of_a_partly_removed_folder_says_what_keeps_its_copy() {
        let (app, session, _cleanup) = partly_removed("partly_kept");
        // A protected entry over the backup keeps the rest of the copy where it is.
        let list = app.with_file_name(r"list\Oxidize\protected.txt");
        fs::create_dir_all(list.parent().unwrap()).unwrap();
        fs::write(&list, format!("{}\r\n", session.root().display())).unwrap();
        crate::clean::protect::use_test_list(&list);

        let dry = restore(&listed(&session), true).unwrap();
        let items = restore(&listed(&session), false).unwrap();
        let why = items[0].result.as_ref().unwrap_err();
        assert!(why.contains("protected list"), "{why}");
        assert_eq!(dry[0].result.as_ref().unwrap_err(), why);
        assert!(app.join("a.txt").exists());

        // With what was missing back, nothing is; the rest of the copy is kept all the same.
        let dry = restore(&listed(&session), true).unwrap();
        let items = restore(&listed(&session), false).unwrap();
        assert_eq!(dry[0].result, items[0].result);
        assert!(items[0]
            .result
            .as_ref()
            .unwrap_err()
            .contains("protected list"));
    }

    #[test]
    fn a_file_made_anew_does_not_cost_the_copy_of_the_old_one() {
        let root = crate::backup::TestDir::new("oxidize_restore_made_anew");
        let (copy, home) = (root.join("copy"), root.join("home"));
        for dir in [copy.join("sub"), home.join("sub")] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(copy.join("drafts.db"), "drafts").unwrap();
        fs::write(copy.join("locked.log"), "same").unwrap();
        fs::write(home.join("locked.log"), "same").unwrap();
        fs::write(copy.join("sub").join("notes.db"), "old").unwrap();
        fs::write(home.join("sub").join("notes.db"), "new").unwrap();
        // The dry run says so; the real run is not stopped by it before it put anything back.
        let entry = Undo::MoveBack {
            from: copy.clone(),
            to: home.clone(),
            partial: true,
        };
        let said = check(&entry, false, true).unwrap_err();
        assert_eq!(said.to_string(), MADE_ANEW);
        check(&entry, false, false).unwrap();
        let said = undo(&entry, false).unwrap_err();
        assert_eq!(said.to_string(), MADE_ANEW);
        assert!(home.join("drafts.db").exists());
        let read = |dir: &Path| fs::read_to_string(dir.join("sub").join("notes.db")).unwrap();
        assert_eq!((read(&home).as_str(), read(&copy).as_str()), ("new", "old"));
        // The rest of a copy that holds nothing else goes.
        fs::write(copy.join("late.txt"), "x").unwrap();
        fs::write(copy.join("sub").join("notes.db"), "new").unwrap();
        move_back(&copy, &home, true, false).unwrap();
        assert!(!copy.exists() && home.join("late.txt").exists());
    }

    #[test]
    fn a_partly_removed_folder_that_came_back_whole_is_left_alone() {
        let (app, session, _cleanup) = partly_removed("partly_reinstalled");
        // A reinstall wrote the files again before the restore ran.
        fs::write(app.join("a.txt"), "reinstalled").unwrap();
        fs::create_dir_all(app.join("sub")).unwrap();
        fs::write(app.join(r"sub\b.txt"), "reinstalled").unwrap();

        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            let err = items[0].result.as_ref().unwrap_err();
            assert!(err.contains("already exists"), "{err}");
        }
        assert_eq!(
            fs::read_to_string(app.join("a.txt")).unwrap(),
            "reinstalled"
        );
        assert!(listed(&session).restored.is_none());
        let copy = copy_of(&session, &app);
        assert_eq!(fs::read_to_string(copy.join("a.txt")).unwrap(), "first");
    }

    /// A folder moved across drives and cut off right before its original is deleted, once `cut` ran on the original and the copy.
    fn cut_off(
        name: &str,
        cut: fn(&Path, &Path),
    ) -> (std::path::PathBuf, BackupSession, backup::TestCleanup) {
        let root = fixture(name);
        let app = root.join("app");
        fs::create_dir_all(app.join("sub")).unwrap();
        fs::write(app.join("a.txt"), "first").unwrap();
        fs::write(app.join(r"sub\b.txt"), "inner").unwrap();
        fs::write(app.join("z.txt"), "last").unwrap();
        let mut session = BackupSession::new(&format!("Oxidize Test {name}")).unwrap();
        let guard = cleanup(&session, &[&root]);
        let copy = copy_of(&session, &app);
        let once = std::cell::Cell::new(false);
        backup::hooks::refuse_rename();
        backup::hooks::before_delete(move |from| {
            if !once.replace(true) {
                cut(from, &copy);
                panic!("cut off");
            }
        });
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session.quarantine(LeftoverKind::Directory, &app)
        }));
        assert!(run.is_err());
        (app, session, guard)
    }

    fn whole(app: &Path) {
        for (file, text) in [
            ("a.txt", "first"),
            (r"sub\b.txt", "inner"),
            ("z.txt", "last"),
        ] {
            assert_eq!(fs::read_to_string(app.join(file)).unwrap(), text, "{file}");
        }
    }

    #[test]
    fn a_move_cut_off_while_it_deletes_comes_back_whole() {
        let (app, session, _cleanup) = cut_off("cut_delete", |from, _| {
            fs::remove_file(from.join("a.txt")).unwrap();
        });
        let copy = copy_of(&session, &app);
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        whole(&app);
        assert!(!copy.exists());
        assert!(listed(&session).restored.is_some());
    }

    #[test]
    fn a_move_cut_off_before_its_delete_leaves_the_folder_and_takes_the_copy() {
        let (app, session, _cleanup) = cut_off("cut_copy", |_, _| {});
        let copy = copy_of(&session, &app);
        whole(&copy);
        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            assert!(items.iter().all(|i| i.result.is_ok()), "{items:?}");
        }
        whole(&app);
        assert!(!copy.exists());
    }

    #[test]
    fn a_missing_copy_is_restored_only_when_it_came_home() {
        let root = backup::TestDir::new("oxidize_restore_false_ok");
        let from = root.join("files").join("C").join("App");
        let to = root.join("App");
        fs::create_dir_all(&to).unwrap();
        // The copy is gone and something stands at its place.
        assert!(!from.exists());

        let err = move_back(&from, &to, false, false).unwrap_err();
        assert!(format!("{err:#}").contains("missing"), "{err:#}");
        assert!(check(
            &Undo::MoveBack {
                from: from.clone(),
                to: to.clone(),
                partial: false
            },
            false,
            true
        )
        .is_err());

        // The same, after a restore recorded it as moved home: fine.
        assert!(move_back(&from, &to, false, true).is_ok());
    }

    #[test]
    fn a_copy_goes_back_only_where_it_came_from() {
        let root = Path::new(r"C:\B\backups\2026-10-18 Example");
        let origin = |from: &str| origin_of(root, Path::new(from));
        assert_eq!(
            origin(r"C:\B\backups\2026-10-18 Example\files\C\ProgramData\Foo"),
            Some(r"C:\ProgramData\Foo".into())
        );
        assert_eq!(
            origin(r"c:\b\BACKUPS\2026-10-18 example\files\D\Games\Foo\a.ini"),
            Some(r"D:\Games\Foo\a.ini".into())
        );
        assert_eq!(
            origin(r"C:\B\backups\2026-10-18 Example\files\server\share\Foo"),
            Some(r"\\server\share\Foo".into())
        );
        // A share under the UNC folder, whatever its server is called.
        assert_eq!(
            origin(r"C:\B\backups\2026-10-18 Example\files\UNC\a\share\Foo"),
            Some(r"\\a\share\Foo".into())
        );
        for outside in [
            r"C:\B\backups\2026-10-18 Example\registry\x.reg",
            r"C:\B\backups\2026-10-18 Example\files",
            r"C:\B\backups\2026-10-18 Example\filesX\C\Foo",
            r"C:\Elsewhere\files\C\Foo",
        ] {
            assert_eq!(origin(outside), None, "{outside}");
        }
    }

    #[test]
    fn a_backup_under_a_name_that_changes_length_in_lower_case_still_goes_home() {
        for root in [
            r"C:\Profiles\İsmail\Oxidize\backups\2026-10-18 Example",
            "C:\\B\\backups\\2026-10-18 \u{212A}elvin Tools",
            r"C:\B\backups\2026-10-18 İİİ",
        ] {
            let root = Path::new(root);
            let from = root.join(r"files\C\ProgramData\Foo");
            assert_eq!(
                origin_of(root, &from),
                Some(r"C:\ProgramData\Foo".into()),
                "{}",
                root.display()
            );
        }
    }

    #[test]
    fn an_entry_that_points_outside_its_backup_is_refused() {
        let root = fixture("outside");
        let file = root.join("settings.ini");
        fs::write(&file, "x=1").unwrap();
        let mut session = BackupSession::new("Oxidize Outside Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        session.quarantine(LeftoverKind::File, &file).unwrap();

        // Entries a hand-edited manifest could hold: a copy taken from
        // anywhere, put back anywhere, or a registry file from elsewhere.
        let stranger = root.join("stranger.txt");
        fs::write(&stranger, "not the backup's").unwrap();
        let elsewhere = root.join("moved here.txt");
        let own_copy = session.root().join("files").join("C").join("other.txt");
        fs::create_dir_all(own_copy.parent().unwrap()).unwrap();
        fs::write(&own_copy, "copy").unwrap();
        let climbing = session
            .root()
            .join("files")
            .join("..")
            .join("..")
            .join("stranger.txt");
        let forged = [
            Undo::MoveBack {
                from: stranger.clone(),
                to: elsewhere.clone(),
                partial: false,
            },
            Undo::MoveBack {
                from: own_copy.clone(),
                to: elsewhere.clone(),
                partial: false,
            },
            Undo::MoveBack {
                from: climbing,
                to: elsewhere.clone(),
                partial: false,
            },
            Undo::RegImport {
                file: root.join("anything.reg"),
                key: None,
            },
            Undo::TaskImport {
                name: r"\Example".into(),
                file: root.join("anything.xml"),
            },
        ];
        let mut manifest = backup::read_manifest(session.root()).unwrap();
        for undo in forged {
            manifest.entries.insert(
                0,
                backup::ManifestEntry {
                    kind: LeftoverKind::File,
                    path: "forged".into(),
                    undo,
                },
            );
        }
        fs::write(
            session.root().join(backup::MANIFEST),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        for dry_run in [true, false] {
            let items = restore(&listed(&session), dry_run).unwrap();
            let refused: Vec<_> = items.iter().filter(|i| i.path == "forged").collect();
            assert_eq!(refused.len(), 5);
            for item in refused {
                let err = item.result.as_ref().unwrap_err();
                assert!(err.starts_with("refused:"), "{err}");
            }
        }
        // The real entry came home; nothing else moved.
        assert_eq!(fs::read_to_string(&file).unwrap(), "x=1");
        assert_eq!(fs::read_to_string(&stranger).unwrap(), "not the backup's");
        assert!(own_copy.exists());
        assert!(!elsewhere.exists());
        assert!(listed(&session).restored.is_none());
    }

    #[test]
    fn a_partial_restore_stays_unmarked() {
        let root = fixture("partial");
        let (a, b) = (root.join("a.txt"), root.join("b.txt"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        let mut session = BackupSession::new("Oxidize Partial Restore Test").unwrap();
        let _cleanup = cleanup(&session, &[&root]);
        session.quarantine(LeftoverKind::File, &a).unwrap();
        session.quarantine(LeftoverKind::File, &b).unwrap();
        // Something new sits where b was, so b cannot go back, and the dry
        // run says so before the real one finds out.
        fs::write(&b, "new").unwrap();
        let preview = restore(&listed(&session), true).unwrap();
        assert_eq!(preview.iter().filter(|i| i.result.is_err()).count(), 1);
        let items = restore(&listed(&session), false).unwrap();
        assert_eq!(items.iter().filter(|i| i.result.is_err()).count(), 1);
        assert!(listed(&session).restored.is_none());
        // The copy that could not go back is still there to try again.
        assert!(session.root().join("files").exists());
    }

    #[test]
    fn a_backup_restores_and_is_deleted_while_a_protected_list_is_there() {
        let root = fixture("protect_list");
        let list = root.join(r"list\Oxidize\protected.txt");
        fs::create_dir_all(list.parent().unwrap()).unwrap();
        let elsewhere = root.join("Elsewhere");
        fs::write(&list, format!("# mine\r\n{}\r\n", elsewhere.display())).unwrap();
        crate::clean::protect::use_test_list(&list);
        let src = root.join("Lumen");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("settings.ini"), "theme=dark").unwrap();
        let mut session = BackupSession::new("Oxidize Protect Restore Test").unwrap();
        let _clean = cleanup(&session, &[&root]);
        session.quarantine(LeftoverKind::Directory, &src).unwrap();
        assert!(!src.exists());
        let info = listed(&session);
        restore(&info, false).unwrap();
        assert!(src.join("settings.ini").exists());
        backup::delete_backup(&info).unwrap();
        assert!(!info.path.exists());
    }
}
