//! Rules of the protected list that read only names and ids, so they are plain functions.

/// A file's volume serial number and file index: the same for every name it has.
pub type FileId = (u32, u64);

/// Does the removal of a path touch a listed entry: is it the entry, inside
/// it, or does it hold it? Each chain holds the ids of the path and of the
/// folders above it that exist, nearest first.
pub(crate) fn touches_by_id(path_chain: &[FileId], entry_chain: &[FileId]) -> bool {
    let (Some(path), Some(entry)) = (path_chain.first(), entry_chain.first()) else {
        return false;
    };
    path_chain.contains(entry) || entry_chain.contains(path)
}

/// Is `s` a full path as Windows reads one: `C:\...` or `\\host\share\...`?
pub(crate) fn is_full_path(s: &str) -> bool {
    let b = s.as_bytes();
    let drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    let share = (s.starts_with(r"\\") || s.starts_with("//")) && s.len() > 2;
    drive || share
}

/// What `bad_line` answers for `C:\`.
pub(crate) const WHOLE_DRIVE: &str = "is a whole drive";

/// Why a line of the list protects nothing, once its `%VAR%`s are expanded
/// to `expanded`; None when it names a folder or file. A comment or a blank
/// line is no entry and never asked about.
pub(crate) fn bad_line(expanded: &str) -> Option<&'static str> {
    let path = expanded.trim().trim_matches('"').trim();
    // `%NAME%` left in it: a variable that is not set.
    if names_variable(path) {
        return Some("names a variable that is not set");
    }
    if !is_full_path(path) {
        return Some("is not a full path with a drive letter");
    }
    if never_in_a_path(path) {
        return Some("holds a character Windows never allows in a path");
    }
    let bare = path.trim_end_matches(['\\', '/']);
    if bare.len() <= 2 && bare.ends_with(':') {
        return Some(WHOLE_DRIVE);
    }
    None
}

/// A line of the list as a removal reads it, once `expand` has expanded its `%VAR%`s: None for a comment or a blank line, else the entry as written without its quotes, or why it names no folder.
pub(crate) fn read_line(
    line: &str,
    expand: impl Fn(&str) -> String,
) -> Option<Result<&str, &'static str>> {
    let entry = line.trim().trim_start_matches('\u{feff}').trim();
    let bare = entry.trim_matches('"').trim();
    if entry.starts_with('#') || bare.is_empty() {
        return None;
    }
    Some(match bad_line(&expand(bare)) {
        Some(why) => Err(why),
        None => Ok(bare),
    })
}

/// One step of a save of the list into its own file, through the handle open on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SaveStep {
    /// Write these bytes from this offset on.
    Write(u64, Vec<u8>),
    /// Cut or grow the file to this length.
    SetLen(u64),
    /// Wait until all written so far is on the disk (`sync_all`).
    Sync,
}

/// The steps that save `new` over the list's file, so that a power cut at any moment leaves the old list, the new one, or a first line that names no folder, which stops every removal: `?` over the first byte, then the new text from its second byte on and its length, then its first byte, each followed by a sync. An empty text is a cut to nothing.
pub(crate) fn save_steps(new: &[u8]) -> Vec<SaveStep> {
    match new.split_first() {
        None => vec![SaveStep::SetLen(0), SaveStep::Sync],
        Some((first, rest)) => vec![
            SaveStep::Write(0, vec![b'?']),
            SaveStep::Sync,
            SaveStep::Write(1, rest.to_vec()),
            SaveStep::SetLen(new.len() as u64),
            SaveStep::Sync,
            SaveStep::Write(0, vec![*first]),
            SaveStep::Sync,
        ],
    }
}

/// Does a failure after `done` steps of `save_steps` leave the file marked, its first line naming no folder? From the write of `?` on, until the last sync is done.
pub(crate) fn marked_after(steps: &[SaveStep], done: usize) -> bool {
    matches!(steps.first(), Some(SaveStep::Write(0, mark)) if mark == b"?") && done >= 1
}

/// Does `path` hold a character Windows never allows in a path: `< > " | ? *`, a control character, or a `:` other than the drive letter's? The `\\?\` and `\\.\` prefixes are allowed.
fn never_in_a_path(path: &str) -> bool {
    let rest = [r"\\?\", r"\\.\", "//?/", "//./"]
        .iter()
        .find_map(|p| path.strip_prefix(p))
        .unwrap_or(path);
    let b = rest.as_bytes();
    let rest = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &rest[2..]
    } else {
        rest
    };
    rest.chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | ':') || c.is_control())
}

/// The part before a " #" of a list line that names nothing there, when that part is there: a note written behind a path, which makes the line name another folder. `line` is expanded and trimmed; `state` says whether a path is there (None: cannot tell, which is never "not there"), and a line with a character Windows never allows is not there. The line keeps its meaning; this only names it.
pub(crate) fn note_behind_path(line: &str, state: impl Fn(&str) -> Option<bool>) -> Option<&str> {
    // A line with a character Windows never allows cannot be there; asking the disk would only fail.
    if !line.contains(" #") || !(never_in_a_path(line) || state(line) == Some(false)) {
        return None;
    }
    line.rmatch_indices(" #")
        .map(|(at, _)| line[..at].trim_end().trim_matches('"'))
        .find(|before| bad_line(before).is_none() && state(before) == Some(true))
}

/// A list of protected folders as it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    /// Not there: an empty list.
    Missing,
    /// There, but it cannot be read.
    Unreadable,
    /// Read; `variable` when a line of it names a `%VAR%`.
    Read { variable: bool },
}

/// Why no file or folder is removed, when the user's list cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The user's list, handed over or found, is there but cannot be read.
    Unreadable,
    /// A line of the user's list names a variable, which this account would read as its own.
    Variable,
    /// This account is not the one signed in, and that user's list cannot be found.
    OtherAccount,
    /// The account signed in cannot be told, so neither can its list.
    CannotTell,
}

/// Which lists hold beside the own one, and may removing go on? `same`: this process runs as the user signed in to this session (None: cannot be told); `handed`: the list Oxidize's own start as administrator handed over; `found`: the signed-in user's list as found (None: where it is cannot be told). A handover only adds: the signed-in user's list is looked for all the same, and only when it cannot be found does the handover stand for it. The answer is (the handed list holds, the found list holds).
pub(crate) fn users_list(
    same: Option<bool>,
    handed: Option<Found>,
    found: Option<Found>,
) -> Result<(bool, bool), Refused> {
    let holds = |f: Found| match f {
        Found::Missing => Ok(false),
        Found::Unreadable => Err(Refused::Unreadable),
        Found::Read { variable: true } => Err(Refused::Variable),
        Found::Read { variable: false } => Ok(true),
    };
    let by_hand = handed.map(holds).transpose()?.unwrap_or(false);
    if same == Some(true) {
        return Ok((by_hand, false));
    }
    let by_search = match (found, handed) {
        (Some(found), _) => holds(found)?,
        (None, Some(_)) => false,
        (None, None) if same.is_none() => return Err(Refused::CannotTell),
        (None, None) => return Err(Refused::OtherAccount),
    };
    Ok((by_hand, by_search))
}

/// Does a line of the list name a `%VAR%`? Any two percent signs with a name between them that holds no separator count, so `%%` hides no variable. Comments and blank lines name none.
pub(crate) fn names_variable(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim().trim_start_matches('\u{feff}').trim();
        if line.starts_with('#') {
            return false;
        }
        let marks: Vec<usize> = line.match_indices('%').map(|(i, _)| i).collect();
        marks.windows(2).any(|pair| {
            let name = &line[pair[0] + 1..pair[1]];
            !name.is_empty() && !name.contains(['\\', '/'])
        })
    })
}

/// What a look at a listed entry's id finds: `read` is its id, or `Err(true)` when it is not found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// It is there with this id.
    There(FileId),
    /// It is not there: "not found" and nothing else.
    Missing,
    /// It could not be read, so whether it is there cannot be told.
    CannotTell,
}

/// Only "not found" counts as missing; any other error cannot tell.
pub(crate) fn look(read: Result<FileId, bool>) -> Look {
    match read {
        Ok(id) => Look::There(id),
        Err(true) => Look::Missing,
        Err(false) => Look::CannotTell,
    }
}

/// What the note before a removal looks at: every entry as written, then every list file read.
pub(crate) fn to_note(entries: &[String], list_files: &[String]) -> Vec<String> {
    entries.iter().chain(list_files).cloned().collect()
}

/// Is an entry noted with id `before` gone at a later `look`: Some(true) gone, Some(false) still there, None cannot tell.
pub(crate) fn gone_at(before: FileId, look: Look) -> Option<bool> {
    match look {
        Look::There(id) => Some(id != before),
        Look::Missing => Some(true),
        Look::CannotTell => None,
    }
}

/// Which list the window's panel shows and changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shown {
    /// The list Oxidize's own start as administrator handed over.
    Handed,
    /// This account's own list, which is the signed-in user's.
    Own,
    /// The signed-in user's list as found in their folder.
    Found,
}

/// Which list the panel shows and changes: the one handed over, else this account's own when it is the user signed in, else the signed-in user's as found; or why there is none it may change. `handed` and `found` say whether that list's place is known.
pub(crate) fn shown_list(handed: bool, same: Option<bool>, found: bool) -> Result<Shown, Refused> {
    match (handed, same, found) {
        (true, _, _) => Ok(Shown::Handed),
        (false, Some(true), _) => Ok(Shown::Own),
        (false, _, true) => Ok(Shown::Found),
        (false, Some(false), false) => Err(Refused::OtherAccount),
        (false, None, false) => Err(Refused::CannotTell),
    }
}

/// Is `line` refused on the panel? A `%VAR%` in another account's list would be read as this account's folder.
pub(crate) fn variable_refused(own: bool, line: &str) -> bool {
    !own && names_variable(line)
}

/// What the handle opened on the list's file says, links not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    /// A junction or a symbolic link, opened as itself.
    pub reparse: bool,
    /// The names the file has; two or more is a hard link.
    pub names: u32,
    /// The file's final path is the held folder's final path and its own name (`file_here`).
    pub here: bool,
}

/// Where a write of the list would go through a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkAt {
    Folder,
    File,
}

/// May the list be written through the held folder, a link itself or not, and the file's handle? A link above the folder is no matter: the file only has to lie in the folder held.
pub(crate) fn list_write(folder_link: bool, file: Held) -> Result<(), LinkAt> {
    if folder_link {
        return Err(LinkAt::Folder);
    }
    if file.reparse || file.names > 1 || !file.here {
        return Err(LinkAt::File);
    }
    Ok(())
}

/// Is the file's final path the held folder's final path followed by the name of `asked`? Final paths as the handles give them, in any case, with or without `\\?\`.
pub(crate) fn file_here(file_final: &str, folder_final: &str, asked: &str) -> bool {
    let asked = plain_path(asked);
    let name = asked.rsplit('\\').next().unwrap_or_default();
    !name.is_empty() && plain_path(file_final) == format!("{}\\{name}", plain_path(folder_final))
}

/// A full path lower case with backslashes, without the `\\?\` prefix and a trailing separator.
fn plain_path(s: &str) -> String {
    let s = s.replace('/', "\\");
    let s = match s.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_string(),
    };
    s.trim_end_matches('\\').to_lowercase()
}

/// Is `path` on another machine, so that opening it signs in there: `\\server\share`, `\\?\UNC\`, a drive letter that `remote` says is mapped to a share, as far as Windows says so, or a device path that names no local drive or volume. `C:\`, `\\?\C:\` and `\\?\Volume{...}\` are local.
pub(crate) fn on_network(path: &str, remote: impl Fn(char) -> bool) -> bool {
    let path = path.replace('/', "\\");
    let rest = match path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\\.\"))
    {
        Some(rest) => rest,
        None if path.starts_with(r"\\") => return true,
        None => path.as_str(),
    };
    let starts = |s: &str, with: &str| {
        s.get(..with.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(with))
    };
    let b = rest.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return remote(char::from(b[0].to_ascii_uppercase()));
    }
    starts(rest, r"UNC\") || !starts(rest, "Volume{")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same account, handed over, found without a handover, and what follows.
    type Row = (
        Option<bool>,
        Option<Found>,
        Option<Found>,
        Result<(bool, bool), Refused>,
    );

    /// The entries a removal reads from the bytes of the list's file, by the program's rule; None when it stops every removal.
    fn read_as_removal(bytes: &[u8]) -> Option<Vec<String>> {
        let text = std::str::from_utf8(bytes).ok()?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut entries = Vec::new();
        for line in text.lines() {
            match read_line(line, str::to_string) {
                None => {}
                Some(Ok(entry)) => entries.push(entry.to_string()),
                Some(Err(_)) => return None,
            }
        }
        Some(entries)
    }

    /// Every content the file can hold after a power cut in any step of `steps` over `old`: each byte written since the last sync there or not (one never written past the end reads as zero), and the length the one at the last sync or one set or written since.
    fn states_after_cut(old: &[u8], steps: &[SaveStep]) -> Vec<Vec<u8>> {
        let mut durable = old.to_vec();
        let mut states = vec![durable.clone()];
        for segment in steps.split(|s| *s == SaveStep::Sync) {
            let mut choices: Vec<Vec<u8>> = durable.iter().map(|b| vec![*b]).collect();
            let mut lengths = vec![durable.len()];
            let mut applied = durable.clone();
            for step in segment {
                match step {
                    SaveStep::Write(at, bytes) => {
                        let at = *at as usize;
                        if applied.len() < at + bytes.len() {
                            applied.resize(at + bytes.len(), 0);
                        }
                        for (i, b) in bytes.iter().enumerate() {
                            if choices.len() <= at + i {
                                choices.resize(at + i + 1, vec![0]);
                            }
                            choices[at + i].push(*b);
                            applied[at + i] = *b;
                        }
                    }
                    SaveStep::SetLen(len) => applied.resize(*len as usize, 0),
                    SaveStep::Sync => unreachable!(),
                }
                lengths.push(applied.len());
            }
            lengths.sort_unstable();
            lengths.dedup();
            for len in lengths {
                if choices.len() < len {
                    choices.resize(len, vec![0]);
                }
                let mut options: Vec<Vec<u8>> = choices[..len].to_vec();
                for o in &mut options {
                    o.sort_unstable();
                    o.dedup();
                }
                let count: usize = options.iter().map(Vec::len).product();
                assert!(count <= 1 << 20, "too many states: {count}");
                for n in 0..count {
                    let mut rest = n;
                    let state: Vec<u8> = options
                        .iter()
                        .map(|o| {
                            let b = o[rest % o.len()];
                            rest /= o.len();
                            b
                        })
                        .collect();
                    states.push(state);
                }
            }
            durable = applied;
        }
        states.push(durable);
        states
    }

    /// The states of `states_after_cut` that a removal reads as a list holding less than both lists have, or a folder neither has.
    fn lost_on_cut(old: &str, new: &str, steps: &[SaveStep]) -> Vec<String> {
        let read_old = read_as_removal(old.as_bytes()).expect("the old list reads");
        let read_new = read_as_removal(new.as_bytes()).expect("the new list reads");
        states_after_cut(old.as_bytes(), steps)
            .into_iter()
            .filter(|state| {
                read_as_removal(state).is_some_and(|entries| {
                    let lost = read_old
                        .iter()
                        .any(|e| read_new.contains(e) && !entries.contains(e));
                    let other = entries
                        .iter()
                        .any(|e| !read_old.contains(e) && !read_new.contains(e));
                    lost || other
                })
            })
            .map(|state| String::from_utf8_lossy(&state).into_owned())
            .collect()
    }

    #[test]
    fn a_power_cut_during_a_save_leaves_the_old_list_the_new_one_or_a_stop() {
        // (row, old text, new text)
        let rows = [
            (
                "an entry taken off before another",
                "C:\\Keep\nD:\\Games\\Saves\n",
                "D:\\Games\\Saves\n",
            ),
            ("one added", "C:\\Keep\n", "C:\\Keep\nD:\\Saves\n"),
            ("all taken off", "C:\\Keep\nD:\\Saves\n", ""),
            (
                "all taken off, a comment left",
                "C:\\Keep\nD:\\Saves\n",
                "#\n",
            ),
            ("a first list", "", "C:\\Keep\nD:\\Saves\n"),
            (
                "an old file that begins with a comment",
                "# mine\nC:\\Keep\nD:\\Saves\n",
                "# mine\nD:\\Saves\n",
            ),
            (
                "an old file that begins with an empty line",
                "\nC:\\Keep\nD:\\Saves\n",
                "\nD:\\Saves\n",
            ),
            (
                "an old file that begins with the byte order mark",
                "\u{feff}C:\\Keep\nD:\\Saves\n",
                "D:\\Saves\n",
            ),
            (
                "names with letters of more than one byte",
                "C:\\Ä\nD:\\Öl\n",
                "D:\\Öl\n",
            ),
            (
                "a name with letters of more than one byte added",
                "C:\\Ä\n",
                "C:\\Ä\nD:\\Öl\n",
            ),
        ];
        let mut lost = Vec::new();
        for (row, old, new) in rows {
            for state in lost_on_cut(old, new, &save_steps(new.as_bytes())) {
                lost.push(format!("{row}: {state:?}"));
            }
        }
        assert!(lost.is_empty(), "{lost:#?}");
        // A failure from the write of `?` on leaves the file marked; a cut to nothing never marks it.
        let steps = save_steps(b"C:\\Keep\n");
        assert!(!marked_after(&steps, 0));
        assert!((1..steps.len()).all(|done| marked_after(&steps, done)));
        assert!(!marked_after(&save_steps(b""), 1));
    }

    #[test]
    fn a_network_path_is_told_from_a_local_one() {
        // Windows says Z: is mapped to a share; C: and D: are drives of this PC.
        let remote = |letter: char| letter == 'Z';
        for path in [
            r"\\server\share\bob\AppData\Local\Oxidize\protected.txt",
            r"//server/share/bob",
            r"\\?\UNC\server\share\bob",
            r"\\?\unc\server\share",
            r"\\.\UNC\server\share",
            r"Z:\bob\AppData\Local",
            r"z:\bob",
            r"\\?\Z:\bob",
            r"\\localhost\c$\Users\bob",
            r"\\?\GLOBALROOT\Device\Mup\server\share",
        ] {
            assert!(on_network(path, remote), "{path}");
        }
        for path in [
            r"C:\Users\bob\AppData\Local\Oxidize\protected.txt",
            r"d:/Users/bob",
            r"\\?\C:\Users\bob",
            r"\\.\C:\Users\bob",
            r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\Users\bob",
        ] {
            assert!(!on_network(path, remote), "{path}");
        }
        // A mapped letter only as far as Windows says so.
        assert!(!on_network(r"Z:\bob", |_| false));
    }

    #[test]
    fn the_note_holds_the_list_files_beside_the_entries() {
        // A list file that goes reads as an empty list at the next look, so it is noted as an entry is.
        let entries = [r"D:\Saves".to_string()];
        let files = [
            r"C:\Users\me\AppData\Local\Oxidize\protected.txt".to_string(),
            r"C:\Users\you\AppData\Local\Oxidize\protected.txt".to_string(),
        ];
        assert_eq!(
            to_note(&entries, &files),
            [entries[0].clone(), files[0].clone(), files[1].clone()]
        );
        assert_eq!(to_note(&[], &files[..1]), [files[0].clone()]);
    }

    #[test]
    fn only_not_found_counts_as_missing_or_gone() {
        let id = (7, 42);
        // Rows: (read, look, gone since `id` was noted).
        let rows: [(Result<FileId, bool>, Look, Option<bool>); 4] = [
            (Ok(id), Look::There(id), Some(false)),
            (Ok((7, 43)), Look::There((7, 43)), Some(true)),
            (Err(true), Look::Missing, Some(true)),
            (Err(false), Look::CannotTell, None),
        ];
        for (read, seen, gone) in rows {
            assert_eq!(look(read), seen, "{read:?}");
            assert_eq!(gone_at(id, look(read)), gone, "{read:?}");
        }
    }

    #[test]
    fn the_users_list_holds_beside_the_own_or_nothing_is_removed() {
        use Found::*;
        let read = Read { variable: false };
        let var = Read { variable: true };
        // (same account, handed over, found without a handover) -> the user's list holds, or why nothing goes.
        let rows: &[Row] = &[
            // The process runs as the signed-in user: its own list is the user's.
            (Some(true), None, None, Ok((false, false))),
            (Some(true), Some(read), None, Ok((true, false))),
            (Some(true), Some(Unreadable), None, Err(Refused::Unreadable)),
            // Started by Oxidize as administrator with the user's list handed over: the signed-in user's list is still looked for, and the handover only adds.
            (Some(false), Some(read), Some(read), Ok((true, true))),
            (Some(false), Some(Missing), Some(read), Ok((false, true))),
            (
                Some(false),
                Some(Missing),
                Some(var),
                Err(Refused::Variable),
            ),
            (Some(false), Some(read), None, Ok((true, false))),
            (Some(false), Some(Missing), None, Ok((false, false))),
            (
                Some(false),
                Some(Unreadable),
                None,
                Err(Refused::Unreadable),
            ),
            (Some(false), Some(var), None, Err(Refused::Variable)),
            (None, Some(read), None, Ok((true, false))),
            (None, Some(var), None, Err(Refused::Variable)),
            // Started directly as another account, no handover.
            (Some(false), None, Some(read), Ok((false, true))),
            (Some(false), None, Some(Missing), Ok((false, false))),
            (
                Some(false),
                None,
                Some(Unreadable),
                Err(Refused::Unreadable),
            ),
            (Some(false), None, Some(var), Err(Refused::Variable)),
            (Some(false), None, None, Err(Refused::OtherAccount)),
            // The signed-in user cannot be told: the same case.
            (None, None, None, Err(Refused::CannotTell)),
            (None, None, Some(read), Ok((false, true))),
        ];
        assert!(names_variable("C:\\Keep\n%LOCALAPPDATA%\\Keep\n"));
        // An escaped percent sign before a variable does not hide it.
        assert!(names_variable("D:\\Rates 100%%\\%USERNAME%\n"));
        assert!(!names_variable(
            "# %TEMP% in a comment\nC:\\100% done\\50% off\nC:\\Keep\n"
        ));
        for (same, handed, found, want) in rows {
            assert_eq!(
                users_list(*same, *handed, *found),
                *want,
                "{same:?} {handed:?} {found:?}"
            );
        }
    }

    #[test]
    fn a_path_is_the_entry_inside_it_or_holding_it_by_its_ids() {
        let entry = [(7, 30), (7, 20), (7, 10)];
        // The entry itself, reached by another name: the same ids.
        assert!(touches_by_id(&[(7, 30), (7, 20), (7, 10)], &entry));
        // Inside it.
        assert!(touches_by_id(&[(7, 31), (7, 30), (7, 20), (7, 10)], &entry));
        // Holding it.
        assert!(touches_by_id(&[(7, 20), (7, 10)], &entry));
        // Beside it, or on another volume with the same index.
        assert!(!touches_by_id(&[(7, 21), (7, 10)], &entry));
        assert!(!touches_by_id(&[(8, 30), (8, 10)], &entry));
        assert!(!touches_by_id(&[], &entry));
    }

    /// A line, what is there, what cannot be told, and the part named.
    type NoteRow<'a> = (&'a str, &'a [&'a str], &'a [&'a str], Option<&'a str>);

    /// A disk that holds `there` and cannot tell of `unsure`.
    fn disk<'a>(there: &'a [&'a str], unsure: &'a [&'a str]) -> impl Fn(&str) -> Option<bool> + 'a {
        move |p| (!unsure.contains(&p)).then(|| there.contains(&p))
    }

    #[test]
    fn a_note_behind_a_path_is_named_when_only_the_part_before_it_is_there() {
        let saves = r"D:\Games\Saves";
        let line = r"D:\Games\Saves # my saves";
        let rows: &[NoteRow] = &[
            (line, &[saves], &[], Some(saves)),
            (r"D:\Games\Saves    # my saves", &[saves], &[], Some(saves)),
            (r#"D:\Games\Saves" # quoted"#, &[saves], &[], Some(saves)),
            // The longest part that is there, from the last " #" back.
            (
                r"C:\Projects #1 # old",
                &[r"C:\Projects #1", r"C:\Projects"],
                &[],
                Some(r"C:\Projects #1"),
            ),
            (
                r"C:\Projects #1 # old",
                &[r"C:\Projects"],
                &[],
                Some(r"C:\Projects"),
            ),
            // The whole line is there: it names that folder, nothing to say.
            (line, &[line, saves], &[], None),
            // Neither is there.
            (line, &[], &[], None),
            // No " #" in it.
            (saves, &[], &[], None),
            (r"D:\Games\Saves#1", &[saves], &[], None),
            // A character Windows never allows: the line cannot be there, whatever the disk says.
            (
                r"D:\Games\Saves # keep?",
                &[saves],
                &[r"D:\Games\Saves # keep?"],
                Some(saves),
            ),
            (
                r#"D:\Games\Saves" # mine"#,
                &[saves],
                &[r#"D:\Games\Saves" # mine"#],
                Some(saves),
            ),
            (
                r"D:\Games\Saves # keep?",
                &[],
                &[r"D:\Games\Saves # keep?"],
                None,
            ),
            // An error that is not "not found" is no "not there".
            (line, &[saves], &[line], None),
            (line, &[], &[saves], None),
            // The part before is no entry of its own.
            (r"C:\ # system", &[r"C:\"], &[], None),
            (r"Saves # mine", &["Saves"], &[], None),
        ];
        for (line, there, unsure, want) in rows {
            assert_eq!(
                note_behind_path(line, disk(there, unsure)),
                *want,
                "{line} {there:?} {unsure:?}"
            );
        }
    }

    #[test]
    fn a_line_with_a_character_windows_never_allows_names_no_folder() {
        let never = Some("holds a character Windows never allows in a path");
        for line in [
            r"D:\Games\Saves # keep?",
            r#""D:\Games\Saves" # my saves"#,
            r"C:\a<b",
            r"C:\a>b",
            r"C:\a|b",
            r"C:\a*b",
            "C:\\a\u{1}b",
            r"C:\Work\a:b",
            r"\\host\share\a:b",
            r"\\?\C:\Work\a?b",
        ] {
            assert_eq!(bad_line(line), never, "{line}");
        }
        for line in [
            r"C:\Work\Keep",
            r"\\?\C:\Work\Keep",
            r"\\.\C:\Work\Keep",
            r"\\?\UNC\host\share\Keep",
            r"C:\Work\Keep #1",
        ] {
            assert_eq!(bad_line(line), None, "{line}");
        }
    }

    #[test]
    fn a_line_that_names_no_folder_is_found() {
        assert_eq!(bad_line(r"C:\Work\Keep"), None);
        assert_eq!(bad_line(r#"  "C:\Quoted Folder"  "#), None);
        assert_eq!(bad_line(r"\\host\share\Keep"), None);
        assert_eq!(bad_line(r"c:/work/keep"), None);
        assert_eq!(bad_line(r"C:\100% done"), None);
        assert_eq!(bad_line(r"C:\100% done\50% off"), None);
        assert!(bad_line(r"C:\100% done\%OXIDIZE_NEVER_SET%\Keep").is_some());
        assert!(bad_line(r"%OXIDIZE_NEVER_SET%\Keep").is_some());
        assert!(bad_line(r"C:\%OXIDIZE_NEVER_SET%\Keep").is_some());
        assert!(bad_line(r"Work\Keep").is_some());
        assert!(bad_line(r"\Work\Keep").is_some());
        assert!(bad_line(r"C:Work\Keep").is_some());
        assert!(bad_line(r"Cx\Work").is_some());
        assert_eq!(bad_line(r"C:\"), Some("is a whole drive"));
        assert_eq!(
            bad_line("C:"),
            Some("is not a full path with a drive letter")
        );
    }
    /// Handed over, runs as the signed-in user, that user's list found, and the list shown.
    type PanelRow = (bool, Option<bool>, bool, Result<Shown, Refused>);

    #[test]
    fn the_panel_shows_the_signed_in_users_list_or_the_stop() {
        use Shown::*;
        // (handed over, runs as the signed-in user, that user's list found) -> the list shown.
        let rows: &[PanelRow] = &[
            // Oxidize's own start as administrator: the list handed over.
            (true, Some(false), true, Ok(Handed)),
            (true, Some(false), false, Ok(Handed)),
            (true, Some(true), false, Ok(Handed)),
            (true, None, false, Ok(Handed)),
            // A run as the user signed in: the own list is theirs.
            (false, Some(true), false, Ok(Own)),
            (false, Some(true), true, Ok(Own)),
            // Another administrator's account without a handover: the signed-in user's list.
            (false, Some(false), true, Ok(Found)),
            (false, None, true, Ok(Found)),
            // Neither can be told: the sentence of the stop, and nothing is changed.
            (false, Some(false), false, Err(Refused::OtherAccount)),
            (false, None, false, Err(Refused::CannotTell)),
        ];
        for (handed, same, found, want) in rows {
            assert_eq!(
                shown_list(*handed, *same, *found),
                *want,
                "{handed} {same:?} {found}"
            );
        }
    }

    #[test]
    fn a_variable_is_refused_in_another_accounts_list() {
        assert!(variable_refused(false, r"%TEMP%\Keep"));
        assert!(variable_refused(false, r"C:\Users\%USERNAME%\Keep"));
        assert!(!variable_refused(true, r"%TEMP%\Keep"));
        assert!(!variable_refused(false, r"C:\Keep"));
        assert!(!variable_refused(false, r"C:\100% done"));
    }

    #[test]
    fn a_link_in_place_of_the_list_or_its_folder_is_refused() {
        let plain = Held {
            reparse: false,
            names: 1,
            here: true,
        };
        assert_eq!(list_write(false, plain), Ok(()));
        // A link in place of the file: a symbolic link, a hard link, or a handle that ends elsewhere.
        let link = Held {
            reparse: true,
            ..plain
        };
        assert_eq!(list_write(false, link), Err(LinkAt::File));
        let hard = Held { names: 2, ..plain };
        assert_eq!(list_write(false, hard), Err(LinkAt::File));
        let elsewhere = Held {
            here: false,
            ..plain
        };
        assert_eq!(list_write(false, elsewhere), Err(LinkAt::File));
        // A link in place of the folder.
        assert_eq!(list_write(true, plain), Err(LinkAt::Folder));
        assert_eq!(list_write(true, link), Err(LinkAt::Folder));
    }

    #[test]
    fn a_link_above_the_lists_folder_passes_and_a_file_elsewhere_does_not() {
        let asked = r"C:\Users\bob\AppData\Local\Oxidize\protected.txt";
        let folder = r"\\?\C:\Users\bob\AppData\Local\Oxidize";
        let file = r"\\?\C:\Users\bob\AppData\Local\Oxidize\protected.txt";
        assert!(file_here(file, folder, asked));
        assert!(file_here(
            r"\\?\C:\USERS\Bob\AppData\Local\Oxidize\Protected.txt",
            folder,
            asked
        ));
        // C:\Users moved to D:\ by a junction, or LOCALAPPDATA on a subst or mapped drive: both handles end there.
        let moved = r"\\?\D:\Moved\bob\AppData\Local\Oxidize";
        let moved_file = r"\\?\D:\Moved\bob\AppData\Local\Oxidize\protected.txt";
        assert!(file_here(moved_file, moved, asked));
        assert!(file_here(file, folder, r"S:\Local\Oxidize\protected.txt"));
        let share = r"\\?\UNC\host\share\bob\Oxidize";
        assert!(file_here(
            r"\\?\UNC\host\share\bob\Oxidize\protected.txt",
            share,
            r"Z:\bob\Oxidize\protected.txt"
        ));
        // A file that ends elsewhere than in the folder held.
        assert!(!file_here(
            r"\\?\C:\Windows\System32\drivers\etc\hosts",
            folder,
            asked
        ));
        assert!(!file_here(
            r"\\?\C:\Users\bob\AppData\Local\Oxidize\sub\protected.txt",
            folder,
            asked
        ));
        assert!(!file_here(moved_file, folder, asked));
    }
}
