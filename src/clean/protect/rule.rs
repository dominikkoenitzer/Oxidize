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

/// Why a line of the list protects nothing, once its `%VAR%`s are expanded
/// to `expanded`; None when it names a folder or file. A comment or a blank
/// line is no entry and never asked about.
pub(crate) fn bad_line(expanded: &str) -> Option<&'static str> {
    let path = expanded.trim().trim_matches('"').trim();
    let mut parts = path.split('%');
    // `%NAME%` left in it: a variable that is not set.
    if parts
        .nth(1)
        .is_some_and(|name| !name.is_empty() && parts.next().is_some())
    {
        return Some("names a variable that is not set");
    }
    if !is_full_path(path) {
        return Some("is not a full path with a drive letter");
    }
    let bare = path.trim_end_matches(['\\', '/']);
    if bare.len() <= 2 && bare.ends_with(':') {
        return Some("is a whole drive");
    }
    None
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

    #[test]
    fn a_line_that_names_no_folder_is_found() {
        assert_eq!(bad_line(r"C:\Work\Keep"), None);
        assert_eq!(bad_line(r#"  "C:\Quoted Folder"  "#), None);
        assert_eq!(bad_line(r"\\host\share\Keep"), None);
        assert_eq!(bad_line(r"c:/work/keep"), None);
        assert_eq!(bad_line(r"C:\100% done"), None);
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
}
