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

#[cfg(test)]
mod tests {
    use super::*;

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
