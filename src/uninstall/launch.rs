//! Whether the program of an uninstall line is started. Pure: what is on the
//! disk is passed in.

/// What is at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disk {
    File,
    Folder,
    /// Really not there.
    Gone,
    /// Cannot be looked at, access denied among others.
    Unknown,
}

/// What comes of an uninstall line's program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Launch {
    /// Started: a file of a kind that runs, or one Windows has to judge.
    Start,
    /// The file is really not there.
    Missing,
    /// The file is there, but it is no program Oxidize starts.
    OtherKind,
    /// Where the program ends in the line cannot be told.
    Unreadable,
}

/// The kinds of file Oxidize starts as an uninstaller.
const STARTED: &[&str] = &["exe", "com", "bat", "cmd"];

/// `exe` is the program as the line was split. A quoted one is named without
/// doubt, whatever its name looks like; an unquoted one only when `read_whole`
/// says the split ends exactly at it.
pub(crate) fn launch(
    exe: &str,
    quoted: bool,
    read_whole: bool,
    disk: impl Fn(&str) -> Disk,
) -> Launch {
    if !quoted && !read_whole {
        return Launch::Unreadable;
    }
    let here = disk(exe);
    // Windows adds .exe to a program path that has no extension.
    let (path, at) = match (here, extension(exe)) {
        (Disk::File, _) | (_, Some(_)) => (exe.to_string(), here),
        (_, None) => {
            let with = format!("{exe}.exe");
            match disk(&with) {
                Disk::Gone => (exe.to_string(), here),
                found => (with, found),
            }
        }
    };
    match at {
        Disk::File
            if extension(&path)
                .is_some_and(|e| STARTED.contains(&e.to_ascii_lowercase().as_str())) =>
        {
            Launch::Start
        }
        Disk::File | Disk::Folder => Launch::OtherKind,
        Disk::Gone => Launch::Missing,
        Disk::Unknown => Launch::Start,
    }
}

/// The extension of the last part of a path, without the dot.
fn extension(path: &str) -> Option<&str> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| !e.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk<'a>(files: &'a [&'a str], dirs: &'a [&'a str]) -> impl Fn(&str) -> Disk + 'a {
        move |p: &str| {
            if files.iter().any(|f| f.eq_ignore_ascii_case(p)) {
                Disk::File
            } else if dirs.iter().any(|d| d.eq_ignore_ascii_case(p)) {
                Disk::Folder
            } else {
                Disk::Gone
            }
        }
    }

    #[test]
    fn a_quoted_program_that_is_there_is_started_whatever_its_name() {
        let odd = r"C:\Program Files\Lumen\uninst -x64 \S.exe";
        assert_eq!(launch(odd, true, false, disk(&[odd], &[])), Launch::Start);
        for kind in ["com", "bat", "CMD"] {
            let p = format!(r"C:\Lumen\remove.{kind}");
            assert_eq!(
                launch(&p, true, false, disk(&[p.as_str()], &[])),
                Launch::Start
            );
        }
        // Windows adds .exe to a path without an extension.
        let bare = r"C:\Lumen\uninst";
        assert_eq!(
            launch(bare, true, false, disk(&[r"C:\Lumen\uninst.exe"], &[])),
            Launch::Start
        );
    }

    #[test]
    fn a_quoted_file_of_another_kind_is_not_started() {
        let txt = r"C:\Lumen\readme.txt";
        assert_eq!(
            launch(txt, true, false, disk(&[txt], &[])),
            Launch::OtherKind
        );
        let py = r"C:\Lumen\scripts\uninstall.py";
        assert_eq!(launch(py, true, true, disk(&[py], &[])), Launch::OtherKind);
        let dir = r"C:\Lumen\uninst";
        assert_eq!(
            launch(dir, true, false, disk(&[], &[dir])),
            Launch::OtherKind
        );
    }

    #[test]
    fn a_line_that_cannot_be_told_is_unreadable_and_only_a_gone_file_missing() {
        let line = r"C:\Python\python.exe scripts\uninstall.py";
        assert_eq!(
            launch(line, false, false, disk(&[r"C:\Python\python.exe"], &[])),
            Launch::Unreadable
        );
        assert_eq!(
            launch(r"C:\Gone\uninst.exe", true, false, disk(&[], &[])),
            Launch::Missing
        );
        assert_eq!(
            launch(r"C:\Gone\uninst.exe", false, true, disk(&[], &[])),
            Launch::Missing
        );
        assert_eq!(
            launch(r"C:\Gone\uninst", true, false, disk(&[], &[])),
            Launch::Missing
        );
        // A file that cannot be looked at is not missing: Windows judges it.
        assert_eq!(
            launch(r"C:\Locked\uninst.exe", true, false, |_: &str| {
                Disk::Unknown
            }),
            Launch::Start
        );
    }
}
