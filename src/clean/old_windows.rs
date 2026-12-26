//! What a previous Windows installation still holds of a person's.

use std::fs;
use std::io;
use std::path::Path;

use super::files::is_link;
use crate::util;

/// Said wherever the removal of `Windows.old` is offered.
pub const MAY_HOLD: &str =
    "it can hold the only copy of a person's documents, and they cannot be brought back";

/// Where a profile keeps documents, pictures and mail.
const PERSONS: &[&str] = &[
    "Documents",
    "Desktop",
    "Pictures",
    r"AppData\Local\Microsoft\Outlook",
    r"AppData\Local\Microsoft\Windows Mail",
    r"AppData\Local\Microsoft\Windows Live Mail",
    r"AppData\Roaming\Thunderbird\Profiles",
];

/// Files Windows itself puts into these folders.
const WINDOWS_OWN: &[&str] = &["desktop.ini", "thumbs.db"];

/// What was found of a person's, and whether all of it could be read.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Persons {
    pub files: usize,
    pub bytes: u64,
    pub unread: bool,
}

impl Persons {
    /// In one sentence, or None when nothing is there.
    pub fn note(&self) -> Option<String> {
        let found = (self.files > 0).then(|| {
            let files = if self.files == 1 { "file" } else { "files" };
            format!(
                "Users in it holds {} {files} ({}) in Documents, Desktop, Pictures and mail folders",
                self.files,
                util::human_size(self.bytes)
            )
        });
        match (found, self.unread) {
            (Some(found), true) => Some(format!("{found}, and not all of it could be read")),
            (None, true) => Some(
                "Users in it cannot be read whole, so it is unknown what it holds of a person's"
                    .to_string(),
            ),
            (found, false) => found,
        }
    }
}

/// Look through the profiles below `old`. No link is followed.
pub(super) fn persons(old: &Path) -> Persons {
    let mut found = Persons::default();
    let profiles = match fs::read_dir(old.join("Users")) {
        Ok(entries) => entries,
        Err(e) => {
            found.unread = e.kind() != io::ErrorKind::NotFound;
            return found;
        }
    };
    for profile in profiles {
        let Ok(profile) = profile else {
            found.unread = true;
            continue;
        };
        match fs::symlink_metadata(profile.path()) {
            Ok(meta) if meta.is_dir() && !is_link(&meta) => {}
            Ok(_) => continue,
            Err(_) => {
                found.unread = true;
                continue;
            }
        }
        for folder in PERSONS {
            count(&profile.path().join(folder), &mut found);
        }
    }
    found
}

fn count(folder: &Path, found: &mut Persons) {
    let mut stack = vec![folder.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                found.unread |= e.kind() != io::ErrorKind::NotFound;
                continue;
            }
        };
        if is_link(&meta) {
            continue;
        }
        if meta.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => stack.push(entry.path()),
                            Err(_) => found.unread = true,
                        }
                    }
                }
                Err(_) => found.unread = true,
            }
            continue;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !WINDOWS_OWN.contains(&name.to_lowercase().as_str()) {
            found.files += 1;
            found.bytes += meta.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(root: &Path, file: &str, bytes: usize) {
        let mut path = root.to_path_buf();
        path.extend(file.split('/'));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    #[test]
    fn a_persons_files_in_an_old_windows_are_counted() {
        let old = crate::backup::TestDir::new("oxidize_old_windows");
        assert_eq!(persons(&old), Persons::default());
        put(&old, "Users/mara/Documents/desktop.ini", 5);
        put(&old, "Users/mara/Downloads/setup.exe", 7);
        put(&old, "Windows/big.sys", 9);
        assert_eq!(persons(&old).note(), None);
        put(&old, "Users/mara/Documents/Work/report.docx", 100);
        put(&old, "Users/noel/Pictures/a.jpg", 20);
        put(
            &old,
            "Users/noel/AppData/Local/Microsoft/Outlook/mail.pst",
            3,
        );
        let found = persons(&old);
        assert_eq!((found.files, found.bytes, found.unread), (3, 123, false));
        assert!(found.note().unwrap().contains("3 files"));
    }

    #[test]
    fn what_cannot_be_read_is_said_and_never_counted_as_nothing() {
        let unread = Persons {
            unread: true,
            ..Persons::default()
        };
        assert!(unread.note().unwrap().contains("cannot be read"));
        let some = Persons {
            files: 1,
            bytes: 2,
            unread: true,
        };
        let note = some.note().unwrap();
        assert!(note.contains("1 file (") && note.contains("not all of it could be read"));
    }

    #[test]
    fn a_folder_closed_to_this_account_is_said() {
        let old = crate::backup::TestDir::new("oxidize_old_windows_closed");
        put(&old, "Users/mara/Documents/report.docx", 100);
        let closed = old.join("Users").join("mara").join("Documents");
        let user = std::env::var("USERNAME").unwrap();
        let icacls = |args: &[&str]| {
            let mut run = std::process::Command::new("icacls");
            assert!(run
                .arg(&closed)
                .args(args)
                .output()
                .unwrap()
                .status
                .success());
        };
        icacls(&["/deny", &format!("{user}:(OI)(CI)(RX)")]);
        let found = persons(&old);
        icacls(&["/remove:d", &user]);
        assert!(found.unread && found.files == 0, "{found:?}");
    }

    #[test]
    fn users_that_is_no_folder_cannot_be_read() {
        let old = crate::backup::TestDir::new("oxidize_old_windows_unread");
        put(&old, "Users", 1);
        assert!(persons(&old).unread);
    }
}
