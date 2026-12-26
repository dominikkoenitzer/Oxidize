//! The look for links into the protected list in a folder an uninstaller may delete, as plain functions over a reader of folders.

use std::io;
use std::path::{Path, PathBuf};

/// What an item of a folder is, as the look for links reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Link,
    Folder,
    Other,
}

/// Why the look for links cannot tell that no link in a folder leads into the list.
#[derive(Debug)]
pub(crate) enum Gap {
    /// This folder cannot be read.
    Folder(PathBuf, io::Error),
    /// An item of this folder cannot be read; its path when that is known.
    Item(PathBuf, Option<PathBuf>, io::Error),
    /// This link cannot be followed.
    Link(PathBuf, io::Error),
    /// More items than the walk looks at.
    TooMany(usize),
}

/// What the look for links in a folder found.
#[derive(Debug)]
pub(crate) enum Links<T> {
    /// No link in it leads into the list.
    Clear,
    /// This link leads to a target the list keeps, with what the list says of it.
    Into(PathBuf, T),
    /// It cannot be told.
    CannotTell(Gap),
}

/// The look for links of a folder the list does not keep itself: without an entry in a list that holds (`entries`) no link can lead into it, so there is no walk; the list's own folder is no entry here.
pub(crate) fn links_found<T>(entries: usize, walk: impl FnOnce() -> Links<T>) -> Links<T> {
    if entries == 0 {
        return Links::Clear;
    }
    walk()
}

/// Look through `folder` for a link whose target the list keeps, reading no more than `cap` items: `read` lists a folder with the kind of each item, `follow` gives a link's target and whether it is a folder, `kept` says what the list says of a target (None: free). A free folder a link leads to is looked through once. Only what is not found, as it went in between, is passed over; any other error cannot tell.
pub(crate) fn links_within<T, I>(
    folder: &Path,
    cap: usize,
    mut read: impl FnMut(&Path) -> io::Result<I>,
    mut follow: impl FnMut(&Path) -> io::Result<(PathBuf, bool)>,
    mut kept: impl FnMut(&Path) -> Option<T>,
) -> Links<T>
where
    I: IntoIterator<Item = io::Result<(PathBuf, io::Result<Kind>)>>,
{
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let mut seen = 0usize;
    let mut followed: Vec<PathBuf> = Vec::new();
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let items = match read(&dir) {
            Ok(items) => items,
            Err(e) if gone(&e) => continue,
            Err(e) => return Links::CannotTell(Gap::Folder(dir, e)),
        };
        for item in items {
            seen += 1;
            if seen > cap {
                return Links::CannotTell(Gap::TooMany(cap));
            }
            let (path, kind) = match item {
                Ok(item) => item,
                Err(e) if gone(&e) => continue,
                Err(e) => return Links::CannotTell(Gap::Item(dir, None, e)),
            };
            let kind = match kind {
                Ok(kind) => kind,
                Err(e) if gone(&e) => continue,
                Err(e) => return Links::CannotTell(Gap::Item(dir, Some(path), e)),
            };
            match kind {
                Kind::Folder => stack.push(path),
                Kind::Other => {}
                Kind::Link => match follow(&path) {
                    Ok((target, is_folder)) => match kept(&target) {
                        Some(found) => return Links::Into(path, found),
                        None => {
                            // What it leads to may hold a link of its own.
                            if is_folder && !followed.contains(&target) {
                                followed.push(target.clone());
                                stack.push(target);
                            }
                        }
                    },
                    // A target that is not there holds nothing to lose.
                    Err(e) if gone(&e) => {}
                    Err(e) => return Links::CannotTell(Gap::Link(path, e)),
                },
            }
        }
    }
    Links::Clear
}

/// The sentence for a look for links in `folder` that cannot tell; where access to a folder or an item was denied it names a run as administrator, when this run is not one.
pub(crate) fn gap_sentence(folder: &Path, gap: &Gap, elevated: bool) -> String {
    let way = |e: &io::Error| {
        if !elevated && e.kind() == io::ErrorKind::PermissionDenied {
            "; run Oxidize as administrator to look through it"
        } else {
            ""
        }
    };
    match gap {
        Gap::Folder(dir, e) => format!(
            "{} cannot be looked through for links into the protected list ({e}){}.",
            dir.display(),
            way(e)
        ),
        Gap::Item(dir, item, e) => format!(
            "{} in {} cannot be read to see whether it is a link into the protected list ({e}){}.",
            item.as_deref()
                .and_then(Path::file_name)
                .map_or("an entry".to_string(), |n| n.to_string_lossy().into_owned()),
            dir.display(),
            way(e)
        ),
        Gap::Link(link, e) => format!(
            "the link {} cannot be followed to see whether it leads into the protected list ({e}).",
            link.display()
        ),
        Gap::TooMany(cap) => format!(
            "{} holds more than {cap} files and folders, so it cannot be told that no link in it leads into the protected list.",
            folder.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::ErrorKind::{NotFound, Other, PermissionDenied};

    /// One item of a made-up folder: a name and its kind, a name whose kind cannot be read, or an item that cannot be read at all.
    #[derive(Clone, Copy)]
    enum It {
        Is(&'static str, Kind),
        NoKind(&'static str, io::ErrorKind),
        Unread(io::ErrorKind),
    }

    /// A folder of a made-up disk with its items, or the error reading it gives.
    type FakeFolder = (&'static str, Result<Vec<It>, io::ErrorKind>);

    /// A link of a made-up disk with its target and whether that is a folder, or the error following it gives.
    type FakeLink = (&'static str, Result<(&'static str, bool), io::ErrorKind>);

    /// A made-up disk: its folders, its links and the listed targets.
    struct Disk {
        folders: Vec<FakeFolder>,
        links: Vec<FakeLink>,
        listed: Vec<&'static str>,
    }

    impl Disk {
        fn walk(&self, folder: &str, cap: usize) -> Links<String> {
            links_within(
                Path::new(folder),
                cap,
                |dir| {
                    let found = self.folders.iter().find(|(f, _)| Path::new(f) == dir);
                    match found {
                        None => Err(io::Error::from(NotFound)),
                        Some((_, Err(kind))) => Err(io::Error::from(*kind)),
                        Some((_, Ok(items))) => Ok(items
                            .iter()
                            .map(|it| match *it {
                                It::Is(name, kind) => Ok((PathBuf::from(name), Ok(kind))),
                                It::NoKind(name, e) => {
                                    Ok((PathBuf::from(name), Err(io::Error::from(e))))
                                }
                                It::Unread(e) => Err(io::Error::from(e)),
                            })
                            .collect::<Vec<_>>()),
                    }
                },
                |link| {
                    let found = self.links.iter().find(|(l, _)| Path::new(l) == link);
                    match found {
                        None => Err(io::Error::from(NotFound)),
                        Some((_, Err(kind))) => Err(io::Error::from(*kind)),
                        Some((_, Ok((to, dir)))) => Ok((PathBuf::from(to), *dir)),
                    }
                },
                |target| {
                    self.listed
                        .iter()
                        .find(|l| Path::new(l) == target)
                        .map(|l| l.to_string())
                },
            )
        }
    }

    /// A folder with one closed subfolder, and one with more items than the walk looks at.
    fn closed_and_big() -> Disk {
        Disk {
            folders: vec![
                (
                    "Lumen",
                    Ok(vec![
                        It::Is("Lumen/Closed", Kind::Folder),
                        It::Is("Lumen/a.dll", Kind::Other),
                    ]),
                ),
                ("Lumen/Closed", Err(PermissionDenied)),
                (
                    "Big",
                    Ok(vec![
                        It::Is("Big/1", Kind::Other),
                        It::Is("Big/2", Kind::Other),
                        It::Is("Big/3", Kind::Other),
                    ]),
                ),
            ],
            links: Vec::new(),
            listed: Vec::new(),
        }
    }

    #[test]
    fn without_an_entry_there_is_no_walk_and_with_one_a_gap_stops() {
        let disk = closed_and_big();
        // (what the lists hold, the folder, entries) -> the uninstaller starts.
        let rows = [
            ("no list", "Lumen", 0, true),
            ("no list", "Big", 0, true),
            ("an empty list", "Lumen", 0, true),
            ("an empty list", "Big", 0, true),
            ("one entry", "Lumen", 1, false),
            ("one entry", "Big", 1, false),
        ];
        for (lists, folder, entries, starts) in rows {
            let walked = Cell::new(false);
            let found = links_found(entries, || {
                walked.set(true);
                disk.walk(folder, 2)
            });
            assert_eq!(
                matches!(found, Links::Clear),
                starts,
                "{lists}, {folder}: {found:?}"
            );
            assert_eq!(walked.get(), entries > 0, "{lists}, {folder}: walked");
        }
    }

    #[test]
    fn an_item_that_cannot_be_read_cannot_tell_and_only_one_that_went_is_passed_over() {
        let with = |items: Vec<It>| Disk {
            folders: vec![("Lumen", Ok(items))],
            links: Vec::new(),
            listed: Vec::new(),
        };
        // An item that cannot be read at all, or whose kind cannot be read, may be the link.
        let found = with(vec![It::Unread(PermissionDenied)]).walk("Lumen", 10);
        assert!(
            matches!(&found, Links::CannotTell(Gap::Item(dir, None, _)) if dir == Path::new("Lumen")),
            "{found:?}"
        );
        let found = with(vec![It::NoKind("Lumen/Library", PermissionDenied)]).walk("Lumen", 10);
        assert!(
            matches!(&found, Links::CannotTell(Gap::Item(dir, Some(item), _))
                if dir == Path::new("Lumen") && item == Path::new("Lumen/Library")),
            "{found:?}"
        );
        // One that went in between holds nothing.
        for items in [
            vec![It::Unread(NotFound)],
            vec![It::NoKind("Lumen/Library", NotFound)],
        ] {
            let found = with(items).walk("Lumen", 10);
            assert!(matches!(found, Links::Clear), "{found:?}");
        }
        // A folder that went in between is passed over; one that cannot be read cannot tell.
        let gone = Disk {
            folders: vec![("Lumen", Ok(vec![It::Is("Lumen/Gone", Kind::Folder)]))],
            links: Vec::new(),
            listed: Vec::new(),
        };
        let found = gone.walk("Lumen", 10);
        assert!(matches!(found, Links::Clear), "{found:?}");
        let disk = Disk {
            folders: vec![
                (
                    "Lumen",
                    Ok(vec![
                        It::Is("Lumen/Gone", Kind::Folder),
                        It::Is("Lumen/Closed", Kind::Folder),
                    ]),
                ),
                ("Lumen/Closed", Err(PermissionDenied)),
            ],
            links: Vec::new(),
            listed: Vec::new(),
        };
        let found = disk.walk("Lumen", 10);
        assert!(
            matches!(&found, Links::CannotTell(Gap::Folder(dir, _)) if dir == Path::new("Lumen/Closed")),
            "{found:?}"
        );
    }

    #[test]
    fn a_link_into_the_list_is_found_through_a_free_folder_and_one_that_cannot_be_followed_cannot_tell(
    ) {
        let disk = |link: Result<(&'static str, bool), io::ErrorKind>| Disk {
            folders: vec![
                ("Lumen", Ok(vec![It::Is("Lumen/Shared", Kind::Link)])),
                ("Unlisted", Ok(vec![It::Is("Unlisted/Inner", Kind::Link)])),
            ],
            links: vec![
                ("Lumen/Shared", link),
                ("Unlisted/Inner", Ok(("Keep", true))),
            ],
            listed: vec!["Keep"],
        };
        let found = disk(Ok(("Unlisted", true))).walk("Lumen", 10);
        assert!(
            matches!(&found, Links::Into(link, entry) if link == Path::new("Unlisted/Inner") && entry == "Keep"),
            "{found:?}"
        );
        let found = disk(Err(NotFound)).walk("Lumen", 10);
        assert!(matches!(found, Links::Clear), "{found:?}");
        let found = disk(Err(PermissionDenied)).walk("Lumen", 10);
        assert!(
            matches!(&found, Links::CannotTell(Gap::Link(link, _)) if link == Path::new("Lumen/Shared")),
            "{found:?}"
        );
        // Too many items cannot tell either.
        let found = disk(Ok(("Unlisted", true))).walk("Lumen", 1);
        assert!(
            matches!(found, Links::CannotTell(Gap::TooMany(1))),
            "{found:?}"
        );
    }

    #[test]
    fn a_folder_that_cannot_be_read_names_a_run_as_administrator_when_this_run_is_none() {
        let folder = Path::new("Lumen");
        let gaps = |kind: io::ErrorKind| {
            [
                Gap::Folder(PathBuf::from("Lumen/Closed"), io::Error::from(kind)),
                Gap::Item(PathBuf::from("Lumen"), None, io::Error::from(kind)),
                Gap::Item(
                    PathBuf::from("Lumen"),
                    Some(PathBuf::from("Lumen/Library")),
                    io::Error::from(kind),
                ),
            ]
        };
        // (the error, this run elevated) -> the sentence names a run as administrator.
        let rows = [
            (PermissionDenied, false, true),
            (PermissionDenied, true, false),
            (Other, false, false),
            (Other, true, false),
        ];
        for (kind, elevated, way) in rows {
            for gap in gaps(kind) {
                let said = gap_sentence(folder, &gap, elevated);
                assert_eq!(
                    said.contains("administrator"),
                    way,
                    "{kind:?}, elevated {elevated}: {said}"
                );
                assert!(
                    !said.trim_end_matches('.').contains(". "),
                    "one sentence: {said}"
                );
            }
        }
        // The folder that cannot be read is named by its full path.
        let said = gap_sentence(
            folder,
            &Gap::Folder(
                PathBuf::from("Lumen/Closed"),
                io::Error::from(PermissionDenied),
            ),
            false,
        );
        assert!(said.starts_with("Lumen/Closed "), "{said}");
        let said = gap_sentence(
            folder,
            &Gap::Item(
                PathBuf::from("Lumen"),
                Some(PathBuf::from("Lumen/Library")),
                io::Error::from(PermissionDenied),
            ),
            false,
        );
        assert!(said.starts_with("Library in Lumen "), "{said}");
        let many = gap_sentence(folder, &Gap::TooMany(5), false);
        assert!(!many.contains("administrator"), "{many}");
    }
}
