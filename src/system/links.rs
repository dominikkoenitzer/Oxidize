//! Whether a path that is not found is gone, or lies behind a link into a drive or volume that is not there: a plain function over what the disk says.

use std::path::{Path, PathBuf};

/// What the disk says of one path, a link at its end not followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Not there.
    NotFound,
    /// There, and no link.
    Plain,
    /// A symbolic link, a junction or a mounted folder, with its target; None when the target cannot be read.
    Link(Option<PathBuf>),
    /// It cannot be read.
    Unreadable,
}

/// What a look at a path that is not found tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// Gone: a folder of it is not there, on a drive that is.
    Missing,
    /// Every folder of it is there after all.
    There,
    /// A link on the way leads to a drive or volume that is not there, its target cannot be read, or the links go round: never missing.
    CannotTell,
}

/// Look at `path` from the top, each folder in turn, following each link to its end. `entry` reads one path; `volume_there` says whether the drive or volume of a path is there.
pub fn look(
    path: &Path,
    entry: &dyn Fn(&Path) -> Entry,
    volume_there: &dyn Fn(&Path) -> bool,
) -> Look {
    look_at(path, entry, volume_there, &mut Vec::new())
}

/// How many links one look follows before it calls them a loop.
const MAX_LINKS: usize = 64;

/// The root of a Windows path, written with backslashes, and the names below it: `C:\`, `\\?\C:\`, `\\?\Volume{...}\`, `\\host\share\`; empty for a relative path.
fn split_root(path: &str) -> (String, Vec<String>) {
    let s = path.replace('/', "\\");
    let mut parts = s
        .split('\\')
        .map(str::to_string)
        .collect::<Vec<_>>()
        .into_iter();
    // Windows reads `.` and `..` away before it opens anything, unless the path is verbatim.
    let verbatim = s.starts_with("\\\\?\\");
    let names = |rest: std::vec::IntoIter<String>| {
        let mut out: Vec<String> = Vec::new();
        for part in rest.filter(|p| !p.is_empty()) {
            match part.as_str() {
                "." if !verbatim => {}
                ".." if !verbatim => {
                    out.pop();
                }
                _ => out.push(part),
            }
        }
        out
    };
    if let Some(after) = s
        .strip_prefix("\\\\?\\")
        .or_else(|| s.strip_prefix("\\\\.\\"))
    {
        let mut rest = after
            .split('\\')
            .map(str::to_string)
            .collect::<Vec<_>>()
            .into_iter();
        let first = rest.next().unwrap_or_default();
        let lead = &s[..4];
        if first.eq_ignore_ascii_case("UNC") {
            let host = rest.next().unwrap_or_default();
            let share = rest.next().unwrap_or_default();
            return (format!("{lead}UNC\\{host}\\{share}\\"), names(rest));
        }
        return (format!("{lead}{first}\\"), names(rest));
    }
    if let Some(after) = s.strip_prefix("\\\\") {
        let mut rest = after
            .split('\\')
            .map(str::to_string)
            .collect::<Vec<_>>()
            .into_iter();
        let host = rest.next().unwrap_or_default();
        let share = rest.next().unwrap_or_default();
        return (format!("\\\\{host}\\{share}\\"), names(rest));
    }
    let first = parts.next().unwrap_or_default();
    if first.len() == 2 && first.ends_with(':') {
        return (format!("{first}\\"), names(parts));
    }
    (
        String::new(),
        names(
            std::iter::once(first)
                .chain(parts)
                .collect::<Vec<_>>()
                .into_iter(),
        ),
    )
}

/// The target of the link at `at` as a full path, in the forms Windows writes one; None when it cannot be told: a device path, or a drive with no folder.
fn resolve(at: &str, target: &str) -> Option<String> {
    let lower = target.to_ascii_lowercase();
    if let Some(rest) = target.strip_prefix("\\??\\") {
        return Some(format!("\\\\?\\{rest}"));
    }
    if lower.starts_with("\\global??\\") {
        return Some(format!("\\\\?\\{}", &target["\\GLOBAL??\\".len()..]));
    }
    if lower.starts_with("\\device\\") {
        return None;
    }
    let b = target.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        // `Q:Lumen` is relative to a current folder of that drive nobody knows.
        return (b.get(2) == Some(&b'\\') || b.get(2) == Some(&b'/')).then(|| target.to_string());
    }
    if target.starts_with("\\\\") || target.starts_with("//") {
        return Some(target.to_string());
    }
    if let Some(rest) = target.strip_prefix(['\\', '/']) {
        // Rooted: from the root of the drive the link is on.
        return Some(format!("{}{rest}", split_root(at).0));
    }
    let dir = at.rsplit_once('\\').map_or("", |(dir, _)| dir);
    Some(format!("{dir}\\{target}"))
}

fn look_at(
    path: &Path,
    entry: &dyn Fn(&Path) -> Entry,
    volume_there: &dyn Fn(&Path) -> bool,
    seen: &mut Vec<String>,
) -> Look {
    if !volume_there(path) {
        return Look::CannotTell;
    }
    let (root, names) = split_root(&path.to_string_lossy());
    let mut at = root;
    for name in names {
        if !at.is_empty() && !at.ends_with('\\') {
            at.push('\\');
        }
        at.push_str(&name);
        match entry(Path::new(&at)) {
            Entry::NotFound => return Look::Missing,
            Entry::Unreadable | Entry::Link(None) => return Look::CannotTell,
            Entry::Plain => {}
            Entry::Link(Some(target)) => {
                // Only the links of this chain count as a loop: one link may be passed again later.
                let key = at.to_lowercase();
                if seen.contains(&key) || seen.len() >= MAX_LINKS {
                    return Look::CannotTell;
                }
                let Some(target) = resolve(&at, &target.to_string_lossy()) else {
                    return Look::CannotTell;
                };
                seen.push(key);
                let found = look_at(Path::new(&target), entry, volume_there, seen);
                seen.pop();
                if found != Look::There {
                    return found;
                }
            }
        }
    }
    Look::There
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A disk of links and folders; every other path is not there.
    struct Disk {
        entries: HashMap<String, Entry>,
        volumes: Vec<&'static str>,
    }

    impl Disk {
        fn new(volumes: &[&'static str], entries: &[(&str, Entry)]) -> Self {
            Disk {
                entries: entries
                    .iter()
                    .map(|(p, e)| (p.to_lowercase(), e.clone()))
                    .collect(),
                volumes: volumes.to_vec(),
            }
        }

        fn look(&self, path: &str) -> Look {
            let entry = |p: &Path| {
                self.entries
                    .get(&p.to_string_lossy().to_lowercase())
                    .cloned()
                    .unwrap_or(Entry::NotFound)
            };
            let there = |p: &Path| {
                let s = p.to_string_lossy().to_lowercase();
                self.volumes
                    .iter()
                    .any(|v| s.starts_with(&v.to_lowercase()))
            };
            look(Path::new(path), &entry, &there)
        }
    }

    fn link(to: &str) -> Entry {
        Entry::Link(Some(PathBuf::from(to)))
    }

    #[test]
    fn a_link_into_a_drive_or_volume_that_is_not_there_is_no_missing_path() {
        let disk = Disk::new(
            &[r"C:\", r"D:\", r"\\?\C:\", r"\\?\D:\"],
            &[
                (r"C:\Apps", Entry::Plain),
                // A junction to a drive letter that is not in use.
                (r"C:\Apps\Unplugged", link(r"\\?\Q:\Lumen")),
                // To a volume id that does not exist.
                (
                    r"C:\Apps\Volume",
                    link(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Lumen"),
                ),
                // To a folder that was deleted on a drive that is there.
                (r"C:\Apps\Deleted", link(r"\\?\D:\Gone")),
                // A link to a link, to each kind of end.
                (r"C:\Apps\Chain", link(r"C:\Apps\Unplugged")),
                (r"C:\Apps\ChainGone", link(r"C:\Apps\Deleted")),
                // Two links that lead to each other.
                (r"C:\Apps\LoopA", link(r"C:\Apps\LoopB")),
                (r"C:\Apps\LoopB", link(r"C:\Apps\LoopA")),
                // A link whose target cannot be read, a folder that cannot be read.
                (r"C:\Apps\Unreadable", Entry::Link(None)),
                (r"C:\Locked", Entry::Unreadable),
                // A relative link that resolves beside itself.
                (r"C:\Apps\Here", link(r"Deleted")),
            ],
        );
        for (path, want) in [
            (r"C:\Apps\Unplugged\lumen.exe", Look::CannotTell),
            (r"C:\Apps\Volume\lumen.exe", Look::CannotTell),
            (r"C:\Apps\Deleted\lumen.exe", Look::Missing),
            (r"C:\Apps\Chain\lumen.exe", Look::CannotTell),
            (r"C:\Apps\ChainGone\lumen.exe", Look::Missing),
            (r"C:\Apps\LoopA\lumen.exe", Look::CannotTell),
            (r"C:\Apps\Unreadable\lumen.exe", Look::CannotTell),
            (r"C:\Locked\lumen.exe", Look::CannotTell),
            (r"C:\Apps\Here\lumen.exe", Look::Missing),
            // A plain missing path, and one on a drive that is not there.
            (r"C:\Apps\Gone\lumen.exe", Look::Missing),
            (r"Q:\Apps\lumen.exe", Look::CannotTell),
        ] {
            assert_eq!(disk.look(path), want, "{path}");
        }
    }

    #[test]
    fn a_path_is_read_as_windows_reads_it_and_one_link_may_be_passed_twice() {
        let disk = Disk::new(
            &[r"C:\", r"D:\", r"\\?\C:\", r"\\?\D:\"],
            &[
                (r"C:\Apps", Entry::Plain),
                (r"C:\Apps\Unplugged", link(r"\\?\Q:\Lumen")),
                // A rooted target is read from the root of the link's drive.
                (r"C:\Store", link(r"\\?\Q:\Store")),
                (r"C:\Apps\Rooted", link(r"\Store\Lumen")),
                (r"C:\Apps\RootedGone", link(r"\Gone")),
                // Targets in the forms the object manager writes.
                (r"C:\Apps\Global", link(r"\??\Q:\Lumen")),
                (r"C:\Apps\GlobalRoot", link(r"\GLOBAL??\Q:\Lumen")),
                (r"C:\Apps\Device", link(r"\Device\HarddiskVolume9\Lumen")),
                (r"C:\Apps\DriveRelative", link(r"Q:Lumen")),
                // A root moved to another drive, its current version a junction through it.
                (r"C:\Tools", link(r"\\?\D:\Tools")),
                (r"\\?\D:\Tools", Entry::Plain),
                (r"C:\Tools\lumen", link(r"C:\Tools\lumen-1.2")),
                (r"C:\Tools\relative", link(r"lumen-1.2")),
            ],
        );
        let rows = [
            // `..` and `.` are read away before anything is opened.
            (r"C:\Apps\Old\..\Unplugged\lumen.exe", Look::CannotTell),
            (r"C:\Apps\.\Unplugged\lumen.exe", Look::CannotTell),
            (r"C:\Apps\Unplugged\..\Gone\lumen.exe", Look::Missing),
            (r"C:\Apps\Rooted\lumen.exe", Look::CannotTell),
            (r"C:\Apps\RootedGone\lumen.exe", Look::Missing),
            (r"C:\Apps\Global\lumen.exe", Look::CannotTell),
            (r"C:\Apps\GlobalRoot\lumen.exe", Look::CannotTell),
            (r"C:\Apps\Device\lumen.exe", Look::CannotTell),
            (r"C:\Apps\DriveRelative\lumen.exe", Look::CannotTell),
            // The version folder was deleted: gone, though the walk passes C:\Tools twice.
            (r"C:\Tools\lumen\lumen.exe", Look::Missing),
            (r"C:\Tools\relative\lumen.exe", Look::Missing),
        ];
        let wrong: Vec<String> = rows
            .iter()
            .filter(|(path, want)| disk.look(path) != *want)
            .map(|(path, want)| format!("{path}: {:?}, want {want:?}", disk.look(path)))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
