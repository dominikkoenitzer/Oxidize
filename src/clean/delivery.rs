//! Where a policy puts the Delivery Optimization cache.

use std::path::{Path, PathBuf};

use super::protect::{self, Protected};
use crate::model::Hive;
use crate::{registry, util};

/// What a policy says of the place of the cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Moved {
    /// No policy moves it.
    #[default]
    No,
    /// To what the value holds: a variable, a drive or a folder.
    To(String),
    /// A value is there, or cannot be ruled out, but not read.
    Unread,
}

/// The place a policy names, as far as it can be told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In this folder.
    Folder(PathBuf),
    /// Somewhere on this drive, such as `D:`: which folder Windows makes there is not documented.
    Drive(String),
    /// It cannot be told.
    Unclear,
}

impl Moved {
    /// None where no policy moves the cache.
    pub fn place(&self) -> Option<Place> {
        let written = match self {
            Moved::No => return None,
            Moved::Unread => return Some(Place::Unclear),
            Moved::To(text) => text.trim().trim_matches('"').trim(),
        };
        if written.is_empty() {
            return None;
        }
        let expanded = util::expand_env_vars(written).replace('/', "\\");
        if !same_for_all(written)
            || expanded.contains('%')
            || expanded.split('\\').any(|part| part == "..")
        {
            return Some(Place::Unclear);
        }
        let on_drive = expanded
            .split_once(':')
            .filter(|(d, _)| d.len() == 1 && d.as_bytes()[0].is_ascii_alphabetic());
        Some(match on_drive {
            Some((d, rest)) if rest.trim_matches('\\').is_empty() => Place::Drive(format!("{d}:")),
            Some((_, rest)) if rest.starts_with('\\') => Place::Folder(expanded.into()),
            None if expanded.starts_with(r"\\") => Place::Folder(expanded.into()),
            _ => Place::Unclear,
        })
    }
}

/// The variables Windows sets alike for every account.
const FOR_ALL: [&str; 9] = [
    "systemdrive",
    "systemroot",
    "windir",
    "programdata",
    "allusersprofile",
    "programfiles",
    "programfiles(x86)",
    "programw6432",
    "public",
];

/// Does `value` name no variable but those? The service reads it as an account of its own, so any other says nothing here.
fn same_for_all(value: &str) -> bool {
    let named = value.split('%').skip(1).step_by(2);
    named
        .into_iter()
        .all(|v| FOR_ALL.contains(&v.to_lowercase().as_str()))
}

/// Folders the cache is reported in on a drive a policy names.
const LIKELY: [&str; 2] = ["deliveryoptimization", "softwaredistribution"];

/// Why an entry of `list` keeps a cache whose folder cannot be named, as one plain sentence. A folder is asked about like any other.
pub fn kept_by(place: &Place, list: &Protected) -> Option<String> {
    let entries = protect::users_entries(list);
    match place {
        Place::Folder(_) => None,
        Place::Drive(drive) => entries.into_iter().find(|e| may_hold(e, drive)).map(|e| {
            format!(
                "The Delivery Optimization cache is kept: a policy puts it on drive {drive}, and the protected entry {e} may hold it."
            )
        }),
        Place::Unclear => (!entries.is_empty()).then(|| {
            "The Delivery Optimization cache is kept: a policy moves it, but not to a place that can be told, and the protected list has entries.".to_string()
        }),
    }
}

/// Is `entry` the drive, or on it with a part of its path named like the cache? As written and by its real name.
fn may_hold(entry: &str, drive: &str) -> bool {
    let path = util::expand_env_vars(entry.trim().trim_matches('"').trim());
    let written = path.replace('/', "\\").to_lowercase();
    let drives = [
        drive.to_lowercase(),
        protect::key_of(Path::new(&format!("{drive}\\"))),
    ];
    [written, protect::key_of(Path::new(&path))]
        .iter()
        .any(|p| {
            let p = p.trim_start_matches(r"\\?\").trim_end_matches('\\');
            drives.iter().any(|d| {
                p.strip_prefix(d.as_str()).is_some_and(|rest| {
                    rest.is_empty()
                        || rest.starts_with('\\')
                            && rest.split('\\').any(|part| LIKELY.contains(&part))
                })
            })
        })
}

const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";
/// Where Windows keeps what device management set.
const MANAGED: &str = r"SOFTWARE\Microsoft\PolicyManager\current\device\DeliveryOptimization";
const CACHE_DRIVE: &str = "DOModifyCacheDrive";

/// What the policies of this PC say now.
pub fn moved() -> Moved {
    moved_by(Hive::LocalMachine, [POLICY, MANAGED])
}

/// What the keys agree on. Two that name different places leave it open which one Windows follows.
fn moved_by(hive: Hive, keys: [&str; 2]) -> Moved {
    let said = keys.map(|key| moved_in(hive, key));
    let mut said = said.into_iter().filter(|m| m.place().is_some());
    let first = said.next().unwrap_or_default();
    if said.any(|other| other.place() != first.place()) {
        return Moved::Unread;
    }
    first
}

fn moved_in(hive: Hive, key: &str) -> Moved {
    if registry::value_absent(hive, key, CACHE_DRIVE) {
        return Moved::No;
    }
    registry::read_raw_now(hive, key, CACHE_DRIVE)
        .and_then(|raw| <String as winreg::types::FromRegValue>::from_reg_value(&raw))
        .map_or(Moved::Unread, Moved::To)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_names_a_folder_a_drive_or_nothing_that_can_be_told() {
        let place = |v: &str| Moved::To(v.to_string()).place();
        let folder = |p: &str| Some(Place::Folder(p.into()));
        for (value, expected) in [
            ("", None),
            ("D:", Some(Place::Drive("D:".into()))),
            (r" D:\ ", Some(Place::Drive("D:".into()))),
            (r"D:\DOCache", folder(r"D:\DOCache")),
            ("\"D:/DO Cache\"", folder(r"D:\DO Cache")),
            (r"\\server\share\DO", folder(r"\\server\share\DO")),
            ("D", Some(Place::Unclear)),
            ("D:DOCache", Some(Place::Unclear)),
            (r"D:\DO\..\Other", Some(Place::Unclear)),
            ("%OXIDIZE_NOT_SET%", Some(Place::Unclear)),
            (r"%LOCALAPPDATA%\DO", Some(Place::Unclear)),
        ] {
            assert_eq!(place(value), expected, "{value}");
        }
        // A variable of this user's own, which the service does not have.
        let own = format!("OXIDIZE_CACHE_TEST_{}", std::process::id());
        std::env::set_var(&own, r"D:\Mine");
        let mine = place(&format!("%{own}%"));
        std::env::remove_var(&own);
        assert_eq!(mine, Some(Place::Unclear));
        assert_eq!(Moved::No.place(), None);
        assert_eq!(Moved::Unread.place(), Some(Place::Unclear));
        // The one variable the documentation names.
        let system = std::env::var("SystemDrive").unwrap();
        assert_eq!(place("%SystemDrive%"), Some(Place::Drive(system)));
    }

    #[test]
    fn an_entry_on_the_drive_counts_only_where_it_is_named_like_the_cache() {
        let kept = |place: &Place, entry: &str| {
            let why = kept_by(place, &Protected::new([entry.to_string()]));
            if let Some(why) = &why {
                assert!(why.ends_with('.') && !why.contains(r"\\"), "{why}");
            }
            why.is_some()
        };
        let q = Place::Drive("Q:".into());
        for (entry, stays) in [
            (r"Q:\DeliveryOptimization", true),
            (r"q:/softwaredistribution/Download", true),
            (r"Q:\Data\DELIVERYOPTIMIZATION\Cache", true),
            (r"Q:\DeliveryOptimizationNotes", false),
            (r"Q:\Photos", false),
            (r"R:\DeliveryOptimization", false),
        ] {
            assert_eq!(kept(&q, entry), stays, "{entry}");
        }
        assert!(may_hold(r"Q:\", "Q:"));
        assert!(kept(&Place::Unclear, r"R:\Photos"));
        // Asked about by itself, as any folder is.
        assert!(!kept(&Place::Folder(r"Q:\DO".into()), r"Q:\DO"));
        for place in [&q, &Place::Unclear] {
            assert_eq!(kept_by(place, &Protected::default()), None);
        }
    }

    #[test]
    fn the_policy_is_read_as_text_or_said_to_be_unread() {
        let key = format!(r"Software\OxidizeCacheDriveTest{}", std::process::id());
        let read = || moved_in(Hive::CurrentUser, &key);
        assert_eq!(read(), Moved::No);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let (made, _) = hkcu.create_subkey(&key).unwrap();
        let none = read();
        made.set_value(CACHE_DRIVE, &r"D:\DOCache").unwrap();
        let text = read();
        made.set_value(CACHE_DRIVE, &7u32).unwrap();
        let number = read();
        hkcu.delete_subkey_all(&key).unwrap();
        assert_eq!(none, Moved::No);
        assert_eq!(text, Moved::To(r"D:\DOCache".into()));
        assert_eq!(number, Moved::Unread);
    }

    #[test]
    fn a_place_set_by_device_management_counts_like_one_of_a_group_policy() {
        let key = format!(r"Software\OxidizeManagedDriveTest{}", std::process::id());
        let keys = ["Group", "Managed"].map(|k| format!(r"{key}\{k}"));
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let read = |group: Option<&str>, managed: Option<&str>| {
            for (key, value) in keys.iter().zip([group, managed]) {
                let (made, _) = hkcu.create_subkey(key).unwrap();
                let _ = made.delete_value(CACHE_DRIVE);
                if let Some(value) = value {
                    made.set_value(CACHE_DRIVE, &value).unwrap();
                }
            }
            moved_by(Hive::CurrentUser, [&keys[0], &keys[1]]).place()
        };
        let folder = |p: &str| Some(Place::Folder(p.into()));
        let seen = [
            read(None, None),
            read(Some(r"D:\DO"), None),
            read(None, Some(r"E:\DO")),
            read(Some(""), Some(r"E:\DO")),
            read(Some(r"D:\DO"), Some(r"D:\DO")),
            // Which of the two Windows follows is a setting of its own.
            read(Some(r"D:\DO"), Some(r"E:\DO")),
        ];
        hkcu.delete_subkey_all(&key).unwrap();
        assert_eq!(
            seen,
            [
                None,
                folder(r"D:\DO"),
                folder(r"E:\DO"),
                folder(r"E:\DO"),
                folder(r"D:\DO"),
                Some(Place::Unclear),
            ]
        );
    }
}
