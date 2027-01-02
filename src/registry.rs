//! Registry access: enumerating installed programs from the Uninstall keys,
//! plus the read, exists and delete primitives the scanner and the safety
//! layer use.
//!
//! Every key is addressed by its physical path, with WOW6432Node spelled out,
//! and opened with `KEY_WOW64_64KEY`, so the key we read is the key we later
//! back up and delete.

use std::io;

use winreg::enums::*;
use winreg::types::FromRegValue;
use winreg::{RegKey, RegValue};

use crate::model::{Hive, Program, RegistrySource, RegistryView};
use crate::util;

/// The three locations that hold uninstall entries.
const SOURCES: [RegistrySource; 3] = [
    RegistrySource::new(Hive::LocalMachine, RegistryView::Native64),
    RegistrySource::new(Hive::LocalMachine, RegistryView::Wow6432),
    RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
];

fn predef(hive: Hive) -> RegKey {
    match hive {
        Hive::LocalMachine => RegKey::predef(HKEY_LOCAL_MACHINE),
        Hive::CurrentUser => RegKey::predef(HKEY_CURRENT_USER),
    }
}

/// Open a key for reading in the 64-bit view. `None` if missing or unreadable.
pub fn open_read(hive: Hive, subpath: &str) -> Option<RegKey> {
    predef(hive)
        .open_subkey_with_flags(subpath, KEY_READ | KEY_WOW64_64KEY)
        .ok()
}

pub fn key_exists(hive: Hive, subpath: &str) -> bool {
    open_read(hive, subpath).is_some()
}

/// Names of the immediate child keys of `subpath`. Empty if the key is missing.
pub fn enum_subkeys(hive: Hive, subpath: &str) -> Vec<String> {
    match open_read(hive, subpath) {
        Some(key) => key.enum_keys().filter_map(Result::ok).collect(),
        None => Vec::new(),
    }
}

/// `(name, data)` pairs for the string values directly under `subpath`
/// (REG_SZ and REG_EXPAND_SZ). Other types are skipped.
pub fn enum_string_values(hive: Hive, subpath: &str) -> Vec<(String, String)> {
    let Some(key) = open_read(hive, subpath) else {
        return Vec::new();
    };
    key.enum_values()
        .filter_map(Result::ok)
        .filter_map(|(name, value)| as_text(&value).map(|s| (name, clean_string(s))))
        .collect()
}

/// Names of every value directly under `subpath`, whatever their type. Some
/// keys use the name itself as the data, a file path with a counter behind it.
pub fn enum_value_names(hive: Hive, subpath: &str) -> Vec<String> {
    match open_read(hive, subpath) {
        Some(key) => key
            .enum_values()
            .filter_map(Result::ok)
            .map(|(name, _)| name)
            .collect(),
        None => Vec::new(),
    }
}

/// `(name, entries)` for the REG_MULTI_SZ values directly under `subpath`.
pub fn enum_multi_values(hive: Hive, subpath: &str) -> Vec<(String, Vec<String>)> {
    let Some(key) = open_read(hive, subpath) else {
        return Vec::new();
    };
    key.enum_values()
        .filter_map(Result::ok)
        .filter(|(_, value)| value.vtype == REG_MULTI_SZ)
        .filter_map(|(name, value)| {
            Vec::<String>::from_reg_value(&value)
                .ok()
                .map(|e| (name, e))
        })
        .collect()
}

/// Read one string value (REG_SZ or REG_EXPAND_SZ, unexpanded).
pub fn read_string(hive: Hive, subpath: &str, name: &str) -> Option<String> {
    let key = open_read(hive, subpath)?;
    opt_string(&key, name)
}

/// Read one DWORD value.
pub fn read_u32(hive: Hive, subpath: &str, name: &str) -> Option<u32> {
    let key = open_read(hive, subpath)?;
    opt_u32(&key, name)
}

/// Read a value with its raw type, so it can be written back unchanged.
pub fn read_raw(hive: Hive, subpath: &str, name: &str) -> Option<RegValue<'static>> {
    open_read(hive, subpath)?.get_raw_value(name).ok()
}

/// The value, or why it cannot be read.
pub fn read_raw_now(hive: Hive, subpath: &str, name: &str) -> io::Result<RegValue<'static>> {
    open_now(hive, subpath)?.get_raw_value(name)
}

/// The key opened for reading, or why it cannot be.
pub fn open_now(hive: Hive, subpath: &str) -> io::Result<RegKey> {
    open_below(&predef(hive), subpath)
}

/// `sub` below `key`, in the 64-bit view.
pub fn open_below(key: &RegKey, sub: &str) -> io::Result<RegKey> {
    key.open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY)
}

/// The value as text, for the two string types only. `REG_MULTI_SZ` keeps
/// its entries apart with NUL bytes, which no string round-trips, so it goes
/// back as raw bytes.
pub fn as_text(value: &RegValue) -> Option<String> {
    match value.vtype {
        REG_SZ | REG_EXPAND_SZ => String::from_reg_value(value).ok(),
        _ => None,
    }
}

/// Write a raw value (type preserved), making its key when that is gone. Needs `KEY_SET_VALUE`.
pub fn write_raw(hive: Hive, subpath: &str, name: &str, value: &RegValue) -> io::Result<()> {
    let (key, _) =
        predef(hive).create_subkey_with_flags(subpath, KEY_SET_VALUE | KEY_WOW64_64KEY)?;
    key.set_raw_value(name, value)
}

/// A registry string the way Windows reads it: up to the first NUL, then
/// trimmed. Some installers write a NUL in the middle of `DisplayName`, and
/// the list and `--json` would carry it through.
fn clean_string(s: String) -> String {
    match s.find('\0') {
        Some(i) => s[..i].trim().to_string(),
        None => s.trim().to_string(),
    }
}

fn opt_string(key: &RegKey, name: &str) -> Option<String> {
    match key.get_value::<String, _>(name) {
        Ok(s) => {
            let s = clean_string(s);
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }
        Err(_) => None,
    }
}

fn opt_u32(key: &RegKey, name: &str) -> Option<u32> {
    key.get_value::<u32, _>(name).ok()
}

/// Build a [`Program`] from one Uninstall subkey. `None` for entries without
/// a `DisplayName` (patches, components, stubs).
fn read_program(source: RegistrySource, key_name: String, sub: &RegKey) -> Option<Program> {
    Some(read_entry(source, key_name, sub)).filter(|p| !p.display_name.is_empty())
}

/// The entry as it is, one without a `DisplayName` with an empty name.
fn read_entry(source: RegistrySource, key_name: String, sub: &RegKey) -> Program {
    let display_name = opt_string(sub, "DisplayName").unwrap_or_default();

    Program {
        registry_key: key_name,
        source,
        display_name,
        display_version: opt_string(sub, "DisplayVersion"),
        publisher: opt_string(sub, "Publisher"),
        install_date: opt_string(sub, "InstallDate").and_then(|d| util::parse_install_date(&d)),
        install_location: opt_string(sub, "InstallLocation"),
        display_icon: opt_string(sub, "DisplayIcon"),
        // A recorded size of zero is the installer saying nothing, not a
        // program that takes no space.
        estimated_size_kb: opt_u32(sub, "EstimatedSize").filter(|kb| *kb > 0),
        uninstall_string: opt_string(sub, "UninstallString"),
        quiet_uninstall_string: opt_string(sub, "QuietUninstallString"),
        url_info_about: opt_string(sub, "URLInfoAbout"),
        is_windows_installer: opt_u32(sub, "WindowsInstaller").unwrap_or(0) == 1,
        is_system_component: opt_u32(sub, "SystemComponent").unwrap_or(0) == 1,
    }
}

/// The entries without a name that record a folder. They are no programs to list, but what lies in their folder is somebody's.
pub fn nameless_entries() -> Vec<Program> {
    let mut entries = Vec::new();
    for source in SOURCES {
        if let Some(root) = open_read(source.hive, source.view.uninstall_base()) {
            entries.extend(entries_in(&root, source).filter(|p| p.display_name.is_empty()));
        }
    }
    entries.retain(|p| p.install_location.is_some() || p.uninstall_string.is_some());
    entries
}

fn entries_in(root: &RegKey, source: RegistrySource) -> impl Iterator<Item = Program> + '_ {
    root.enum_keys()
        .filter_map(Result::ok)
        .filter_map(move |key_name| {
            let sub = root
                .open_subkey_with_flags(&key_name, KEY_READ | KEY_WOW64_64KEY)
                .ok()?;
            Some(read_entry(source, key_name, &sub))
        })
}

/// The programs other people installed for their own accounts on this PC.
#[derive(Debug, Clone, Default)]
pub struct OtherAccounts {
    /// Each with the number of its account before its key, so that it is never taken for one of this account.
    pub programs: Vec<Program>,
    /// Somebody has an account here whose programs cannot be read: Windows has them open only while that person is signed in, and shows them only to an administrator.
    pub unread: bool,
}

/// Is this the entry of another account? Such an entry only says whose a folder is; it is never listed or removed.
pub fn of_another_account(p: &Program) -> bool {
    p.registry_key.contains('\\')
}

/// Is `sid` the number of a person's account, not of one Windows runs its services under?
pub(crate) fn is_a_persons(sid: &str) -> bool {
    let sid = sid.to_ascii_uppercase();
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")
}

/// Is `listed` this account's number `own`, or the second entry Windows keeps for it after its profile failed to load once?
fn is_own_number(listed: &str, own: &str) -> bool {
    let listed = listed.to_ascii_lowercase();
    listed.strip_suffix(".bak").unwrap_or(&listed) == own.to_ascii_lowercase()
}

/// What Windows' own setup leaves behind has the profile of a person and is nobody's.
fn is_a_setup_profile(profile: &std::path::Path) -> bool {
    let name = profile
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase());
    name.as_deref()
        .and_then(|n| n.strip_prefix("defaultuser"))
        .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
}

/// Read what the other accounts have installed. `own` is this account's number.
pub fn other_accounts(own: Option<&str>) -> OtherAccounts {
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let others = enum_subkeys(Hive::LocalMachine, LIST)
        .into_iter()
        .filter(|sid| is_a_persons(sid) && !own.is_some_and(|own| is_own_number(sid, own)))
        .filter(|sid| {
            let key = format!(r"{LIST}\{sid}");
            read_string(Hive::LocalMachine, &key, "ProfileImagePath")
                .map(|p| std::path::PathBuf::from(util::expand_env_vars(&p)))
                .is_some_and(|p| p.is_dir() && !is_a_setup_profile(&p))
        });
    read_accounts(&RegKey::predef(HKEY_USERS), others)
}

fn read_accounts(users: &RegKey, sids: impl Iterator<Item = String>) -> OtherAccounts {
    let source = RegistrySource::new(Hive::CurrentUser, RegistryView::Native64);
    let mut found = OtherAccounts::default();
    for sid in sids {
        let read = KEY_READ | KEY_WOW64_64KEY;
        let Ok(settings) = users.open_subkey_with_flags(&sid, read) else {
            found.unread = true;
            continue;
        };
        match settings.open_subkey_with_flags(source.view.uninstall_base(), read) {
            Ok(root) => {
                let named = entries_in(&root, source).filter(|p| !p.display_name.is_empty());
                found.programs.extend(named.map(|mut p| {
                    p.registry_key = format!(r"{sid}\{}", p.registry_key);
                    p
                }));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => found.unread = true,
        }
    }
    found
}

/// Every installed program across the three sources, sorted by name.
/// `include_system` also returns entries flagged `SystemComponent`, which the
/// Windows "Apps" list hides.
pub fn enumerate_installed_programs(include_system: bool) -> Vec<Program> {
    let mut programs = Vec::new();

    for source in SOURCES {
        let Some(root) = open_read(source.hive, source.view.uninstall_base()) else {
            continue;
        };
        for key_name in root.enum_keys().filter_map(Result::ok) {
            let Ok(sub) = root.open_subkey_with_flags(&key_name, KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            if let Some(program) = read_program(source, key_name, &sub) {
                if program.is_system_component && !include_system {
                    continue;
                }
                programs.push(program);
            }
        }
    }

    programs.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.display_version.cmp(&b.display_version))
    });
    programs
}

/// Every installed program, system components included, or an error when one of the three places cannot be read through. An entry that is gone again, or that this account may not open, is left out as in the list a person sees.
pub fn read_installed_programs() -> io::Result<Vec<Program>> {
    let mut programs = Vec::new();
    for source in SOURCES {
        let base = source.view.uninstall_base();
        let root =
            match predef(source.hive).open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY) {
                Ok(root) => root,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
        for key_name in root.enum_keys() {
            let key_name = key_name?;
            if let Ok(sub) = root.open_subkey_with_flags(&key_name, KEY_READ | KEY_WOW64_64KEY) {
                programs.extend(read_program(source, key_name, &sub));
            }
        }
    }
    Ok(programs)
}

/// Delete a key and everything beneath it. HKLM keys need elevation. The
/// parent is opened in the 64-bit view first, so the key that goes is the key
/// that was read: `RegDeleteTree` on its own follows the process's own view,
/// which would redirect a 32-bit build into `WOW6432Node`.
pub fn delete_key_tree(hive: Hive, subpath: &str) -> io::Result<()> {
    if is_shared_root_key(subpath) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to delete the shared key {}\\{subpath}",
                hive.short_name()
            ),
        ));
    }
    match subpath.rsplit_once('\\') {
        Some((parent, leaf)) => predef(hive)
            .open_subkey_with_flags(parent, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)?
            .delete_subkey_all(leaf),
        None => predef(hive).delete_subkey_all(subpath),
    }
}

/// What [`delete_key_tree`] refuses before it deletes anything: a shared key,
/// or a parent that may not be written.
pub fn check_deletable(hive: Hive, subpath: &str) -> io::Result<()> {
    if is_shared_root_key(subpath) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to delete the shared key {}\\{subpath}",
                hive.short_name()
            ),
        ));
    }
    if let Some((parent, _)) = subpath.rsplit_once('\\') {
        predef(hive).open_subkey_with_flags(parent, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)?;
    }
    Ok(())
}

/// Keys no removal may take whole: a hive's own top level, any path with an
/// empty part, and the keys every program shares. An empty name is the
/// dangerous one: Windows reads it as "everything in the parent", so
/// `SOFTWARE\` would empty all of `SOFTWARE`.
pub fn is_shared_root_key(subpath: &str) -> bool {
    const SHARED: &[&str] = &[
        r"SOFTWARE\Classes",
        r"SOFTWARE\Clients",
        r"SOFTWARE\Microsoft",
        r"SOFTWARE\Policies",
        r"SOFTWARE\RegisteredApplications",
        r"SOFTWARE\WOW6432Node",
        r"SOFTWARE\Microsoft\Windows",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        r"SOFTWARE\Classes\CLSID",
        r"SOFTWARE\Classes\Applications",
        r"SYSTEM\CurrentControlSet",
        r"SYSTEM\CurrentControlSet\Services",
        r"SYSTEM\ControlSet001",
        r"SYSTEM\ControlSet001\Services",
    ];
    #[cfg(test)]
    if subpath.eq_ignore_ascii_case(&test_shared_key()) {
        return true;
    }
    let parts: Vec<&str> = subpath.split('\\').collect();
    // The 32-bit view of a shared key is shared too.
    let native = parts
        .iter()
        .filter(|p| !p.eq_ignore_ascii_case("WOW6432Node"))
        .copied()
        .collect::<Vec<_>>()
        .join("\\");
    parts.len() < 2
        || parts.iter().any(|p| p.trim().is_empty())
        || SHARED
            .iter()
            .any(|k| k.eq_ignore_ascii_case(subpath) || k.eq_ignore_ascii_case(&native))
}

/// A key of this test run's own that is refused like a shared one, so no test reaches a real shared key.
#[cfg(test)]
pub(crate) fn test_shared_key() -> String {
    format!(r"Software\OxidizeSharedKeyTest{}", std::process::id())
}

/// True only when the key is genuinely not there. A key we may not open is
/// not an absent key, and must not be reported as one already gone.
pub fn key_absent(hive: Hive, subpath: &str) -> bool {
    matches!(
        predef(hive).open_subkey_with_flags(subpath, KEY_READ | KEY_WOW64_64KEY),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    )
}

/// Is the key there with nothing in it, no value and no key? One that cannot be read is not.
pub fn is_bare_key(hive: Hive, subpath: &str) -> bool {
    open_read(hive, subpath)
        .and_then(|key| key.query_info().ok())
        .is_some_and(|info| info.values == 0 && info.sub_keys == 0)
}

/// Delete a single value under `subpath`.
pub fn delete_value(hive: Hive, subpath: &str, value_name: &str) -> io::Result<()> {
    let key = predef(hive).open_subkey_with_flags(subpath, KEY_SET_VALUE | KEY_WOW64_64KEY)?;
    key.delete_value(value_name)
}

/// True if the key is there and holds neither subkeys nor values.
pub fn key_is_empty(hive: Hive, subpath: &str) -> bool {
    match open_read(hive, subpath) {
        Some(key) => key.enum_keys().next().is_none() && key.enum_values().next().is_none(),
        None => false,
    }
}

/// True only when the value is genuinely not there, the same way
/// [`key_absent`] answers for a key.
pub fn value_absent(hive: Hive, subpath: &str, value_name: &str) -> bool {
    match predef(hive).open_subkey_with_flags(subpath, KEY_READ | KEY_WOW64_64KEY) {
        Err(e) => e.kind() == io::ErrorKind::NotFound,
        Ok(key) => {
            matches!(key.get_raw_value(value_name), Err(e) if e.kind() == io::ErrorKind::NotFound)
        }
    }
}

/// Is what the value holds unknown: it cannot be read, or is no text? One that is not there holds nothing, and that is known.
pub fn text_unread(hive: Hive, subpath: &str, value_name: &str) -> bool {
    let text = read_raw_now(hive, subpath, value_name)
        .and_then(|raw| <String as winreg::types::FromRegValue>::from_reg_value(&raw));
    text.is_err() && !value_absent(hive, subpath, value_name)
}

pub fn value_exists(hive: Hive, subpath: &str, value_name: &str) -> bool {
    open_read(hive, subpath)
        .map(|k| k.get_raw_value(value_name).is_ok())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_other_accounts_installed_is_read_or_said_to_be_unread() {
        let root = r"Software\OxidizeOtherAccountsTest";
        struct Gone(&'static str);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = predef(Hive::CurrentUser).delete_subkey_all(self.0);
            }
        }
        let _gone = Gone(root);
        let hkcu = predef(Hive::CurrentUser);
        let (users, _) = hkcu.create_subkey(root).unwrap();
        let entry = format!(r"mara\{}\quill", RegistryView::Native64.uninstall_base());
        let (entry, _) = users.create_subkey(entry).unwrap();
        entry.set_value("DisplayName", &"Quill").unwrap();
        users.create_subkey("noel").unwrap();
        let read = |sids: &[&str]| read_accounts(&users, sids.iter().map(|s| s.to_string()));
        let found = read(&["mara", "noel"]);
        assert!(!found.unread);
        assert_eq!(found.programs.len(), 1);
        assert_eq!(found.programs[0].registry_key, r"mara\quill");
        assert!(of_another_account(&found.programs[0]));
        // Not signed in: its settings are not open.
        assert!(read(&["mara", "away"]).unread);
    }

    #[test]
    fn a_value_that_is_no_text_is_unread_and_a_missing_or_empty_one_is_not() {
        let root = format!(r"Software\OxidizeTextUnreadTest{}", std::process::id());
        let (key, _) = predef(Hive::CurrentUser).create_subkey(&root).unwrap();
        key.set_value("Number", &7u32).unwrap();
        key.set_value("Text", &r"C:\Lumen").unwrap();
        key.set_value("Empty", &"").unwrap();
        let unread =
            ["Number", "Text", "Empty", "Gone"].map(|v| text_unread(Hive::CurrentUser, &root, v));
        let no_key = text_unread(Hive::CurrentUser, &format!(r"{root}\None"), "Path");
        predef(Hive::CurrentUser).delete_subkey_all(&root).unwrap();
        assert_eq!(unread, [true, false, false, false]);
        assert!(!no_key);
    }

    #[test]
    fn only_the_account_of_a_person_counts_as_somebody() {
        let own = "S-1-5-21-1-2-3-1001";
        assert!(is_own_number(own, own) && is_own_number("S-1-5-21-1-2-3-1001.bak", own));
        assert!(!is_own_number("S-1-5-21-1-2-3-1002.bak", own));
        for (sid, person) in [
            ("S-1-5-21-1-2-3-1001", true),
            ("S-1-12-1-1-2-3-4", true),
            ("S-1-5-18", false),
            ("S-1-5-80-1-2-3", false),
            ("S-1-5-82-1-2-3", false),
        ] {
            assert_eq!(is_a_persons(sid), person, "{sid}");
        }
        let setup = |name: &str| is_a_setup_profile(&std::path::Path::new("Users").join(name));
        assert!(setup("defaultuser0") && setup("defaultuser100000"));
        assert!(!setup("mara") && !setup("defaultuserin"));
    }

    #[test]
    fn a_shared_or_empty_key_is_never_deleted_whole() {
        for key in [
            "",
            "SOFTWARE",
            r"SOFTWARE\",
            r"SOFTWARE\\Vendor",
            r"SOFTWARE\Vendor\",
            r"software\microsoft",
            r"SOFTWARE\Classes",
            r"SOFTWARE\WOW6432Node",
            r"SYSTEM\CurrentControlSet\Services",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ] {
            assert!(is_shared_root_key(key), "{key:?}");
        }
        for key in [
            r"SOFTWARE\Example Vendor",
            r"SOFTWARE\Example Vendor\Example Product",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Example",
            r"SYSTEM\CurrentControlSet\Services\ExampleService",
        ] {
            assert!(!is_shared_root_key(key), "{key:?}");
        }
    }

    #[test]
    fn every_shared_key_is_refused_in_both_views() {
        // Written out here, so a key dropped from the list fails.
        for (native, wow) in [
            (r"SOFTWARE\Classes", Some(r"SOFTWARE\WOW6432Node\Classes")),
            (r"SOFTWARE\Clients", Some(r"SOFTWARE\WOW6432Node\Clients")),
            (
                r"SOFTWARE\Microsoft",
                Some(r"SOFTWARE\WOW6432Node\Microsoft"),
            ),
            (r"SOFTWARE\Policies", Some(r"SOFTWARE\WOW6432Node\Policies")),
            (
                r"SOFTWARE\RegisteredApplications",
                Some(r"SOFTWARE\WOW6432Node\RegisteredApplications"),
            ),
            (r"SOFTWARE\WOW6432Node", None),
            (
                r"SOFTWARE\Microsoft\Windows",
                Some(r"SOFTWARE\WOW6432Node\Microsoft\Windows"),
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                Some(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"),
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                Some(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                Some(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                Some(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                Some(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"),
            ),
            (
                r"SOFTWARE\Classes\CLSID",
                Some(r"SOFTWARE\Classes\WOW6432Node\CLSID"),
            ),
            (
                r"SOFTWARE\Classes\Applications",
                Some(r"SOFTWARE\Classes\WOW6432Node\Applications"),
            ),
            (r"SYSTEM\CurrentControlSet", None),
            (r"SYSTEM\CurrentControlSet\Services", None),
            (r"SYSTEM\ControlSet001", None),
            (r"SYSTEM\ControlSet001\Services", None),
        ] {
            assert!(is_shared_root_key(native), "{native:?}");
            if let Some(wow) = wow {
                assert!(is_shared_root_key(wow), "{wow:?}");
            }
        }
        for key in [
            r"SOFTWARE\Policies\Example Vendor",
            r"SOFTWARE\Microsoft\Windows\Example",
            r"SOFTWARE\Classes\Applications\example.exe",
            r"SYSTEM\CurrentControlSet\Example",
            r"SYSTEM\ControlSet001\Example",
            r"SYSTEM\ControlSet001\Services\ExampleService",
        ] {
            assert!(!is_shared_root_key(key), "{key:?}");
        }
    }

    #[test]
    fn a_part_made_only_of_spaces_counts_as_empty() {
        for key in [r"SOFTWARE\ \Vendor", r"SOFTWARE\Vendor\  "] {
            assert!(is_shared_root_key(key), "{key:?}");
        }
    }

    #[test]
    fn the_32_bit_view_of_a_shared_key_is_shared_too() {
        for key in [
            r"SOFTWARE\WOW6432Node\Microsoft",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\App Paths",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Clients",
            r"SOFTWARE\WOW6432Node\RegisteredApplications",
            r"SOFTWARE\WOW6432Node\Classes\CLSID",
            r"SOFTWARE\Classes\WOW6432Node",
            r"SOFTWARE\Classes\WOW6432Node\CLSID",
        ] {
            assert!(is_shared_root_key(key), "{key:?}");
        }
        for key in [
            r"SOFTWARE\WOW6432Node\Example Vendor",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Example",
            r"SOFTWARE\Classes\WOW6432Node\CLSID\{00000000-0000-0000-0000-0000000000E1}",
        ] {
            assert!(!is_shared_root_key(key), "{key:?}");
        }
    }

    #[test]
    fn a_key_path_ending_in_a_separator_deletes_nothing() {
        let test = format!(r"Software\OxidizeEmptyLeafTest{}", std::process::id());
        let child = format!(r"{test}\Child");
        let (key, _) = predef(Hive::CurrentUser).create_subkey(&child).unwrap();
        key.set_value("kept", &"yes").unwrap();
        drop(key);

        // Windows would read the empty last part as "everything in here".
        let err = delete_key_tree(Hive::CurrentUser, &format!(r"{test}\")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // The whole hive is refused by the rule, asked by itself: a slip there would empty the user's HKCU.
        assert!(is_shared_root_key(""));
        assert!(check_deletable(Hive::CurrentUser, "").is_err());
        assert!(!key_absent(Hive::CurrentUser, &child));

        delete_key_tree(Hive::CurrentUser, &test).unwrap();
        assert!(key_absent(Hive::CurrentUser, &test));
    }
}
