//! Leftovers that point at a program from outside its own folders and keys:
//! link types and their permission to open without asking, shortcuts, temp
//! folders and the uninstall entries of its parts. Where a command or a
//! shortcut leads counts before its name.

use std::fs;
use std::path::{Path, PathBuf};

use super::{
    carries_brand, dir_contains, env_dir, exe_missing, fs_denied, is_brand_name, is_exact_product,
    is_product_name, locate_exe, matches_publisher, named_path_confidence, norm_path_key,
    own_install_folder, owned_folders, path_names_product, path_within_shared_dir,
    push_dir_leftover, score_product, Snapshot,
};
use crate::model::{Confidence, Hive, Leftover, LeftoverKind, Program, ScanTarget};
use crate::{lnk, registry, system, util};

/// Where each hive keeps its own classes. The machine's `Classes` key is the
/// same for 32-bit and 64-bit programs, so one read covers both.
const CLASSES_ROOTS: [(Hive, &str); 2] = [
    (Hive::CurrentUser, r"Software\Classes"),
    (Hive::LocalMachine, r"SOFTWARE\Classes"),
];

/// Where Windows records the handler picked for a link type.
const URL_CHOICES: &str = r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations";

/// Where a link type is marked to open without asking first: for the user,
/// and for the machine in both views.
const OPEN_WITHOUT_ASKING: [(Hive, &str); 3] = [
    (
        Hive::CurrentUser,
        r"Software\Microsoft\Internet Explorer\ProtocolExecute",
    ),
    (
        Hive::LocalMachine,
        r"SOFTWARE\Microsoft\Internet Explorer\ProtocolExecute",
    ),
    (
        Hive::LocalMachine,
        r"SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\ProtocolExecute",
    ),
];

/// Link types every program can open, and Windows' own.
const SHARED_SCHEMES: &[&str] = &[
    "about",
    "callto",
    "feed",
    "feeds",
    "file",
    "ftp",
    "ftps",
    "http",
    "https",
    "irc",
    "ircs",
    "javascript",
    "ldap",
    "lpa",
    "magnet",
    "mailto",
    "mms",
    "news",
    "nntp",
    "res",
    "search",
    "search-ms",
    "shell",
    "sip",
    "sips",
    "sms",
    "snews",
    "tbauth",
    "tel",
    "telnet",
    "vbscript",
    "webcal",
    "webcals",
    "wifi",
    "wpc",
    "xmpp",
];

/// How Windows' own link types begin: `ms-settings`, `microsoft-edge`,
/// `windows.tbauth`.
const SHARED_SCHEME_PREFIXES: &[&str] = &["ms-", "microsoft", "windows"];

/// Can this be the name of a link type such as `example-player://`? File
/// types (`.txt`) and class ids (`{...}`) cannot, which skips most of the
/// thousands of keys under `Classes` without opening them.
fn scheme_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Does a handler's command run something of the program's? A command into
/// the install folder does, and so does one whose file is gone from a path
/// that names the product. Whatever runs from the Windows folder is never a
/// program's, whoever registered it.
fn match_handler(command: &str, target: &ScanTarget, inside: &str) -> Option<(Confidence, String)> {
    let exe = system::command_exe(command)?;
    if system::in_windows_dir(&exe) {
        return None;
    }
    let exe = locate_exe(&exe);
    if system::in_windows_dir(&exe) {
        return None;
    }
    if exe.is_absolute()
        && owned_folders(target)
            .iter()
            .any(|dir| system::path_under(&exe, dir))
    {
        return Some((Confidence::High, inside.to_string()));
    }
    if exe_missing(&exe) && path_names_product(&exe, target) {
        let conf = named_path_confidence(&exe, target);
        return Some((conf, "points to a missing file".to_string()));
    }
    None
}

/// A link type or shortcut that did not match on its own, and the file it
/// leads to. It still goes when that file is in a folder the scan removes.
pub(super) struct Pointer {
    what: Pointee,
    to: PathBuf,
    /// Other files its command names by full path, such as the document a
    /// shared runtime opens. Any of them outside the removed folders makes
    /// it someone else's.
    args: Vec<PathBuf>,
}

enum Pointee {
    Link {
        hive: Hive,
        key: String,
        scheme: String,
    },
    Shortcut {
        path: PathBuf,
        size: Option<u64>,
    },
}

/// The link types and shortcuts that lead into `dirs`, the folders that go
/// with the program, but not into another program's install folder: once
/// those folders are gone they lead nowhere. Whatever they are called, a
/// sibling product's shortcut or link type into the vendor's folder goes too.
pub(super) fn into_removed(
    pointers: Vec<Pointer>,
    dirs: &[PathBuf],
    other_installs: &[PathBuf],
) -> Vec<Leftover> {
    let inside = |p: &Path, list: &[PathBuf]| list.iter().any(|d| system::path_under(p, d));
    pointers
        .into_iter()
        .filter(|p| {
            inside(&p.to, dirs)
                && !inside(&p.to, other_installs)
                && p.args.iter().all(|a| inside(a, dirs))
        })
        .filter_map(|p| match p.what {
            Pointee::Link { hive, key, scheme } => (!shared_scheme(&scheme)).then(|| {
                Leftover::reg_key(
                    hive,
                    key,
                    Confidence::High,
                    "link handler into a folder that goes with the program",
                )
            }),
            // One inside a folder that goes, goes with it.
            Pointee::Shortcut { path, .. } if inside(&path, dirs) => None,
            Pointee::Shortcut { path, size } => Some(Leftover::fs(
                LeftoverKind::File,
                path,
                Confidence::High,
                "shortcut into a folder that goes with the program",
                size,
                false,
            )),
        })
        .collect()
}

/// Match the command of a link type's handler.
fn match_link_handler(command: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    match_handler(command, target, "link handler inside the install folder")
}

/// Is this a link type every program can open, or one of Windows' own?
fn well_known_scheme(scheme: &str) -> bool {
    let lower = scheme.to_ascii_lowercase();
    SHARED_SCHEMES.contains(&lower.as_str())
        || SHARED_SCHEME_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Is this link type shared: well known, or with a handler choice recorded
/// for it? Windows keeps one for the types several programs can open, such
/// as web and mail links. Such a key is the machine's, whatever its command
/// runs now.
fn shared_scheme(scheme: &str) -> bool {
    well_known_scheme(scheme)
        || registry::key_exists(Hive::CurrentUser, &format!(r"{URL_CHOICES}\{scheme}"))
}

/// Link types whose handler runs the program: the whole key of each. Only
/// keys that carry `URL Protocol` are link types, and only theirs have their
/// command read. The others that run a file by its full path come back as
/// pointers.
pub(super) fn scan_link_handlers(target: &ScanTarget) -> (Vec<Leftover>, Vec<Pointer>) {
    let mut out = Vec::new();
    let mut pointers = Vec::new();
    for (hive, base) in CLASSES_ROOTS {
        for scheme in registry::enum_subkeys(hive, base) {
            if !scheme_name(&scheme) {
                continue;
            }
            let key = format!(r"{base}\{scheme}");
            if !registry::value_exists(hive, &key, "URL Protocol") {
                continue;
            }
            let command = registry::read_string(hive, &format!(r"{key}\shell\open\command"), "");
            let Some(command) = command else {
                continue;
            };
            let Some((conf, reason)) = match_link_handler(&command, target) else {
                if let Some(to) = system::command_exe(&command)
                    .map(|exe| locate_exe(&exe))
                    .filter(|exe| exe.is_absolute() && !system::in_windows_dir(exe))
                {
                    let args = util::split_command_line(&util::expand_env_vars(&command))
                        .into_iter()
                        .skip(1)
                        .map(PathBuf::from)
                        .filter(|a| a.is_absolute())
                        .collect();
                    pointers.push(Pointer {
                        what: Pointee::Link { hive, key, scheme },
                        to,
                        args,
                    });
                }
                continue;
            };
            if !shared_scheme(&scheme) {
                out.push(Leftover::reg_key(hive, key, conf, reason));
            }
        }
    }
    (out, pointers)
}

/// A link type's entry under `OPEN_WITHOUT_ASKING`.
struct Allowed {
    hive: Hive,
    key: String,
    scheme: String,
}

/// Is a link type named after the program, and how sure: the vendor's word
/// with nothing else of theirs installed is High, the product's name alone
/// Medium. The word has to name the publisher (see `proving_brand`).
fn scheme_names_program(scheme: &str, target: &ScanTarget) -> Option<Confidence> {
    let brand = super::proving_brand(target).is_some_and(|brand| {
        carries_brand(scheme, brand) && super::brand_proves_name(brand, target)
    });
    if brand {
        Some(Confidence::High)
    } else {
        (is_product_name(scheme, target) && super::stands_alone(scheme, target))
            .then_some(Confidence::Medium)
    }
}

/// The entries that let a link type open without asking, once the link type
/// is gone. `handlers` are the keys of the link types that are there now and
/// `items` what the scan removes. An entry goes when every handler of its
/// link type goes, at the least sure of their levels, or when its link type
/// has no handler left and is named after the program. A shared link type's
/// entry stays.
fn allowed_leftovers(
    allowed: Vec<Allowed>,
    handlers: &[(Hive, String)],
    items: &[Leftover],
    target: &ScanTarget,
) -> Vec<Leftover> {
    let going = |hive: Hive, key: &str| {
        items
            .iter()
            .filter(|l| {
                l.kind == LeftoverKind::RegistryKey
                    && l.hive == Some(hive)
                    && l.subpath
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(key))
            })
            .map(|l| l.confidence)
            .min()
    };
    allowed
        .into_iter()
        .filter(|a| !shared_scheme(&a.scheme))
        .filter_map(|a| {
            let mut levels = Vec::new();
            for (hive, key) in handlers {
                let scheme = key.rsplit('\\').next().unwrap_or(key);
                if scheme.eq_ignore_ascii_case(&a.scheme) {
                    // A handler that stays still opens it.
                    levels.push(going(*hive, key)?);
                }
            }
            let (conf, reason) = match levels.into_iter().max() {
                Some(conf) => (conf, "lets the program's link type open without asking"),
                None => (
                    // The machine's entry serves every account's programs of the vendor.
                    match scheme_names_program(&a.scheme, target)? {
                        Confidence::High
                            if a.hive == Hive::LocalMachine && target.others_unread =>
                        {
                            Confidence::Medium
                        }
                        conf => conf,
                    },
                    "lets the program's link type open without asking, its handler is gone",
                ),
            };
            Some(Leftover::reg_key(a.hive, a.key, conf, reason))
        })
        .collect()
}

/// The entries that let one of the program's link types open without asking:
/// those of a link type whose handlers all go with `items`, the scan's
/// findings, and those of a link type named after the program that has no
/// handler left.
pub(super) fn scan_allowed_link_types(items: &[Leftover], target: &ScanTarget) -> Vec<Leftover> {
    let allowed: Vec<Allowed> = OPEN_WITHOUT_ASKING
        .into_iter()
        .flat_map(|(hive, base)| {
            registry::enum_subkeys(hive, base)
                .into_iter()
                .filter(|s| scheme_name(s))
                .map(move |scheme| Allowed {
                    hive,
                    key: format!(r"{base}\{scheme}"),
                    scheme,
                })
        })
        .collect();
    let mut schemes: Vec<String> = allowed
        .iter()
        .map(|a| a.scheme.to_ascii_lowercase())
        .collect();
    schemes.sort();
    schemes.dedup();
    let mut handlers = Vec::new();
    for scheme in &schemes {
        for (hive, base) in CLASSES_ROOTS {
            let key = format!(r"{base}\{scheme}");
            if registry::value_exists(hive, &key, "URL Protocol") {
                handlers.push((hive, key));
            }
        }
    }
    allowed_leftovers(allowed, &handlers, items, target)
}

/// Can this be a program's own file type class? Programs name theirs
/// `Vendor.Type`, often with a version (`ExamplePlayer.Project.2`). Windows'
/// shared classes (`Folder`, `Directory`, `*`, `exefile` ...) have no dot and
/// hold every program's verbs, so they never count; nor do extensions and
/// class ids.
fn file_type_name(name: &str) -> bool {
    !name.starts_with('.')
        && !name.starts_with('{')
        && name
            .split_once('.')
            .is_some_and(|(head, tail)| !head.is_empty() && !tail.is_empty())
}

/// Match the open command of a file type or an open-with entry.
fn match_opener(command: &str, target: &ScanTarget, inside: &str) -> Option<(Confidence, String)> {
    match_handler(command, target, inside)
}

/// The file types the program opens: each class named after the product
/// whose open command runs from its install folder, its open-with entry under
/// `Applications`, and the extensions' `OpenWithProgids` values that name one
/// of those classes. The extension keys themselves are shared and stay.
pub(super) fn scan_file_types(target: &ScanTarget) -> Vec<Leftover> {
    let mut out = Vec::new();
    for (hive, base) in CLASSES_ROOTS {
        let children = registry::enum_subkeys(hive, base);
        let mut ours: Vec<(String, Confidence)> = Vec::new();
        for name in &children {
            // Only classes named after the product have their command read:
            // reading every class would take seconds.
            if !file_type_name(name) || score_product(name, target).is_none() {
                continue;
            }
            let key = format!(r"{base}\{name}");
            // A link type is the link handler step's.
            if registry::value_exists(hive, &key, "URL Protocol") {
                continue;
            }
            let command = registry::read_string(hive, &format!(r"{key}\shell\open\command"), "");
            if let Some((conf, reason)) = command
                .as_deref()
                .and_then(|c| match_opener(c, target, "file type opened from the install folder"))
            {
                out.push(Leftover::reg_key(hive, key, conf, reason));
                ours.push((name.clone(), conf));
            }
        }

        let apps = format!(r"{base}\Applications");
        for exe in registry::enum_subkeys(hive, &apps) {
            if !target.exe_names.contains(&exe.to_lowercase()) {
                continue;
            }
            let key = format!(r"{apps}\{exe}");
            let command = registry::read_string(hive, &format!(r"{key}\shell\open\command"), "");
            if let Some((conf, reason)) = command
                .as_deref()
                .and_then(|c| match_opener(c, target, "open-with entry inside the install folder"))
            {
                out.push(Leftover::reg_key(hive, key, conf, reason));
            }
        }

        if ours.is_empty() {
            continue;
        }
        for ext in children.iter().filter(|n| n.starts_with('.')) {
            let sub = format!(r"{base}\{ext}\OpenWithProgids");
            let Some(key) = registry::open_read(hive, &sub) else {
                continue;
            };
            for (value, _) in key.enum_values().flatten() {
                // As sure as the file type it names.
                let class = ours.iter().find(|(p, _)| p.eq_ignore_ascii_case(&value));
                if let Some(&(_, conf)) = class {
                    out.push(Leftover::reg_value(
                        hive,
                        sub.clone(),
                        value,
                        conf,
                        "opens with the program's file type",
                    ));
                }
            }
        }
    }
    out
}

/// The folders whose shortcuts are read: the Start menu of the user and of
/// the machine, and the desktop of both.
fn shortcut_roots() -> Vec<PathBuf> {
    const START_MENU: &str = r"Microsoft\Windows\Start Menu\Programs";
    [
        env_dir("APPDATA").map(|p| p.join(START_MENU)),
        env_dir("ProgramData").map(|p| p.join(START_MENU)),
        env_dir("USERPROFILE").map(|p| p.join("Desktop")),
        env_dir("PUBLIC").map(|p| p.join("Desktop")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Does a shortcut lead into the program's folders, or to a file that is
/// gone from a path that names the product? Its file name says nothing
/// here, so a shortcut called "Start" is found as well.
fn match_shortcut(link_target: &Path, target: &ScanTarget) -> Option<(Confidence, String)> {
    if !link_target.is_absolute() || system::in_windows_dir(link_target) {
        return None;
    }
    if owned_folders(target)
        .iter()
        .any(|dir| system::path_under(link_target, dir))
    {
        return Some((Confidence::High, "shortcut to the program".to_string()));
    }
    // A file on a drive that is not there now is not gone.
    (exe_missing(link_target)
        && system::volume_available(link_target)
        && path_names_product(link_target, target))
    .then(|| {
        (
            named_path_confidence(link_target, target),
            "shortcut to a missing file".to_string(),
        )
    })
}

/// Shortcuts in `root` and in its subfolders two levels down whose target is
/// the program's. A subfolder whose name marks a shared place is not
/// entered. The other shortcuts with a full path come back as pointers.
fn scan_shortcuts_in(
    root: &Path,
    target: &ScanTarget,
    out: &mut Vec<Leftover>,
    pointers: &mut Vec<Pointer>,
) {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            let path = entry.path();
            if ft.is_dir() {
                let shared = path
                    .strip_prefix(root)
                    .map(path_within_shared_dir)
                    .unwrap_or(true);
                if depth < 2 && !shared {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            let is_link = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            if !ft.is_file() || !is_link {
                continue;
            }
            let Some(link_target) = lnk::target_of(&path) else {
                continue;
            };
            let size = entry.metadata().map(|m| m.len()).ok();
            if let Some((conf, reason)) = match_shortcut(&link_target, target) {
                out.push(Leftover::fs(
                    LeftoverKind::File,
                    path,
                    conf,
                    reason,
                    size,
                    false,
                ));
            } else if link_target.is_absolute() && !system::in_windows_dir(&link_target) {
                pointers.push(Pointer {
                    what: Pointee::Shortcut { path, size },
                    to: link_target,
                    args: Vec::new(),
                });
            }
        }
    }
}

/// Shortcuts in the Start menu and on the desktop that lead into the
/// program's folders, whatever they are called, and the others as pointers.
pub(super) fn scan_shortcuts(target: &ScanTarget) -> (Vec<Leftover>, Vec<Pointer>) {
    let mut out = Vec::new();
    let mut pointers = Vec::new();
    for root in shortcut_roots() {
        scan_shortcuts_in(&root, target, &mut out, &mut pointers);
    }
    (out, pointers)
}

/// Folders in `root` named after the product. Only a folder named exactly
/// like it is sure to be its own; any other match is likely at most, since
/// installers and updaters unpack under all kinds of names. A folder another
/// program is installed in stays.
fn scan_temp_dir(root: &Path, target: &ScanTarget, snap: &Snapshot) -> Vec<Leftover> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return out;
    };
    let others = snap.others_folders(target.registry.as_ref());
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if fs_denied(&name) {
            continue;
        }
        let path = entry.path();
        let key = norm_path_key(&path);
        let holds_install = others
            .iter()
            .chain(target.install_location.as_ref())
            .any(|o| dir_contains(&key, &norm_path_key(o)));
        if holds_install {
            continue;
        }
        // The vendor's own temp folder, with nothing else of theirs installed.
        if is_brand_name(&name, target) {
            super::push_vendor_folder(
                &path,
                target,
                &others,
                target.name_in_use,
                "the vendor's temp folder, nothing else of theirs is installed",
                &mut out,
                snap.roots(),
            );
            continue;
        }
        // A folder named after the vendor rather than the product is not the
        // product's, here as everywhere else.
        if matches_publisher(&name, target) && !is_exact_product(&name, target) {
            continue;
        }
        // The name alone, so never High. A part of the name beside a short word of somebody else's is nothing here, where every program puts folders; among the data folders it still counts, so that the uninstaller stops for a listed one.
        let stands = super::stands_alone(&name, target);
        let strange = || {
            let maker = target.publisher.as_deref().unwrap_or_default();
            super::rules::short_strange_word(&name, [target.display_name.as_str(), maker])
        };
        if !stands && strange() {
            continue;
        }
        let hit = score_product(&name, target)
            .map(|hit| super::graded(hit, stands, target))
            .map(|(conf, reason)| (conf, format!("{reason}, in the temp folder")));
        if let Some((conf, reason)) = hit {
            push_dir_leftover(&mut out, path, conf, reason, snap.roots());
        }
    }
    out
}

/// The program's folders in the user's temp folder.
pub(super) fn scan_temp_folders(target: &ScanTarget, snap: &Snapshot) -> Vec<Leftover> {
    match env_dir("LOCALAPPDATA") {
        Some(local) => scan_temp_dir(&local.join("Temp"), target, snap),
        None => Vec::new(),
    }
}

/// Is another uninstall entry a broken part of the program? It has to point
/// into the install folder, by its uninstaller, icon or recorded folder, and
/// its uninstaller has to be gone. An entry whose uninstaller is still there
/// can still remove what it installed, so it stays.
fn stale_uninstall_entry(
    entry: &Program,
    loc: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Option<(Confidence, String)> {
    let as_path = |s: &str| PathBuf::from(util::expand_env_vars(s).trim().trim_matches('"'));
    let uninstaller = locate_exe(&system::command_exe(entry.uninstall_string.as_deref()?)?);
    if !uninstaller.is_absolute()
        || system::in_windows_dir(&uninstaller)
        || exists(&uninstaller)
        || !system::volume_available(&uninstaller)
    {
        return None;
    }
    let icon = entry
        .display_icon
        .as_deref()
        .map(|i| as_path(i.split(',').next().unwrap_or(i)));
    let folder = entry.install_location.as_deref().map(as_path);
    // A folder of its own that is still there: the program is installed, only its uninstaller is gone.
    let has_its_own = folder
        .as_deref()
        .is_some_and(|f| f.is_absolute() && !system::path_under(f, loc) && exists(f));
    let points_in = [Some(uninstaller), icon, folder]
        .into_iter()
        .flatten()
        .any(|p| p.is_absolute() && system::path_under(&p, loc));
    points_in.then(|| {
        (
            if has_its_own {
                Confidence::Medium
            } else {
                Confidence::High
            },
            "uninstall entry pointing to a missing file".to_string(),
        )
    })
}

/// Other uninstall entries left pointing into the program's folder with
/// their uninstaller gone.
pub(super) fn scan_stale_uninstall_entries(target: &ScanTarget, snap: &Snapshot) -> Vec<Leftover> {
    let Some(loc) = own_install_folder(target) else {
        return Vec::new();
    };
    snap.programs()
        .iter()
        .filter(|p| !registry::of_another_account(p))
        .filter(|p| {
            target
                .registry
                .as_ref()
                .is_none_or(|(key, source)| !(p.registry_key == *key && p.source == *source))
        })
        .filter_map(|p| {
            // A file behind a link into a drive that is not there is no missing file.
            let (conf, reason) = stale_uninstall_entry(p, loc, |f| !system::is_missing(f))?;
            let subpath = format!(r"{}\{}", p.source.view.uninstall_base(), p.registry_key);
            Some(Leftover::reg_key(p.source.hive, subpath, conf, reason))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::name_target;

    #[test]
    fn a_word_of_the_programs_name_is_no_brand_for_a_link_type() {
        for publisher in ["Nordlicht Labs", "Nordlicht Backup GmbH", "Backupland GmbH"] {
            let mut t = name_target("Backup Wizard", Some(publisher));
            t.brand = Some("backup".to_string());
            t.brand_alone = true;
            assert_ne!(
                scheme_names_program("backup", &t),
                Some(Confidence::High),
                "{publisher}"
            );
        }
        let mut t = name_target("Backup Wizard", Some("Nordlicht Labs"));
        t.brand = Some("nordlicht".to_string());
        t.brand_alone = true;
        assert_eq!(
            scheme_names_program("nordlicht", &t),
            Some(Confidence::High)
        );
    }

    const HOME: &str = r"C:\Program Files\Quillmark";

    fn quillmark(install: Option<&str>) -> ScanTarget {
        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = install.map(PathBuf::from);
        t
    }

    /// A shortcut file that points to `path`, with only a header and the
    /// LinkInfo that holds the local path.
    fn shortcut_bytes(path: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(0x4Cu32.to_le_bytes());
        bytes.extend([
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        bytes.extend(0x2u32.to_le_bytes());
        bytes.resize(76, 0);

        let volume: Vec<u8> = [0x11u32, 3, 0, 0x10]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .chain([0])
            .collect();
        let base_at = 0x1C + volume.len();
        let suffix_at = base_at + path.len() + 1;
        let size = suffix_at + 1;
        for field in [size, 0x1C, 1, 0x1C, base_at, 0, suffix_at] {
            bytes.extend(u32::try_from(field).unwrap().to_le_bytes());
        }
        bytes.extend(&volume);
        bytes.extend(path.as_bytes());
        bytes.extend([0, 0]);
        bytes.extend([0, 0, 0, 0]);
        bytes
    }

    /// An install folder no machine has, so that its files are missing.
    fn unique_home() -> String {
        use std::hash::{BuildHasher, Hasher};
        let n = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        format!(r"{HOME} {n:016x}")
    }

    #[test]
    fn a_shortcut_into_the_install_folder_is_the_programs_whatever_its_name() {
        let root = crate::backup::TestDir::new("oxidize_shortcut_test");
        let deep = root.join(r"Tools\Group");
        let too_deep = deep.join("Deeper");
        fs::create_dir_all(&too_deep).unwrap();
        let home = unique_home();
        let ours = format!(r"{home}\quillmark.exe");
        let write = |dir: &Path, name: &str, to: &str| {
            fs::write(dir.join(name), shortcut_bytes(to)).unwrap();
        };
        write(&root, "Start.lnk", &ours);
        write(&deep, "Writer.lnk", &ours);
        write(&too_deep, "Hidden.lnk", &ours);
        write(&root, "Other.lnk", r"C:\Program Files\Other Tool\tool.exe");
        write(&root, "Quillmark.txt", &ours);

        let names = |out: &[Leftover]| {
            let mut found: Vec<String> = out
                .iter()
                .map(|l| {
                    Path::new(&l.path)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .to_string()
                })
                .collect();
            found.sort();
            found
        };
        let mut out = Vec::new();
        let mut pointers = Vec::new();
        scan_shortcuts_in(&root, &quillmark(Some(&home)), &mut out, &mut pointers);
        assert_eq!(names(&out), ["Start.lnk", "Writer.lnk"]);
        assert!(out
            .iter()
            .all(|l| l.confidence == Confidence::High && l.reason == "shortcut to the program"));
        // The other one is kept as a pointer, in case its folder goes.
        assert_eq!(pointers.len(), 1);
        assert_eq!(
            pointers[0].to,
            Path::new(r"C:\Program Files\Other Tool\tool.exe")
        );

        // Without a recorded folder, a shortcut still names the product by
        // the path of a file that is gone.
        let mut out = Vec::new();
        scan_shortcuts_in(&root, &quillmark(None), &mut out, &mut Vec::new());
        assert_eq!(names(&out), ["Start.lnk", "Writer.lnk"]);
        assert!(out.iter().all(|l| l.reason == "shortcut to a missing file"));
    }

    #[test]
    fn a_shortcut_to_windows_is_never_the_programs() {
        let windows = system::windows_dir();
        let mut t = quillmark(None);
        t.install_location = Some(windows.clone());
        assert!(match_shortcut(&windows.join("notepad.exe"), &t).is_none());
        let t = quillmark(Some(HOME));
        assert!(match_shortcut(Path::new("quillmark.exe"), &t).is_none());
        assert!(match_shortcut(&Path::new(HOME).join("quillmark.exe"), &t).is_some());
    }

    #[test]
    fn a_temp_folder_is_sure_only_when_named_exactly_like_the_product() {
        let root = crate::backup::TestDir::new("oxidize_temp_test");
        for folder in [
            "Quillmark",
            "Quillmark Setup 2",
            "Other Tool",
            "quillmark.log",
        ] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        fs::create_dir_all(root.join(r"Shared Quillmark Cache\Example Studio Tool")).unwrap();
        fs::write(root.join("quillmark.tmp"), b"").unwrap();

        let snap = Snapshot::with_programs(Vec::new());
        let t = quillmark(Some(HOME));
        let mut found: Vec<(String, Confidence)> = scan_temp_dir(&root, &t, &snap)
            .into_iter()
            .map(|l| {
                let name = Path::new(&l.path).file_name().unwrap().to_string_lossy();
                (name.to_string(), l.confidence)
            })
            .collect();
        found.sort();
        // The exact name alone is only Medium.
        assert!(found.contains(&("Quillmark".to_string(), Confidence::Medium)));
        assert!(found.contains(&("Quillmark Setup 2".to_string(), Confidence::Medium)));
        assert!(!found
            .iter()
            .any(|(n, _)| n == "Other Tool" || n == "quillmark.tmp"));

        // A folder another program is installed in is left alone.
        let holder = root.join("Shared Quillmark Cache");
        let mut entry = crate::model::Program {
            registry_key: "Example Studio Tool".to_string(),
            source: crate::model::RegistrySource::new(
                Hive::CurrentUser,
                crate::model::RegistryView::Native64,
            ),
            display_name: "Example Studio Tool".to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: Some(holder.join("Example Studio Tool").display().to_string()),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        };
        let snap = Snapshot::with_programs(vec![entry.clone()]);
        let found = scan_temp_dir(&root, &t, &snap);
        assert!(
            !found.iter().any(|l| Path::new(&l.path) == holder),
            "{found:?}"
        );
        entry.install_location = None;
        let snap = Snapshot::with_programs(vec![entry]);
        let found = scan_temp_dir(&root, &t, &snap);
        assert!(
            found.iter().any(|l| Path::new(&l.path) == holder),
            "{found:?}"
        );
    }

    #[test]
    fn a_temp_folder_with_one_common_word_and_a_short_strange_one_is_nobodys_leftover() {
        let snap = Snapshot::with_programs(Vec::new());
        let t = name_target("Tale of Quillmark: Lantern of Hours", None);
        let root = crate::backup::TestDir::new("oxidize_short_strange_word_temp_test");
        for name in ["hours-pf", "Hours", "Quillmark", "quillmark-de", "hours_2"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let mut found: Vec<String> = scan_temp_dir(&root, &t, &snap)
            .into_iter()
            .inspect(|l| assert_eq!(l.confidence, Confidence::Low, "{}", l.path))
            .map(|l| {
                let name = Path::new(&l.path).file_name().unwrap();
                name.to_string_lossy().into_owned()
            })
            .collect();
        found.sort();
        assert_eq!(found, ["Hours", "Quillmark", "hours_2", "quillmark-de"]);
        // Outside the temp folder such a name still counts, so a listed "Quillmark UI" keeps the uninstaller from starting.
        for name in ["Quillmark UI", "hours-pf"] {
            assert!(super::super::name_hit(name, &t).is_some(), "{name}");
        }
    }

    #[test]
    fn a_part_of_a_gone_programs_name_gives_it_no_temp_folder_and_no_link_type() {
        let snap = Snapshot::with_programs(Vec::new());
        let t = crate::scanner::name_only_target_with("Quillmark Studio", None, &snap);
        let root = crate::backup::TestDir::new("oxidize_part_of_a_name_temp_test");
        for name in ["Studio", "Inkwell Studio", "Quillmark Studio"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        for l in scan_temp_dir(&root, &t, &snap) {
            let own = Path::new(&l.path) == root.join("Quillmark Studio");
            let want = if own {
                Confidence::Medium
            } else {
                Confidence::Low
            };
            assert_eq!(l.confidence, want, "{}", l.path);
        }
        assert_eq!(scheme_names_program("studio", &t), None);
        assert_eq!(scheme_names_program("inkwell-studio", &t), None);
        assert_eq!(
            scheme_names_program("quillmark-studio", &t),
            Some(Confidence::Medium)
        );
    }

    fn brightway(alone: bool) -> ScanTarget {
        let mut t = name_target("Brightway Player", Some("Brightway Corporation"));
        t.brand = Some("brightway".to_string());
        t.brand_alone = alone;
        t
    }

    #[test]
    fn the_vendors_temp_folder_goes_only_when_nothing_else_of_theirs_is_installed() {
        let root = crate::backup::TestDir::new("oxidize_brand_temp_test");
        fs::create_dir_all(root.join(r"Brightway\Logs")).unwrap();
        fs::create_dir_all(root.join("Other Tool")).unwrap();
        let snap = Snapshot::with_programs(Vec::new());

        let found = scan_temp_dir(&root, &brightway(true), &snap);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(Path::new(&found[0].path), root.join("Brightway"));
        assert_eq!(found[0].confidence, Confidence::High);

        // A folder nobody vouches for in it: it is asked about.
        fs::create_dir_all(root.join(r"Brightway\http")).unwrap();
        let asked = scan_temp_dir(&root, &brightway(true), &snap);
        assert_eq!(asked[0].confidence, Confidence::Medium, "{asked:?}");

        // Another product of theirs is installed: the vendor's folder stays.
        assert!(scan_temp_dir(&root, &brightway(false), &snap).is_empty());
    }

    #[test]
    fn link_types_and_shortcuts_into_a_removed_folder_go_with_it() {
        let vendor = PathBuf::from(r"C:\Program Files\Brightway");
        let build = vendor.join(r"Versions\version-cec3ad5889b447cf");
        let engine = vendor.join("Shared Engine");
        let shortcut = |path: &str, to: PathBuf| Pointer {
            what: Pointee::Shortcut {
                path: PathBuf::from(path),
                size: Some(1),
            },
            to,
            args: Vec::new(),
        };
        let link = |scheme: &str, to: PathBuf, args: Vec<PathBuf>| Pointer {
            what: Pointee::Link {
                hive: Hive::LocalMachine,
                key: format!(r"SOFTWARE\Classes\{scheme}"),
                scheme: scheme.to_string(),
            },
            to,
            args,
        };
        let pointers = vec![
            // A sibling product's link type and shortcut into the build.
            link(
                "brightway-studio",
                build.join("BrightwayStudioBeta.exe"),
                Vec::new(),
            ),
            // Another program's link type that runs the vendor's runtime on
            // a file of its own stays.
            link(
                "example-notes",
                vendor.join(r"Runtime\runtime.exe"),
                vec![PathBuf::from(r"C:\Program Files\Example\notes.pkg")],
            ),
            shortcut(
                r"C:\Users\x\Desktop\Brightway Studio.lnk",
                build.join("BrightwayStudioBeta.exe"),
            ),
            // Elsewhere, or into another program's folder: they stay.
            shortcut(
                r"C:\Users\x\Desktop\Other.lnk",
                PathBuf::from(r"C:\Program Files\Other Tool\tool.exe"),
            ),
            shortcut(r"C:\Users\x\Desktop\Engine.lnk", engine.join("engine.exe")),
            // Inside the folder itself: it goes with the folder.
            shortcut(
                r"C:\Program Files\Brightway\Studio.lnk",
                build.join("BrightwayStudioBeta.exe"),
            ),
        ];
        let found = into_removed(pointers, std::slice::from_ref(&vendor), &[engine]);
        let paths: Vec<&str> = found.iter().map(|l| l.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                r"HKLM\SOFTWARE\Classes\brightway-studio",
                r"C:\Users\x\Desktop\Brightway Studio.lnk"
            ]
        );
        assert!(found.iter().all(|l| l.confidence == Confidence::High));

        // Nothing goes, nothing is pointed into.
        let none = into_removed(vec![shortcut(r"C:\x.lnk", build.join("a.exe"))], &[], &[]);
        assert!(none.is_empty());
    }

    const SCHEMES: [&str; 3] = ["brightway", "brightway-player", "brightway-studio"];

    /// An entry that lets `scheme` open without asking, under one of
    /// `OPEN_WITHOUT_ASKING`.
    fn allowed((hive, base): (Hive, &str), scheme: &str) -> Allowed {
        Allowed {
            hive,
            key: format!(r"{base}\{scheme}"),
            scheme: scheme.to_string(),
        }
    }

    fn user_handler(scheme: &str) -> (Hive, String) {
        (Hive::CurrentUser, format!(r"Software\Classes\{scheme}"))
    }

    fn machine_handler(scheme: &str) -> (Hive, String) {
        (Hive::LocalMachine, format!(r"SOFTWARE\Classes\{scheme}"))
    }

    /// The scan's finding for a handler that goes.
    fn going((hive, key): (Hive, String), conf: Confidence) -> Leftover {
        Leftover::reg_key(hive, key, conf, "link handler inside the install folder")
    }

    fn paths(found: &[Leftover]) -> Vec<&str> {
        found.iter().map(|l| l.path.as_str()).collect()
    }

    #[test]
    fn a_link_types_permission_to_open_goes_with_its_handler() {
        let [user, _, machine32] = OPEN_WITHOUT_ASKING;
        let mut entries: Vec<Allowed> = SCHEMES.iter().map(|s| allowed(user, s)).collect();
        entries.push(allowed(machine32, "brightway"));
        let handlers: Vec<_> = SCHEMES.iter().map(|s| user_handler(s)).collect();
        let items: Vec<_> = handlers
            .iter()
            .map(|h| going(h.clone(), Confidence::High))
            .collect();
        // The handler going is what counts, not the link type's name.
        let found = allowed_leftovers(entries, &handlers, &items, &quillmark(Some(HOME)));
        assert_eq!(
            paths(&found),
            [
                r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway",
                r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway-player",
                r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway-studio",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\ProtocolExecute\brightway",
            ]
        );
        assert!(found.iter().all(|l| l.confidence == Confidence::High
            && l.reason == "lets the program's link type open without asking"));

        // Two handlers that both go: the less sure one sets the level.
        let handlers = vec![user_handler("brightway"), machine_handler("brightway")];
        let items = vec![
            going(handlers[0].clone(), Confidence::High),
            going(handlers[1].clone(), Confidence::Medium),
        ];
        let found = allowed_leftovers(
            vec![allowed(user, "brightway")],
            &handlers,
            &items,
            &brightway(true),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].confidence, Confidence::Medium);
    }

    #[test]
    fn a_link_types_permission_to_open_outlives_its_handler_only_by_the_programs_name() {
        let [user, machine, _] = OPEN_WITHOUT_ASKING;
        let entries = || {
            let mut v: Vec<Allowed> = SCHEMES.iter().map(|s| allowed(user, s)).collect();
            v.push(allowed(machine, "example-notes"));
            v
        };
        let found = allowed_leftovers(entries(), &[], &[], &brightway(true));
        assert_eq!(
            paths(&found),
            [
                r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway",
                r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway-player",
                r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway-studio",
            ]
        );
        assert!(found.iter().all(|l| l.confidence == Confidence::High
            && l.reason
                == "lets the program's link type open without asking, its handler is gone"));

        // With another product of the vendor's installed, only the program's
        // own name counts.
        let found = allowed_leftovers(entries(), &[], &[], &brightway(false));
        assert_eq!(
            paths(&found),
            [r"HKCU\Software\Microsoft\Internet Explorer\ProtocolExecute\brightway-player"]
        );
        // That is the name alone, so it is only Medium.
        assert_eq!(found[0].confidence, Confidence::Medium);
    }

    #[test]
    fn a_link_types_permission_to_open_stays_while_another_handler_opens_it() {
        let [user, machine, _] = OPEN_WITHOUT_ASKING;
        let t = brightway(true);
        // The user's handler goes, the machine's stays.
        let handlers = vec![user_handler("brightway"), machine_handler("brightway")];
        let items = vec![going(handlers[0].clone(), Confidence::High)];
        let entries = vec![allowed(user, "brightway"), allowed(machine, "brightway")];
        assert!(allowed_leftovers(entries, &handlers, &items, &t).is_empty());

        // A handler nothing removes, whatever the link type is called.
        let entries: Vec<Allowed> = SCHEMES.iter().map(|s| allowed(user, s)).collect();
        let handlers: Vec<_> = SCHEMES.iter().map(|s| machine_handler(s)).collect();
        assert!(allowed_leftovers(entries, &handlers, &[], &t).is_empty());
    }

    #[test]
    fn a_shared_link_types_permission_to_open_stays() {
        let [user, machine, _] = OPEN_WITHOUT_ASKING;
        let t = brightway(true);
        let shared = [
            "http",
            "HTTPS",
            "ftp",
            "mailto",
            "file",
            "ms-settings",
            "ms-brightway",
            "microsoft-edge",
            "windows.tbauth",
        ];
        let entries = || {
            shared
                .iter()
                .flat_map(|s| [allowed(user, s), allowed(machine, s)])
                .collect::<Vec<_>>()
        };
        // Their handlers go, or there are none, even named after the program.
        let handlers: Vec<_> = shared.iter().map(|s| user_handler(s)).collect();
        let items: Vec<_> = handlers
            .iter()
            .map(|h| going(h.clone(), Confidence::High))
            .collect();
        assert!(allowed_leftovers(entries(), &handlers, &items, &t).is_empty());
        assert!(allowed_leftovers(entries(), &[], &[], &t).is_empty());
        for scheme in SCHEMES.iter().chain(&["example-notes"]) {
            assert!(!well_known_scheme(scheme), "{scheme}");
        }
    }

    fn entry(uninstall: Option<&str>, icon: Option<&str>, folder: Option<&str>) -> Program {
        Program {
            registry_key: "Quillmark Helper".to_string(),
            source: crate::model::RegistrySource::new(
                Hive::CurrentUser,
                crate::model::RegistryView::Native64,
            ),
            display_name: "Quillmark Helper".to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: folder.map(str::to_string),
            display_icon: icon.map(str::to_string),
            estimated_size_kb: None,
            uninstall_string: uninstall.map(str::to_string),
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    #[test]
    fn an_uninstaller_on_a_drive_that_is_not_there_is_not_gone() {
        // A letter Windows has no drive for, told without a probe that would reconnect a mapped drive.
        let used = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
        let Some(drive) = ('D'..='Z')
            .rev()
            .find(|c| used & (1 << (*c as u8 - b'A')) == 0)
        else {
            return;
        };
        let away = format!(r#""{drive}:\Quillmark Add-ons\unins000.exe" /S"#);
        let icon = format!(r"{HOME}\quillmark.exe,0");
        let gone = |_: &Path| false;
        let entry = entry(Some(&away), Some(&icon), None);
        assert!(stale_uninstall_entry(&entry, Path::new(HOME), gone).is_none());
    }

    #[test]
    fn an_uninstall_entry_into_the_folder_with_its_uninstaller_gone_is_stale() {
        let loc = Path::new(HOME);
        let inside = format!(r#""{HOME}\helper\uninst.exe" /S"#);
        let gone = |_: &Path| false;
        let there = |_: &Path| true;
        let want = Some((
            Confidence::High,
            "uninstall entry pointing to a missing file".to_string(),
        ));
        assert_eq!(
            stale_uninstall_entry(&entry(Some(&inside), None, None), loc, gone),
            want
        );
        // An uninstaller kept elsewhere, with the icon or the folder inside.
        let cached = r#""C:\ProgramData\Example Cache\setup-7f3a.exe" /uninstall"#;
        let icon = format!(r"{HOME}\helper\helper.exe,0");
        assert_eq!(
            stale_uninstall_entry(&entry(Some(cached), Some(&icon), None), loc, gone),
            want
        );
        assert_eq!(
            stale_uninstall_entry(&entry(Some(cached), None, Some(HOME)), loc, gone),
            want
        );
        // Another program that is still in its own folder and only shows an icon from here.
        let only_folder = |p: &Path| p == Path::new(r"C:\Program Files\Harbor");
        let harbor = entry(Some(cached), Some(&icon), Some(r"C:\Program Files\Harbor"));
        let found = stale_uninstall_entry(&harbor, loc, only_folder).unwrap();
        assert_eq!(found.0, Confidence::Medium);
        // An uninstaller that is still there can do its job.
        assert!(stale_uninstall_entry(&entry(Some(&inside), None, None), loc, there).is_none());
        // Nothing points into the folder.
        assert!(stale_uninstall_entry(&entry(Some(cached), None, None), loc, gone).is_none());
        // No uninstaller, or one Windows runs, says nothing.
        assert!(stale_uninstall_entry(&entry(None, Some(&icon), Some(HOME)), loc, gone).is_none());
        let msi = "MsiExec.exe /X{2D7E0D49-0001-0000-0000-000000000000}";
        assert!(stale_uninstall_entry(&entry(Some(msi), None, Some(HOME)), loc, gone).is_none());
    }

    #[test]
    fn only_class_names_can_be_file_types() {
        for name in ["Quillmark.Document", "Quillmark.Project.2"] {
            assert!(file_type_name(name), "{name}");
        }
        for name in [
            ".qmk",
            "{4D2F086C-6EA3-101B-A2A3-00AA00494A6A}",
            "Applications",
            "Folder",
            "Directory",
            "Drive",
            "*",
            "exefile",
            "SystemFileAssociations",
            "quillmark",
            "Quillmark.",
            "",
        ] {
            assert!(!file_type_name(name), "{name}");
        }
    }

    #[test]
    fn a_file_type_opened_from_the_install_folder_is_the_programs() {
        let t = quillmark(Some(HOME));
        let inside = "file type opened from the install folder";
        let hit = match_opener(&format!(r#""{HOME}\quillmark.exe" "%1""#), &t, inside);
        assert_eq!(hit, Some((Confidence::High, inside.to_string())));
        // Another program opening the same kind of file is not a reason.
        let other = r#""C:\Program Files\Other Tool\tool.exe" "%1""#;
        assert!(match_opener(other, &t, inside).is_none());
    }

    #[test]
    fn only_link_type_names_are_read() {
        for name in ["example-player", "exampleplayer", "ex+s.1"] {
            assert!(scheme_name(name), "{name}");
        }
        for name in [".mp3", "{4D2F086C-6EA3-101B-A2A3-00AA00494A6A}", "1abc", ""] {
            assert!(!scheme_name(name), "{name}");
        }
    }

    #[test]
    fn a_link_handler_in_the_install_folder_is_the_programs() {
        let t = quillmark(Some(HOME));
        let hit = match_link_handler(&format!(r#""{HOME}\quillmark.exe" --open "%1""#), &t);
        assert_eq!(
            hit,
            Some((
                Confidence::High,
                "link handler inside the install folder".to_string()
            ))
        );
        // Unquoted, with spaces in the path.
        assert!(match_link_handler(&format!(r"{HOME}\bin\quillmark.exe %1"), &t).is_some());
    }

    #[test]
    fn a_link_handler_elsewhere_is_left_alone() {
        let t = quillmark(Some(HOME));
        for command in [r#""C:\Program Files\Other Tool\tool.exe" "%1""#, ""] {
            assert!(match_link_handler(command, &t).is_none(), "{command}");
        }
        // Whatever Windows runs is Windows', even with the program's folder
        // in its arguments.
        let windows = system::windows_dir();
        let command = format!(
            r#""{}" url.dll,FileProtocolHandler "{HOME}\quillmark.exe" %1"#,
            windows.join(r"System32\rundll32.exe").display()
        );
        assert!(match_link_handler(&command, &t).is_none());
        assert!(match_link_handler("rundll32.exe url.dll,FileProtocolHandler %1", &t).is_none());
    }

    #[test]
    fn a_link_handler_whose_file_is_gone_is_found_by_its_path() {
        // No recorded folder: the path still names the product, by name alone.
        let t = quillmark(None);
        let gone = r#""C:\Program Files\Quillmark 7f3a\quillmark.exe" "%1""#;
        assert_eq!(
            match_link_handler(gone, &t),
            Some((Confidence::Medium, "points to a missing file".to_string()))
        );
        // A path that does not name it says nothing.
        let other = r#""C:\Program Files\Other Tool 7f3a\tool.exe" "%1""#;
        assert!(match_link_handler(other, &t).is_none());
        // A bare name nothing answers to is unknown, not missing.
        assert!(match_link_handler("quillmark7f3a.exe %1", &t).is_none());
    }

    #[test]
    fn a_link_handler_matches_by_path_not_by_name() {
        // A file of the product's name that is still there, somewhere else,
        // is someone else's copy.
        let dir = crate::backup::TestDir::new("oxidize_links_test");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("quillmark.exe");
        std::fs::write(&exe, b"").unwrap();

        let t = quillmark(Some(HOME));
        let elsewhere = match_link_handler(&format!(r#""{}" "%1""#, exe.display()), &t);
        drop(dir);
        assert!(elsewhere.is_none());
    }

    #[test]
    fn a_folder_named_for_the_program_is_sure_with_a_shortcut_into_its_folder() {
        let root = crate::backup::TestDir::new("oxidize_folder_proof_test");
        let own = root.join(r"Apps\Quillmark");
        let other = root.join(r"Apps\Other Tool");
        fs::create_dir_all(&own).unwrap();
        fs::create_dir_all(&other).unwrap();
        let mut t = quillmark(Some(&own.display().to_string()));
        t.install_vouched = true;
        let into_own = own.join("quillmark.exe").display().to_string();
        let into_other = other.join("tool.exe").display().to_string();
        let cases = [
            ("a", "Quillmark", Some(into_own.as_str())),
            ("b", "Quillmark", None),
            ("c", "Quillmark", Some(into_other.as_str())),
            ("d", "Settings", Some(into_own.as_str())),
        ];
        for (slot, folder, link) in cases {
            let dir = root.join(slot).join(folder);
            fs::create_dir_all(&dir).unwrap();
            if let Some(to) = link {
                let lnk = dir.join("Quillmark.lnk");
                fs::write(&lnk, shortcut_bytes(to)).unwrap();
            }
        }
        let others = std::slice::from_ref(&other);
        let found = |slot: &str| {
            let mut out = Vec::new();
            let dir = root.join(slot);
            super::super::scan_dir_children(&dir, &t, others, false, &[], &mut out);
            out.iter().map(|l| l.confidence).collect::<Vec<_>>()
        };
        // A shortcut in it leads into the install folder: a second proof.
        assert_eq!(found("a"), [Confidence::High]);
        // The name alone, or a shortcut into another program's folder, is not.
        assert_eq!(found("b"), [Confidence::Medium]);
        assert_eq!(found("c"), [Confidence::Medium]);
        // The proof without the name finds nothing, as before.
        assert!(found("d").is_empty());

        // On a desktop the same folder is the user's to name: never sure.
        let place = super::super::Place {
            name_shared: false,
            desktop: true,
        };
        let mut out = Vec::new();
        super::super::scan_children(&root.join("a"), &t, others, place, &[], &mut out);
        // A shortcut that leads elsewhere may be one the user put there.
        super::super::scan_children(&root.join("c"), &t, others, place, &[], &mut out);
        let levels: Vec<Confidence> = out.iter().map(|l| l.confidence).collect();
        assert_eq!(levels, [Confidence::Medium, Confidence::Low]);
    }

    #[test]
    fn the_vendors_temp_folder_holding_another_product_is_not_sure() {
        let root = crate::backup::TestDir::new("oxidize_brand_temp_other_test");
        fs::create_dir_all(root.join(r"Brightway\Brightway Studio")).unwrap();
        let snap = Snapshot::with_programs(Vec::new());
        let found = scan_temp_dir(&root, &brightway(true), &snap);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].confidence, Confidence::Medium);
    }
}
