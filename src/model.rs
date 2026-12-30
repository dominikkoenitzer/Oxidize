//! Shared data model. Nothing here touches Windows, so the matching and
//! formatting logic can be unit-tested without a real registry.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::scanner::again::Seen;
use crate::scanner::content::{InstallLook, Shipped};

/// Which registry hive an entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Hive {
    /// `HKEY_LOCAL_MACHINE`, machine-wide. Needs admin to modify.
    LocalMachine,
    /// `HKEY_CURRENT_USER`, per-user. Writable without elevation.
    CurrentUser,
}

impl Hive {
    /// The full name used inside a `.reg` file.
    pub fn full_name(self) -> &'static str {
        match self {
            Hive::LocalMachine => "HKEY_LOCAL_MACHINE",
            Hive::CurrentUser => "HKEY_CURRENT_USER",
        }
    }

    /// The short name accepted by `reg.exe`.
    pub fn short_name(self) -> &'static str {
        match self {
            Hive::LocalMachine => "HKLM",
            Hive::CurrentUser => "HKCU",
        }
    }
}

/// Which WOW64 view an `HKLM\SOFTWARE` entry lives in. 64-bit programs
/// register under `SOFTWARE\...`, 32-bit ones physically under
/// `SOFTWARE\WOW6432Node\...`. Keys are always addressed by their physical
/// path so backup, export and delete land on the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegistryView {
    Native64,
    Wow6432,
}

impl RegistryView {
    /// The `Uninstall` key for this view, relative to the hive root.
    pub fn uninstall_base(self) -> &'static str {
        match self {
            RegistryView::Native64 => r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            RegistryView::Wow6432 => {
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RegistryView::Native64 => "64-bit",
            RegistryView::Wow6432 => "32-bit",
        }
    }
}

/// Where (hive + view) a program's uninstall entry was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegistrySource {
    pub hive: Hive,
    pub view: RegistryView,
}

impl RegistrySource {
    pub const fn new(hive: Hive, view: RegistryView) -> Self {
        Self { hive, view }
    }

    /// Short description, e.g. `HKLM 64-bit`.
    pub fn label(self) -> String {
        format!("{} {}", self.hive.short_name(), self.view.label())
    }
}

/// One installed program, as read from one Uninstall registry subkey.
#[derive(Debug, Clone, Serialize)]
pub struct Program {
    /// The Uninstall subkey name. For MSI products the ProductCode GUID,
    /// otherwise an app-chosen string. Used as the stable selection id.
    pub registry_key: String,
    pub source: RegistrySource,

    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    /// Install date as `YYYY-MM-DD`, when the raw value was a real date.
    pub install_date: Option<String>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
    /// `EstimatedSize` is stored in KiB.
    pub estimated_size_kb: Option<u32>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub url_info_about: Option<String>,
    /// `WindowsInstaller == 1`: an MSI product.
    pub is_windows_installer: bool,
    /// `SystemComponent == 1`: hidden OS component.
    pub is_system_component: bool,
}

impl Program {
    pub fn id(&self) -> &str {
        &self.registry_key
    }

    /// Path of the program's own Uninstall key, relative to its hive root.
    pub fn uninstall_subpath(&self) -> String {
        format!(
            "{}\\{}",
            self.source.view.uninstall_base(),
            self.registry_key
        )
    }

    pub fn size_bytes(&self) -> Option<u64> {
        self.estimated_size_kb.map(|kb| kb as u64 * 1024)
    }
}

/// Who signed a package, which says where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureKind {
    /// Unsigned or not known.
    None,
    /// Signed with a developer certificate, usually a sideloaded build.
    Developer,
    /// Signed with a company certificate and deployed by it.
    Enterprise,
    /// From the Microsoft Store.
    Store,
    /// Part of Windows.
    System,
}

/// One Store app: an MSIX or AppX package registered for the current user.
#[derive(Debug, Clone, Serialize)]
pub struct Package {
    /// `Name_PublisherId`. The same across versions, so it is the stable id.
    pub family_name: String,
    /// The exact build: name, version, architecture and publisher id.
    pub full_name: String,
    /// The identity name, e.g. `Microsoft.WindowsCalculator`.
    pub name: String,
    /// The name Windows shows, or the identity name when there is none.
    pub display_name: String,
    pub publisher: Option<String>,
    /// `Major.Minor.Build.Revision`.
    pub version: String,
    pub signature: SignatureKind,
    pub is_framework: bool,
    pub is_resource: bool,
    pub is_bundle: bool,
    /// Registered with an external location: a sparse package that gives a
    /// normal program its identity. Such a package goes with the program.
    pub is_sparse: bool,
    /// Of a sparse package: is the program it belongs to gone? None when that cannot be told, and for every other package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_gone: Option<bool>,
    pub installed_path: Option<String>,
    /// Install date as `YYYY-MM-DD`.
    pub installed_date: Option<String>,
    /// Family names of the packages this one depends on.
    pub dependencies: Vec<String>,
}

impl Package {
    pub fn id(&self) -> &str {
        &self.family_name
    }
}

/// How sure the scanner is that an item belongs to the target program.
/// Ordered `High < Medium < Low` so "act on everything up to this level"
/// is a plain comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    /// The name and a second proof: in or into the install folder, under the
    /// publisher's folder or key, a file of the program. Removed by default.
    High,
    /// Found by the name alone, or could belong to something else. Review first.
    Medium,
    /// Weak signal, shown for context.
    Low,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

/// The kind of thing a leftover is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeftoverKind {
    RegistryKey,
    RegistryValue,
    File,
    Directory,
    /// A Windows service (registered under `SYSTEM\CurrentControlSet\Services`).
    Service,
    /// A Task Scheduler task.
    ScheduledTask,
    /// One entry of the user or machine `Path` variable.
    PathEntry,
    /// A Windows Firewall rule.
    FirewallRule,
}

/// Rendering group for a leftover kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Registry,
    Files,
    System,
}

impl Group {
    pub const ALL: [Group; 3] = [Group::Registry, Group::Files, Group::System];

    pub fn title(self) -> &'static str {
        match self {
            Group::Registry => "registry",
            Group::Files => "files",
            Group::System => "system",
        }
    }
}

impl LeftoverKind {
    pub fn group(self) -> Group {
        match self {
            LeftoverKind::RegistryKey | LeftoverKind::RegistryValue => Group::Registry,
            LeftoverKind::File | LeftoverKind::Directory => Group::Files,
            LeftoverKind::Service
            | LeftoverKind::ScheduledTask
            | LeftoverKind::PathEntry
            | LeftoverKind::FirewallRule => Group::System,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LeftoverKind::RegistryKey => "key",
            LeftoverKind::RegistryValue => "value",
            LeftoverKind::File => "file",
            LeftoverKind::Directory => "folder",
            LeftoverKind::Service => "service",
            LeftoverKind::ScheduledTask => "task",
            LeftoverKind::PathEntry => "path",
            LeftoverKind::FirewallRule => "firewall",
        }
    }
}

/// What a folder held, when it was looked into, that may not be the program's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    /// The names, below the folder, of what nobody vouches for. Empty when everything in it is known.
    pub names: BTreeSet<String>,
    /// The files in it that may be a person's, by whole path.
    pub own_files: BTreeSet<PathBuf>,
    /// The vendor's folders that were looked into.
    pub vendor_dirs: Vec<PathBuf>,
    /// Was the install folder looked into for a person's files?
    pub install: bool,
    /// The folder itself, when it counted as sure and was looked into for them.
    pub looked: Option<PathBuf>,
}

impl Held {
    /// Is there anything in it a person has to be asked about?
    pub fn asks(&self) -> bool {
        !self.names.is_empty()
    }
}

pub(crate) fn holds_no_own_files(held: &Option<Arc<Held>>) -> bool {
    held.as_ref().is_none_or(|h| h.own_files.is_empty())
}

pub(crate) fn own_files_of<S: serde::Serializer>(
    held: &Option<Arc<Held>>,
    to: S,
) -> std::result::Result<S::Ok, S::Error> {
    to.collect_seq(held.iter().flat_map(|h| &h.own_files))
}

/// One leftover discovered by the scanner.
#[derive(Debug, Clone, Serialize)]
pub struct Leftover {
    pub kind: LeftoverKind,
    pub confidence: Confidence,
    /// Short reason it was flagged.
    pub reason: String,
    /// Display string: a filesystem path, a short registry path, or a
    /// description for services, tasks, PATH entries and firewall rules.
    pub path: String,
    /// Size in bytes for files and folders.
    pub size_bytes: Option<u64>,
    pub is_empty_dir: bool,

    /// Registry addressing. `None` for filesystem leftovers and tasks.
    pub hive: Option<Hive>,
    /// Path under the hive root, for export and delete.
    pub subpath: Option<String>,
    /// Set when the leftover is one value, not the whole key.
    pub value_name: Option<String>,
    /// Service name, task path, or the PATH entry text.
    pub name: Option<String>,
    /// Set when the user's protected list keeps this file or folder: why, in
    /// one sentence. Such an item is shown, never removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected: Option<String>,
    /// Set for a folder whose content decides whether it goes whole: what the scan saw in it. Written out are the files that may be a person's, each of them; the reason names one and how many more.
    #[serde(
        rename = "own_files_list",
        serialize_with = "own_files_of",
        skip_serializing_if = "holds_no_own_files"
    )]
    pub held: Option<Arc<Held>>,
    /// What the list this item is on was made from, to ask once more right before it goes.
    #[serde(skip)]
    pub seen: Option<Arc<Seen>>,
    /// The documents of a person's in it that were asked about by themselves and may go. Any other stays.
    #[serde(skip)]
    pub agreed: Option<Arc<BTreeSet<crate::documents::Document>>>,
}

impl Leftover {
    fn base(
        kind: LeftoverKind,
        confidence: Confidence,
        reason: impl Into<String>,
        path: String,
    ) -> Self {
        Leftover {
            kind,
            confidence,
            reason: reason.into(),
            path,
            size_bytes: None,
            is_empty_dir: false,
            hive: None,
            subpath: None,
            value_name: None,
            name: None,
            protected: None,
            held: None,
            seen: None,
            agreed: None,
        }
    }

    pub fn fs(
        kind: LeftoverKind,
        path: PathBuf,
        confidence: Confidence,
        reason: impl Into<String>,
        size_bytes: Option<u64>,
        is_empty_dir: bool,
    ) -> Self {
        let mut l = Self::base(kind, confidence, reason, path.display().to_string());
        l.size_bytes = size_bytes;
        l.is_empty_dir = is_empty_dir;
        l
    }

    pub fn reg_key(
        hive: Hive,
        subpath: impl Into<String>,
        confidence: Confidence,
        reason: impl Into<String>,
    ) -> Self {
        let subpath = subpath.into();
        let path = format!("{}\\{}", hive.short_name(), subpath);
        let mut l = Self::base(LeftoverKind::RegistryKey, confidence, reason, path);
        l.hive = Some(hive);
        l.subpath = Some(subpath);
        l
    }

    pub fn reg_value(
        hive: Hive,
        subpath: impl Into<String>,
        value_name: impl Into<String>,
        confidence: Confidence,
        reason: impl Into<String>,
    ) -> Self {
        let subpath = subpath.into();
        let value_name = value_name.into();
        let path = format!("{}\\{} : {}", hive.short_name(), subpath, value_name);
        let mut l = Self::base(LeftoverKind::RegistryValue, confidence, reason, path);
        l.hive = Some(hive);
        l.subpath = Some(subpath);
        l.value_name = Some(value_name);
        l
    }

    /// A Windows service. `image` is the executable it runs, for display.
    pub fn service(
        name: impl Into<String>,
        image: &str,
        confidence: Confidence,
        reason: impl Into<String>,
    ) -> Self {
        let name = name.into();
        let path = if image.is_empty() {
            format!("service {name}")
        } else {
            format!("service {name}  ({image})")
        };
        let mut l = Self::base(LeftoverKind::Service, confidence, reason, path);
        l.hive = Some(Hive::LocalMachine);
        l.subpath = Some(format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
        l.name = Some(name);
        l
    }

    /// A scheduled task. `task_path` is the full task name including folders,
    /// e.g. `\Vendor\Updater`.
    pub fn task(
        task_path: impl Into<String>,
        command: &str,
        confidence: Confidence,
        reason: impl Into<String>,
    ) -> Self {
        let task_path = task_path.into();
        let path = if command.is_empty() {
            format!("task {task_path}")
        } else {
            format!("task {task_path}  ({command})")
        };
        let mut l = Self::base(LeftoverKind::ScheduledTask, confidence, reason, path);
        l.name = Some(task_path);
        l
    }

    /// One entry of a `Path` variable. `hive` says whether it is the user or
    /// the machine variable.
    pub fn path_entry(
        hive: Hive,
        entry: impl Into<String>,
        confidence: Confidence,
        reason: impl Into<String>,
    ) -> Self {
        let entry = entry.into();
        let scope = match hive {
            Hive::CurrentUser => "user",
            Hive::LocalMachine => "machine",
        };
        let path = format!("PATH entry {entry}  ({scope})");
        let mut l = Self::base(LeftoverKind::PathEntry, confidence, reason, path);
        l.hive = Some(hive);
        l.subpath = Some(environment_key(hive).to_string());
        l.value_name = Some("Path".to_string());
        l.name = Some(entry);
        l
    }

    /// A firewall rule stored under the `FirewallRules` key. `value_name` is
    /// the rule id, `rule_name` its display name, `app` the program it covers.
    pub fn firewall_rule(
        value_name: impl Into<String>,
        rule_name: &str,
        kind: &str,
        app: &str,
        confidence: Confidence,
        reason: impl Into<String>,
    ) -> Self {
        let value_name = value_name.into();
        let path = if kind.is_empty() {
            format!("firewall rule \"{rule_name}\"  ({app})")
        } else {
            format!("firewall rule \"{rule_name}\" {kind}  ({app})")
        };
        let mut l = Self::base(LeftoverKind::FirewallRule, confidence, reason, path);
        l.hive = Some(Hive::LocalMachine);
        l.subpath = Some(FIREWALL_RULES_KEY.to_string());
        l.value_name = Some(value_name);
        l.name = Some(rule_name.to_string());
        l
    }
}

/// The registry key holding the `Path` variable for a hive.
pub fn environment_key(hive: Hive) -> &'static str {
    match hive {
        Hive::CurrentUser => "Environment",
        Hive::LocalMachine => r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    }
}

/// Where Windows Firewall keeps its rules.
pub const FIREWALL_RULES_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

/// The result of a leftover scan.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanReport {
    pub program_name: String,
    /// True when the program is still registered, so the items are its
    /// current footprint rather than leftovers.
    pub installed: bool,
    /// The run is not under the account that is signed in, so what belongs to an account is left out.
    pub machine_only: bool,
    pub items: Vec<Leftover>,
}

impl ScanReport {
    pub fn total(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn all(&self) -> impl Iterator<Item = &Leftover> {
        self.items.iter()
    }

    pub fn group(&self, group: Group) -> impl Iterator<Item = &Leftover> {
        self.items.iter().filter(move |l| l.kind.group() == group)
    }

    /// Sum of `size_bytes` across file and folder leftovers, each counted once:
    /// one inside another listed folder is already in that folder's size.
    pub fn reclaimable_bytes(&self) -> u64 {
        let norm = |p: &str| p.to_lowercase().replace('/', "\\");
        let dirs: Vec<String> = self
            .group(Group::Files)
            .filter(|l| l.kind == LeftoverKind::Directory)
            .map(|l| format!("{}\\", norm(&l.path).trim_end_matches('\\')))
            .collect();
        self.group(Group::Files)
            .filter(|l| !dirs.iter().any(|d| norm(&l.path).starts_with(d.as_str())))
            .filter_map(|l| l.size_bytes)
            .sum()
    }
}

/// The identity of the program being scanned for. Captured before the
/// uninstaller runs so leftovers are still recognised once the entry is gone,
/// or built from a bare name when the program is no longer registered.
#[derive(Debug, Clone)]
pub struct ScanTarget {
    /// True when the product's name says no more than its publisher's and that
    /// publisher has other programs installed. A folder or key with that name
    /// is then the vendor's, shared with everything else they ship.
    pub vendor_is_shared: bool,
    pub display_name: String,
    pub publisher: Option<String>,
    pub install_location: Option<PathBuf>,
    /// Lower-cased executable basenames seen in DisplayIcon / UninstallString.
    pub exe_names: Vec<String>,
    /// Significant lower-cased tokens of the display name.
    pub name_tokens: Vec<String>,
    /// Those of them that only the install folder's name has. They tell a longer name from another, and find nothing by themselves.
    pub folder_words: Vec<String>,
    /// Significant lower-cased tokens of the publisher.
    pub publisher_tokens: Vec<String>,
    /// The Uninstall subkey and its source. `None` for name-only targets.
    pub registry: Option<(String, RegistrySource)>,
    /// A Store app's family name, so its own package never counts as
    /// another of the vendor's.
    pub package_family: Option<String>,
    /// More names that are the product exactly, normalised like the display
    /// name: a Store app's package identity.
    pub exact_names: Vec<String>,
    /// Whether one word of the name can match on its own. A program is mostly
    /// listed under its brand; a Store app often under a description ("Game
    /// Speech Window") whose words belong to everyone.
    pub lone_words_match: bool,
    /// The vendor's word, when at least two of the program's name, publisher,
    /// install path, uninstall key and uninstaller agree on it and it is long
    /// and uncommon enough to mean something.
    pub brand: Option<String>,
    /// No other installed program carries the brand anywhere in its entry,
    /// so the vendor's folders and keys are this program's alone.
    pub brand_alone: bool,
    /// The recorded install folder is the program's own: a folder on its
    /// path below the install root carries the brand.
    pub install_vouched: bool,
    /// The vendor's folder the install folder sits in, when nothing else
    /// installed is in it and nothing else of the vendor's is installed.
    pub vendor_dir: Option<PathBuf>,
    /// The vendor's folder the install folder sits in, when something in it is not known to be the program's: it is asked about.
    pub vendor_dir_asked: Option<PathBuf>,
    /// Somebody else has an account on this PC and what is installed for them cannot be read, so nobody knows whether the vendor is alone.
    pub others_unread: bool,
    /// The version the uninstall entry records.
    pub version: Option<String>,
    /// The day of the install the uninstall entry records, as `YYYY-MM-DD`.
    pub install_date: Option<String>,
    /// The folders of the uninstaller and the icon the uninstall entry records.
    pub entry_folders: Vec<PathBuf>,
    /// Where the uninstaller and the program itself lay when the entry was read.
    pub program_folders: Vec<PathBuf>,
    /// The folder the program stands in where `install_location` is not set, as none is recorded or the recorded one is shared, a person's or everybody's, or where that one is gone. It proves nothing: it is only looked into for what a removal must not take unsaid.
    pub home: Option<PathBuf>,
    /// The first look into the install folder, before anything ran, for every copy of this target.
    pub(crate) first_look: Arc<OnceLock<InstallLook>>,
    /// What any look knew as shipped with the program, by whole path in lower case: after the uninstaller nothing else tells it.
    pub(crate) known: Arc<Mutex<Shipped>>,
    /// The look of the scan at hand.
    pub(crate) look: OnceLock<Arc<InstallLook>>,
    /// The names of other installed programs made of only some of this
    /// program's words, sorted: the stable build's when this is its Beta. A
    /// folder or key named exactly so is theirs.
    pub shorter_namesakes: Vec<Vec<String>>,
    /// Another installed program carries the product's name, another version
    /// of it among them, so the name alone says less whose a key or folder is.
    pub name_in_use: bool,
    /// The names of the other installed programs that carry the product's
    /// name. A name made of their words alone is theirs as much as this one's.
    pub namesakes: Vec<String>,
    /// Those of `namesakes` by the program's publisher or by none: a name all
    /// of whose words stand in theirs is theirs as much.
    pub kin_namesakes: Vec<String>,
    /// An installed Windows Installer entry that records no folder at all
    /// shares the program's name or publisher: nothing tells what of the
    /// vendor's key is its, so that key is Medium at most.
    pub foldless_kin: bool,
    /// The folders other installed programs record: install folders and the
    /// folders of their uninstallers and icons. A file in one is theirs.
    pub other_installs: Vec<PathBuf>,
    /// The publisher was guessed from the first word of a typed name, so a
    /// folder or key named after it proves nothing.
    pub publisher_guessed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_inside_a_listed_folder_is_not_counted_twice() {
        let dir = |p: &str, c, size| {
            Leftover::fs(
                LeftoverKind::Directory,
                PathBuf::from(p),
                c,
                "folder",
                Some(size),
                false,
            )
        };
        let report = ScanReport {
            machine_only: false,
            program_name: "Lumen".to_string(),
            installed: true,
            items: vec![
                dir(r"C:\Program Files\Brightway", Confidence::Medium, 100),
                dir(r"C:\Program Files\Brightway\Lumen", Confidence::High, 90),
                dir(r"C:\Program Files\Brightway Tools", Confidence::High, 5),
            ],
        };
        assert_eq!(report.reclaimable_bytes(), 105);
    }

    #[test]
    fn confidence_orders_high_first() {
        // Removal selects everything at or above a threshold with `<=`, so the
        // order of this enum is what makes `--medium` include high.
        assert!(Confidence::High < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::Low);
        let mut levels = [Confidence::Low, Confidence::High, Confidence::Medium];
        levels.sort();
        assert_eq!(
            levels,
            [Confidence::High, Confidence::Medium, Confidence::Low]
        );
    }

    #[test]
    fn a_value_leftover_carries_what_removal_needs() {
        let l = Leftover::reg_value(
            Hive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "Vendor",
            Confidence::High,
            "autostart",
        );
        assert_eq!(l.hive, Some(Hive::CurrentUser));
        assert_eq!(l.value_name.as_deref(), Some("Vendor"));
        assert!(l.path.ends_with(" : Vendor"));
        assert_eq!(l.kind.group(), Group::Registry);
    }
}
