//! Finds what a program left behind: registry keys and values, files and
//! folders, services, scheduled tasks, PATH entries and firewall rules.
//!
//! Every walk is program-scoped and shallow. A vendor folder or key can hold
//! sibling products, so the scanner descends into it and never flags it
//! wholesale. Denylists keep the OS and shared locations out entirely.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use crate::lnk;
use crate::model::{
    Confidence, Held, Hive, Leftover, LeftoverKind, Package, Program, RegistrySource, ScanReport,
    ScanTarget,
};
use crate::reach::Reach;
use crate::registry::{self, OtherAccounts};
use crate::system;
use crate::util::{self, normalize, significant_tokens};

pub mod again;
pub(crate) mod content;
pub(crate) mod guards;
mod links;
mod records;
mod rules;

/// Top-level folder names that are never reported (OS and shared).
const FS_DENY: &[&str] = &[
    "microsoft",
    "windows",
    "windowsapps",
    "windows defender",
    "windows mail",
    "windows media player",
    "windows nt",
    "windows photo viewer",
    "windows sidebar",
    "windowspowershell",
    "common files",
    "internet explorer",
    "uninstall information",
    "modifiablewindowsapps",
    "packages",
    "package cache",
    "softwaredistribution",
    "usoprivate",
    "usoshared",
    "virtualstore",
    "temp",
    "programs",
    "comms",
    "connecteddevicesplatform",
    "d3dscache",
    "peerdistrepub",
    "publishers",
    "crashdumps",
    "placeholdertilelogofolder",
    "desktop",
    "startup",
];

/// Top-level `SOFTWARE` child keys that are never reported or descended.
const REG_DENY: &[&str] = &[
    "microsoft",
    "classes",
    "clients",
    "policies",
    "registeredapplications",
    "wow6432node",
    "windows",
    "intel",
    "nvidia",
    "nvidia corporation",
    "amd",
    "realtek",
    "khronos",
    "odbc",
];

/// Endings of the settings files a program may keep in the user's folder.
const USER_FOLDER_SETTINGS: &[&str] = &["cfg", "conf", "ini", "json", "toml", "yaml", "yml"];

/// Folders in the user's folder, with or without their dot, that hold what
/// many programs or the user put there. A program of that name does not own
/// them: `.ssh` holds the user's keys whatever "SSH" says.
const USER_FOLDER_SHARED: &[&str] = &["cache", "config", "git", "gnupg", "local", "ssh"];

/// Directory names that must never appear anywhere in a path we propose
/// deleting, so an install folder recorded inside a shared location stays.
const SHARED_DIR_DENY: &[&str] = &[
    "windows",
    "microsoft",
    "common files",
    "internet explorer",
    "windowsapps",
    "windows defender",
    "windowspowershell",
    "windows nt",
    "uninstall information",
    "modifiablewindowsapps",
    "usoshared",
    "package cache",
];

pub fn fs_denied(name: &str) -> bool {
    FS_DENY.contains(&name.to_lowercase().as_str())
}

pub fn path_within_shared_dir(p: &Path) -> bool {
    p.components().any(|c| {
        c.as_os_str()
            .to_str()
            .map(|s| SHARED_DIR_DENY.contains(&s.to_lowercase().as_str()))
            .unwrap_or(false)
    })
}

/// Windows' own folders in the Start menu.
const START_MENU_DENY: &[&str] = &[
    "accessibility",
    "accessories",
    "administrative tools",
    "maintenance",
    "startup",
    "system tools",
    "windows tools",
];

fn start_menu_roots() -> Vec<PathBuf> {
    const START_MENU: &str = r"Microsoft\Windows\Start Menu\Programs";
    [env_dir("APPDATA"), env_dir("ProgramData")]
        .into_iter()
        .flatten()
        .map(|p| p.join(START_MENU))
        .collect()
}

/// `path_within_shared_dir`, except that in the Start menu, which lives in
/// `Microsoft\Windows`, only the part below it counts: a vendor's folder in
/// there is the vendor's. Windows' own folders in it, and every folder that
/// names Windows or Microsoft, are not.
fn shared_dir(p: &Path) -> bool {
    match below_root(p, &start_menu_roots()) {
        Some((_, segments)) => segments.iter().any(|s| {
            let lower = s.to_lowercase();
            SHARED_DIR_DENY.contains(&lower.as_str())
                || START_MENU_DENY.contains(&lower.as_str())
                || words(s).iter().any(|w| w == "windows" || w == "microsoft")
        }),
        None => path_within_shared_dir(p),
    }
}

pub fn reg_denied(name: &str) -> bool {
    REG_DENY.contains(&name.to_lowercase().as_str())
}

// Targets
// -------

/// What one run reads from the system, read once and shared by its steps.
/// Make a new one per run: the GUI and the MCP server live long and must see
/// the machine as it is now.
#[derive(Default)]
pub struct Snapshot {
    programs: OnceLock<Vec<Program>>,
    services: OnceLock<Vec<system::ServiceInfo>>,
    tasks: OnceLock<Vec<system::TaskInfo>>,
    roots: OnceLock<Vec<PathBuf>>,
    store_apps: OnceLock<Option<Vec<Package>>>,
    accounts: OnceLock<OtherAccounts>,
    nameless: OnceLock<Vec<Program>>,
}

impl Snapshot {
    pub fn new() -> Self {
        forget_guards();
        Self::default()
    }

    /// Start from a list of programs already read, system components
    /// included.
    pub fn with_programs(programs: Vec<Program>) -> Self {
        let snap = Self::new();
        let all = snap.with_other_accounts(programs);
        let _ = snap.programs.set(all);
        snap
    }

    /// Start from the Store apps already read.
    pub fn with_store_apps(self, apps: Vec<Package>) -> Self {
        let _ = self.store_apps.set(Some(apps));
        self
    }

    /// Start from a Store app listing that failed.
    #[cfg(test)]
    fn with_unlisted_store_apps(self) -> Self {
        let _ = self.store_apps.set(None);
        self
    }

    /// Start from the services already read.
    #[cfg(test)]
    fn with_services(self, services: Vec<system::ServiceInfo>) -> Self {
        let _ = self.services.set(services);
        self
    }

    /// Start from the scheduled tasks already read.
    #[cfg(test)]
    fn with_tasks(self, tasks: Vec<system::TaskInfo>) -> Self {
        let _ = self.tasks.set(tasks);
        self
    }

    /// Start from the folders whose children are inspected by name.
    #[cfg(test)]
    fn with_roots(self, roots: Vec<PathBuf>) -> Self {
        let _ = self.roots.set(roots);
        self
    }

    /// Start with other accounts on the PC and the entries without a name.
    #[cfg(test)]
    fn with_somebody_else(
        accounts: OtherAccounts,
        nameless: Vec<Program>,
        own: Vec<Program>,
    ) -> Self {
        let snap = Self::new();
        let _ = snap.accounts.set(accounts);
        let _ = snap.nameless.set(nameless);
        let _ = snap.programs.set(snap.with_other_accounts(own));
        snap
    }

    fn with_other_accounts(&self, mut programs: Vec<Program>) -> Vec<Program> {
        programs.extend(self.accounts().programs.iter().cloned());
        programs
    }

    /// Every registered program, system components included, and what other accounts installed for themselves (see `registry::of_another_account`).
    pub fn programs(&self) -> &[Program] {
        self.programs
            .get_or_init(|| self.with_other_accounts(registry::enumerate_installed_programs(true)))
    }

    fn accounts(&self) -> &OtherAccounts {
        self.accounts.get_or_init(read_other_accounts)
    }

    fn nameless(&self) -> &[Program] {
        self.nameless.get_or_init(read_nameless)
    }

    /// The folders every other program records, but for those everybody shares. `own` is the program's own entry.
    fn others_folders(&self, own: Option<&(String, RegistrySource)>) -> Vec<PathBuf> {
        let mut dirs = other_program_install_dirs(own, self.programs());
        let is_own = |p: &&Program| {
            own.is_some_and(|(key, source)| p.registry_key == *key && p.source == *source)
        };
        let mine: Vec<PathBuf> = self
            .programs()
            .iter()
            .filter(is_own)
            .flat_map(|p| other_program_install_dirs(None, std::slice::from_ref(p)))
            .collect();
        // A part of the program that has an entry of its own records the program's folders again.
        let my_keys: Vec<String> = mine.iter().map(|d| norm_path_key(d)).collect();
        dirs.extend(
            other_program_install_dirs(None, self.nameless())
                .into_iter()
                .filter(|d| !my_keys.contains(&norm_path_key(d))),
        );
        with_real_folders(dirs, &mine)
    }

    pub fn services(&self) -> &[system::ServiceInfo] {
        self.services.get_or_init(system::services)
    }

    pub fn tasks(&self) -> &[system::TaskInfo] {
        self.tasks.get_or_init(system::scheduled_tasks)
    }

    /// The folders whose children are inspected by name.
    pub fn roots(&self) -> &[PathBuf] {
        self.roots.get_or_init(fs_roots)
    }

    /// The Store apps registered for this user, or None when Windows could
    /// not list them. A vendor with a Store app installed still uses its
    /// folders and keys, so with no list no vendor counts as alone.
    pub fn store_apps(&self) -> Option<&[Package]> {
        self.store_apps.get_or_init(read_store_apps).as_deref()
    }

    /// The programs and Store apps this snapshot goes by.
    pub fn installed(&self) -> again::Installed {
        again::Installed {
            programs: self.programs().to_vec(),
            apps: self.store_apps().map(<[Package]>::to_vec),
        }
    }

    /// Read the programs and Store apps, and the services and tasks if
    /// asked, at the same time.
    fn prefetch(&self, services_and_tasks: bool) {
        thread::scope(|s| {
            if self.programs.get().is_none() {
                s.spawn(|| {
                    self.programs();
                });
            }
            if self.store_apps.get().is_none() {
                s.spawn(|| {
                    self.store_apps();
                });
            }
            if services_and_tasks {
                s.spawn(|| {
                    self.services();
                });
                s.spawn(|| {
                    self.tasks();
                });
            }
        });
    }
}

/// The Store apps registered for this user; None when Windows cannot list
/// them. Tests see only the apps they give.
#[cfg(not(test))]
fn read_store_apps() -> Option<Vec<Package>> {
    use crate::packages::PackageStore;
    crate::packages::WindowsPackageStore.list().ok()
}

#[cfg(not(test))]
pub(crate) fn read_other_accounts() -> OtherAccounts {
    match crate::clean::recycle::current_sid() {
        Some(own) => registry::other_accounts(Some(&own)),
        // Without its own number this account cannot be told from the others.
        None => OtherAccounts {
            programs: Vec::new(),
            unread: true,
        },
    }
}

#[cfg(test)]
pub(crate) fn read_other_accounts() -> OtherAccounts {
    OtherAccounts::default()
}

#[cfg(not(test))]
pub(crate) fn read_nameless() -> Vec<Program> {
    registry::nameless_entries()
}

#[cfg(test)]
pub(crate) fn read_nameless() -> Vec<Program> {
    Vec::new()
}

#[cfg(test)]
fn read_store_apps() -> Option<Vec<Package>> {
    Some(Vec::new())
}

/// The Store apps that speak for their vendor, the target itself left out.
/// A sparse package only gives a program its identity, and that program is
/// counted with the programs.
fn other_store_apps<'a>(
    target: &'a ScanTarget,
    apps: &'a [Package],
) -> impl Iterator<Item = &'a Package> {
    apps.iter().filter(move |a| {
        !a.is_sparse
            && target
                .package_family
                .as_deref()
                .is_none_or(|own| !a.family_name.eq_ignore_ascii_case(own))
    })
}

/// Capture a registered program's identity.
pub fn build_target(program: &Program) -> ScanTarget {
    build_target_with(program, &Snapshot::new())
}

/// The install folder as the program records it, in one form, when it names one.
pub fn recorded_install_folder(program: &Program) -> Option<PathBuf> {
    program
        .install_location
        .as_deref()
        .map(util::expand_env_vars)
        // Installers write this with quotes around it, with a trailing
        // separator, or neither. Keep one form, or the folder is missed or
        // reported twice.
        .map(|s| {
            s.trim()
                .trim_matches('"')
                .trim_end_matches(['\\', '/'])
                .to_string()
        })
        .map(PathBuf::from)
        // A drive and a root, or a share. `C:\` loses its separator above and
        // reads as "the current folder on C:", and a bare `Quillmark` names a
        // folder of whatever the current one is; neither says where the
        // program is.
        .filter(|p| p.is_absolute())
}

/// `build_target` reading the system through `snap`.
pub fn build_target_with(program: &Program, snap: &Snapshot) -> ScanTarget {
    let roots = snap.roots();
    let install_location = recorded_install_folder(program)
        // A program writes its own install location, so a protected one is
        // either a broken installer or a hostile one. Either way nothing may
        // be claimed through it: everything under the folder would count as
        // the program's, down to Windows' own autostart entries.
        .filter(|p| !is_protected_path_in(p, roots));

    snap.prefetch(install_location.is_some());
    let own = (program.registry_key.clone(), program.source);
    let other_installs: Vec<PathBuf> = snap
        .others_folders(Some(&own))
        .into_iter()
        .filter(|p| !is_kept_folder_in(p, roots))
        .collect();
    // What services and scheduled tasks run, by name, to tell a folder of the
    // program's own from a vendor folder recorded in its place.
    let runs: Vec<(Vec<String>, PathBuf)> = if install_location.is_some() {
        let services = snap.services().iter().filter_map(|s| {
            let mut names = vec![s.name.clone()];
            names.extend(s.display_name.clone());
            Some((names, s.exe.clone()?))
        });
        let tasks = snap.tasks().iter().filter_map(|t| {
            let leaf = t.name.rsplit('\\').next().unwrap_or(&t.name);
            let leaf = leaf.split('{').next().unwrap_or(leaf).to_string();
            Some((vec![leaf], t.exe.clone()?))
        });
        services.chain(tasks).collect()
    } else {
        Vec::new()
    };
    let target = build_target_from(program, install_location, &other_installs, &runs, snap);
    // Looked into now, while the program is as it was: its uninstaller may run before the next scan.
    install_look(&target);
    target
}

/// `build_target` with what it reads from the system passed in: the install
/// folder as recorded, the other programs' install folders, and the names and
/// executables of the services and scheduled tasks.
fn build_target_from(
    program: &Program,
    install_location: Option<PathBuf>,
    other_installs: &[PathBuf],
    runs: &[(Vec<String>, PathBuf)],
    snap: &Snapshot,
) -> ScanTarget {
    let mut target = name_target(&program.display_name, program.publisher.as_deref());
    // A vendor folder recorded as the install folder is no evidence: what is
    // inside belongs to whichever product put it there. Ownership falls back
    // to the uninstaller's folder and the program's names.
    let install_location =
        install_location.filter(|loc| !shared_install_folder(loc, &target, other_installs, runs));
    // The install folder's own name is often the most distinctive token.
    if let Some(loc) = &install_location {
        if let Some(folder) = loc.file_name().and_then(|s| s.to_str()) {
            for t in folder_tokens(loc, folder) {
                if !target.name_tokens.contains(&t) && !target.publisher_tokens.contains(&t) {
                    target.folder_words.push(t.clone());
                    target.name_tokens.push(t);
                }
            }
        }
    }
    let own = (program.registry_key.clone(), program.source);
    target.registry = Some(own.clone());
    target.version = program.display_version.clone();
    target.install_date = program.install_date.clone();
    let recorded = recorded_files(program);
    let folder_of = |f: &PathBuf| f.parent().map(Path::to_path_buf);
    target.entry_folders = recorded.iter().filter_map(folder_of).collect();
    let is_program = |f: &&PathBuf| f.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"));
    target.program_folders = recorded
        .iter()
        .filter(is_program)
        .filter_map(folder_of)
        .chain(install_location.clone())
        .collect();
    // The program its icon is taken from, when that lies in the install folder.
    target.entry_folders.extend(
        program
            .display_icon
            .as_deref()
            .map(icon_file)
            .filter(|f| {
                f.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"))
                    && install_location
                        .as_deref()
                        .is_some_and(|loc| system::path_under(f, loc))
            })
            .and_then(|f| f.parent().map(Path::to_path_buf)),
    );
    target.exe_names = own_exe_names(program, install_location.as_deref(), other_installs);
    target.install_location = install_location;
    target.other_installs = other_installs.to_vec();
    target.others_unread = snap.accounts().unread;
    target.vendor_is_shared = vendor_is_shared(&target, snap);
    target.shorter_namesakes = shorter_namesakes(&target, snap.programs());
    // By the name alone: the install folder's words would hide a second copy.
    let mut by_name = name_target(&program.display_name, program.publisher.as_deref());
    by_name.registry = target.registry.clone();
    target.namesakes = namesakes(&target, snap.programs());
    for n in namesakes(&by_name, snap.programs()) {
        if !target.namesakes.contains(&n) {
            target.namesakes.push(n);
        }
    }
    target.name_in_use = !target.namesakes.is_empty() || store_app_has_the_name(&target, snap);
    target.kin_namesakes = kin_namesakes(&target, snap.programs());
    target.foldless_kin = foldless_kin(&target, snap.programs());

    let roots = install_roots();
    target.brand = derive_brand(program, target.install_location.as_deref(), &roots);
    if let Some(brand) = target.brand.clone() {
        target.brand_alone = !others_carry(&brand, Some(&own), snap.programs())
            && snap.store_apps().is_some_and(|apps| {
                !other_store_apps(&target, apps).any(|a| app_carries(a, &brand))
            });
        if let Some(loc) = target.install_location.clone() {
            let mut others = other_program_paths(Some(&own), snap.programs());
            others.extend(other_installs.iter().cloned());
            target.install_vouched = install_vouched(&loc, &target, &others, &roots);
            // An installer entry of theirs with no folder may keep its files in the vendor's folder.
            if !target.foldless_kin {
                target.vendor_dir =
                    vendor_dir_of(&loc, &target, &others, runs, &roots, snap.roots());
            }
        }
    }
    let stands = |dir: &Path| !system::is_missing(dir);
    if !target.install_location.as_deref().is_some_and(stands) {
        target.home = standing_folder(program, &target, snap.roots());
    }
    as_it_is_now(&mut target);
    target
}

/// The folder the program stands in, own or not: as its entry records it, else where its uninstaller or its icon lies, else the one that has its name where programs are installed. A recorded folder that is gone counts as none, and so does one of Windows, of the installers or of all programs.
fn standing_folder(program: &Program, target: &ScanTarget, roots: &[PathBuf]) -> Option<PathBuf> {
    let persons = system::persons_folders();
    let place = |dir: &Path| {
        !system::is_missing(dir)
            && (!is_protected_path_in(dir, roots) || persons_place(dir, &persons))
    };
    let recorded = recorded_install_folder(program);
    if let Some(dir) = recorded.as_ref().filter(|dir| place(dir)) {
        return Some(dir.clone());
    }
    let commands = [&program.uninstall_string, &program.quiet_uninstall_string];
    let uninstallers = commands
        .into_iter()
        .filter_map(|c| own_uninstaller(c.as_deref()?, &target.other_installs));
    // Beside a recorded folder the icon may be one a launcher keeps.
    let icon = program
        .display_icon
        .as_deref()
        .filter(|_| recorded.is_none())
        .map(icon_file)
        .filter(|f| !is_foreign_file(f, &target.other_installs));
    let told = uninstallers
        .chain(icon)
        .filter_map(|f| f.parent().map(Path::to_path_buf))
        .find(|dir| !path_within_shared_dir(dir) && !in_installer_cache(dir) && place(dir));
    let Some(told) = told else {
        let named = named_folders(target, roots);
        // Of more than one the uninstaller may take any, so the one that holds something is told.
        let holds = |dir: &&PathBuf| sure_look(dir, target).reason().is_some();
        let first = named.first();
        let told = first.filter(|_| named.len() == 1);
        return told.or_else(|| named.iter().find(holds)).or(first).cloned();
    };
    // An uninstaller in a folder of its own below the program's.
    let named = told
        .ancestors()
        .take_while(|dir| !is_protected_path_in(dir, roots))
        .filter(|dir| has_the_name(dir, target))
        .last()
        .map(Path::to_path_buf);
    Some(named.unwrap_or(told))
}

fn has_the_name(dir: &Path, target: &ScanTarget) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| is_exact_with_version(n, target))
}

/// The folders with the program's exact name where programs are installed, or below the publisher's there. Windows Installer entries often name no folder at all.
fn named_folders(target: &ScanTarget, roots: &[PathBuf]) -> Vec<PathBuf> {
    let desktop = |var| env_dir(var).map(|p| p.join("Desktop"));
    let data: Vec<PathBuf> = [
        env_dir("ProgramData"),
        env_dir("APPDATA"),
        env_dir("LOCALAPPDATA"),
        desktop("USERPROFILE"),
        desktop("PUBLIC"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let menus = start_menu_roots();
    let below = |dir: &Path| -> Vec<PathBuf> {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect()
    };
    let anothers = |dir: &Path| {
        let key = norm_path_key(dir);
        let mut others = target.other_installs.iter();
        others.any(|o| holds_install(&key, &norm_path_key(o)))
    };
    let own = |dir: &PathBuf| has_the_name(dir, target) && !anothers(dir);
    roots
        .iter()
        .filter(|r| !data.contains(r) && !menus.iter().any(|m| system::path_under(r, m)))
        .flat_map(|root| below(root))
        .flat_map(|dir| {
            let leaf = dir.file_name().and_then(|n| n.to_str());
            if own(&dir) {
                vec![dir]
            } else if leaf.is_some_and(|n| matches_publisher(n, target)) {
                below(&dir).into_iter().filter(own).collect()
            } else {
                Vec::new()
            }
        })
        .collect()
}

/// Is this where installers keep their own files? It says nothing of where the program is.
pub(crate) fn in_installer_cache(dir: &Path) -> bool {
    let names: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    names.iter().any(|n| {
        matches!(
            n.as_str(),
            "package cache" | "installshield installation information"
        )
    }) || names
        .windows(2)
        .any(|two| matches!(two[0].as_str(), "microsoft" | "windows") && two[1] == "installer")
}

/// Is `dir` one of the folders a person keeps files in, inside one, or the profile right around them?
fn persons_place(dir: &Path, persons: &[PathBuf]) -> bool {
    let key = norm_path_key(dir);
    let around = |p: &PathBuf| p.parent().is_some_and(|up| norm_path_key(up) == key);
    within_any(dir, persons) || persons.iter().any(around)
}

/// The folder to look into for what may be a person's.
pub fn looked_into(target: &ScanTarget) -> Option<&Path> {
    target
        .home
        .as_deref()
        .or(target.install_location.as_deref())
}

/// Look into the vendor's folders the target counts as the program's: one that holds something nobody vouches for is asked about from now on, and nothing is proven by lying in it. An answer never turns back.
fn as_it_is_now(target: &mut ScanTarget) {
    target.look = OnceLock::new();
    if let Some(dir) = target.vendor_dir.take() {
        if vendor_folder_strangers(&dir, target).is_empty() && !may_be_shared(&dir, target) {
            target.vendor_dir = Some(dir);
        } else {
            target.vendor_dir_asked = Some(dir);
        }
    }
    // The vendor's folder itself, recorded as the install folder.
    let vendors = target
        .install_location
        .as_deref()
        .filter(|_| target.install_vouched)
        .filter(|loc| {
            loc.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|leaf| {
                    (is_brand_name(leaf, target) || matches_publisher(leaf, target))
                        && !is_exact_product(leaf, target)
                })
        });
    let asked =
        |loc: &Path| may_be_shared(loc, target) || !vendor_folder_strangers(loc, target).is_empty();
    if vendors.is_some_and(asked) {
        target.install_vouched = false;
    }
}

// Brand
// -----

/// Words that are never a vendor's own, however often an entry repeats
/// them: what a product is, how it ships and where it goes.
const BRAND_STOP: &[&str] = &[
    "player",
    "launcher",
    "update",
    "updater",
    "setup",
    "studio",
    "studios",
    "client",
    "microsoft",
    "windows",
    "corporation",
    "games",
    "digital",
    "online",
    "mobile",
    "cloud",
    "desktop",
    "versions",
    "version",
    "current",
    "latest",
    "stable",
    "shared",
    "local",
    "roaming",
    "users",
    "admin",
    "machine",
    "uninstall",
    "uninstaller",
    "unins",
    "installer",
    "appdata",
    "browser",
    "entertainment",
    "interactive",
    "system",
    "device",
    "devices",
    "network",
    "security",
    "office",
    "portable",
];

/// The words of a name, split at punctuation and where lower case turns to
/// upper case: `ExampleViewerSetup` is three words.
fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in s.split(|c: char| !c.is_alphanumeric()) {
        let mut word = String::new();
        let mut after_lower = false;
        for c in part.chars() {
            if c.is_uppercase() && after_lower {
                out.push(word.to_lowercase());
                word.clear();
            }
            after_lower = c.is_lowercase() || c.is_ascii_digit();
            word.push(c);
        }
        if !word.is_empty() {
            out.push(word.to_lowercase());
        }
    }
    out
}

/// Can this word be a vendor's? Long enough, letters only (a version or a
/// hash is not a name), and not one of the words every vendor uses.
fn brand_word(w: &str) -> bool {
    w.len() >= 5
        && w.chars().all(char::is_alphabetic)
        && !util::is_stopword(w)
        && !BRAND_STOP.contains(&w)
        && !fs_denied(w)
        && !reg_denied(w)
}

/// Does this name or path carry the brand: one of its words is it, or
/// starts with it (`ExampleSoft`)?
fn carries_brand(s: &str, brand: &str) -> bool {
    words(s).iter().any(|w| w.starts_with(brand))
}

/// The folders programs install into and keep their data in. Where a folder
/// sits below one of them says whose it is.
fn install_roots() -> Vec<PathBuf> {
    let local = env_dir("LOCALAPPDATA");
    [
        env_dir("ProgramFiles"),
        env_dir("ProgramFiles(x86)"),
        env_dir("ProgramW6432"),
        env_dir("ProgramData"),
        env_dir("APPDATA"),
        local.clone(),
        local.map(|p| p.join("Programs")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The deepest of `roots` that `p` is inside, and the folder names from
/// there down to `p`, both by their long names. `None` when `p` is in none
/// of them, or is one, or climbs with `..`, which would put it somewhere else
/// than it reads. Also `None` for the device form `\\.\`, whose parts do not
/// line up with a root's, and for a name with a trailing dot or space behind
/// `\\?\`, which below the plain root would name another folder.
fn below_root(p: &Path, roots: &[PathBuf]) -> Option<(PathBuf, Vec<String>)> {
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    let verbatim = match p.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::DeviceNS(_) => return None,
            kind => kind.is_verbatim(),
        },
        _ => false,
    };
    let p = system::long_path(p);
    let key = norm_path_key(&p);
    let (root, _) = roots
        .iter()
        .map(|r| {
            let r = system::long_path(r);
            let k = norm_path_key(&r);
            (r, k)
        })
        .filter(|(_, k)| dir_contains(k, &key))
        .max_by_key(|(_, k)| k.len())?;
    let segments: Vec<String> = p
        .components()
        .skip(root.components().count())
        .filter_map(|c| c.as_os_str().to_str())
        .map(str::to_string)
        .collect();
    if verbatim && segments.iter().any(|s| s.ends_with(['.', ' '])) {
        return None;
    }
    Some((root, segments))
}

/// The vendor's word, from what the program says about itself: its name,
/// its publisher, the folders of its install path, uninstaller and icon below
/// the install root, its uninstall key and the names of its executables. A
/// word counts when at least two of those carry it; of several, the
/// publisher's wins, then the one most of them carry.
fn derive_brand(
    program: &Program,
    install_location: Option<&Path>,
    roots: &[PathBuf],
) -> Option<String> {
    let as_path = |s: &str| PathBuf::from(util::expand_env_vars(s).trim().trim_matches('"'));
    let uninstaller = program
        .uninstall_string
        .as_deref()
        .and_then(system::command_exe)
        .filter(|p| p.is_absolute() && !system::in_windows_dir(p));
    let icon = program
        .display_icon
        .as_deref()
        .map(|i| as_path(i.split(',').next().unwrap_or(i)))
        .filter(|p| p.is_absolute() && !system::in_windows_dir(p));

    let mut paths = Vec::new();
    let mut exes = Vec::new();
    if let Some((_, segments)) = install_location.and_then(|loc| below_root(loc, roots)) {
        paths.extend(segments.iter().flat_map(|s| words(s)));
    }
    for file in [uninstaller, icon].into_iter().flatten() {
        if let Some((_, segments)) = file.parent().and_then(|dir| below_root(dir, roots)) {
            paths.extend(segments.iter().flat_map(|s| words(s)));
        }
        if let Some(stem) = file.file_stem().and_then(|s| s.to_str()) {
            exes.extend(words(stem));
        }
    }
    let sources = [
        words(&program.display_name),
        program.publisher.as_deref().map(words).unwrap_or_default(),
        paths,
        words(&program.registry_key),
        exes,
    ];

    let mut best: Option<(bool, usize, &String)> = None;
    for word in sources.iter().flatten() {
        if !brand_word(word) {
            continue;
        }
        // The word has to be in the program's own name or its publisher's:
        // a game that uninstalls through its launcher's folder is not the
        // launcher's vendor.
        let count = sources.iter().filter(|s| s.contains(word)).count();
        if count < 2 || !(sources[0].contains(word) || sources[1].contains(word)) {
            continue;
        }
        let rank = (sources[1].contains(word), count);
        if best.is_none_or(|(p, c, _)| rank > (p, c)) {
            best = Some((rank.0, rank.1, word));
        }
    }
    best.map(|(_, _, w)| w.clone())
}

/// Does any other registered program carry the brand: in its name,
/// publisher, uninstall key, install folder, uninstaller or icon? Words
/// written apart count joined: "Bright Way Software" carries `brightway`.
fn others_carry(brand: &str, own: Option<&(String, RegistrySource)>, programs: &[Program]) -> bool {
    programs
        .iter()
        .filter(|p| {
            own.is_none_or(|(key, source)| !(p.registry_key == *key && p.source == *source))
        })
        .any(|p| {
            [
                Some(&p.display_name),
                p.publisher.as_ref(),
                Some(&p.registry_key),
                p.install_location.as_ref(),
                p.uninstall_string.as_ref(),
                p.quiet_uninstall_string.as_ref(),
                p.display_icon.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|s| rules::carries_joined(&words(s), brand))
        })
}

/// Does a Store app carry the brand: in its name, identity, publisher or
/// install folder? Words written apart count joined, as in `others_carry`.
fn app_carries(app: &Package, brand: &str) -> bool {
    [
        Some(&app.display_name),
        Some(&app.name),
        app.publisher.as_ref(),
        app.installed_path.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|s| rules::carries_joined(&words(s), brand))
}

/// The install folders, uninstallers and icons of every other program.
fn other_program_paths(
    own: Option<&(String, RegistrySource)>,
    programs: &[Program],
) -> Vec<PathBuf> {
    let as_path = |s: &str| PathBuf::from(util::expand_env_vars(s).trim().trim_matches('"'));
    programs
        .iter()
        .filter(|p| {
            own.is_none_or(|(key, source)| !(p.registry_key == *key && p.source == *source))
        })
        .flat_map(|p| {
            [
                p.install_location.as_deref().map(as_path),
                p.display_icon
                    .as_deref()
                    .map(|i| as_path(i.split(',').next().unwrap_or(i))),
            ]
            .into_iter()
            .flatten()
            .chain(
                p.uninstall_string
                    .as_deref()
                    .map(system::command_programs)
                    .unwrap_or_default(),
            )
        })
        .filter(|p| p.is_absolute() && !system::in_windows_dir(p))
        .collect()
}

/// Is a folder or key named after the vendor, with nothing else of the
/// vendor's installed? Only the brand itself counts, with or without its
/// company form, or the publisher's whole name when that carries the brand.
/// A brand the publisher's name does not carry is a word of the program's
/// own name, "backup" of "Backup Wizard", and proves nothing.
fn is_brand_name(name: &str, target: &ScanTarget) -> bool {
    let Some(brand) = proving_brand(target) else {
        return false;
    };
    normalize(name) == brand
        || without_company_form(name) == brand
        || is_publisher_exactly(name, target)
}

/// The brand, when it can prove anything: nothing else installed carries it
/// and it is the publisher's whole name, written apart or together ("Bright
/// Way"), or its leading word (see `rules::brand_names_publisher`).
fn proving_brand(target: &ScanTarget) -> Option<&str> {
    // Another installed program with the name may be the vendor's too, whatever its entry says.
    let brand = target
        .brand
        .as_deref()
        .filter(|_| target.brand_alone && !target.name_in_use)?;
    // The words as written, and split where a capital starts one: "BrightWay".
    let names = |p: &str| {
        let split: Vec<String> = words(p)
            .into_iter()
            .filter(|w| !COMPANY_FORMS.contains(&w.as_str()))
            .collect();
        rules::brand_names_publisher(brand, &company_words(p))
            || rules::brand_names_publisher(brand, &split)
    };
    (!target.publisher_guessed && target.publisher.as_deref().is_some_and(names)).then_some(brand)
}

/// The folders in the vendor's folder at `dir` named for another of the
/// vendor's products: each carries the brand or reads as a product name, with
/// a word in it that is not the program's own (`Corvane Studio` beside
/// `Corvane Glide`). Plain folders such as `Logs` name no product.
fn other_products(dir: &Path, target: &ScanTarget) -> BTreeSet<String> {
    let Some(brand) = target.brand.as_deref() else {
        return BTreeSet::new();
    };
    let own = own_name_words(target);
    // The program's whole name glued into one word is its own too:
    // `BrightwayPlayerInstaller` for `Brightway Player`. Generic words such
    // as `player` count here, only versions and editions do not.
    let name: Vec<String> = target
        .display_name
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| {
            !w.is_empty() && !util::is_noise_word(w) && !w.chars().all(|c| c.is_ascii_digit())
        })
        .collect();
    let glued = (name.len() > 1).then(|| name.concat());
    let is_own =
        |w: &String| own.contains(w) || glued.as_ref().is_some_and(|g| w.contains(g.as_str()));
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|ft| ft.is_dir()))
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| {
            let words = significant_tokens(name);
            !words.is_empty()
                && !words.iter().all(is_own)
                && (rules::carries_joined(&self::words(name), brand)
                    || score_product(name, target).is_some())
        })
        .collect()
}

/// What lies in the vendor's folder at `dir` and nobody vouches for, by name: it goes whole only when there is nothing. Known is what carries the program's whole name, the install folder, a folder whose name says its content is made anew, and a file like a log. Whatever cannot be read is not known. A folder that is not there holds nothing.
///
/// Where the vendor's folder has the program's own whole name, `Corvane` of the program Corvane, it is the program's folder and its parts have any name: there only a folder named for another product counts.
fn vendor_folder_strangers(dir: &Path, target: &ScanTarget) -> BTreeSet<String> {
    let leaf = dir.file_name().and_then(|s| s.to_str()).unwrap_or_default();
    if is_exact_product(leaf, target) {
        return other_products(dir, target);
    }
    let loc = target
        .install_location
        .as_deref()
        .filter(|_| target.install_vouched)
        .map(norm_path_key);
    let mut out = BTreeSet::new();
    strangers_below(dir, "", loc.as_deref(), target, &mut out);
    out
}

/// `above` is the way from the vendor's folder down to `dir`, for the names.
fn strangers_below(
    dir: &Path,
    above: &str,
    loc: Option<&str>,
    target: &ScanTarget,
    out: &mut BTreeSet<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            out.insert(format!("{above}(cannot be read)"));
            return;
        }
    };
    let named = |name: &str| {
        is_exact_with_version(name, target)
            || content::own_with_helper(name, &target.display_name)
            || content::own_with_helper(name, &target.name_tokens.concat())
    };
    // An older version an updater left beside the one that is installed, in the program's own folder.
    let holds_versions = dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|leaf| is_exact_product(leaf, target))
        && loc
            .and_then(|loc| loc.rsplit_once('\\'))
            .is_some_and(|(up, _)| up == norm_path_key(dir));
    let beside: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter(|_| holds_versions)
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().to_string()))
        .collect();
    let version = target.version.as_deref().unwrap_or_default();
    let older_version = |name: &str| content::version_folder(name, version, &beside);
    for entry in entries {
        let Ok(entry) = entry else {
            out.insert(format!("{above}(cannot be read)"));
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_string();
        let shown = format!("{above}{name}");
        let known = match entry.file_type() {
            Ok(ft) if ft.is_file() => {
                let stem = name
                    .rsplit_once('.')
                    .map_or(name.as_str(), |(stem, _)| stem);
                content::like_a_log(&name)
                    || named(stem)
                    || target.exe_names.contains(&name.to_lowercase())
            }
            Ok(ft) => {
                let path = entry.path();
                let key = norm_path_key(&path);
                if ft.is_dir() && fs::read_dir(&path).is_err() {
                    false
                } else if ft.is_dir() && loc.is_some_and(|loc| dir_contains(&key, loc)) {
                    // On the way down to the install folder: known when everything in it is.
                    strangers_below(&path, &format!("{shown}\\"), loc, target, out);
                    true
                } else {
                    content::made_anew(&name)
                        || named(&name)
                        || loc == Some(key.as_str())
                        || older_version(&name)
                }
            }
            Err(_) => false,
        };
        if !known {
            out.insert(shown);
        }
    }
}

/// Why a place all accounts share is asked about when only nobody else of the vendor speaks for it.
const OTHERS_UNREAD: &str =
    "the vendor's, and what other accounts of this PC have of theirs cannot be read";

/// May another account's program of this vendor use the folder? Not when it lies in this account's profile.
fn may_be_shared(dir: &Path, target: &ScanTarget) -> bool {
    let own = ["USERPROFILE", "LOCALAPPDATA", "APPDATA"];
    let mut own = own.iter().filter_map(|v| env_dir(v));
    target.others_unread && !own.any(|profile| system::path_under(dir, &profile))
}

/// May another account have the same program for itself? Not known when its entries cannot be read, and not likely when the program was installed for everybody.
fn another_copy_unread(target: &ScanTarget) -> bool {
    target.others_unread
        && target
            .registry
            .as_ref()
            .is_none_or(|(_, source)| source.hive == Hive::CurrentUser)
}

/// May such a copy keep its data in the folder?
fn another_copy_may_use(dir: &Path, target: &ScanTarget) -> bool {
    another_copy_unread(target) && may_be_shared(dir, target)
}

/// How the scan lists the vendor's folder at `dir`, for the reason `sure` when everything in it is known and the brand proves it, and what it saw in it.
fn vendor_folder_grade(
    dir: &Path,
    target: &ScanTarget,
    sure: &str,
) -> (Confidence, String, Arc<Held>) {
    let names = vendor_folder_strangers(dir, target);
    let (conf, reason) = if !names.is_empty() {
        (Confidence::Medium, asked_about(&names))
    } else if may_be_shared(dir, target) {
        (Confidence::Medium, OTHERS_UNREAD.to_string())
    } else if proven_by_brand(dir, target) {
        (Confidence::High, sure.to_string())
    } else {
        let why = "a folder named with the first word of the publisher's name";
        (Confidence::Medium, why.to_string())
    };
    let held = Held {
        names,
        own_files: BTreeSet::new(),
        vendor_dirs: vec![dir.to_path_buf()],
        install: false,
        looked: None,
    };
    (conf, reason, Arc::new(held))
}

/// Why a vendor's folder that holds `names` is asked about.
fn asked_about(names: &BTreeSet<String>) -> String {
    let what = content::first_and_more(names.iter());
    format!("the vendor's folder, but it also holds {what}, which may not be the program's")
}

/// Does the brand prove that the folder at `dir` is the vendor's? The publisher's whole name does. A brand that is only the first word of a longer name does with the install folder inside.
fn proven_by_brand(dir: &Path, target: &ScanTarget) -> bool {
    let leaf = dir.file_name().and_then(|s| s.to_str()).unwrap_or_default();
    let key = norm_path_key(dir);
    brand_is_whole(target)
        || is_publisher_exactly(leaf, target)
        || target
            .install_location
            .as_deref()
            .is_some_and(|loc| holds_install(&key, &norm_path_key(loc)))
}

/// The same for a key, a link type or a path that is gone, which hold no folder: there a folder of that name on the install folder's path is the second proof.
fn brand_proves_name(name: &str, target: &ScanTarget) -> bool {
    brand_is_whole(target)
        || is_publisher_exactly(name, target)
        || target.install_location.as_deref().is_some_and(|loc| {
            loc.components()
                .filter_map(|c| c.as_os_str().to_str())
                .any(|part| normalize(part) == normalize(name))
        })
}

/// Is the brand the publisher's whole name, not only its first word?
fn brand_is_whole(target: &ScanTarget) -> bool {
    let (Some(brand), Some(publisher)) = (&target.brand, &target.publisher) else {
        return false;
    };
    let split: Vec<String> = words(publisher)
        .into_iter()
        .filter(|w| !COMPANY_FORMS.contains(&w.as_str()))
        .collect();
    content::brand_is_whole_name(brand, &company_words(publisher))
        || content::brand_is_whole_name(brand, &split)
}

/// How many files and folders of an install folder are looked at. One that holds more is asked about.
const LOOK_ENTRIES: usize = 100_000;

/// What the install folder holds that may be a person's: this scan's look and the first one together.
fn install_look(target: &ScanTarget) -> Arc<content::InstallLook> {
    target
        .look
        .get_or_init(|| {
            let Some(loc) = looked_into(target) else {
                return Arc::default();
            };
            let earlier = target.first_look.get();
            let look = look_at(
                loc,
                target,
                earlier,
                &system::persons_folders(),
                LOOK_ENTRIES,
                if target.home.is_none() {
                    LookFor::NotShipped
                } else {
                    LookFor::NotShippedOrTold
                },
            );
            let look = match earlier {
                Some(earlier) => look.with_earlier(earlier),
                None => look,
            };
            Arc::new(
                target
                    .first_look
                    .get_or_init(|| look.clone())
                    .clone()
                    .with_earlier(&look),
            )
        })
        .clone()
}

/// The look itself. `persons` are the folders whose content a person arranges, `most` how many entries are looked at. No link is followed: a removal takes the link alone.
fn look_into(
    loc: &Path,
    target: &ScanTarget,
    earlier: Option<&content::InstallLook>,
    persons: &[PathBuf],
    most: usize,
) -> content::InstallLook {
    look_at(loc, target, earlier, persons, most, LookFor::NotShipped)
}

/// The look into a folder that counts as sure without being the recorded one.
fn sure_look(dir: &Path, target: &ScanTarget) -> content::InstallLook {
    let persons = system::persons_folders();
    let data = crate::documents::in_data_folder(dir)
        && !is_installed_for_one_account(dir)
        && !stood_in(dir, target);
    let what = if data {
        LookFor::ClearlyPersons
    } else {
        LookFor::NotShippedOrTold
    };
    look_at(dir, target, None, &persons, LOOK_ENTRIES, what)
}

/// What a look counts as a person's.
#[derive(Clone, Copy, PartialEq)]
enum LookFor {
    /// In the folder the entry records: all that was not shipped.
    NotShipped,
    /// In another folder of the program: the same, but a program in it is only told.
    NotShippedOrTold,
    /// Where programs keep their data: only what is clearly a person's, unless the program turns out to stand there.
    ClearlyPersons,
}

/// Is the program known to stand in `dir`, or to have stood there: did its entry name a program in it, or an earlier look see one?
fn stood_in(dir: &Path, target: &ScanTarget) -> bool {
    let key = norm_path_key(dir);
    let recorded = target.program_folders.iter().chain(&target.home);
    if recorded
        .into_iter()
        .any(|f| holds_install(&key, &norm_path_key(f)))
    {
        return true;
    }
    let known = target.known.lock().unwrap_or_else(|e| e.into_inner());
    known
        .keys()
        .any(|f| dir_contains(&key, f) && is_main_program(f, target))
}

/// Is the file at `path` the program itself, by its name, and no installer kept in a cache?
fn is_main_program(path: &str, target: &ScanTarget) -> bool {
    let mut parts = path.rsplit('\\');
    let name = parts.next().unwrap_or_default();
    let Some(stem) = name.to_lowercase().strip_suffix(".exe").map(str::to_string) else {
        return false;
    };
    !content::is_helper(name)
        && (target.exe_names.contains(&name.to_lowercase()) || is_exact_with_version(&stem, target))
        && !parts.any(content::made_anew)
}

/// [`look_into`]; `what` says what counts. What another program's folder below holds is not looked at.
fn look_at(
    loc: &Path,
    target: &ScanTarget,
    earlier: Option<&content::InstallLook>,
    persons: &[PathBuf],
    most: usize,
    what: LookFor,
) -> content::InstallLook {
    let open = |why: &str| content::InstallLook {
        stays_open: Some(why.to_string()),
        ..content::InstallLook::default()
    };
    if !loc.is_dir() {
        return content::InstallLook::default();
    }
    if persons_place(loc, persons) {
        return open("the install folder lies among your own files");
    }
    let key = norm_path_key(loc);
    let others: Vec<String> = target
        .other_installs
        .iter()
        .map(|o| norm_path_key(o))
        .filter(|o| dir_contains(&key, o))
        .collect();
    let mut files = Vec::new();
    let mut folders = Vec::new();
    let mut seen = 0;
    let mut stack = vec![(loc.to_path_buf(), String::new())];
    // What a look into data misses the removal still keeps: it reads each file before one goes.
    let skips = what == LookFor::ClearlyPersons;
    'all: while let Some((dir, above)) = stack.pop() {
        let unread = || open("the folder holds something that cannot be read");
        let Ok(entries) = fs::read_dir(&dir) else {
            if skips {
                continue;
            }
            return unread();
        };
        for entry in entries {
            seen += 1;
            if seen > most && skips {
                break 'all;
            }
            if seen > most {
                return open("the folder holds too many files to look through");
            }
            let Ok((entry, ft)) = entry.and_then(|e| e.file_type().map(|ft| (e, ft))) else {
                if skips {
                    continue;
                }
                return unread();
            };
            let path = format!("{above}{}", entry.file_name().to_string_lossy());
            if ft.is_dir() {
                if !others.is_empty() && others.contains(&norm_path_key(&entry.path())) {
                    continue;
                }
                stack.push((entry.path(), format!("{path}\\")));
                folders.push(path);
            } else if ft.is_file() {
                let md = entry.metadata().ok();
                files.push(content::FileSeen {
                    path,
                    size: md.as_ref().map_or(0, |m| m.len()),
                    created: md.as_ref().and_then(|m| m.created().ok()),
                    modified: md.as_ref().and_then(|m| m.modified().ok()),
                });
            }
        }
    }
    if skips && !files.iter().any(|f| is_main_program(&f.path, target)) {
        return content::clearly_a_persons(&files);
    }
    let own = own_folders_below(loc, target, &folders);
    let named = |stem: &str| is_exact_with_version(stem, target);
    let mut shipped = earlier.map(|e| e.shipped.clone()).unwrap_or_default();
    let whole = |path: &str| format!("{key}\\{}", path.to_lowercase());
    let known = || target.known.lock().unwrap_or_else(|e| e.into_inner());
    if !known().is_empty() {
        let known = known();
        for f in &files {
            if let Some(as_was) = known.get(&whole(&f.path)) {
                shipped.entry(f.path.clone()).or_insert(*as_was);
            }
        }
    }
    let installed_on = |at: std::time::SystemTime| {
        let day = chrono::DateTime::<chrono::Local>::from(at).format("%Y-%m-%d");
        target.install_date.as_deref() == Some(day.to_string().as_str())
    };
    let is_own = |name: &str| is_a_program_of(name, target);
    let recorded = what == LookFor::NotShipped;
    let whose = |path: &str| content::whose_program(path, is_own);
    let look = content::persons_files(&files, &own, named, installed_on, whose, recorded, &shipped);
    known().extend(look.shipped.iter().map(|(path, was)| (whole(path), *was)));
    if recorded {
        look
    } else {
        content::with_programs_told(look, &files, is_own)
    }
}

/// Does the file name `name` of a program say that it is `target`'s: its entry names it, or a word of the program's or the maker's name is in it?
fn is_a_program_of(name: &str, target: &ScanTarget) -> bool {
    let name = name.to_lowercase();
    let makers = target.publisher_tokens.iter();
    let makers = makers.filter(|w| !BRAND_STOP.contains(&w.as_str()));
    let words = target.name_tokens.iter().chain(makers);
    target.exe_names.contains(&name)
        || words
            .filter(|w| w.chars().count() > 2)
            .any(|w| name.contains(w.as_str()))
}

/// The folders below the install folder that the program's entry names, itself among them as "": where the uninstaller and the icon lie, and the folders of its versions.
fn own_folders_below(loc: &Path, target: &ScanTarget, folders: &[String]) -> BTreeSet<String> {
    let key = norm_path_key(loc);
    let mut own: BTreeSet<String> = target
        .entry_folders
        .iter()
        .map(|f| norm_path_key(f))
        .filter_map(|f| f.strip_prefix(&format!("{key}\\")).map(str::to_string))
        .collect();
    own.insert(String::new());
    let version = target.version.as_deref().unwrap_or_default();
    let first: Vec<String> = folders
        .iter()
        .filter(|f| !f.contains('\\'))
        .cloned()
        .collect();
    own.extend(
        first
            .iter()
            .filter(|f| content::version_folder(f, version, &first))
            .map(|f| f.to_lowercase()),
    );
    own
}

/// An install folder that may hold a person's files is asked about, and so is each folder that holds it, whatever found them.
fn ask_about_install_folder(items: &mut [Leftover], target: &ScanTarget) {
    ask_about_standing_folder(items, target);
    ask_about_each_folder(items, target);
}

fn ask_about_standing_folder(items: &mut [Leftover], target: &ScanTarget) {
    let Some(loc) = looked_into(target).map(norm_path_key) else {
        return;
    };
    let mut around = items
        .iter_mut()
        .filter(|l| l.kind == LeftoverKind::Directory)
        .map(|l| (norm_path_key(Path::new(&l.path)), l))
        .filter(|(key, _)| holds_install(key, &loc))
        .peekable();
    if around.peek().is_none() {
        return;
    }
    let look = install_look(target);
    let own_files: BTreeSet<PathBuf> = looked_into(target)
        .map(|dir| look.files_in(dir).chain(look.tools_in(dir)).collect())
        .unwrap_or_default();
    for (key, item) in around {
        let asked = item.held.as_ref().is_some_and(|h| h.asks());
        let mut held = item.held.as_deref().cloned().unwrap_or_default();
        held.names.extend(look.names());
        held.own_files.extend(own_files.iter().cloned());
        held.install = true;
        item.held = Some(Arc::new(held));
        match look.reason() {
            Some(why) if key == loc && !asked => {
                item.confidence = item.confidence.max(Confidence::Medium);
                item.reason = why;
            }
            Some(why) if key != loc && item.confidence == Confidence::High => {
                item.confidence = Confidence::Medium;
                item.reason = why;
            }
            _ if key == loc => {
                (item.confidence, item.reason) =
                    look.told(item.confidence, std::mem::take(&mut item.reason));
            }
            _ => {}
        }
    }
}

/// Whatever found a folder, it is listed only after a look inside. A sure one with anything in it that may be a person's is asked about, and of one that waits for a yes already the reason names it too. Where a program only keeps its data just what is clearly a person's counts.
fn ask_about_each_folder(items: &mut [Leftover], target: &ScanTarget) {
    let standing = looked_into(target).map(norm_path_key);
    for item in items
        .iter_mut()
        .filter(|l| l.kind == LeftoverKind::Directory)
    {
        let dir = PathBuf::from(&item.path);
        let mut held = item.held.as_deref().cloned().unwrap_or_default();
        // Looked into already in this scan.
        if held.looked.as_ref() == Some(&dir) || standing == Some(norm_path_key(&dir)) {
            continue;
        }
        let look = sure_look(&dir, target);
        look_told(&mut held, &look, dir);
        item.held = Some(Arc::new(held));
        (item.confidence, item.reason) =
            look.told(item.confidence, std::mem::take(&mut item.reason));
    }
}

/// Keep in `held` what `look` found in `dir`.
fn look_told(held: &mut Held, look: &content::InstallLook, dir: PathBuf) {
    held.names.extend(look.names());
    held.own_files
        .extend(look.files_in(&dir).chain(look.tools_in(&dir)));
    held.looked = Some(dir);
}

/// A folder no installed program claims, looked into like one a scan finds: its grade, its reason and what it holds. `target` is the removed program it is taken for.
pub(crate) fn look_into_unclaimed(
    dir: &Path,
    target: Option<&ScanTarget>,
    conf: Confidence,
    reason: String,
) -> (Confidence, String, Arc<Held>) {
    let look = match target {
        Some(target) => sure_look(dir, target),
        None => sure_look(dir, &named_as_its_folder(dir)),
    };
    let mut held = Held::default();
    look_told(&mut held, &look, dir.to_path_buf());
    let (conf, reason) = look.told(conf, reason);
    (conf, reason, Arc::new(held))
}

/// The program a folder nobody knows is taken for: one of the folder's name.
fn named_as_its_folder(dir: &Path) -> ScanTarget {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    name_target(&name, None)
}

/// Does `dir` lie in `AppData\Local\Programs` of any account? Programs are installed there, it is no place for their data.
fn is_installed_for_one_account(dir: &Path) -> bool {
    let parts: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    parts
        .windows(3)
        .any(|p| p == ["appdata", "local", "programs"])
        || env_dir("LOCALAPPDATA")
            .is_some_and(|local| system::path_under(dir, &local.join("Programs")))
}

/// Is the recorded install folder the program's own? Its path has to be
/// below an install root, nothing another program records may be in it, and
/// it or a folder on the way down has to carry the brand: `Vendor\Versions\
/// version-3f2a` is the vendor's version folder. Only while nothing else of
/// the vendor's is installed: another product of theirs can share the folder
/// without saying so, an MSI product with no folder recorded for one.
fn install_vouched(loc: &Path, target: &ScanTarget, others: &[PathBuf], roots: &[PathBuf]) -> bool {
    let Some(brand) = proving_brand(target) else {
        return false;
    };
    if others.iter().any(|o| system::path_under(o, loc)) {
        return false;
    }
    below_root(loc, roots)
        .is_some_and(|(_, segments)| segments.iter().any(|s| carries_brand(s, brand)))
}

/// The vendor's folder right below the install root that the install folder
/// sits in, when it is this program's to remove: nothing else of the
/// vendor's is installed, nothing another program records is inside, and
/// nothing runs from it that carries neither the brand nor the product.
fn vendor_dir_of(
    loc: &Path,
    target: &ScanTarget,
    others: &[PathBuf],
    runs: &[(Vec<String>, PathBuf)],
    roots: &[PathBuf],
    protected: &[PathBuf],
) -> Option<PathBuf> {
    let brand = proving_brand(target).filter(|_| target.install_vouched)?;
    let (root, segments) = below_root(loc, roots)?;
    let [first, _, ..] = segments.as_slice() else {
        return None;
    };
    if !carries_brand(first, brand) || fs_denied(first) || path_within_shared_dir(Path::new(first))
    {
        return None;
    }
    let dir = root.join(first);
    if is_protected_path_in(&dir, protected) || others.iter().any(|o| system::path_under(o, &dir)) {
        return None;
    }
    let foreign = runs.iter().any(|(names, exe)| {
        system::path_under(exe, &dir)
            && !system::path_under(exe, loc)
            && !names
                .iter()
                .any(|n| carries_brand(n, brand) || is_named_for(n, target))
    });
    (!foreign).then_some(dir)
}

/// Does another registered program carry the product's name? Then a folder
/// that holds a longer namesake can hold that program's version too.
fn name_in_use(target: &ScanTarget, programs: &[Program]) -> bool {
    !namesakes(target, programs).is_empty()
}

/// The names of the other registered programs that carry the product's name
/// (`rules::carries_name`), the accents taken off both sides.
/// A hidden entry is a part of an install, a bundle's own package.
fn namesakes(target: &ScanTarget, programs: &[Program]) -> Vec<String> {
    programs
        .iter()
        .filter(|p| !p.is_system_component)
        .filter(|p| {
            target
                .registry
                .as_ref()
                .is_none_or(|(key, source)| !(p.registry_key == *key && p.source == *source))
        })
        .filter(|p| {
            rules::carries_name(
                &target.name_tokens,
                &target.display_name,
                &p.display_name,
                p.publisher.as_deref(),
            )
        })
        .map(|p| p.display_name.clone())
        .collect()
}

/// Does a Store app carry the product's name, or is it unknown which are installed? It may keep its data beside the program's.
fn store_app_has_the_name(target: &ScanTarget, snap: &Snapshot) -> bool {
    snap.store_apps().is_none_or(|apps| {
        other_store_apps(target, apps).any(|a| {
            rules::carries_name(
                &target.name_tokens,
                &target.display_name,
                &a.display_name,
                a.publisher.as_deref(),
            )
        })
    })
}

/// Is another Windows Installer entry installed that records no folder at
/// all, and shares the program's name or publisher? It is not known as
/// another install by any folder, so the vendor's key may hold what is its.
fn foldless_kin(target: &ScanTarget, programs: &[Program]) -> bool {
    // No folder in the sense the other installs are read: none of its recorded paths tells one.
    let no_folder =
        |p: &Program| other_program_install_dirs(None, std::slice::from_ref(p)).is_empty();
    // Hidden entries count too: an installer's own parts are often hidden.
    let carries_name = |p: &Program| {
        let theirs = significant_tokens(&p.display_name);
        !target.name_tokens.is_empty() && target.name_tokens.iter().all(|t| theirs.contains(t))
    };
    programs
        .iter()
        .filter(|p| {
            target
                .registry
                .as_ref()
                .is_none_or(|(key, source)| !(p.registry_key == *key && p.source == *source))
        })
        .filter(|p| p.is_windows_installer && no_folder(p))
        .any(|p| {
            carries_name(p)
                || p.publisher.as_deref().is_some_and(|theirs| {
                    target
                        .publisher
                        .as_deref()
                        .is_some_and(|mine| may_be_same_vendor(theirs, mine))
                })
        })
}

/// Of the target's namesakes, those whose program records the target's
/// publisher, written in any way, or none.
fn kin_namesakes(target: &ScanTarget, programs: &[Program]) -> Vec<String> {
    let mine = target.publisher_tokens.concat();
    let mut kin: Vec<String> = programs
        .iter()
        .filter(|p| target.namesakes.contains(&p.display_name))
        .filter(|p| {
            let theirs = p
                .publisher
                .as_deref()
                .map(significant_tokens)
                .unwrap_or_default();
            mine.is_empty() || theirs.is_empty() || theirs.concat() == mine
        })
        .map(|p| p.display_name.clone())
        .collect();
    kin.dedup();
    kin
}

/// The names of the other registered programs whose words, their vendor's
/// and the program's vendor's left out as `key_names_product` leaves them
/// out, are some but not all of the program's: "Lumen" or "Brightway Lumen"
/// beside Brightway's "Lumen Beta". Each comes sorted and without repeats.
fn shorter_namesakes(target: &ScanTarget, programs: &[Program]) -> Vec<Vec<String>> {
    let own = sorted_words(&target.name_tokens);
    let mut found: Vec<Vec<String>> = programs
        .iter()
        .filter(|p| {
            target
                .registry
                .as_ref()
                .is_none_or(|(key, source)| !(p.registry_key == *key && p.source == *source))
        })
        .map(|p| {
            let vendor = p
                .publisher
                .as_deref()
                .map(significant_tokens)
                .unwrap_or_default();
            let words: Vec<String> = product_tokens(&p.display_name, &vendor)
                .into_iter()
                .filter(|w| !target.publisher_tokens.contains(w))
                .collect();
            sorted_words(&words)
        })
        .filter(|w| !w.is_empty() && w.len() < own.len() && w.iter().all(|t| own.contains(t)))
        .collect();
    found.sort();
    found.dedup();
    found
}

fn sorted_words(words: &[String]) -> Vec<String> {
    let mut w = words.to_vec();
    w.sort();
    w.dedup();
    w
}

/// Is the recorded install folder shared rather than the program's own?
/// Intel's Bluetooth driver records `Program Files (x86)\Intel`, which holds
/// the Driver & Support Assistant and its two services. A folder is shared
/// when another program is installed inside it, or when a service or
/// scheduled task runs from a subfolder of it that names neither this
/// program nor anything the service or task is called.
fn shared_install_folder(
    loc: &Path,
    target: &ScanTarget,
    other_installs: &[PathBuf],
    runs: &[(Vec<String>, PathBuf)],
) -> bool {
    let key = norm_path_key(loc);
    if other_installs
        .iter()
        .any(|o| holds_install(&key, &norm_path_key(o)))
    {
        return true;
    }
    runs.iter().any(|(names, exe)| {
        let exe_key = norm_path_key(exe);
        if !dir_contains(&key, &exe_key) {
            return false;
        }
        let rest = &exe_key[key.len() + 1..];
        let Some((subfolder, _file)) = rest.split_once('\\') else {
            // Right in the install folder: the program's own.
            return false;
        };
        let parent = loc.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        let own =
            score_product(subfolder, target).is_some() && stands_in(parent, subfolder, target);
        !own && !names.iter().any(|n| is_named_for(n, target))
    })
}

/// A name that says nothing about which product this is. Every Squirrel app
/// uninstalls through `Update.exe`, and `App Paths\setup.exe` belongs to
/// nobody, so those names would claim each other's entries.
fn generic_exe(base: &str) -> bool {
    matches!(
        base,
        "msiexec.exe"
            | "unins000.exe"
            | "uninstall.exe"
            | "setup.exe"
            | "install.exe"
            | "rundll32.exe"
            | "update.exe"
            | "updater.exe"
    )
}

/// Shells and script hosts an uninstall command runs through. They run
/// whatever they are given, so they are nobody's own executable.
fn host_exe(base: &str) -> bool {
    matches!(
        base,
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "regsvr32.exe"
    )
}

/// Is this argument a link such as `steam://uninstall/431960`? A command
/// that passes one hands the job to the client that owns the scheme.
pub(crate) fn is_link(arg: &str) -> bool {
    arg.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// The program an uninstall command starts; none when it hands a link to a client.
fn command_exe(command: &str) -> Option<PathBuf> {
    let argv = util::split_command_line(&util::expand_env_vars(command));
    if argv.iter().skip(1).any(|a| is_link(a)) {
        return None;
    }
    let exe = argv.first()?;
    Some(PathBuf::from(exe.trim().trim_matches('"')))
}

/// Is the file Windows' own, a host's or another program's, so that it says nothing of this one?
fn is_foreign_file(p: &Path, other_installs: &[PathBuf]) -> bool {
    !p.is_absolute()
        || system::in_windows_dir(p)
        || util::file_basename_lower(&p.to_string_lossy()).is_some_and(|b| host_exe(&b))
        || other_installs.iter().any(|o| system::path_under(p, o))
}

/// The uninstaller of `command`, when it is the program's own.
fn own_uninstaller(command: &str, other_installs: &[PathBuf]) -> Option<PathBuf> {
    command_exe(command).filter(|exe| !is_foreign_file(exe, other_installs))
}

/// The executables the program owns, by file name: its icon's and its
/// uninstaller's, as long as they sit in its own folder. Ownership comes from
/// where a file is, not from being named in the uninstall entry. A Steam game
/// uninstalls through `steam.exe steam://uninstall/431960`, and taking that
/// name for the game's would hand Steam's autostart and firewall rules to
/// every game. The folder is the recorded install folder; without one, the
/// folder the program's own uninstaller runs from. Whatever runs the
/// uninstall on the program's behalf is never its own: a bare name Windows
/// looks up (`MsiExec.exe`, `powershell.exe`), anything in the Windows
/// folder, a shell or script host, a client handed a link, or a file inside
/// another program's install folder.
fn own_exe_names(
    program: &Program,
    install_location: Option<&Path>,
    other_installs: &[PathBuf],
) -> Vec<String> {
    let as_path = |s: &str| PathBuf::from(s.trim().trim_matches('"'));
    let icon = program.display_icon.as_deref().map(|icon| {
        let without_index = icon.split(',').next().unwrap_or(icon);
        as_path(&util::expand_env_vars(without_index))
    });
    let uninstaller = program.uninstall_string.as_deref().and_then(command_exe);

    let base_of = |p: &Path| util::file_basename_lower(&p.to_string_lossy());
    let foreign = |p: &Path| is_foreign_file(p, other_installs);
    let home: Option<PathBuf> = match install_location {
        Some(loc) => Some(loc.to_path_buf()),
        None => uninstaller
            .as_deref()
            .filter(|u| !foreign(u))
            .and_then(Path::parent)
            .map(Path::to_path_buf),
    };

    let mut names = Vec::new();
    for path in [icon, uninstaller].into_iter().flatten() {
        let Some(base) = base_of(&path) else { continue };
        if !base.ends_with(".exe") || generic_exe(&base) || names.contains(&base) {
            continue;
        }
        let own = match &home {
            Some(home) => path.is_absolute() && system::path_under(&path, home),
            None => !foreign(&path),
        };
        if own {
            names.push(base);
        }
    }
    names
}

/// Match tokens from the install folder's own name. A word the folder shares
/// with the path above it belongs to the container, not to the product. A
/// winget package sits under `Microsoft\WinGet\Packages` and repeats both
/// words in its own folder name, and "microsoft" as a token matches every
/// folder Microsoft ever installed.
fn folder_tokens(location: &Path, folder: &str) -> Vec<String> {
    let container: Vec<String> = location
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| c.as_os_str().to_str())
                .flat_map(significant_tokens)
                .collect()
        })
        .unwrap_or_default();
    significant_tokens(folder)
        .into_iter()
        .filter(|t| !container.contains(t) && !fs_denied(t) && !reg_denied(t) && !is_hash(t))
        .collect()
}

/// A build id such as `3f2a9c0d7b1e4a65`: hex digits only, some of them
/// numbers, and long. It names one build, never the product.
fn is_hash(token: &str) -> bool {
    token.len() >= 8
        && token.chars().all(|c| c.is_ascii_hexdigit())
        && token.chars().any(|c| c.is_ascii_digit())
}

/// A target for a program that is no longer registered: all we have is what
/// the user typed. Without a publisher, a two-word name such as "Google
/// Chrome" is read as vendor plus product, so the vendor folder is descended
/// into rather than flagged.
pub fn name_only_target(name: &str, publisher: Option<&str>) -> ScanTarget {
    name_only_target_with(name, publisher, &Snapshot::new())
}

/// Where the publisher of a program that is gone came from, when the user
/// named none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherSource {
    /// The uninstall entry an earlier removal backed up.
    Backup,
    /// The company Windows cached for the program's files.
    CachedName,
}

/// The publisher of a program that is gone: from the uninstall entry a
/// backup of its removal holds, or from the company Windows cached for the
/// files it shows under that name.
pub fn publisher_hint(name: &str) -> Option<(String, PublisherSource)> {
    // Such a name matches by its number alone, so no publisher is used or shown.
    if steam_app_id(name).is_some() {
        return None;
    }
    crate::backup::recorded_publisher(name)
        .map(|p| (p, PublisherSource::Backup))
        .or_else(|| records::cached_company(name).map(|p| (p, PublisherSource::CachedName)))
}

/// `name_only_target` for a program that is gone, with the publisher from
/// `publisher_hint` when none is given.
pub fn removed_program_target(name: &str, publisher: Option<&str>) -> ScanTarget {
    removed_program_target_with(name, publisher, &Snapshot::new())
}

/// `name_only_target` reading the installed programs through `snap`.
pub fn name_only_target_with(name: &str, publisher: Option<&str>, snap: &Snapshot) -> ScanTarget {
    let mut target = name_only_target_from(name, publisher, snap);
    target.others_unread = snap.accounts().unread;
    target.other_installs = snap
        .others_folders(None)
        .into_iter()
        .filter(|p| !is_kept_folder_in(p, snap.roots()))
        .collect();
    target
}

fn name_only_target_from(name: &str, publisher: Option<&str>, snap: &Snapshot) -> ScanTarget {
    if publisher.is_some() {
        let mut target = name_target(name, publisher);
        target.vendor_is_shared = vendor_is_shared(&target, snap);
        target.shorter_namesakes = shorter_namesakes(&target, snap.programs());
        target.namesakes = namesakes(&target, snap.programs());
        target.name_in_use = !target.namesakes.is_empty() || store_app_has_the_name(&target, snap);
        target.kin_namesakes = kin_namesakes(&target, snap.programs());
        target.foldless_kin = foldless_kin(&target, snap.programs());
        return target;
    }
    let tokens = significant_tokens(name);
    let mut target = if tokens.len() >= 2 {
        let vendor = name
            .split(|c: char| !c.is_alphanumeric())
            .find(|w| w.to_lowercase() == tokens[0])
            .unwrap_or(&tokens[0]);
        let mut target = name_target(name, Some(vendor));
        target.publisher_guessed = true;
        target
    } else {
        name_target(name, None)
    };
    target.shorter_namesakes = shorter_namesakes(&target, snap.programs());
    target.namesakes = namesakes(&target, snap.programs());
    target.name_in_use = !target.namesakes.is_empty() || store_app_has_the_name(&target, snap);
    target.kin_namesakes = kin_namesakes(&target, snap.programs());
    target.foldless_kin = foldless_kin(&target, snap.programs());
    target
}

/// `removed_program_target` reading the installed programs through `snap`.
pub fn removed_program_target_with(
    name: &str,
    publisher: Option<&str>,
    snap: &Snapshot,
) -> ScanTarget {
    match publisher {
        Some(p) => name_only_target_with(name, Some(p), snap),
        None => match publisher_hint(name) {
            Some((p, _)) => name_only_target_with(name, Some(&p), snap),
            None => name_only_target_with(name, None, snap),
        },
    }
}

/// The number in `Steam App 431960`, the name Steam gives the uninstall entry of a game. It names the store, never the game.
pub(crate) fn steam_app_id(name: &str) -> Option<&str> {
    const FORM: &str = "steam app ";
    let name = name.trim();
    let id = name.get(FORM.len()..)?;
    let form = name.get(..FORM.len())?.eq_ignore_ascii_case(FORM);
    (form && !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())).then_some(id)
}

/// Identity from a display name and publisher.
pub fn name_target(name: &str, publisher: Option<&str>) -> ScanTarget {
    let publisher_tokens = publisher.map(significant_tokens).unwrap_or_default();
    let name_tokens = product_tokens(name, &publisher_tokens);
    let mut target = ScanTarget {
        vendor_is_shared: false,
        display_name: name.to_string(),
        publisher: publisher.map(str::to_string),
        install_location: None,
        exe_names: Vec::new(),
        name_tokens,
        folder_words: Vec::new(),
        publisher_tokens,
        registry: None,
        package_family: None,
        exact_names: Vec::new(),
        lone_words_match: true,
        brand: None,
        brand_alone: false,
        install_vouched: false,
        vendor_dir: None,
        vendor_dir_asked: None,
        others_unread: false,
        version: None,
        install_date: None,
        entry_folders: Vec::new(),
        program_folders: Vec::new(),
        home: None,
        first_look: Arc::default(),
        known: Arc::default(),
        look: OnceLock::new(),
        shorter_namesakes: Vec::new(),
        name_in_use: false,
        namesakes: Vec::new(),
        kin_namesakes: Vec::new(),
        foldless_kin: false,
        other_installs: Vec::new(),
        publisher_guessed: false,
    };
    // The only word of such a name is the store's: taken for the game's, it would hand over the store itself.
    if steam_app_id(name).is_some() {
        target.name_tokens.clear();
        target.publisher_tokens.clear();
        target.publisher = None;
        target.lone_words_match = false;
        return target;
    }
    // "Python Launcher" by the Python Software Foundation boils down to
    // "python", the vendor's word, which every product of theirs carries; the
    // word that says which one it is, "launcher", is too common to match on.
    // Like a Store app's description, such a name matches only whole.
    if let [only] = target.name_tokens.as_slice() {
        if target.publisher_tokens.contains(only) && !name_is_one_word(&target) {
            target.lone_words_match = false;
        }
    }
    target
}

/// The words of a product's name that say which product it is. "Mozilla
/// Thunderbird" by Mozilla: the vendor word is not the product, so it is
/// dropped as long as something else remains.
fn product_tokens(name: &str, publisher_tokens: &[String]) -> Vec<String> {
    product_tokens_for(name, publisher_tokens, util::account_tokens())
}

/// `product_tokens` with the account's words given. The account's name in a
/// display name is dropped like the vendor word, as long as something remains.
fn product_tokens_for(name: &str, publisher_tokens: &[String], account: &[String]) -> Vec<String> {
    let all = significant_tokens(name);
    let not_account: Vec<String> = all
        .iter()
        .filter(|t| !account.contains(t))
        .cloned()
        .collect();
    let tokens = if not_account.is_empty() {
        all
    } else {
        not_account
    };
    let without_vendor: Vec<String> = tokens
        .iter()
        .filter(|t| !publisher_tokens.contains(t))
        .cloned()
        .collect();
    if without_vendor.is_empty() {
        tokens
    } else {
        without_vendor
    }
}

/// Does the product's name boil down to the vendor's own word, with other
/// programs from that vendor installed? "NVIDIA App" keeps only "nvidia", and
/// `ProgramData\NVIDIA` holds the data of five NVIDIA products. A vendor with
/// nothing else installed is a different matter: `AppData\Roaming\discord` is
/// Discord's, whatever else the word may mean.
fn vendor_is_shared(target: &ScanTarget, snap: &Snapshot) -> bool {
    // Words written apart count joined: "Brightway" by "Bright Way Software".
    let joined = |t: &[String]| t.concat();
    if target.publisher_tokens.is_empty()
        || joined(&target.name_tokens) != joined(&target.publisher_tokens)
    {
        return false;
    }
    snap.programs()
        .iter()
        .filter(|p| {
            target
                .registry
                .as_ref()
                .map(|(key, source)| !(p.registry_key == *key && p.source == *source))
                .unwrap_or(true)
        })
        .any(|p| {
            p.publisher
                .as_deref()
                .map(|pubr| joined(&significant_tokens(pubr)) == joined(&target.publisher_tokens))
                .unwrap_or(false)
        })
        || snap.store_apps().is_none_or(|apps| {
            other_store_apps(target, apps).any(|a| {
                a.publisher.as_deref().is_some_and(|pubr| {
                    joined(&significant_tokens(pubr)) == joined(&target.publisher_tokens)
                })
            })
        })
}

// Matching
// --------

/// Is the product's name really just its one token? "Brave" is, and so is
/// "Malwarebytes version 5.6.5.306", where everything else is version noise.
/// "Python Launcher" is not: "launcher" says something, even though it is too
/// common to match on.
fn name_is_one_word(target: &ScanTarget) -> bool {
    let [token] = target.name_tokens.as_slice() else {
        return false;
    };
    target
        .display_name
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| w.len() >= 3 && !w.chars().all(|c| c.is_ascii_digit()))
        .all(|w| w == *token || target.publisher_tokens.contains(&w) || util::is_noise_word(&w))
}

/// Does `name` carry every word of the product's name, the common ones
/// included? "Driver and Support Assistant" does for Intel's "Driver & Support
/// Assistant"; HP's "Support Solutions Framework Updater" does not.
fn carries_whole_name(name: &str, target: &ScanTarget) -> bool {
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric())
            .map(str::to_lowercase)
            .filter(|w| w.len() >= 3 && !w.chars().all(|c| c.is_ascii_digit()))
            .collect()
    };
    let have = words(name);
    let need: Vec<String> = words(&target.display_name)
        .into_iter()
        .filter(|w| !util::is_noise_word(w) && !target.publisher_tokens.contains(w))
        .collect();
    !need.is_empty() && need.iter().all(|w| have.contains(w))
}

/// Is this name the product itself: the display name, one of the target's
/// exact names, or its product words joined ("GoogleChrome" for "Google
/// Chrome")? One product word is the product only where lone words match
/// and the name is that word: `desktop.ini` is not "Windows Desktop Runtime".
fn is_exact_product(name: &str, target: &ScanTarget) -> bool {
    let norm = normalize(name);
    if norm.len() < 3 {
        return false;
    }
    if !target.display_name.is_empty() && norm == normalize(&target.display_name) {
        return true;
    }
    if target.exact_names.contains(&norm) {
        return true;
    }
    let product_joined: String = target.name_tokens.concat();
    let own = target.name_tokens.iter().any(|w| is_own_word(w, target));
    own && (target.name_tokens.len() >= 2 || (target.lone_words_match && name_is_one_word(target)))
        && product_joined.len() >= 4
        && norm == product_joined
}

/// Score a folder or key name against the product. Word-aware, so "ZoomIt"
/// does not match "Zoom"; a single coincidental keyword counts for nothing
/// where lone words do not match. A name alone is never sure, so the answer
/// is Medium at most; a second proof makes it High where it is found.
fn score_product(name: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    name_hit(name, target).map(|(_, reason)| (Confidence::Medium, reason))
}

/// Is `name` this program's name: its exact name, or one that carries the
/// whole of it? This asks only whose name it is, never how sure a leftover is.
pub(crate) fn is_product_name(name: &str, target: &ScanTarget) -> bool {
    matches!(name_hit(name, target), Some((true, _)))
}

/// The exact name, give or take a version or an architecture after it:
/// "Foo 2.1" and "Foo x64" for Foo, never "Foo Pro". A version other than
/// the program's own names another program, and while another installed
/// program shares the name only the program's own version says it is this one.
fn is_exact_with_version(name: &str, target: &ScanTarget) -> bool {
    if !rules::version_is_own(
        name,
        &target.display_name,
        target.name_in_use,
        &target.namesakes,
        &target.kin_namesakes,
        &target.publisher_tokens,
    ) {
        return false;
    }
    if is_exact_product(name, target) {
        return true;
    }
    let words: Vec<&str> = name
        .split(|c: char| c.is_whitespace() || c == '_' || c == '-')
        .filter(|w| !w.is_empty())
        .collect();
    let mut end = words.len();
    while end > 1 && is_version_or_arch(words[end - 1]) {
        end -= 1;
    }
    end < words.len() && is_exact_product(&words[..end].join(" "), target)
}

fn is_version_or_arch(word: &str) -> bool {
    rules::is_version(word) || rules::is_arch(word)
}

/// Is `word` one of the program's name, not one that only the name of its install folder has?
fn is_own_word(word: &String, target: &ScanTarget) -> bool {
    target.name_tokens.contains(word) && !target.folder_words.contains(word)
}

/// How `name` matches the product's name: `true` where it is or carries the
/// whole name, `false` where it shares one word of it, with why.
fn name_hit(name: &str, target: &ScanTarget) -> Option<(bool, String)> {
    let norm = normalize(name);
    if norm.len() < 3 {
        return None;
    }
    if is_exact_product(name, target) && !target.vendor_is_shared {
        return Some((true, "exact name".to_string()));
    }

    let candidate = significant_tokens(name);
    if candidate.is_empty() || target.name_tokens.is_empty() {
        return None;
    }
    // A word of the install folder alone says nothing: a program in `D:\Games` does not own every folder with games in its name.
    if !candidate.iter().any(|w| is_own_word(w, target)) {
        return None;
    }

    // The same words on both sides, give or take the noise: "CLI" for "GitHub
    // CLI". Where the one word left is only part of the name, the rest of the
    // name has to be there too: Intel's "Driver & Support Assistant" keeps
    // "support", and so does HP's "Support Solutions Framework Updater" task.
    let same_words = candidate.len() == target.name_tokens.len()
        && (target.name_tokens.len() >= 2
            || name_is_one_word(target)
            || carries_whole_name(name, target));
    // A single word carries the name only when the name really is that one
    // word, and only if it is long enough to mean anything. "Microsoft Visual
    // C++ 2010 Redistributable" boils down to "visual", which would claim
    // Visual Studio's services, and ".NET SDK" to "sdk".
    let one_word = target.name_tokens.len() == 1
        && target.name_tokens[0].len() >= 4
        && name_is_one_word(target);
    let enough_words =
        target.name_tokens.len() >= 2 || (target.lone_words_match && (same_words || one_word));
    if contains_subslice(&candidate, &target.name_tokens)
        && !target.vendor_is_shared
        && enough_words
    {
        return Some((true, format!("contains \"{}\"", target.display_name)));
    }

    if target.name_tokens.len() >= 2 && target.name_tokens.iter().all(|t| candidate.contains(t)) {
        return Some((true, "all name words present".to_string()));
    }

    if !target.lone_words_match {
        return None;
    }
    // One word of a two-word name is half of it, so it claims only a name
    // made of the product's and the vendor's words: "Wallpaper" for
    // "Wallpaper Engine", never `docker-secrets-engine`. The name's own words
    // decide, not the install folder's: "NVIDIA App" installed in
    // `Installer2\Display.NvApp.{GUID}` is still a one-word name.
    let own_word =
        |w: &String| target.name_tokens.contains(w) || target.publisher_tokens.contains(w);
    if product_tokens(&target.display_name, &target.publisher_tokens).len() >= 2
        && !candidate.iter().all(own_word)
    {
        return None;
    }
    if let Some(hit) = target
        .name_tokens
        .iter()
        .find(|t| t.len() >= 4 && candidate.contains(*t) && !target.folder_words.contains(t))
    {
        return Some((false, format!("matches \"{hit}\"")));
    }
    None
}

/// How sure a folder named `name` is the program's, by the rules every
/// leftover folder is scored with. None where only a part of the name says so.
pub fn folder_score(name: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    score_product(name, target).filter(|_| stands_alone(name, target))
}

/// Does a name that [`name_hit`] accepts say by itself whose it is? It has to carry every word of the program's name, the maker's, the short and the common ones too: "Bramble Games" is not "Bramble Games Launcher". Without the maker's word nothing foreign may stand beside the rest: "Inkwell Studio" is not "Quillmark Studio"'s. And a single word of a longer name, "Studio", may be anybody's, unless the program's own file has it.
fn stands_alone(name: &str, target: &ScanTarget) -> bool {
    // Such a name was matched whole already.
    let whole_only = !target.lone_words_match && target.name_tokens.len() < 2;
    if whole_only || target.exact_names.contains(&normalize(name)) {
        return true;
    }
    let (whole, maker) = (whole_name(target), maker_words(target));
    let have = plain_words(name);
    // A foreign word before the name makes it another's: "Inkwell Notes" is not "Notes".
    let ours = |w: &String| whole.contains(w) || maker.contains(w);
    if whole.iter().all(|w| have.contains(w)) {
        let front = have.iter().find(|w| ours(w) || !content::helper_word(w));
        return front.is_none_or(ours);
    }
    if have.concat().starts_with(&whole.concat()) {
        return true;
    }
    if !have.iter().all(ours) {
        return false;
    }
    let rest = whole.iter().filter(|w| !maker.contains(w));
    rest.clone().count() >= 2 && rest.clone().all(|w| have.contains(w))
        || own_file_has(&have, target)
}

/// The words of the program's name, the common and the short ones too, without noise, versions, the build's language and the account's name.
fn whole_name(target: &ScanTarget) -> Vec<String> {
    let all = plain_words(&rules::without_build_note(&target.display_name));
    let account = util::account_tokens();
    let own: Vec<String> = all
        .iter()
        .filter(|w| !account.contains(w))
        .cloned()
        .collect();
    if own.is_empty() {
        all
    } else {
        own
    }
}

fn maker_words(target: &ScanTarget) -> Vec<String> {
    let mut words = target.publisher_tokens.clone();
    words.extend(
        target
            .publisher
            .as_deref()
            .map(plain_words)
            .unwrap_or_default(),
    );
    words
}

/// Is the program's own file called one of these words, and the word not a common one?
fn own_file_has(words: &[String], target: &ScanTarget) -> bool {
    words.iter().any(|w| {
        is_own_word(w, target)
            && !BRAND_STOP.contains(&w.as_str())
            && target.exe_names.contains(&format!("{w}.exe"))
    })
}

/// The same for `name` in a folder or key named `parent`: the maker's word may stand there, and then every other word of the name has to be in `name`.
fn stands_in(parent: &str, name: &str, target: &ScanTarget) -> bool {
    if stands_alone(name, target) || stands_alone(&format!("{parent} {name}"), target) {
        return true;
    }
    if !publisher_proves(parent, target) {
        return false;
    }
    let (have, maker) = (plain_words(name), maker_words(target));
    whole_name(target)
        .iter()
        .all(|w| maker.contains(w) || have.contains(w))
        || own_file_has(&have, target)
}

/// A match by name as it is listed: Low where only a part of the name says so.
fn graded(hit: (Confidence, String), stands: bool, target: &ScanTarget) -> (Confidence, String) {
    if stands {
        return hit;
    }
    let why = format!("only a part of the name \"{}\"", target.display_name);
    (Confidence::Low, why)
}

/// Is `name` the program's by itself? For questions of whose something is, where a part of the name is no answer.
fn is_named_for(name: &str, target: &ScanTarget) -> bool {
    folder_score(name, target).is_some()
}

fn contains_subslice(haystack: &[String], needle: &[String]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// True if `name` is essentially the publisher (a shared vendor root such as
/// "Google" or "BraveSoftware"). Those are descended into, never flagged.
/// Is `name` the publisher's whole name, not just part of it? Only the
/// company form (Inc., Ltd., GmbH ...) may differ.
fn is_publisher_exactly(name: &str, target: &ScanTarget) -> bool {
    let Some(publisher) = &target.publisher else {
        return false;
    };
    let bare = without_company_form(name);
    bare.len() >= 4 && bare == without_company_form(publisher)
}

/// Company forms that say nothing about who the company is.
const COMPANY_FORMS: &[&str] = &[
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "company",
    "co",
    "limited",
    "gmbh",
    "ag",
    "srl",
    "sas",
    "sa",
    "bv",
    "incorporated",
    "plc",
    "pty",
];

/// A name in lower case without spaces or punctuation and without its
/// company form.
fn without_company_form(name: &str) -> String {
    company_words(name).concat()
}

fn company_words(name: &str) -> Vec<String> {
    name.split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| !w.is_empty() && !COMPANY_FORMS.contains(&w.as_str()))
        .collect()
}

/// Does no other installed program or Store app come from this program's
/// publisher? Programs without a publisher say nothing either way.
fn vendor_alone(target: &ScanTarget, programs: &[Program], apps: &[Package]) -> bool {
    let Some(publisher) = target.publisher.as_deref() else {
        return false;
    };
    if target.publisher_tokens.is_empty() {
        return false;
    }
    !programs
        .iter()
        .filter(|p| {
            target
                .registry
                .as_ref()
                .map(|(key, source)| !(p.registry_key == *key && p.source == *source))
                .unwrap_or(true)
        })
        .any(|p| {
            p.publisher
                .as_deref()
                .is_some_and(|pubr| may_be_same_vendor(pubr, publisher))
        })
        && !other_store_apps(target, apps).any(|a| {
            a.publisher
                .as_deref()
                .is_some_and(|pubr| may_be_same_vendor(pubr, publisher))
        })
}

/// [`vendor_alone`] on what `snap` read; never alone when the Store apps
/// could not be listed.
fn vendor_alone_in(target: &ScanTarget, snap: &Snapshot) -> bool {
    !target.publisher_guessed
        && snap
            .store_apps()
            .is_some_and(|apps| vendor_alone(target, snap.programs(), apps))
}

/// [`same_vendor`] read loosely: one name the start of the other at any
/// letter. Whether the vendor has nothing else installed decides whether its
/// whole key and folder go, so a short form of a longer company name
/// ("Quill" for "Quillmark Systems") has to count as that company here.
fn may_be_same_vendor(a: &str, b: &str) -> bool {
    let (a, b) = (without_company_form(a), without_company_form(b));
    !a.is_empty() && !b.is_empty() && (a.starts_with(&b) || b.starts_with(&a))
}

/// Two publisher names for one vendor: the same words, or one the start of
/// the other once the company form is gone ("Example Studio" and "Example
/// Studio Games Pty Ltd"). The start has to end where a word does: "Quill"
/// is not the start of "Quillmark Systems".
fn same_vendor(a: &str, b: &str) -> bool {
    let (a, b) = (company_words(a), company_words(b));
    let leads = |short: &[String], long: &[String]| {
        let short = short.concat();
        (1..=long.len()).any(|k| long[..k].concat() == short)
    };
    !a.is_empty() && !b.is_empty() && (leads(&a, &b) || leads(&b, &a))
}

fn matches_publisher(name: &str, target: &ScanTarget) -> bool {
    let Some(publisher) = &target.publisher else {
        return false;
    };
    let norm = normalize(name);
    let pubn = normalize(publisher);
    if norm.len() >= 4 && pubn.len() >= 4 && pubn.contains(&norm) {
        return true;
    }
    let candidate = significant_tokens(name);
    !candidate.is_empty()
        && !target.publisher_tokens.is_empty()
        && candidate
            .iter()
            .all(|t| target.publisher_tokens.contains(t))
}

/// Is `p` inside the install folder, or does its exe name belong to the
/// product?
fn owned_exe(p: &Path, target: &ScanTarget) -> Option<(Confidence, &'static str)> {
    if let Some(own) = own_install_folder(target) {
        if system::path_under(p, own) {
            return Some((Confidence::High, "inside the install folder"));
        }
    }
    if let Some(dir) = &target.vendor_dir {
        if system::path_under(p, dir) {
            return Some((Confidence::High, "inside the vendor's folder"));
        }
    }
    // A recorded folder whose name says nothing about the program, such as
    // a games folder it was put in, is only as sure as the folder itself,
    // and nobody vouches for it: it may be another program's. What points at
    // a file in it is as sure as the folder, whether the file is gone or not.
    if let Some(loc) = &target.install_location {
        if system::path_under(p, loc) {
            return Some(if exe_missing(p) {
                // Its exact name under its real publisher is still a proof.
                let named = path_names_product(p, target).then(|| named_path_confidence(p, target));
                (
                    named.map_or(Confidence::Medium, |c| c.min(Confidence::Medium)),
                    "points into the install folder, at a file that is gone",
                )
            } else {
                (Confidence::Medium, "inside the recorded install folder")
            });
        }
    }
    let base = util::file_basename_lower(&p.to_string_lossy())?;
    if target.exe_names.contains(&base) && !in_others_folder(p, target) {
        // The program's own copy is gone once it is uninstalled. A file of
        // that name that is still there sits somewhere else and can be
        // another program's: every runtime ships its own `node.exe`.
        return Some(if exe_missing(p) {
            (
                Confidence::Medium,
                "runs a missing file named like the program's executable",
            )
        } else {
            (
                Confidence::Medium,
                "runs a file named like the program's executable",
            )
        });
    }
    None
}

/// The executable a command runs, with a bare file name such as
/// `powershell.exe` found where Windows would find it. A name Windows cannot
/// find stays as it is.
fn locate_exe(exe: &Path) -> PathBuf {
    system::locate_bare_exe(exe).unwrap_or_else(|| exe.to_path_buf())
}

/// Is the file a reference points to gone? Only a full path can say so. A
/// bare name that nothing answers to, or a path relative to a folder nobody
/// knows, is unknown, and resolving it against our own current folder would
/// call nearly every one of them missing. A file on a drive that is not
/// plugged in is not gone either; it comes back with the drive.
fn exe_missing(exe: &Path) -> bool {
    exe.is_absolute() && system::is_missing(exe) && system::volume_available(exe)
}

/// A path whose components name the product, for dangling references. Below
/// an install root, one that carries the brand does too when nothing else of
/// the vendor's is installed.
fn path_names_product(p: &Path, target: &ScanTarget) -> bool {
    if in_others_folder(p, target) {
        return false;
    }
    let long = system::long_path(p);
    let mut parent = "";
    let named = long
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .any(|name| {
            let above = std::mem::replace(&mut parent, name);
            is_product_name(name, target) && stands_in(above, name, target)
        });
    named || path_names_brand(p, target)
}

/// How sure a path [`path_names_product`] accepts is the program's. The
/// brand with nothing else of the vendor's installed, or the exact name in
/// the vendor's folder, is a second proof; the name alone is Medium.
fn named_path_confidence(p: &Path, target: &ScanTarget) -> Confidence {
    if path_names_brand(p, target) || in_vendor_folder_by_name(p, target) {
        Confidence::High
    } else {
        Confidence::Medium
    }
}

/// Does a folder named for the publisher hold a part with the product's
/// exact name, as `Acme\Foo` does for Acme's Foo?
fn in_vendor_folder_by_name(p: &Path, target: &ScanTarget) -> bool {
    if target.vendor_is_shared {
        return false;
    }
    let long = system::long_path(p);
    let parts: Vec<&str> = long
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    parts.windows(2).any(|pair| {
        names_publisher(pair[0], target)
            && !is_exact_product(pair[0], target)
            && is_exact_with_version(pair[1], target)
    })
}

/// Does a folder or key name the program's publisher?
fn names_publisher(name: &str, target: &ScanTarget) -> bool {
    publisher_proves(name, target)
}

/// Is a folder or key named after the publisher, as a proof: its whole name,
/// or its leading word when that is not a generic one (see
/// `rules::GENERIC_PUBLISHER_WORDS`), and never a guessed one.
/// `matches_publisher` is wider and only says where to look.
fn publisher_proves(name: &str, target: &ScanTarget) -> bool {
    if target.publisher_guessed {
        return false;
    }
    target
        .publisher
        .as_deref()
        .is_some_and(|p| rules::names_publisher(name, &company_words(p)))
        || is_publisher_exactly(name, target)
}

/// Folders right below an install root that hold the folders of many
/// programs, not one program's own: the folder below says whose it is.
const SHARED_TOPS: &[&str] = &["Temp", "Packages", "Common Files", "WindowsApps"];

/// Is `p` in another program's folder? It is when its folder right below an
/// install root is there and is neither the program's nor its vendor's, and
/// no gone folder on the way down, `p` included, has the program's exact
/// name, as a game's gone folder in a store's library has. What was in there
/// was that program's, whatever the file is called. A folder or file of that
/// name that is there can be another program's own, so it and what is in it
/// stay theirs; the install record finds the program's own folder.
fn in_others_folder(p: &Path, target: &ScanTarget) -> bool {
    if owned_folders(target)
        .into_iter()
        .chain(target.install_location.as_deref())
        .any(|dir| system::path_under(p, dir))
    {
        return false;
    }
    let Some((root, segments)) = below_root(p, &install_roots()) else {
        return false;
    };
    let shared = segments
        .iter()
        .take_while(|s| SHARED_TOPS.iter().any(|t| t.eq_ignore_ascii_case(s)))
        .count();
    let Some((_, folders)) = segments[shared..].split_last() else {
        return false;
    };
    let Some(top) = folders.first() else {
        return false;
    };
    let down_to = |n: usize| {
        segments[..n]
            .iter()
            .fold(root.clone(), |dir, s| dir.join(s))
    };
    let ours = is_named_for(top, target)
        || matches_publisher(top, target)
        || is_publisher_exactly(top, target)
        || target
            .brand
            .as_deref()
            .is_some_and(|b| carries_brand(top, b))
        || segments
            .iter()
            .enumerate()
            .skip(shared)
            .any(|(i, s)| is_exact_product(s, target) && system::is_missing(&down_to(i + 1)));
    !ours && down_to(shared + 1).is_dir()
}

fn path_names_brand(p: &Path, target: &ScanTarget) -> bool {
    let Some(brand) = proving_brand(target) else {
        return false;
    };
    below_root(p, &install_roots()).is_some_and(|(_, segments)| {
        segments
            .iter()
            .any(|s| carries_brand(s, brand) && brand_proves_name(s, target))
    })
}

/// The folders that are wholly the program's: its own install folder and
/// the vendor's folder around it.
pub fn owned_folders(target: &ScanTarget) -> Vec<&Path> {
    own_install_folder(target)
        .into_iter()
        .chain(target.vendor_dir.as_deref())
        .collect()
}

// Filesystem
// ----------

/// A folder named by an environment variable. Only a full path counts: an
/// empty or relative value would name a place in the current folder.
pub fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Roots whose immediate children are inspected by name.
pub fn fs_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push = |p: Option<PathBuf>| {
        if let Some(p) = p {
            if p.is_dir() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    };
    const START_MENU: &str = r"Microsoft\Windows\Start Menu\Programs";

    push(env_dir("ProgramFiles"));
    push(env_dir("ProgramFiles(x86)"));
    push(env_dir("ProgramW6432"));
    push(env_dir("ProgramData"));
    push(env_dir("APPDATA"));
    push(env_dir("LOCALAPPDATA"));
    push(env_dir("LOCALAPPDATA").map(|p| p.join("Programs")));
    push(env_dir("APPDATA").map(|p| p.join(START_MENU)));
    push(env_dir("ProgramData").map(|p| p.join(START_MENU)));
    push(env_dir("APPDATA").map(|p| p.join(START_MENU).join("Startup")));
    push(env_dir("ProgramData").map(|p| p.join(START_MENU).join("Startup")));
    push(env_dir("USERPROFILE").map(|p| p.join("Desktop")));
    push(env_dir("PUBLIC").map(|p| p.join("Desktop")));
    roots
}

/// `p` with each run of backslashes read once (see `rules::single_separators`).
pub(crate) fn single_separators(p: &str) -> String {
    rules::single_separators(p)
}

fn norm_path_str(p: &str) -> String {
    rules::single_separators(&p.to_lowercase().replace('/', "\\"))
        .trim_end_matches('\\')
        .to_string()
}

/// `p` by its long names, normalised for a compare, read as Windows reads a
/// file path: without the `\\?\` or `\\.\` prefix and, unless it was written
/// with `\\?\`, without the trailing dots and spaces Windows ignores on each
/// part. So `C:\Vendor.`, `C:\Vendor `, `\\.\C:\Vendor.` and `\\?\C:\Vendor`
/// are `C:\Vendor`, while `\\?\C:\Vendor.` stays the other folder it names.
/// `.` and `..` stay as written; resolve_for_guard trims them, which never
/// meets a `..`, since canonicalize resolves it and below_root refuses it.
fn norm_path_key(p: &Path) -> String {
    let s = norm_path_str(&system::long_path(p).to_string_lossy());
    let (s, verbatim) = split_long_prefix(&s);
    s.split('\\')
        .map(|part| {
            if verbatim || part.chars().all(|c| c == '.') {
                part
            } else {
                part.trim_end_matches(['.', ' '])
            }
        })
        .collect::<Vec<_>>()
        .join("\\")
        .trim_end_matches('\\')
        .to_string()
}

/// A lowercased path without its `\\?\`, `\\?\UNC\`, `\\.\` or `\\.\UNC\`
/// prefix.
fn drop_long_prefix(s: &str) -> String {
    split_long_prefix(s).0
}

/// A lowercased path without its prefix, as drop_long_prefix gives it, and
/// whether that prefix was `\\?\`, behind which Windows takes each name as
/// written.
fn split_long_prefix(s: &str) -> (String, bool) {
    for (prefix, verbatim) in [("\\\\?\\", true), ("\\\\.\\", false)] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let rest = rest
                .strip_prefix("unc\\")
                .map(|share| format!("\\\\{share}"))
                .unwrap_or_else(|| rest.to_string());
            return (rest, verbatim);
        }
    }
    (s.to_string(), false)
}

/// Strict containment on normalised path strings, separator-aware.
fn dir_contains(dir: &str, other: &str) -> bool {
    other.len() > dir.len() && other.starts_with(&format!("{dir}\\"))
}

/// Does another program live in the folder, inside it or recorded as the folder itself?
fn holds_install(dir: &str, install: &str) -> bool {
    dir == install || dir_contains(dir, install)
}

/// Install folders of every other program, so a shared parent folder is never
/// proposed for deletion. The folders of their uninstallers and icons count
/// too: a program may record nothing else (see `rules::file_tells_folder`).
fn other_program_install_dirs(
    own: Option<&(String, RegistrySource)>,
    programs: &[Program],
) -> Vec<PathBuf> {
    let is_own = |p: &Program| {
        own.is_some_and(|(key, source)| p.registry_key == *key && p.source == *source)
    };
    let own_files: Vec<String> = programs
        .iter()
        .filter(|p| is_own(p))
        .flat_map(recorded_files)
        .map(|f| norm_path_key(&f))
        .collect();
    programs
        .iter()
        .filter(|p| !is_own(p))
        .flat_map(|p| {
            let install = p
                .install_location
                .as_deref()
                .map(util::expand_env_vars)
                .map(|s| PathBuf::from(s.trim().trim_matches('"')))
                .filter(|p| p.is_absolute());
            let dirs = recorded_files(p).into_iter().filter_map(|f| {
                rules::file_tells_folder(&norm_path_key(&f), &own_files, system::in_windows_dir(&f))
                    .then(|| f.parent().map(Path::to_path_buf))
                    .flatten()
            });
            install.into_iter().chain(dirs).collect::<Vec<_>>()
        })
        .collect()
}

/// `dirs` with the folders they lead to when a link is on the way, and with the way through a link in one of `mine`: whatever a folder is called, what is installed in it is found in it.
fn with_real_folders(mut dirs: Vec<PathBuf>, mine: &[PathBuf]) -> Vec<PathBuf> {
    let real = |d: &Path| fs::canonicalize(d).ok().map(|r| norm_path_key(&r));
    let through: Vec<(&PathBuf, String)> = mine
        .iter()
        .filter_map(|m| Some((m, real(m)?)))
        .filter(|(m, r)| norm_path_key(m) != *r)
        .collect();
    let mut found = Vec::new();
    for dir in &dirs {
        let Some(led_to) = real(dir) else { continue };
        for (mine, mine_real) in &through {
            if let Some(rest) = led_to.strip_prefix(&format!("{mine_real}\\")) {
                found.push(
                    rest.split('\\')
                        .fold(mine.to_path_buf(), |p, part| p.join(part)),
                );
            }
        }
        if led_to != norm_path_key(dir) {
            found.push(PathBuf::from(led_to));
        }
    }
    dirs.extend(found);
    dirs
}

/// The file an entry's icon is taken from. A quoted path may hold a comma; the index follows the quotes.
fn icon_file(icon: &str) -> PathBuf {
    let icon = util::expand_env_vars(icon);
    let icon = icon.trim();
    match icon.strip_prefix('"').and_then(|rest| rest.split_once('"')) {
        Some((path, _)) => PathBuf::from(path),
        None => PathBuf::from(icon.split(',').next().unwrap_or(icon).trim()),
    }
}

/// The uninstallers and the icon a program records, as full paths, with the
/// files a host program is handed (`rundll32 "...\x.dll",Uninstall`). An icon
/// counts only for a program that records no install folder: launchers keep
/// their games' icons. A file that is really gone tells nothing.
fn recorded_files(p: &Program) -> Vec<PathBuf> {
    let commands: Vec<&str> = [
        p.uninstall_string.as_deref(),
        p.quiet_uninstall_string.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    let handed = commands.iter().flat_map(|c| {
        util::split_command_line(&util::expand_env_vars(c))
            .into_iter()
            .skip(1)
            .map(|a| PathBuf::from(a.split(',').next().unwrap_or(&a).trim_matches('"')))
            .collect::<Vec<_>>()
    });
    p.display_icon
        .as_deref()
        .filter(|_| {
            p.install_location
                .as_deref()
                .is_none_or(|l| l.trim().is_empty())
        })
        .map(icon_file)
        .into_iter()
        .chain(commands.iter().flat_map(|c| system::command_programs(c)))
        .chain(handed)
        .filter(|f| f.is_absolute() && f.try_exists().ok() != Some(false))
        .collect()
}

/// A path as Windows will read it when the time comes to delete it: real name
/// resolved where the path exists, extended-length prefix and forward slashes
/// gone, and the trailing dots and spaces Windows itself ignores taken off
/// every part. `C:/Windows`, `C:\PROGRA~1` and `C:\Windows.` all name a
/// protected directory, and a guard that compares raw strings misses all
/// three. A path that does not exist yet is read the same way, with the real
/// name of the part that does exist: `C:\\Windows`, `C:\.\Windows`,
/// `C:\Temp\..\Windows` and a junction to `C:\Windows` all lead into
/// `C:\Windows` too.
fn resolve_for_guard(p: &Path) -> String {
    let real = std::fs::canonicalize(p)
        .or_else(|e| {
            if p.is_absolute() {
                std::path::absolute(p).map(|p| real_where_there(&p))
            } else {
                Err(e)
            }
        })
        .unwrap_or_else(|_| p.to_path_buf());
    guard_form(&real)
}

/// The text part of `resolve_for_guard`, with nothing looked up: `p` as it is written.
fn guard_form(p: &Path) -> String {
    let s = p.to_string_lossy().to_lowercase().replace('/', "\\");
    drop_long_prefix(&s)
        .split('\\')
        .map(|part| part.trim_end_matches(['.', ' ']))
        .collect::<Vec<_>>()
        .join("\\")
        .trim_end_matches('\\')
        .to_string()
}

/// `p` with its longest leading part that exists replaced by that part's real
/// name, and the rest as written.
fn real_where_there(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = p;
    while let (Some(parent), Some(name)) = (at.parent(), at.file_name()) {
        rest.push(name);
        if let Ok(real) = std::fs::canonicalize(parent) {
            return rest.iter().rev().fold(real, |path, name| path.join(name));
        }
        at = parent;
    }
    p.to_path_buf()
}

/// Paths that are never deletable: drive roots, the Windows folder, the scan
/// roots themselves, the folders Windows keeps for each account, and every
/// folder that holds one of them.
pub fn is_protected_path(p: &Path) -> bool {
    is_protected_path_in(p, &fs_roots())
}

/// `is_protected_path` with the scan roots already read.
fn is_protected_path_in(p: &Path, roots: &[PathBuf]) -> bool {
    guarded(p, roots, guards::Kept::is_protected)
}

/// Is `p` itself a folder Windows or Oxidize keeps, a scan root or a whole
/// drive? One of these recorded as an install folder says nothing of what is
/// in it. A folder that only holds one is not among them: it stays, and what
/// another program records there is still that program's.
pub fn is_kept_folder(p: &Path) -> bool {
    is_kept_folder_in(p, &fs_roots())
}

/// `is_kept_folder` with the scan roots already read.
fn is_kept_folder_in(p: &Path, roots: &[PathBuf]) -> bool {
    guarded(p, roots, guards::Kept::is_kept)
}

fn guarded(
    p: &Path,
    roots: &[PathBuf],
    rule: impl Fn(&guards::Kept, &str, &[String]) -> bool,
) -> bool {
    // A share root is known from how it is written, before a lookup reaches the network for it.
    if guards::share_root(&guard_form(p)) {
        return true;
    }
    let read = guards_now();
    let roots: Vec<String> = roots.iter().flat_map(|r| read.forms_of(r)).collect();
    rule(&read.kept, &resolve_for_guard(p), &roots)
}

/// Is `p` inside Downloads or a desktop, where the folders are the user's
/// own? A removal that empties one of them leaves it standing.
pub fn in_user_files(p: &Path) -> bool {
    within_any(p, &system::user_file_folders())
}

/// Is `p` one of `folders` or inside one, both read the way Windows reads
/// them?
pub fn within_any(p: &Path, folders: &[PathBuf]) -> bool {
    let s = resolve_for_guard(p);
    folders
        .iter()
        .flat_map(|f| guard_forms(f))
        .any(|g| g.len() > 3 && (s == g || s.starts_with(&format!("{g}\\"))))
}

/// What [`is_protected_path`] compares against, in both the written and the
/// resolved form. A guard read only as written misses a profile or AppData
/// that a junction moved to another drive, since the path checked is
/// resolved.
struct GuardsRead {
    kept: guards::Kept,
    /// [`guard_forms`] of the scan roots, worked out once per root: a scan
    /// asks about hundreds of folders against the same dozen roots.
    roots: Mutex<HashMap<PathBuf, Vec<String>>>,
}

impl GuardsRead {
    fn forms_of(&self, root: &Path) -> Vec<String> {
        if let Some(forms) = self.roots.lock().ok().and_then(|m| m.get(root).cloned()) {
            return forms;
        }
        let forms = guard_forms(root);
        if let Ok(mut m) = self.roots.lock() {
            m.insert(root.to_path_buf(), forms.clone());
        }
        forms
    }
}

/// The guards as last read.
static GUARDS: Mutex<Option<Arc<GuardsRead>>> = Mutex::new(None);

/// Read the protected folders anew at the next question. Every scan and every
/// removal starts with it: the window and the tool server run for days, and a
/// folder can move meanwhile.
pub fn forget_guards() {
    *GUARDS.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn guards_now() -> Arc<GuardsRead> {
    let mut held = GUARDS.lock().unwrap_or_else(|e| e.into_inner());
    held.get_or_insert_with(|| {
        Arc::new(GuardsRead {
            kept: read_guards(),
            roots: Mutex::default(),
        })
    })
    .clone()
}

/// A folder that counts as one Windows keeps while a test runs.
#[cfg(test)]
pub(crate) struct KeptInTest(PathBuf);

#[cfg(test)]
static KEPT_IN_TESTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

#[cfg(test)]
impl KeptInTest {
    pub(crate) fn add(p: &Path) -> Self {
        KEPT_IN_TESTS.lock().unwrap().push(p.to_path_buf());
        Self(p.to_path_buf())
    }
}

#[cfg(test)]
impl Drop for KeptInTest {
    fn drop(&mut self) {
        if let Ok(mut kept) = KEPT_IN_TESTS.lock() {
            kept.retain(|p| *p != self.0);
        }
        forget_guards();
    }
}

fn read_guards() -> guards::Kept {
    let forms = |paths: Vec<Option<PathBuf>>| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for g in paths.into_iter().flatten().flat_map(|p| guard_forms(&p)) {
            if g.len() > 3 && !out.contains(&g) {
                out.push(g);
            }
        }
        out
    };
    let accounts = system::account_profiles();
    // Oxidize's own folder holds the backups every undo depends on and
    // the protected list; no product's name, however close, may reach
    // into it.
    let mut trees = vec![
        Some(env_dir("windir").unwrap_or_else(system::windows_dir)),
        Some(system::windows_dir()),
        env_dir("LOCALAPPDATA").map(|p| p.join("Oxidize")),
    ];
    trees.extend(
        accounts
            .iter()
            .map(|a| Some(a.profile.join(guards::OWN_FOLDER))),
    );
    let mut exact = vec![
        env_dir("USERPROFILE"),
        env_dir("PUBLIC"),
        env_dir("USERPROFILE").and_then(|p| p.parent().map(Path::to_path_buf)),
        env_dir("USERPROFILE").map(|p| p.join("Documents")),
        env_dir("USERPROFILE").map(|p| p.join("Downloads")),
        // Many programs share it; the empty-parent cleanup stops here.
        env_dir("USERPROFILE").map(|p| p.join(".config")),
        env_dir("APPDATA").and_then(|p| p.parent().map(Path::to_path_buf)),
        env_dir("LOCALAPPDATA").and_then(|p| p.parent().map(|a| a.join("LocalLow"))),
        env_dir("TEMP"),
        env_dir("TMP"),
        // Every Store app keeps its data one level below this folder;
        // the empty-parent cleanup after a data-folder leftover must
        // stop here.
        env_dir("LOCALAPPDATA").map(|p| p.join("Packages")),
    ];
    exact.extend(system::known_folders().into_iter().map(Some));
    #[cfg(test)]
    exact.extend(KEPT_IN_TESTS.lock().unwrap().iter().cloned().map(Some));
    let others = accounts
        .into_iter()
        .flat_map(|a| {
            guards::profile_folders(&a.profile.to_string_lossy())
                .into_iter()
                .map(PathBuf::from)
                .chain(a.moved)
        })
        .map(Some)
        .collect();
    guards::Kept {
        trees: forms(trees),
        exact: forms(exact),
        others: forms(others),
    }
}

/// A guard as written and as resolved, each normalised like the path it is
/// compared with.
fn guard_forms(p: &Path) -> Vec<String> {
    let written = norm_path_key(p);
    let resolved = resolve_for_guard(p);
    if written == resolved {
        vec![written]
    } else {
        vec![written, resolved]
    }
}

pub fn is_dir_empty(p: &Path) -> bool {
    fs::read_dir(p)
        .map(|mut it| it.next().is_none())
        .unwrap_or(false)
}

/// Recursive size, skipping reparse points.
pub fn dir_size(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if let Ok(md) = entry.metadata() {
                total += md.len();
            }
        }
    }
    total
}

fn push_dir_leftover(
    out: &mut Vec<Leftover>,
    path: PathBuf,
    conf: Confidence,
    reason: String,
    roots: &[PathBuf],
) {
    if is_protected_path_in(&path, roots) || shared_dir(&path) {
        return;
    }
    let empty = is_dir_empty(&path);
    let size = if empty {
        Some(0)
    } else {
        Some(dir_size(&path))
    };
    out.push(Leftover::fs(
        LeftoverKind::Directory,
        path,
        conf,
        reason,
        size,
        empty,
    ));
}

/// Does the folder hold a longer namesake, the way `Programs\Python` holds
/// `Python313`? Then it is a family folder. It can hold versions another
/// program still uses, so only its matching children count.
fn holds_namesake_child(dir: &Path, target: &ScanTarget) -> bool {
    let joined: String = target.name_tokens.concat();
    let product = if joined.len() >= 4 {
        joined
    } else {
        normalize(&target.display_name)
    };
    if product.len() < 4 {
        return false;
    }
    let Ok(children) = fs::read_dir(dir) else {
        return false;
    };
    children.flatten().any(|child| {
        if !child.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            return false;
        }
        let name = normalize(&child.file_name().to_string_lossy());
        name.len() > product.len() && name.starts_with(&product)
    })
}

/// List the vendor's folder at `path` as sure as its content allows, and, when it is asked about, the program's own folders in it by themselves.
fn push_vendor_folder(
    path: &Path,
    target: &ScanTarget,
    other_installs: &[PathBuf],
    name_shared: bool,
    sure: &str,
    out: &mut Vec<Leftover>,
    roots: &[PathBuf],
) {
    let (conf, reason, held) = vendor_folder_grade(path, target, sure);
    let before = out.len();
    push_dir_leftover(out, path.to_path_buf(), conf, reason, roots);
    for item in &mut out[before..] {
        item.held = Some(held.clone());
    }
    if conf != Confidence::High {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let unproven = name_shared || !publisher_proves(name, target);
        let note = format!("in vendor folder {name}");
        flag_product_children(path, target, other_installs, unproven, out, &note, roots);
    }
}

/// The answer about a folder's content holds for every find of that folder and of each folder that holds it, whatever else speaks for them.
fn lower_what_is_asked_about(items: &mut [Leftover]) {
    let asked: Vec<(String, Arc<Held>, String)> = items
        .iter()
        .filter(|l| l.kind == LeftoverKind::Directory && l.confidence != Confidence::High)
        .filter_map(|l| {
            let held = l.held.as_ref().filter(|h| h.asks())?;
            Some((
                norm_path_key(Path::new(&l.path)),
                held.clone(),
                l.reason.clone(),
            ))
        })
        .collect();
    if asked.is_empty() {
        return;
    }
    for item in items
        .iter_mut()
        .filter(|l| l.kind == LeftoverKind::Directory && l.confidence == Confidence::High)
    {
        let key = norm_path_key(Path::new(&item.path));
        if let Some((_, held, reason)) = asked.iter().find(|(k, ..)| holds_install(&key, k)) {
            item.confidence = Confidence::Medium;
            item.reason = reason.clone();
            item.held = Some(held.clone());
        }
    }
}

/// Does the scan ask about the folder `dir`, for what is in it, and take no surer look at it? Then what leads into it may lead to something that stays.
pub fn is_asked_about(dir: &Path, items: &[Leftover]) -> bool {
    let key = norm_path_key(dir);
    let mut sure = false;
    let mut asked = false;
    for item in items.iter().filter(|l| l.kind == LeftoverKind::Directory) {
        if holds_install(&norm_path_key(Path::new(&item.path)), &key) {
            sure |= item.confidence == Confidence::High;
            asked |= item.held.as_ref().is_some_and(|h| h.asks());
        }
    }
    asked && !sure
}

/// Flag product-matching children of `parent`, never `parent` itself. A
/// child counts by the key rule, so the folders of the vendor's other
/// channels and test builds stay, and a child that is or holds another
/// program's install folder stays whole. `unproven`: `parent` proves
/// nothing, as another registered program carries the name or lives in it.
fn flag_product_children(
    parent: &Path,
    target: &ScanTarget,
    other_installs: &[PathBuf],
    unproven: bool,
    out: &mut Vec<Leftover>,
    note: &str,
    roots: &[PathBuf],
) {
    let Ok(children) = fs::read_dir(parent) else {
        return;
    };
    let above = parent
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for child in children.flatten() {
        let cname = child.file_name().to_string_lossy().to_string();
        if fs_denied(&cname) {
            continue;
        }
        if child.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            let key = norm_path_key(&child.path());
            if other_installs.iter().any(|o| {
                let o = norm_path_key(o);
                o == key || dir_contains(&key, &o)
            }) {
                continue;
            }
            if let Some(hit) = key_names_product(&cname, target) {
                let stands = stands_in(&above, &cname, target);
                let (conf, reason) = graded(hit, stands, target);
                let path = child.path();
                let shared = another_copy_may_use(&path, target);
                let conf = if unproven || shared || !stands {
                    conf
                } else {
                    under_publisher(&cname, target, conf)
                };
                push_dir_leftover(out, path, conf, format!("{reason}, {note}"), roots);
            }
        }
    }
}

/// How sure a folder or key found by its name below the publisher's, or
/// below the recorded install folder, is: the exact name there is a second
/// proof, a version or architecture beside it allowed. A longer name stays
/// as found. A publisher other programs share proves nothing.
fn under_publisher(name: &str, target: &ScanTarget, found: Confidence) -> Confidence {
    if !target.vendor_is_shared && is_exact_with_version(name, target) {
        Confidence::High
    } else {
        found
    }
}

/// How many entries of a folder are looked at for a second proof, and how
/// many shortcuts of at most what size are read.
const PROOF_ENTRIES: usize = 64;
const PROOF_LINKS: usize = 16;
const PROOF_LINK_BYTES: u64 = 64 * 1024;

/// A second proof that a folder found by its name is the program's: it lies
/// in the program's own folders, or a shortcut at its first level leads into
/// them and none leads to another program. Only names and shortcut targets are
/// read, and no link is followed.
fn folder_proof(dir: &Path, target: &ScanTarget) -> Option<&'static str> {
    let own = owned_folders(target);
    if own.is_empty() {
        return None;
    }
    if own.iter().any(|o| system::path_under(dir, o)) {
        return Some("inside the install folder");
    }
    // Another program of that name may have made it.
    if target.name_in_use {
        return None;
    }
    let mut leads_in = false;
    let mut links = 0;
    for (n, entry) in fs::read_dir(dir).ok()?.enumerate() {
        let entry = entry.ok()?;
        if n >= PROOF_ENTRIES {
            return None;
        }
        let name = entry.file_name();
        let is_link = Path::new(&name)
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("lnk"));
        if !is_link || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        links += 1;
        let small = entry.metadata().is_ok_and(|m| m.len() <= PROOF_LINK_BYTES);
        if !small || links > PROOF_LINKS {
            return None;
        }
        let Some(to) = lnk::target_of(&entry.path()).filter(|to| to.is_absolute()) else {
            continue;
        };
        if own.iter().any(|o| system::path_under(&to, o)) {
            leads_in = true;
        } else if !system::in_windows_dir(&to) && !system::is_missing(&to) {
            // It opens another program that is there.
            return None;
        }
    }
    leads_in.then_some("a shortcut in it leads into the install folder")
}

/// Why a folder named after the vendor is a leftover.
const VENDOR_FOLDER: &str = "the vendor's folder, nothing else of theirs is installed";

/// A vendor's folder that a service or scheduled task still runs from is not
/// sure to go: it can be a driver or a helper nothing registers. It is
/// listed, at Medium.
fn demote_vendor_folders_in_use(items: &mut [Leftover], snap: &Snapshot) {
    if !items.iter().any(|l| l.reason == VENDOR_FOLDER) {
        return;
    }
    let runs: Vec<&Path> = snap
        .services()
        .iter()
        .filter_map(|s| s.exe.as_deref())
        .chain(snap.tasks().iter().filter_map(|t| t.exe.as_deref()))
        .collect();
    demote_where_run(items, &runs);
}

fn demote_where_run(items: &mut [Leftover], runs: &[&Path]) {
    for item in items.iter_mut().filter(|l| l.reason == VENDOR_FOLDER) {
        let dir = Path::new(&item.path);
        if runs.iter().any(|exe| system::path_under(exe, dir)) {
            item.confidence = Confidence::Medium;
            item.reason = "the vendor's folder, a service or task runs from it".to_string();
        }
    }
}

/// `name_shared`: another registered program carries the product's name, so
/// a folder holding a longer namesake may hold its version too.
fn scan_dir_children(
    root: &Path,
    target: &ScanTarget,
    other_installs: &[PathBuf],
    name_shared: bool,
    roots: &[PathBuf],
    out: &mut Vec<Leftover>,
) {
    let desktop = ["USERPROFILE", "PUBLIC"]
        .iter()
        .filter_map(|v| env_dir(v))
        .any(|home| norm_path_key(&home.join("Desktop")) == norm_path_key(root));
    let place = Place {
        name_shared,
        desktop,
    };
    scan_children(root, target, other_installs, place, roots, out);
}

/// What `scan_children` knows about the folder it reads.
#[derive(Clone, Copy)]
struct Place {
    name_shared: bool,
    /// The folder is a desktop, where all but shortcuts is the user's own.
    desktop: bool,
}

fn scan_children(
    root: &Path,
    target: &ScanTarget,
    other_installs: &[PathBuf],
    place: Place,
    roots: &[PathBuf],
    out: &mut Vec<Leftover>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let (name_shared, desktop) = (place.name_shared, place.desktop);
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if fs_denied(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };

        if ft.is_dir() {
            // A folder named exactly like the product is the product's own,
            // even where the publisher name carries the product word ("Git"
            // by "The Git Development Community"). Two exceptions: another
            // program installs inside it, or our own install folder is
            // further down, which makes it a container.
            let key = norm_path_key(&path);
            let contains_install = target
                .install_location
                .as_deref()
                .map(|loc| dir_contains(&key, &norm_path_key(loc)))
                .unwrap_or(false);
            let houses_other = other_installs
                .iter()
                .any(|o| holds_install(&key, &norm_path_key(o)));
            // Reading the folder is only worth it where its name counts.
            let family = std::cell::OnceCell::new();
            let family =
                |p: &Path| *family.get_or_init(|| name_shared && holds_namesake_child(p, target));
            if is_brand_name(&name, target) && !houses_other && !desktop {
                // The vendor's own folder, with nothing else of theirs
                // installed and no other program inside: all of it goes. A
                // folder in it named for another of their products may be
                // that product's data, kept after it was uninstalled, so then
                // it is worth a look first, and what is the program's own in
                // it is found by itself.
                push_vendor_folder(
                    &path,
                    target,
                    other_installs,
                    name_shared,
                    VENDOR_FOLDER,
                    out,
                    roots,
                );
            } else if is_exact_product(&name, target)
                && !target.vendor_is_shared
                && !houses_other
                && !contains_install
                && !family(&path)
            {
                // A folder on a desktop is the user's to name, so nothing proves it.
                let proof = if desktop {
                    None
                } else {
                    folder_proof(&path, target)
                };
                let (conf, reason) = match proof {
                    Some(why) => (Confidence::High, format!("exact name, {why}")),
                    None => {
                        let hit = (Confidence::Medium, "exact name".to_string());
                        let (conf, reason) = graded(hit, stands_alone(&name, target), target);
                        if desktop && conf == Confidence::Medium {
                            by_name_alone(&path, target, conf, reason)
                        } else {
                            (conf, reason)
                        }
                    }
                };
                push_dir_leftover(out, path, conf, reason, roots);
            } else if matches_publisher(&name, target) {
                let note = format!("in vendor folder {name}");
                let before = out.len();
                flag_product_children(
                    &path,
                    target,
                    other_installs,
                    name_shared || !publisher_proves(&name, target),
                    out,
                    &note,
                    roots,
                );
                if desktop {
                    for item in &mut out[before..] {
                        let conf = item.confidence.max(Confidence::Medium);
                        let reason = std::mem::take(&mut item.reason);
                        (item.confidence, item.reason) =
                            by_name_alone(Path::new(&item.path), target, conf, reason);
                    }
                }
            } else if houses_other || contains_install {
                // Another program is installed inside, and the folder is not
                // the vendor's, so it is shared whatever its name says:
                // Visual Studio's folder holds the Build Tools, Steam's holds
                // the games. The one folder in there we know is ours, the
                // recorded install folder, is listed on its own. A family
                // folder is shared the same way.
                continue;
            } else if let Some(hit) = score_unclaimed(&name, target) {
                let (conf, reason) = graded(hit, stands_alone(&name, target), target);
                // A longer name made of the program's and other words, such as
                // a test build's "Lumen Beta", may be another product: the
                // check `key_names_product` makes for keys, so High at most
                // when every word is the program's own.
                let conf = if key_names_product(&name, target).is_some() {
                    conf
                } else {
                    conf.max(Confidence::Medium)
                };
                if !family(&path) {
                    let (conf, reason) = if desktop {
                        by_name_alone(&path, target, conf.max(Confidence::Medium), reason)
                    } else {
                        (conf, reason)
                    };
                    push_dir_leftover(out, path, conf, reason, roots);
                }
            }
        } else if ft.is_file() {
            // On a desktop only shortcuts are the program's; the rest is the user's.
            let ext = Path::new(&name).extension().unwrap_or_default();
            let shortcut = ext.eq_ignore_ascii_case("lnk") || ext.eq_ignore_ascii_case("url");
            if desktop && !shortcut {
                continue;
            }
            // Mostly Start Menu, Startup and Desktop shortcuts.
            let stem = Path::new(&name)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or(name.clone());
            if let Some(hit) = score_unclaimed(&stem, target) {
                let (conf, reason) = graded(hit, stands_alone(&stem, target), target);
                let size = entry.metadata().map(|m| m.len()).ok();
                out.push(Leftover::fs(
                    LeftoverKind::File,
                    path,
                    conf,
                    reason,
                    size,
                    false,
                ));
            }
        }
    }
}

/// The grade of a folder of a person's that only its name gives to the program, such as the one a sync program keeps in step: `Low` when it may hold their files, else `conf` for `reason`.
fn by_name_alone(
    dir: &Path,
    target: &ScanTarget,
    conf: Confidence,
    reason: String,
) -> (Confidence, String) {
    let mut look = look_into(dir, target, None, &[], LOOK_ENTRIES);
    // A shortcut to the program itself is nobody's work.
    let own = owned_folders(target);
    let mut links = 0;
    look.persons.retain(|f| {
        if !f.to_lowercase().ends_with(".lnk") {
            return true;
        }
        links += 1;
        links > PROOF_LINKS
            || !lnk::target_of(&dir.join(f))
                .filter(|to| to.is_absolute())
                .is_some_and(|to| own.iter().any(|o| system::path_under(&to, o)))
    });
    let why = if look.stays_open.is_some() {
        "only its name is the program's, and not all of it could be looked through".to_string()
    } else if look.persons.is_empty() {
        return (conf, reason);
    } else {
        let what = content::first_and_more(look.persons.iter());
        format!("only its name is the program's, and it holds {what}, which may be your own")
    };
    (Confidence::Low, why)
}

/// Is this file a program's settings by name alone: `quillmark.json`,
/// `.quillmark.json` or `.quillmark`?
fn is_settings_file_of(name: &str, target: &ScanTarget) -> bool {
    let bare = name.strip_prefix('.');
    let plain = bare.unwrap_or(name);
    match plain.rsplit_once('.') {
        Some((stem, end)) => {
            USER_FOLDER_SETTINGS.contains(&end.to_lowercase().as_str())
                && is_exact_product(stem, target)
        }
        None => {
            bare.is_some()
                && !USER_FOLDER_SHARED.contains(&plain.to_lowercase().as_str())
                && is_exact_product(plain, target)
        }
    }
}

/// The user's folder and its `.config`, where some programs keep their
/// settings. Most of what is here is the user's own, so only the program's
/// exact name counts, and these are never read as a vendor's folders. Only
/// the name says whose they are, so nothing here is High.
fn scan_user_folder(
    home: &Path,
    target: &ScanTarget,
    other_installs: &[PathBuf],
    roots: &[PathBuf],
    out: &mut Vec<Leftover>,
) {
    let sure = Confidence::Medium;
    let config = home.join(".config");
    for (dir, in_config) in [(home, false), (config.as_path(), true)] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let place = if in_config {
            "exact name, in .config in the user's folder"
        } else {
            "exact name, in the user's folder"
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if fs_denied(&name) {
                continue;
            }
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                let bare = name.strip_prefix('.');
                let plain = bare.unwrap_or(&name);
                if USER_FOLDER_SHARED.contains(&plain.to_lowercase().as_str())
                    || !is_exact_product(plain, target)
                {
                    continue;
                }
                let key = norm_path_key(&path);
                let holds_own = target
                    .install_location
                    .as_deref()
                    .is_some_and(|loc| dir_contains(&key, &norm_path_key(loc)));
                let houses_other = other_installs
                    .iter()
                    .any(|other| holds_install(&key, &norm_path_key(other)));
                if holds_own || houses_other {
                    continue;
                }
                let reason = if in_config || bare.is_some() {
                    place
                } else {
                    "exact name, but a plain folder in the user's folder may be the user's own"
                };
                let hit = (sure, reason.to_string());
                let (conf, reason) = graded(hit, stands_alone(plain, target), target);
                let (conf, reason) = by_name_alone(&path, target, conf, reason);
                push_dir_leftover(out, path, conf, reason, roots);
            } else if ft.is_file() && is_settings_file_of(&name, target) {
                let size = entry.metadata().map(|m| m.len()).ok();
                let plain = name.strip_prefix('.').unwrap_or(&name);
                let stem = plain.rsplit_once('.').map_or(plain, |(stem, _)| stem);
                let hit = (sure, place.to_string());
                let (conf, reason) = graded(hit, stands_alone(stem, target), target);
                out.push(Leftover::fs(
                    LeftoverKind::File,
                    path,
                    conf,
                    reason,
                    size,
                    false,
                ));
            }
        }
    }
}

fn scan_filesystem(target: &ScanTarget, snap: &Snapshot) -> Vec<Leftover> {
    let other_installs = snap.others_folders(target.registry.as_ref());
    let other_installs = other_installs.as_slice();
    let roots = snap.roots();
    let name_shared = target.name_in_use || name_in_use(target, snap.programs());

    // The install folder itself. Its recorded path can be a shared parent
    // (two products under one vendor folder), so it is only flagged whole
    // when its name or its path identifies this product and nothing else
    // lives inside.
    let install_folder = move || {
        let mut out = Vec::new();
        let Some(loc) = &target.install_location else {
            return out;
        };
        let around = target
            .vendor_dir
            .as_ref()
            .or(target.vendor_dir_asked.as_ref());
        if let Some(dir) = around.filter(|d| d.is_dir()) {
            let sure =
                "the vendor's folder around the install folder, nothing else of theirs is installed";
            push_vendor_folder(
                dir,
                target,
                other_installs,
                name_shared,
                sure,
                &mut out,
                roots,
            );
        }
        if loc.is_dir() && !is_protected_path_in(loc, roots) {
            let leaf = loc.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            let note = format!("in install folder {leaf}");
            let loc_key = norm_path_key(loc);
            let houses_other = other_installs
                .iter()
                .any(|other| holds_install(&loc_key, &norm_path_key(other)));
            // A folder named exactly like the product is the product's own,
            // even if the publisher name contains that word.
            let vendor_root = matches_publisher(leaf, target) && !is_exact_product(leaf, target);

            if houses_other {
                // A folder other programs live in is shared: it proves nothing.
                flag_product_children(loc, target, other_installs, true, &mut out, &note, roots);
            } else if target.install_vouched {
                push_dir_leftover(
                    &mut out,
                    loc.clone(),
                    Confidence::High,
                    "install folder, in the vendor's folder".to_string(),
                    roots,
                );
            } else if vendor_root {
                flag_product_children(
                    loc,
                    target,
                    other_installs,
                    name_shared,
                    &mut out,
                    &note,
                    roots,
                );
            } else {
                let (conf, reason) = install_folder_score(loc, target);
                push_dir_leftover(&mut out, loc.clone(), conf, reason, roots);
            }
        }
        out
    };

    // The install folder and each root are walked at the same time, and
    // their findings joined in this order.
    let mut jobs: Vec<Job<Vec<Leftover>>> = vec![Box::new(install_folder)];
    for root in roots {
        jobs.push(Box::new(move || {
            let mut out = Vec::new();
            scan_dir_children(root, target, other_installs, name_shared, roots, &mut out);
            out
        }));
    }
    if let Some(home) = env_dir("USERPROFILE") {
        jobs.push(Box::new(move || {
            let mut out = Vec::new();
            scan_user_folder(&home, target, other_installs, roots, &mut out);
            out
        }));
    }
    jobs.push(Box::new(move || {
        scan_common_files(&common_files(), target, other_installs, roots)
    }));
    let mut out: Vec<Leftover> = run_all(jobs).into_iter().flatten().collect();
    demote_vendor_folders_in_use(&mut out, snap);
    ask_about_install_folder(&mut out, target);
    lower_what_is_asked_about(&mut out);

    dedupe_by_path(&mut out);
    let mut out = dedupe_nested_fs(out);
    out.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// How sure the recorded install folder is the product's own, by its name.
/// The target's words include the folder's own, which would match any folder
/// at all, so the name is checked against the program's name alone.
/// The install folder when it is the program's own: its name says so and it
/// is not the vendor's folder. A folder recorded under another name may hold
/// more than this program, so being inside it proves nothing.
pub fn own_install_folder(target: &ScanTarget) -> Option<&Path> {
    let loc = target.install_location.as_deref()?;
    if target.install_vouched {
        return Some(loc);
    }
    let leaf = loc.file_name()?.to_str()?;
    let vendors = matches_publisher(leaf, target) && !is_exact_product(leaf, target);
    (!vendors && install_folder_named(loc, target)).then_some(loc)
}

/// The folder the program stands in, when it may hold a person's files, and what of them to name: the one changed last and how many more. Also a folder that is not the program's own: its uninstaller runs there all the same. Seen before anything ran, as the target was built.
pub fn may_hold_own_files(target: &ScanTarget) -> Option<(PathBuf, Option<String>)> {
    let dir = looked_into(target)?;
    let look = install_look(target);
    look.reason()?;
    Some((dir.to_path_buf(), look.named()))
}

/// Each file [`may_hold_own_files`] speaks of, by whole path.
pub fn own_files_in(target: &ScanTarget) -> Vec<PathBuf> {
    let Some(dir) = looked_into(target) else {
        return Vec::new();
    };
    install_look(target).files_in(dir).collect()
}

/// Does the recorded install folder's name carry the program's whole name?
/// One shared word does not: `Photo` is not "Halvern Photo Studio"'s own. Nor
/// is the name cut down to one word without the publisher's folder above it.
fn install_folder_named(loc: &Path, target: &ScanTarget) -> bool {
    let Some(leaf) = loc.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let mut own_name = name_target(&target.display_name, target.publisher.as_deref());
    own_name.vendor_is_shared = target.vendor_is_shared;
    // The exact name is the program's own even where the vendor is shared.
    let named = is_product_name(leaf, &own_name) || is_exact_product(leaf, &own_name);
    let cut = rules::cut_to_one_word(
        &plain_words(leaf),
        &plain_words(&target.display_name),
        &own_name.name_tokens,
    );
    let in_publishers = system::long_path(loc)
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .is_some_and(|parent| names_publishers_folder(parent, target));
    named && (!cut || in_publishers)
}

/// The words of a name in lower case, short ones too, without versions,
/// architectures and noise.
fn plain_words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| !w.is_empty() && !util::is_noise_word(w))
        .filter(|w| !rules::is_version(w) && !rules::is_arch(w))
        .collect()
}

/// Is a folder named for the publisher, as `publisher_proves` reads it, or
/// with the publisher's whole name when that is short or starts with "The"?
fn names_publishers_folder(name: &str, target: &ScanTarget) -> bool {
    if publisher_proves(name, target) {
        return true;
    }
    let Some(publisher) = target
        .publisher
        .as_deref()
        .filter(|_| !target.publisher_guessed)
    else {
        return false;
    };
    let mut words = company_words(publisher);
    if words.first().is_some_and(|w| w == "the") {
        words.remove(0);
    }
    !words.is_empty() && (normalize(name) == words.concat() || rules::names_publisher(name, &words))
}

fn install_folder_score(loc: &Path, target: &ScanTarget) -> (Confidence, String) {
    if install_folder_named(loc, target) {
        (Confidence::High, "install folder".to_string())
    } else {
        (
            Confidence::Medium,
            "recorded install folder, name does not match".to_string(),
        )
    }
}

/// Collapse nested filesystem leftovers so a folder and items inside it are
/// not both listed. A more confident descendant stays as its own entry.
fn dedupe_nested_fs(items: Vec<Leftover>) -> Vec<Leftover> {
    let mut sorted = items;
    sorted.sort_by_key(|l| norm_path_str(&l.path).len());

    let mut kept: Vec<Leftover> = Vec::new();
    for item in sorted {
        let p = norm_path_str(&item.path);
        match kept
            .iter()
            .position(|k| p.starts_with(&format!("{}\\", norm_path_str(&k.path))))
        {
            Some(i) => {
                if item.confidence < kept[i].confidence {
                    kept.push(item);
                }
            }
            None => kept.push(item),
        }
    }
    kept
}

/// The phases find files on their own, so a shortcut can be listed beside
/// the folder it sits in. The folder takes it with it: listing both made the
/// shortcut count as "already gone" once the folder was removed. Same rule as
/// `dedupe_nested_fs`, across every phase, order kept.
fn drop_files_inside_removed_folders(items: &mut Vec<Leftover>) {
    let is_fs = |l: &Leftover| matches!(l.kind, LeftoverKind::File | LeftoverKind::Directory);
    let kept: std::collections::HashSet<String> =
        dedupe_nested_fs(items.iter().filter(|l| is_fs(l)).cloned().collect())
            .into_iter()
            .map(|l| l.path)
            .collect();
    items.retain(|l| !is_fs(l) || kept.contains(&l.path));
}

// Registry
// --------

fn software_roots() -> [(Hive, &'static str); 3] {
    [
        (Hive::CurrentUser, r"SOFTWARE"),
        (Hive::LocalMachine, r"SOFTWARE"),
        (Hive::LocalMachine, r"SOFTWARE\WOW6432Node"),
    ]
}

fn app_paths_roots() -> [(Hive, &'static str); 3] {
    [
        (
            Hive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
        (
            Hive::LocalMachine,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
        ),
        (
            Hive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
    ]
}

fn scan_software_root(
    hive: Hive,
    base: &str,
    target: &ScanTarget,
    vendor_alone: bool,
    out: &mut Vec<Leftover>,
) {
    for child in registry::enum_subkeys(hive, base) {
        if reg_denied(&child) {
            continue;
        }
        let child_path = format!("{base}\\{child}");
        // The user's key of a vendor with nothing else installed, and the
        // machine's key named after the brand when no other program carries
        // it, go as far as what is in them goes with this program.
        if (hive == Hive::CurrentUser && vendor_alone && is_publisher_exactly(&child, target))
            || is_brand_name(&child, target)
        {
            take_vendor_key(hive, &child_path, &child, target, out);
            continue;
        }
        if matches_publisher(&child, target) {
            let proves = publisher_proves(&child, target);
            for grand in registry::enum_subkeys(hive, &child_path) {
                if let Some(hit) = key_names_product(&grand, target) {
                    let (conf, reason) = graded(hit, stands_in(&child, &grand, target), target);
                    let shared = hive == Hive::LocalMachine && another_copy_unread(target);
                    let conf = if proves && !shared {
                        under_publisher(&grand, target, conf)
                    } else {
                        conf
                    };
                    take_product_key(
                        hive,
                        &format!("{child_path}\\{grand}"),
                        target,
                        conf,
                        &format!("{reason}, in vendor key {child}"),
                        0,
                        out,
                    );
                }
            }
        } else if let Some(hit) = key_names_product(&child, target) {
            let (conf, reason) = match key_proof(hive, &child_path, target) {
                Some(proof) => (Confidence::High, format!("{}, {proof}", hit.1)),
                None => graded(hit, stands_alone(&child, target), target),
            };
            take_product_key(hive, &child_path, target, conf, &reason, 0, out);
        }
    }
}

/// Why a key named `name` is the program's: it carries the program's name
/// and nothing else, give or take the noise, or a name the folders of its
/// install path carry. A longer name made of it and other words, such as a
/// test build's, is another product's. So is a name a shorter installed
/// namesake carries (see `score_unclaimed`).
fn key_names_product(name: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    let hit = score_unclaimed(name, target)?;
    if is_exact_product(name, target) {
        return Some(hit);
    }
    let own = own_name_words(target);
    significant_tokens(name)
        .iter()
        .all(|w| own.contains(w))
        .then_some(hit)
}

/// `score_product`, refusing a shorter installed namesake's name unless it is the program's exact name.
fn score_unclaimed(name: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    let hit = score_product(name, target)?;
    if target.shorter_namesakes.is_empty() || is_exact_product(name, target) {
        return Some(hit);
    }
    let words: Vec<String> = significant_tokens(name)
        .into_iter()
        .filter(|w| !target.publisher_tokens.contains(w))
        .collect();
    (!target.shorter_namesakes.contains(&sorted_words(&words))).then_some(hit)
}

/// The words of the program's own names: its name, its vendor's, and those
/// of the folders of its install path that are named after it.
fn own_name_words(target: &ScanTarget) -> Vec<String> {
    let mut words: Vec<String> = target
        .name_tokens
        .iter()
        .chain(&target.publisher_tokens)
        .cloned()
        .collect();
    if let Some(loc) = &target.install_location {
        for part in loc.components().filter_map(|c| c.as_os_str().to_str()) {
            if is_product_name(part, target) {
                words.extend(significant_tokens(part));
            }
        }
    }
    words
}

/// The program's own key goes whole unless another program registered
/// itself in it. Then what is the program's in it goes and their entries
/// stay, as in the vendor's key.
fn take_product_key(
    hive: Hive,
    path: &str,
    target: &ScanTarget,
    conf: Confidence,
    why: &str,
    depth: usize,
    out: &mut Vec<Leftover>,
) {
    if !holds_others(hive, path, target) {
        out.push(Leftover::reg_key(hive, path, conf, why));
        return;
    }
    if depth >= VENDOR_WALK_DEPTH {
        return;
    }
    let slot = is_others_slot(path);
    for name in registry::enum_subkeys(hive, path) {
        if reg_denied(&name) {
            continue;
        }
        let sub = format!("{path}\\{name}");
        if slot && key_goes_with_program(hive, &sub, &name, target).is_none() {
            continue;
        }
        take_product_key(hive, &sub, target, conf, why, depth + 1, out);
    }
}

/// Subkeys where other programs register themselves with the vendor's
/// program, such as a browser's native messaging hosts and its extensions.
const OTHERS_SLOTS: &[&str] = &["NativeMessagingHosts", "Extensions"];

fn is_others_slot(path: &str) -> bool {
    path.rsplit('\\')
        .next()
        .is_some_and(|leaf| OTHERS_SLOTS.iter().any(|s| s.eq_ignore_ascii_case(leaf)))
}

/// How far the walk of a vendor key goes before it stops and keeps the key.
const VENDOR_WALK_DEPTH: usize = 8;
const VENDOR_WALK_KEYS: usize = 5000;

/// The vendor's key goes whole only when every subkey in it goes with the
/// program. One that does not, another product's settings or a slot where
/// other programs registered, keeps the key, installed or not, file or no
/// file: then only the subkeys that go with the program go, and a subkey
/// that holds both is narrowed the same way. So it is while another installed
/// program carries the program's name.
fn take_vendor_key(
    hive: Hive,
    path: &str,
    vendor: &str,
    target: &ScanTarget,
    out: &mut Vec<Leftover>,
) {
    // While another installed program shares the name, the key may be its too: each subkey goes on its own proof.
    let whole = !target.name_in_use
        && !names_others_file(hive, path, target)
        && registry::enum_subkeys(hive, path).iter().all(|name| {
            let sub = format!("{path}\\{name}");
            !reg_denied(name)
                && !holds_others(hive, &sub, target)
                && subkey_goes_with_program(hive, &sub, target).is_some()
        });
    let doubt = vendor_key_doubt(hive, vendor, target);
    if let Some(why) = doubt.filter(|_| whole) {
        // Each subkey still goes on its own proof, as when another program has the name.
        out.push(Leftover::reg_key(hive, path, Confidence::Medium, why));
        take_own_subkeys(hive, path, vendor, target, 1, out);
        return;
    }
    if whole {
        out.push(Leftover::reg_key(
            hive,
            path,
            Confidence::High,
            "the vendor's key, everything in it goes with the program",
        ));
        return;
    }
    take_own_subkeys(hive, path, vendor, target, 1, out);
}

/// Why the vendor's key is asked about although everything in it goes with the program.
fn vendor_key_doubt(hive: Hive, vendor: &str, target: &ScanTarget) -> Option<&'static str> {
    if target.foldless_kin {
        Some("the vendor's key; an installer entry of theirs that records no folder is installed")
    } else if !brand_proves_name(vendor, target) {
        Some("a key named with the first word of the publisher's name")
    } else if hive == Hive::LocalMachine && target.others_unread {
        Some(OTHERS_UNREAD)
    } else {
        None
    }
}

fn take_own_subkeys(
    hive: Hive,
    path: &str,
    vendor: &str,
    target: &ScanTarget,
    depth: usize,
    out: &mut Vec<Leftover>,
) {
    if depth > VENDOR_WALK_DEPTH {
        return;
    }
    for name in registry::enum_subkeys(hive, path) {
        if reg_denied(&name) {
            continue;
        }
        let sub = format!("{path}\\{name}");
        // Right below the vendor's key the exact name is sure. Further down the key above may be another product's.
        let first = depth <= 1;
        let named = key_names_product(&name, target);
        if let Some((conf, why)) = subkey_named_for(&sub, target) {
            let conf = if !first || hive == Hive::LocalMachine && another_copy_unread(target) {
                conf
            } else {
                under_publisher(&name, target, conf)
            };
            let why = format!("{why}, in vendor key {vendor}");
            take_product_key(hive, &sub, target, conf, &why, depth, out);
        } else if holds_others(hive, &sub, target) {
            take_own_subkeys(hive, &sub, vendor, target, depth + 1, out);
        } else if let Some((conf, why)) = key_names_program_file(hive, &sub, target)
            .or_else(|| named.map(|hit| graded(hit, false, target)))
        {
            out.push(Leftover::reg_key(
                hive,
                sub,
                conf,
                format!("{why}, in vendor key {vendor}"),
            ));
        }
    }
}

/// A path a registry value names, if it names one by its full path.
fn value_path(data: &str) -> Option<PathBuf> {
    system::command_exe(data).filter(|p| p.is_absolute())
}

/// Does the path belong to the program: inside its folders, or named after it?
/// Never inside another installed program's folder, whatever its name.
fn path_goes_with_program(p: &Path, target: &ScanTarget) -> bool {
    !in_other_install(p, target)
        && (owned_folders(target)
            .into_iter()
            .any(|dir| system::path_under(p, dir))
            || path_names_product(p, target))
}

/// Is the path a second proof: in the program's own folders, or named for
/// it where that is sure? Never inside another installed program's folder.
fn path_proves_program(p: &Path, target: &ScanTarget) -> bool {
    !in_other_install(p, target)
        && (owned_folders(target)
            .into_iter()
            .any(|dir| system::path_under(p, dir))
            || (path_names_product(p, target)
                && named_path_confidence(p, target) == Confidence::High))
}

/// Is `p` in a folder another installed program records, its install folder or
/// its uninstaller's, and not in a folder of the program's own inside that?
fn in_other_install(p: &Path, target: &ScanTarget) -> bool {
    if target.other_installs.is_empty() {
        return false;
    }
    let own: Vec<String> = owned_folders(target)
        .into_iter()
        .chain(target.install_location.as_deref())
        .map(norm_path_key)
        .collect();
    let others: Vec<String> = target
        .other_installs
        .iter()
        .map(|o| norm_path_key(o))
        .collect();
    rules::inside_other_install(&norm_path_key(p), &own, &others)
}

/// Does a value of the key itself name a file that is there and is not the
/// program's, or any path, a folder too, inside another installed program's?
/// Each entry of a list value counts when it lies inside another installed
/// program's folder; a list of the user's files does not keep the key.
fn names_others_file(hive: Hive, path: &str, target: &ScanTarget) -> bool {
    let in_others = |data: &str| {
        let folder = PathBuf::from(util::expand_env_vars(data).trim().trim_matches('"'));
        (folder.is_absolute() && in_other_install(&folder, target))
            || value_path(data).is_some_and(|p| in_other_install(&p, target))
    };
    registry::enum_string_values(hive, path)
        .iter()
        .any(|(_, data)| {
            in_others(data)
                || value_path(data)
                    .is_some_and(|p| !system::is_missing(&p) && !path_goes_with_program(&p, target))
        })
        || registry::enum_multi_values(hive, path)
            .iter()
            .flat_map(|(_, entries)| entries)
            .any(|entry| in_others(entry))
}

/// Does the key or anything below it belong to another program? It does when
/// a value names a file that is there and is not the program's, or when
/// another program registered itself in one of the slots made for that. A
/// key too deep or too big to read through is kept as if it did.
fn holds_others(hive: Hive, path: &str, target: &ScanTarget) -> bool {
    let mut seen = 0;
    holds_others_below(hive, path, target, 0, &mut seen)
}

fn holds_others_below(
    hive: Hive,
    path: &str,
    target: &ScanTarget,
    depth: usize,
    seen: &mut usize,
) -> bool {
    *seen += 1;
    if depth > VENDOR_WALK_DEPTH || *seen > VENDOR_WALK_KEYS {
        return true;
    }
    if names_others_file(hive, path, target) {
        return true;
    }
    let slot = is_others_slot(path);
    registry::enum_subkeys(hive, path).into_iter().any(|name| {
        let sub = format!("{path}\\{name}");
        (slot && key_goes_with_program(hive, &sub, &name, target).is_none())
            || holds_others_below(hive, &sub, target, depth + 1, seen)
    })
}

/// Why an entry another program could have made, a host or an extension,
/// is the program's: its id carries the program's name, or a value in it or
/// below it names one of its files.
fn key_goes_with_program(
    hive: Hive,
    path: &str,
    name: &str,
    target: &ScanTarget,
) -> Option<(Confidence, String)> {
    folder_score(name, target).or_else(|| key_names_program_file(hive, path, target))
}

/// `key_names_product` for the last key of `path`, where a part of the name, as "Photo" of "Photo Studio", may be another product's and does not count.
fn subkey_named_for(path: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    let (above, name) = path.rsplit_once('\\')?;
    let above = above.rsplit('\\').next().unwrap_or_default();
    key_names_product(name, target).filter(|_| stands_in(above, name, target))
}

/// Why a subkey of the vendor's key goes with the program: it has the
/// program's name, or a value in it or below it names one of its files.
fn subkey_goes_with_program(
    hive: Hive,
    path: &str,
    target: &ScanTarget,
) -> Option<(Confidence, String)> {
    subkey_named_for(path, target).or_else(|| key_names_program_file(hive, path, target))
}

fn key_names_program_file(
    hive: Hive,
    path: &str,
    target: &ScanTarget,
) -> Option<(Confidence, String)> {
    if key_proof(hive, path, target).is_some() {
        return Some((Confidence::High, "names a file of the program".to_string()));
    }
    let mut seen = 0;
    if names_program_file(hive, path, target, false, 0, &mut seen) {
        let why = "names a path named like the program";
        return Some((Confidence::Medium, why.to_string()));
    }
    None
}

/// A second proof that a key is the program's: a value in it or below it
/// holds a path in the program's own folders. None while another installed
/// program carries the name, or when something in it belongs to another.
fn key_proof(hive: Hive, path: &str, target: &ScanTarget) -> Option<&'static str> {
    let mut seen = 0;
    (!target.name_in_use
        && names_program_file(hive, path, target, true, 0, &mut seen)
        && !holds_others(hive, path, target))
    .then_some("names a file of the program")
}

/// `proof`: count only a path that proves the program, not one named like it.
fn names_program_file(
    hive: Hive,
    path: &str,
    target: &ScanTarget,
    proof: bool,
    depth: usize,
    seen: &mut usize,
) -> bool {
    *seen += 1;
    if depth > VENDOR_WALK_DEPTH || *seen > VENDOR_WALK_KEYS {
        return false;
    }
    let goes = |p: &Path| {
        if proof {
            path_proves_program(p, target)
        } else {
            path_goes_with_program(p, target)
        }
    };
    registry::enum_string_values(hive, path)
        .iter()
        .filter_map(|(_, data)| value_path(data))
        .any(|p| goes(&p))
        || registry::enum_subkeys(hive, path).iter().any(|name| {
            let sub = format!("{path}\\{name}");
            names_program_file(hive, &sub, target, proof, depth + 1, seen)
        })
}

fn scan_app_paths(hive: Hive, base: &str, target: &ScanTarget, out: &mut Vec<Leftover>) {
    if target.exe_names.is_empty() {
        return;
    }
    for child in registry::enum_subkeys(hive, base) {
        if target
            .exe_names
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&child))
        {
            let key = format!("{base}\\{child}");
            // The entry names the file it starts. One that starts a file of
            // the same name in someone else's folder is theirs, not ours.
            let data = registry::read_string(hive, &key, "");
            let exe = data
                .as_deref()
                .and_then(system::command_exe)
                .filter(|exe| exe.is_absolute());
            // A line whose program cannot be told is still theirs when a file in it lies in their folder.
            let starts = data
                .as_deref()
                .map(system::command_programs)
                .unwrap_or_default();
            if starts
                .iter()
                .any(|e| e.is_absolute() && in_others_folder(e, target))
            {
                continue;
            }
            let conf = exe
                .map(|exe| owned_exe(&exe, target).map_or(Confidence::Medium, |(c, _)| c))
                .unwrap_or(Confidence::Medium);
            out.push(Leftover::reg_key(
                hive,
                key,
                conf,
                format!("App Paths entry for {child}"),
            ));
        }
    }
}

/// Where browsers look up the programs that extensions may talk to, each in a key of its own.
const MESSAGING_HOSTS: &[&str] = &[
    r"Google\Chrome\NativeMessagingHosts",
    r"Chromium\NativeMessagingHosts",
    r"Microsoft\Edge\NativeMessagingHosts",
    r"BraveSoftware\Brave-Browser\NativeMessagingHosts",
    r"Mozilla\NativeMessagingHosts",
];

/// A program registered with a browser.
#[derive(Debug, Clone)]
pub(crate) struct MessagingHost {
    pub hive: Hive,
    pub key: String,
    /// The path as the key holds it.
    pub raw: String,
    /// The file that describes the program to the browser.
    pub manifest: PathBuf,
}

pub(crate) fn messaging_hosts() -> Vec<MessagingHost> {
    messaging_hosts_of_browsers(&software_roots())
}

fn messaging_hosts_of_browsers(roots: &[(Hive, &str)]) -> Vec<MessagingHost> {
    roots
        .iter()
        .flat_map(|&(hive, root)| {
            MESSAGING_HOSTS
                .iter()
                .flat_map(move |below| messaging_hosts_in(hive, &format!("{root}\\{below}")))
        })
        .collect()
}

/// The hosts below `base`. A key that names no full path says nothing about whose it is.
pub(crate) fn messaging_hosts_in(hive: Hive, base: &str) -> Vec<MessagingHost> {
    registry::enum_subkeys(hive, base)
        .into_iter()
        .filter_map(|name| {
            let key = format!("{base}\\{name}");
            let raw = registry::read_string(hive, &key, "")?;
            // A plain path, never a command line: it may hold spaces without quotes.
            let manifest = PathBuf::from(util::expand_env_vars(raw.trim().trim_matches('"')));
            manifest.is_absolute().then_some(MessagingHost {
                hive,
                key,
                raw,
                manifest,
            })
        })
        .collect()
}

/// Match a browser's entry by the place of its manifest, there or gone.
fn match_messaging_host(manifest: &Path, target: &ScanTarget) -> Option<(Confidence, String)> {
    if system::in_windows_dir(manifest)
        || in_others_folder(manifest, target)
        || in_other_install(manifest, target)
    {
        return None;
    }
    // Beside a second program of that name only the program's own install folder is a proof.
    let own = own_install_folder(target).is_some_and(|dir| system::path_under(manifest, dir));
    let shared = target.name_in_use && !own;
    if let Some((conf, why)) = owned_exe(manifest, target) {
        let conf = if shared {
            conf.max(Confidence::Medium)
        } else {
            conf
        };
        return Some((conf, format!("registered with a browser, {why}")));
    }
    if !path_goes_with_program(manifest, target) {
        return None;
    }
    let conf = if !shared && path_proves_program(manifest, target) {
        Confidence::High
    } else {
        Confidence::Medium
    };
    let why = if exe_missing(manifest) {
        "points to a missing file"
    } else {
        "its file lies in a folder named like the program"
    };
    Some((conf, format!("registered with a browser, {why}")))
}

fn scan_messaging_hosts(hosts: &[MessagingHost], target: &ScanTarget, out: &mut Vec<Leftover>) {
    for host in hosts {
        if let Some((conf, reason)) = match_messaging_host(&host.manifest, target) {
            // Uninstalling the browser itself lists the key above, and this one goes with it.
            let above = out.iter().any(|l| {
                l.kind == LeftoverKind::RegistryKey
                    && l.hive == Some(host.hive)
                    && l.confidence <= conf
                    && l.subpath.as_deref().is_some_and(|k| {
                        let (k, key) = (k.to_lowercase(), host.key.to_lowercase());
                        key.starts_with(&format!("{k}\\"))
                    })
            });
            if !above {
                out.push(Leftover::reg_key(host.hive, &host.key, conf, reason));
            }
        }
    }
}

/// Match an autostart (`Run`) value by its name, its executable or its path.
fn match_run_value(name: &str, data: &str, target: &ScanTarget) -> Option<(Confidence, String)> {
    let exe = system::command_exe(data).map(|e| locate_exe(&e));
    // A line whose program cannot be told is still theirs when a file in it lies in their folder.
    if system::command_programs(data)
        .iter()
        .any(|e| in_others_folder(&locate_exe(e), target))
    {
        return None;
    }
    let hit = score_product(name, target).map(|hit| {
        let (conf, reason) = graded(hit, stands_alone(name, target), target);
        (conf, format!("autostart, {reason}"))
    });
    if hit
        .as_ref()
        .is_some_and(|(conf, _)| *conf != Confidence::Low)
    {
        return hit;
    }
    let Some(exe) = exe else { return hit };
    if let Some((conf, why)) = owned_exe(&exe, target) {
        return Some((conf, format!("autostart, {why}")));
    }
    if exe_missing(&exe) && path_names_product(&exe, target) {
        return Some((
            named_path_confidence(&exe, target),
            "autostart, points to a missing file".to_string(),
        ));
    }
    hit
}

/// The keys whose values Windows starts at sign-in.
const RUN_KEYS: &[(Hive, &str)] = &[
    (
        Hive::CurrentUser,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        Hive::CurrentUser,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
        Hive::LocalMachine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        Hive::LocalMachine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
        Hive::LocalMachine,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        Hive::LocalMachine,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
];

/// Every autostart value: its key, name and command.
fn read_run_values() -> Vec<(Hive, &'static str, String, String)> {
    RUN_KEYS
        .iter()
        .flat_map(|&(hive, base)| {
            registry::enum_string_values(hive, base)
                .into_iter()
                .map(move |(name, data)| (hive, base, name, data))
        })
        .collect()
}

fn scan_run_keys(target: &ScanTarget, out: &mut Vec<Leftover>) {
    for (hive, base, name, data) in read_run_values() {
        if let Some((conf, reason)) = match_run_value(&name, &data, target) {
            out.push(Leftover::reg_value(hive, base, name, conf, reason));
        }
    }
}

const STEAM_APPS: &str = r"Software\Valve\Steam\Apps";

fn uninstall_bases() -> [(Hive, &'static str); 3] {
    use crate::model::RegistryView::{Native64, Wow6432};
    [
        (Hive::LocalMachine, Native64.uninstall_base()),
        (Hive::LocalMachine, Wow6432.uninstall_base()),
        (Hive::CurrentUser, Native64.uninstall_base()),
    ]
}

/// The keys Steam leaves of a game it removed: the uninstall entry with nothing in it, and the key it kept for the game. None while the game is installed.
fn scan_steam_game(id: &str, bases: &[(Hive, &str)], apps: &str, out: &mut Vec<Leftover>) {
    let entries: Vec<(Hive, String)> = bases
        .iter()
        .map(|(hive, base)| (*hive, format!(r"{base}\Steam App {id}")))
        .filter(|(hive, key)| registry::key_exists(*hive, key))
        .collect();
    let own = format!(r"{apps}\{id}");
    // A game on its first download has its key before it counts as installed.
    let in_use = ["Installed", "Updating"]
        .iter()
        .any(|value| registry::read_u32(Hive::CurrentUser, &own, value) == Some(1));
    if in_use
        || entries
            .iter()
            .any(|(h, key)| !registry::is_bare_key(*h, key))
    {
        return;
    }
    for (hive, key) in entries {
        let reason = "uninstall entry with nothing in it";
        out.push(Leftover::reg_key(hive, key, Confidence::High, reason));
    }
    if registry::key_exists(Hive::CurrentUser, &own) {
        let reason = "Steam's key for the removed game";
        out.push(Leftover::reg_key(
            Hive::CurrentUser,
            own,
            Confidence::High,
            reason,
        ));
    }
}

/// The uninstall entries of Steam games with nothing in them. Windows keeps empty entries of its own there, so only this form counts.
pub(crate) fn bare_steam_entries() -> Vec<Leftover> {
    bare_steam_entries_in(&uninstall_bases())
}

fn bare_steam_entries_in(bases: &[(Hive, &str)]) -> Vec<Leftover> {
    let mut out = Vec::new();
    for (hive, base) in bases {
        for name in registry::enum_subkeys(*hive, base) {
            let key = format!(r"{base}\{name}");
            if steam_app_id(&name).is_some() && registry::is_bare_key(*hive, &key) {
                let reason = "uninstall entry of a removed game, with nothing in it";
                let mut item = Leftover::reg_key(*hive, &key, Confidence::High, reason);
                item.seen = Some(Arc::new(again::Seen::of_bare(*hive, &key)));
                out.push(item);
            }
        }
    }
    out
}

/// `vendor_alone`: no other installed program comes from the same publisher,
/// so the publisher's own key under `HKCU\Software` is this program's.
fn scan_registry(target: &ScanTarget, installed: bool, vendor_alone: bool) -> Vec<Leftover> {
    let mut out: Vec<Leftover> = Vec::new();

    // The program's own Uninstall key, if the uninstaller left it behind.
    if !installed {
        if let Some((key, source)) = &target.registry {
            let subpath = format!("{}\\{}", source.view.uninstall_base(), key);
            if registry::key_exists(source.hive, &subpath) {
                out.push(Leftover::reg_key(
                    source.hive,
                    subpath,
                    Confidence::High,
                    "orphaned uninstall entry",
                ));
            }
        }
    }

    let entry = target.registry.as_ref().map(|(key, _)| key.as_str());
    let id = entry
        .and_then(steam_app_id)
        .or_else(|| steam_app_id(&target.display_name));
    if let Some(id) = id.filter(|_| !installed) {
        scan_steam_game(id, &uninstall_bases(), STEAM_APPS, &mut out);
    }

    for (hive, base) in software_roots() {
        scan_software_root(hive, base, target, vendor_alone, &mut out);
    }
    for (hive, base) in app_paths_roots() {
        scan_app_paths(hive, base, target, &mut out);
    }
    scan_messaging_hosts(&messaging_hosts(), target, &mut out);
    scan_run_keys(target, &mut out);

    dedupe_by_path(&mut out);
    out.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

// Services, tasks, PATH, firewall
// -------------------------------

/// Match something that runs an executable: a service, a task, a rule.
fn match_exe_item(
    name: &str,
    exe: Option<&Path>,
    target: &ScanTarget,
) -> Option<(Confidence, String)> {
    if let Some(exe) = exe {
        if system::in_windows_dir(exe) {
            return None;
        }
        let exe = locate_exe(exe);
        if let Some((conf, why)) = owned_exe(&exe, target) {
            return Some((conf, why.to_string()));
        }
        if in_others_folder(&exe, target) {
            return None;
        }
        if exe_missing(&exe) && path_names_product(&exe, target) {
            let conf = named_path_confidence(&exe, target);
            return Some((conf, "points to a missing file".to_string()));
        }
    }
    score_product(name, target).map(|hit| graded(hit, stands_alone(name, target), target))
}

/// Is this file of Windows there to run something else: a shell, a script host, the wrapper that makes a service of any program, or a file told of one outside the Windows folder?
fn runs_another(file: &Path, command: &str) -> bool {
    let base = util::file_basename_lower(&file.to_string_lossy()).unwrap_or_default();
    host_exe(&base)
        || base == "srvany.exe"
        || util::split_command_line(&util::expand_env_vars(command))
            .iter()
            .skip(1)
            .map(Path::new)
            .any(|arg| arg.is_absolute() && !system::in_windows_dir(arg))
}

/// The service as a leftover, when it is the program's.
fn match_service(svc: &system::ServiceInfo, target: &ScanTarget) -> Option<Leftover> {
    let exe = svc.exe.as_deref();
    if exe.is_some_and(windows_hosted_service) {
        return None;
    }
    let label = svc.display_name.as_deref().unwrap_or(&svc.name);
    let theirs = exe.is_some_and(|e| in_others_folder(&locate_exe(e), target));
    let (conf, mut reason) = match_exe_item(&svc.name, exe, target).or_else(|| {
        (!theirs)
            .then(|| match_exe_item(label, None, target))
            .flatten()
    })?;
    if let Some(file) = exe.filter(|e| system::in_windows_dir(e)) {
        // Windows' own, whatever it is called, unless it only runs what it is given.
        if !runs_another(file, &svc.image_path) && system::made_by_microsoft(file) {
            return None;
        }
        reason.push_str("; its file stays, as nothing in the Windows folder is removed");
    }
    let image = exe
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    Some(Leftover::service(svc.name.clone(), &image, conf, reason))
}

/// Folders named exactly like the program in `Common Files`, where programs keep what they share. Others may use one, so it is worth a look first.
fn scan_common_files(
    places: &[PathBuf],
    target: &ScanTarget,
    other_installs: &[PathBuf],
    roots: &[PathBuf],
) -> Vec<Leftover> {
    let folders = places
        .iter()
        .filter_map(|place| fs::read_dir(place).ok())
        .flat_map(|entries| entries.flatten())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            !fs_denied(&name)
                && !path_within_shared_dir(Path::new(&name))
                && is_exact_product(&name, target)
        })
        .map(|e| e.path())
        .filter(|path| {
            let key = norm_path_key(path);
            !is_protected_path_in(path, roots)
                && !other_installs
                    .iter()
                    .any(|o| holds_install(&key, &norm_path_key(o)))
        });
    let mut out: Vec<Leftover> = Vec::new();
    for path in folders {
        if out
            .iter()
            .any(|l| system::path_under(&path, Path::new(&l.path)))
        {
            continue;
        }
        let size = dir_size(&path);
        out.push(Leftover::fs(
            LeftoverKind::Directory,
            path,
            Confidence::Medium,
            "named after the program, in the folder programs share",
            Some(size),
            false,
        ));
    }
    out
}

/// The `Common Files` folders of this PC.
fn common_files() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for var in [
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
    ] {
        if let Some(dir) = env_dir(var).filter(|dir| !out.contains(dir)) {
            out.push(dir);
        }
    }
    out
}

/// Tasks and autostart values that start a file in `dirs`, the folders that
/// go with the program, but not in another program's install folder: once
/// those folders are gone they start nothing. Whatever they are called, an
/// updater's task into the vendor's folder goes too.
fn starts_into_removed(
    tasks: &[system::TaskInfo],
    runs: &[(Hive, &'static str, String, String)],
    dirs: &[PathBuf],
    other_installs: &[PathBuf],
) -> Vec<Leftover> {
    const WHY: &str = "starts a file in a folder that goes with the program";
    let inside = |p: &Path, list: &[PathBuf]| list.iter().any(|d| system::path_under(p, d));
    let goes = |exe: &Path| {
        let exe = locate_exe(exe);
        exe.is_absolute()
            && !system::in_windows_dir(&exe)
            && inside(&exe, dirs)
            && !inside(&exe, other_installs)
    };
    let tasks = tasks.iter().filter_map(|task| {
        let exe = task.exe.as_deref().filter(|exe| goes(exe))?;
        Some(Leftover::task(
            task.name.clone(),
            &exe.to_string_lossy(),
            Confidence::High,
            WHY,
        ))
    });
    let runs = runs.iter().filter_map(|(hive, base, name, data)| {
        system::command_exe(data).filter(|exe| goes(exe))?;
        Some(Leftover::reg_value(
            *hive,
            *base,
            name.clone(),
            Confidence::High,
            WHY,
        ))
    });
    tasks.chain(runs).collect()
}

/// Is this service Windows' own host process, or a driver Windows installed?
/// Both take their name from whoever asked for them, so Logitech's LampArray
/// service in the driver store reads as Logitech's, and every per-user service
/// reads as whatever shares a word with it. Neither is a program's leftover.
/// A program that puts its own service binary in `System32` still counts.
fn windows_hosted_service(exe: &Path) -> bool {
    let base = util::file_basename_lower(&exe.to_string_lossy()).unwrap_or_default();
    matches!(
        base.as_str(),
        "svchost.exe" | "rundll32.exe" | "dllhost.exe" | "services.exe"
    ) || exe
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .any(|c| {
            // Defender runs out of `ProgramData\Microsoft\Windows Defender` and
            // Edge's updater out of `Program Files (x86)\Microsoft`: Microsoft's
            // own, under a folder that says so, never a third party's leftover.
            c.eq_ignore_ascii_case("DriverStore") || c.eq_ignore_ascii_case("Microsoft")
        })
}

/// A `Path` entry's claim on the program. In its own install folder it is
/// the program's. In a recorded folder whose name says nothing about it,
/// never more than the folder: it may be another program's. A missing folder that names the product is the
/// program's too, unless its drive is just not plugged in.
fn match_path_entry(dir: &Path, target: &ScanTarget) -> Option<(Confidence, &'static str)> {
    let inside = |loc: Option<&Path>| loc.is_some_and(|loc| system::path_under(dir, loc));
    let gone = system::is_missing(dir) && system::volume_available(dir);
    if inside(own_install_folder(target)) {
        Some((Confidence::High, "inside the install folder"))
    } else if inside(target.install_location.as_deref()) {
        Some(if gone {
            // Its exact name under its real publisher is still a proof.
            let named = path_names_product(dir, target).then(|| named_path_confidence(dir, target));
            (
                named.map_or(Confidence::Medium, |c| c.min(Confidence::Medium)),
                "points into the install folder, at a folder that is gone",
            )
        } else {
            (Confidence::Medium, "inside the recorded install folder")
        })
    } else if gone && path_names_product(dir, target) {
        Some((
            named_path_confidence(dir, target),
            "points to a missing folder",
        ))
    } else {
        None
    }
}

fn scan_system(target: &ScanTarget, snap: &Snapshot) -> Vec<Leftover> {
    let mut out = Vec::new();

    // The four lists are independent, so they are read at the same time.
    let mut paths = Vec::new();
    let mut rules = Vec::new();
    run_all::<()>(vec![
        Box::new(|| {
            snap.services();
        }),
        Box::new(|| {
            snap.tasks();
        }),
        Box::new(|| {
            paths = [Hive::CurrentUser, Hive::LocalMachine]
                .map(|hive| (hive, system::path_entries(hive)))
                .to_vec();
        }),
        Box::new(|| rules = system::firewall_rules()),
    ]);

    for svc in snap.services() {
        out.extend(match_service(svc, target));
    }

    for task in snap.tasks() {
        let leaf = task.name.rsplit('\\').next().unwrap_or(&task.name);
        // Strip a trailing GUID so "UpdaterTask{GUID}" scores by its words.
        let leaf = leaf.split('{').next().unwrap_or(leaf);
        if let Some((conf, reason)) = match_exe_item(leaf, task.exe.as_deref(), target) {
            let command = task
                .exe
                .as_deref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            out.push(Leftover::task(task.name.clone(), &command, conf, reason));
        }
    }

    for (hive, entries) in paths {
        for entry in entries {
            let dir = PathBuf::from(util::expand_env_vars(&entry));
            if system::in_windows_dir(&dir) {
                continue;
            }
            if let Some((conf, reason)) = match_path_entry(&dir, target) {
                out.push(Leftover::path_entry(hive, entry, conf, reason));
            }
        }
    }

    for rule in rules {
        if let Some((conf, reason)) = match_exe_item(&rule.name, Some(&rule.app), target) {
            let app = rule.app.to_string_lossy().to_string();
            out.push(Leftover::firewall_rule(
                rule.id, &rule.name, &rule.kind, &app, conf, reason,
            ));
        }
    }

    out.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// Drop repeats. Paths compare normalised, so an install folder recorded with
/// a trailing separator is the entry the walk already found, and of two
/// findings for one path the more confident one stays whichever came first.
/// A firewall rule is its own value, so rules that read alike all stay.
fn dedupe_by_path(items: &mut Vec<Leftover>) {
    let mut best: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut drop = vec![false; items.len()];
    for i in 0..items.len() {
        let key = match (&items[i].kind, &items[i].value_name) {
            (LeftoverKind::FirewallRule, Some(id)) => {
                format!("firewall rule {}", id.to_lowercase())
            }
            // A value's name can be a path; two that differ in a doubled separator are two values.
            (LeftoverKind::RegistryValue, Some(_)) => items[i].path.to_lowercase(),
            _ => norm_path_str(&items[i].path),
        };
        match best.get(&key) {
            Some(&j) if items[j].confidence <= items[i].confidence => drop[i] = true,
            Some(&j) => {
                drop[j] = true;
                best.insert(key, i);
            }
            None => {
                best.insert(key, i);
            }
        }
    }
    let mut keep = drop.iter().map(|d| !d);
    items.retain(|_| keep.next().unwrap_or(true));
}

// Entry point
// -----------

/// Work for one thread of `run_all`.
type Job<'a, T> = Box<dyn FnOnce() -> T + Send + 'a>;

/// Run each job on its own thread and return the results in the jobs' order.
/// A job that panics panics the caller, as if it had run there.
fn run_all<'a, T: Send + 'a>(jobs: Vec<Job<'a, T>>) -> Vec<T> {
    thread::scope(|s| {
        let handles: Vec<_> = jobs.into_iter().map(|job| s.spawn(job)).collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// The footprint of an installed program, from a scan of it as if it were
/// gone: the same items without its own uninstall entry, which is the only
/// thing `installed` changes.
pub fn as_footprint(report: &ScanReport, target: &ScanTarget) -> ScanReport {
    let own = target.registry.as_ref().map(|(key, source)| {
        (
            source.hive,
            format!("{}\\{}", source.view.uninstall_base(), key),
        )
    });
    let is_own = |l: &Leftover| {
        own.as_ref().is_some_and(|(hive, subpath)| {
            l.kind == LeftoverKind::RegistryKey
                && l.hive == Some(*hive)
                && l.subpath.as_deref() == Some(subpath.as_str())
        })
    };
    ScanReport {
        machine_only: false,
        program_name: report.program_name.clone(),
        installed: true,
        items: report
            .items
            .iter()
            .filter(|l| !is_own(l))
            .cloned()
            .collect(),
    }
}

/// Run a full scan. `installed` says whether the program is still registered,
/// in which case its own uninstall entry is not a leftover.
pub fn scan(target: &ScanTarget, installed: bool) -> ScanReport {
    scan_with(target, installed, &Snapshot::new())
}

/// `scan` reading the system through `snap`.
pub fn scan_with(target: &ScanTarget, installed: bool, snap: &Snapshot) -> ScanReport {
    let mut target = target.clone();
    as_it_is_now(&mut target);
    let target = &target;
    // The phases only read, so they run at the same time. Their findings are
    // joined in this order, whichever finishes first.
    let mut handlers = Vec::new();
    let mut shortcuts = Vec::new();
    let (handlers_out, shortcuts_out) = (&mut handlers, &mut shortcuts);
    let phases: Vec<Job<Vec<Leftover>>> = vec![
        Box::new(move || scan_registry(target, installed, vendor_alone_in(target, snap))),
        Box::new(move || scan_filesystem(target, snap)),
        Box::new(move || scan_system(target, snap)),
        Box::new(move || {
            let (found, rest) = links::scan_link_handlers(target);
            *handlers_out = rest;
            found
        }),
        Box::new(move || links::scan_file_types(target)),
        Box::new(move || {
            let (found, rest) = links::scan_shortcuts(target);
            *shortcuts_out = rest;
            found
        }),
        Box::new(move || links::scan_temp_folders(target, snap)),
        Box::new(move || links::scan_stale_uninstall_entries(target, snap)),
    ];
    let mut items: Vec<Leftover> = run_all(phases).into_iter().flatten().collect();
    let others = snap.others_folders(target.registry.as_ref());
    // A drive or a shared root recorded as an install folder says nothing about what is in it.
    let installs: Vec<PathBuf> = others
        .iter()
        .filter(|o| !is_kept_folder_in(o, snap.roots()))
        .cloned()
        .collect();
    no_proof_inside_others(&mut items, target, &installs);
    ask_about_install_folder(&mut items, target);
    lower_what_is_asked_about(&mut items);

    // Link types and shortcuts that lead into a folder this scan removes
    // lead nowhere once it is gone, whatever product they were made for.
    let removed: Vec<PathBuf> = items
        .iter()
        .filter(|l| l.kind == LeftoverKind::Directory && l.confidence == Confidence::High)
        .map(|l| PathBuf::from(&l.path))
        .chain(
            owned_folders(target)
                .into_iter()
                .filter(|dir| !is_asked_about(dir, &items))
                .map(Path::to_path_buf),
        )
        .collect();
    if !removed.is_empty() {
        handlers.append(&mut shortcuts);
        items.extend(links::into_removed(handlers, &removed, &others));
        items.extend(starts_into_removed(
            snap.tasks(),
            &read_run_values(),
            &removed,
            &others,
        ));
    }
    // Windows' own records of a file in those folders or of a single file
    // that goes, such as a shortcut, of a missing file that names the
    // product, or of the vendor's files when nothing else of theirs is
    // installed.
    let removed_files: Vec<PathBuf> = items
        .iter()
        .filter(|l| l.kind == LeftoverKind::File && l.confidence == Confidence::High)
        .map(|l| PathBuf::from(&l.path))
        .collect();
    let alone = vendor_alone_in(target, snap);
    items.extend(records::scan_windows_records(
        target,
        &removed,
        &removed_files,
        &others,
        alone,
        !installed,
    ));
    dedupe_by_path(&mut items);
    drop_files_inside_removed_folders(&mut items);
    // A link type that goes takes its permission to open without asking with
    // it, and one that is already gone leaves only that permission behind.
    let allowed = links::scan_allowed_link_types(&items, target);
    items.extend(allowed);
    mark_protected(&mut items);
    let reach = Reach::now();
    items.retain(|l| !reach.leaves_out(l));
    let seen = Arc::new(again::Seen::of_scan(target, snap.installed()));
    for item in &mut items {
        item.seen = Some(seen.clone());
    }
    ScanReport {
        machine_only: reach.machine_only(),
        program_name: target.display_name.clone(),
        installed,
        items,
    }
}

/// Mark each file and folder the user's protected list keeps, read now, so
/// every way of showing the scan shows it as kept. Its confidence stays.
fn mark_protected(items: &mut [Leftover]) {
    for item in items {
        item.protected = crate::safety::protected_reason(item);
    }
}

/// Nothing inside the install folder of another installed program is a
/// proof: a file or folder found there falls to Medium and waits for the user.
fn no_proof_inside_others(items: &mut [Leftover], target: &ScanTarget, others: &[PathBuf]) {
    let others: Vec<String> = others.iter().map(|o| norm_path_key(o)).collect();
    let own: Vec<String> = [
        target.install_location.as_deref(),
        target.vendor_dir.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(norm_path_key)
    .collect();
    for item in items.iter_mut().filter(|l| {
        matches!(l.kind, LeftoverKind::File | LeftoverKind::Directory)
            && l.confidence == Confidence::High
    }) {
        let key = norm_path_key(Path::new(&item.path));
        if rules::inside_other_install(&key, &own, &others) {
            item.confidence = Confidence::Medium;
            item.reason = format!("{}, inside another program's install folder", item.reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RegistryView;
    use crate::packages::fake::package;

    #[test]
    fn a_folder_from_the_environment_is_a_full_path_or_none() {
        for (name, value) in [
            ("OXIDIZE_ENV_DIR_EMPTY", ""),
            ("OXIDIZE_ENV_DIR_RELATIVE", r"AppData\Local"),
            ("OXIDIZE_ENV_DIR_ROOTLESS", r"\Users\me"),
        ] {
            std::env::set_var(name, value);
            assert_eq!(env_dir(name), None, "{value:?}");
        }
        std::env::set_var("OXIDIZE_ENV_DIR_FULL", r"C:\Users\me");
        assert_eq!(
            env_dir("OXIDIZE_ENV_DIR_FULL"),
            Some(PathBuf::from(r"C:\Users\me"))
        );
        assert_eq!(env_dir("OXIDIZE_ENV_DIR_UNSET"), None);
    }

    #[test]
    fn firewall_rules_that_read_alike_stay_apart() {
        let rule = |id: &str| {
            Leftover::firewall_rule(
                id,
                "Quillmark",
                "in tcp",
                r"C:\Program Files\Quillmark\quill.exe",
                Confidence::High,
                "program",
            )
        };
        let mut items = vec![rule("{A}"), rule("{B}"), rule("{A}")];
        dedupe_by_path(&mut items);
        let ids: Vec<_> = items
            .iter()
            .filter_map(|l| l.value_name.as_deref())
            .collect();
        assert_eq!(ids, ["{A}", "{B}"]);
    }

    #[test]
    fn a_folder_found_twice_is_one_item_the_more_confident_one() {
        let dir = |path: &str, confidence| {
            Leftover::fs(
                LeftoverKind::Directory,
                PathBuf::from(path),
                confidence,
                "folder",
                None,
                false,
            )
        };
        let mut items = vec![
            dir(r"C:\Program Files\Quillmark\", Confidence::Medium),
            dir(r"C:\Program Files\Quillmark", Confidence::High),
        ];
        dedupe_by_path(&mut items);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].confidence, Confidence::High);
    }

    fn target() -> ScanTarget {
        let mut t = name_target("Corvane Glide", Some("Corvane LLC"));
        t.exe_names = vec!["glide.exe".to_string()];
        t.registry = Some((
            "Corvane Glide".to_string(),
            RegistrySource::new(Hive::LocalMachine, RegistryView::Native64),
        ));
        t
    }

    fn listed(name: &str, key: &str, publisher: Option<&str>) -> Program {
        Program {
            registry_key: key.to_string(),
            source: RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: None,
            publisher: publisher.map(str::to_string),
            install_date: None,
            install_location: None,
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    #[test]
    fn the_vendors_key_is_the_programs_only_when_nothing_else_of_theirs_is_installed() {
        let mut t = name_target("Example Player", Some("Example Studio Inc."));
        t.registry = Some((
            "example-player".to_string(),
            RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
        ));
        let own = listed(
            "Example Player",
            "example-player",
            Some("Example Studio Inc."),
        );
        let other = listed("Other Tool", "other-tool", Some("Other Vendor"));
        assert!(vendor_alone(&t, &[own.clone(), other.clone()], &[]));

        let sibling = listed(
            "Example Editor",
            "example-editor",
            Some("Example Studio Inc"),
        );
        assert!(!vendor_alone(
            &t,
            &[own.clone(), other.clone(), sibling],
            &[]
        ));
        // Written another way, still the same vendor.
        for publisher in [
            "ExampleStudio",
            "Example Studio Games Pty Ltd",
            "Example Studio GmbH",
        ] {
            let sibling = listed("Example Editor", "example-editor", Some(publisher));
            assert!(
                !vendor_alone(&t, &[own.clone(), other.clone(), sibling], &[]),
                "{publisher}"
            );
        }

        // No publisher, no claim.
        let bare = name_target("Example Player", None);
        assert!(!vendor_alone(&bare, &[], &[]));
    }

    /// A stand-in key under `HKCU\Software`, removed when the test ends,
    /// passed or failed.
    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = registry::delete_key_tree(Hive::CurrentUser, &self.0);
        }
    }

    fn set_test_value(key: &str, name: &str, value: &str) {
        let (k, _) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .create_subkey(key)
            .unwrap();
        k.set_value(name, &value).unwrap();
    }

    fn subpaths(items: &[Leftover]) -> Vec<String> {
        let mut paths: Vec<String> = items.iter().filter_map(|l| l.subpath.clone()).collect();
        paths.sort();
        paths
    }

    #[test]
    fn a_vendor_key_other_programs_write_into_keeps_what_is_theirs() {
        let root = TestKey(format!(
            r"Software\OxidizeVendorKeyTest{}",
            std::process::id()
        ));
        let files = crate::backup::TestDir::new("oxidize_vendor_key_test");
        let manifest = files.join("Other Tool").join("org.other.helper.json");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(&manifest, "{}").unwrap();
        let launcher = files
            .join("Brightway")
            .join("Brightway Notes")
            .join("NotesLauncher.exe");

        let vendor = format!(r"{}\Brightway", root.0);
        let browser = format!(r"{vendor}\Brightway Browser");
        // A host another program registered for the vendor's browser, and the
        // settings of a test build of that browser.
        set_test_value(
            &format!(r"{browser}\NativeMessagingHosts\org.other.helper"),
            "",
            &manifest.display().to_string(),
        );
        set_test_value(
            &format!(r"{vendor}\Brightway Browser for Testing\BLBeacon"),
            "version",
            "153.0.1.2",
        );
        // The updater that came with the program, and the program's own key.
        set_test_value(
            &format!(r"{vendor}\Update"),
            "LastInstallerSuccessLaunchCmdLine",
            &format!("\"{}\" --launch-app", launcher.display()),
        );
        set_test_value(
            &format!(r"{vendor}\Update\Clients\{{00000000-0000-0000-0000-0000000000B1}}"),
            "pv",
            "1.2.3",
        );
        set_test_value(&format!(r"{vendor}\Brightway Notes"), "Theme", "dark");

        let t = name_target("Brightway Notes", Some("Brightway Corporation"));
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &root.0, &t, true, &mut out);
        assert_eq!(
            subpaths(&out),
            vec![
                format!(r"{vendor}\Brightway Notes"),
                format!(r"{vendor}\Update")
            ]
        );
        assert!(out.iter().all(|l| l.confidence == Confidence::High));

        // With the other program's host gone, the test build's settings are
        // still another product's, and the vendor's key stays.
        registry::delete_key_tree(Hive::CurrentUser, &browser).unwrap();
        out.clear();
        scan_software_root(Hive::CurrentUser, &root.0, &t, true, &mut out);
        assert_eq!(
            subpaths(&out),
            vec![
                format!(r"{vendor}\Brightway Notes"),
                format!(r"{vendor}\Update")
            ]
        );

        // Only once everything in it goes with the program does the vendor's
        // key go whole.
        registry::delete_key_tree(
            Hive::CurrentUser,
            &format!(r"{vendor}\Brightway Browser for Testing"),
        )
        .unwrap();
        out.clear();
        scan_software_root(Hive::CurrentUser, &root.0, &t, true, &mut out);
        assert_eq!(subpaths(&out), vec![vendor.clone()]);
    }

    #[test]
    fn a_vendor_key_with_another_products_settings_stays_with_no_host_in_it() {
        let root = TestKey(format!(
            r"Software\OxidizeVendorSettingsTest{}",
            std::process::id()
        ));
        let vendor = format!(r"{}\Brightway", root.0);
        // The vendor's browser, with no host and no extension registered for
        // it, and the settings of its test build, which name no file.
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .create_subkey(format!(r"{vendor}\Brightway Browser\NativeMessagingHosts"))
            .unwrap();
        set_test_value(
            &format!(r"{vendor}\Brightway Browser for Testing\BLBeacon"),
            "version",
            "153.0.1.2",
        );
        set_test_value(
            &format!(r"{vendor}\Brightway Browser for Testing\PreferenceMACs\Default"),
            "homepage",
            "154393A3E67D037D72D1726536DAFAEB1F3FF050F717020492443A43F5CDF4F8",
        );
        set_test_value(&format!(r"{vendor}\Brightway Notes"), "Theme", "dark");

        let t = name_target("Brightway Notes", Some("Brightway Corporation"));
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &root.0, &t, true, &mut out);
        assert_eq!(subpaths(&out), vec![format!(r"{vendor}\Brightway Notes")]);
    }

    #[test]
    fn the_number_of_a_steam_game_is_never_the_store() {
        assert_eq!(steam_app_id("Steam App 9990001"), Some("9990001"));
        assert_eq!(steam_app_id(" steam app 9990001 "), Some("9990001"));
        for other in [
            "Steam",
            "Steam App",
            "Steam App ",
            "Steam App 12b",
            "Étoile App 1",
        ] {
            assert_eq!(steam_app_id(other), None, "{other}");
        }
        for publisher in [None, Some("Valve"), Some("Valve Corporation")] {
            let t = name_target("Steam App 9990001", publisher);
            for theirs in [
                "Steam",
                "Steam Client Service",
                "Valve",
                "Steam App 9990002",
            ] {
                assert!(name_hit(theirs, &t).is_none(), "{theirs}");
                assert!(!is_exact_product(theirs, &t), "{theirs}");
                assert!(!matches_publisher(theirs, &t), "{theirs}");
                assert!(!is_publisher_exactly(theirs, &t), "{theirs}");
            }
            let run = r#""C:\Program Files (x86)\Steam\steam.exe" -silent"#;
            assert!(match_run_value("Steam", run, &t).is_none());
            let exe = Path::new(r"C:\Program Files (x86)\Common Files\Steam\steamservice.exe");
            assert!(match_exe_item("Steam Client Service", Some(exe), &t).is_none());
            assert!(!path_names_product(exe, &t));
        }
        // The store itself is still found by its own name.
        assert!(name_hit("Steam", &name_target("Steam", Some("Valve Corporation"))).is_some());
    }

    #[test]
    fn what_steam_leaves_of_a_removed_game_is_found() {
        let root = TestKey(format!(
            r"Software\OxidizeSteamGameTest{}",
            std::process::id()
        ));
        let uninstall = format!(r"{}\Uninstall", root.0);
        let apps = format!(r"{}\Apps", root.0);
        let bases = [(Hive::CurrentUser, uninstall.as_str())];
        let make = |key: &str| {
            winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
                .create_subkey(key)
                .unwrap()
                .0
        };
        let entry = format!(r"{uninstall}\Steam App 9990001");
        make(&entry);
        // Windows' own empty entry and another game that is there.
        make(&format!(r"{uninstall}\AddressBook"));
        set_test_value(
            &format!(r"{uninstall}\Steam App 9990002"),
            "DisplayName",
            "Quillmark",
        );
        let game = make(&format!(r"{apps}\9990001"));
        game.set_value("Installed", &0u32).unwrap();
        make(&format!(r"{apps}\9990002"));
        let found = |id: &str| {
            let mut out = Vec::new();
            scan_steam_game(id, &bases, &apps, &mut out);
            subpaths(&out)
        };
        assert_eq!(
            found("9990001"),
            [format!(r"{apps}\9990001"), entry.clone()]
        );
        assert!(found("9990002").is_empty());
        assert!(found("9990003").is_empty());

        let bare = bare_steam_entries_in(&bases);
        assert_eq!(subpaths(&bare), [entry.as_str()]);
        let again = again::Again::new(&bare, &|| panic!("nothing to read")).unwrap();
        assert!(!again.changed(&bare[0]));

        // The game is put back: both keys are its own again.
        game.set_value("Installed", &1u32).unwrap();
        assert!(found("9990001").is_empty());
        game.set_value("Installed", &0u32).unwrap();
        game.set_value("Updating", &1u32).unwrap();
        assert!(found("9990001").is_empty());
        game.set_value("Updating", &0u32).unwrap();
        assert!(!found("9990001").is_empty());
        set_test_value(&entry, "DisplayName", "Quillmark Two");
        assert!(found("9990001").is_empty());
        assert!(bare_steam_entries_in(&bases).is_empty());
        assert!(again.changed(&bare[0]));
    }

    #[test]
    fn every_browser_is_read_for_the_programs_it_may_talk_to() {
        let root = TestKey(format!(
            r"Software\OxidizeBrowserListTest{}",
            std::process::id()
        ));
        let mut want = Vec::new();
        for browser in [
            r"Google\Chrome",
            "Chromium",
            r"Microsoft\Edge",
            r"BraveSoftware\Brave-Browser",
            "Mozilla",
        ] {
            let key = format!(r"{}\{browser}\NativeMessagingHosts\first.host", root.0);
            set_test_value(&key, "", r"C:\Example Studio\Quillmark\host.json");
            want.push(key);
        }
        let hosts = messaging_hosts_of_browsers(&[(Hive::CurrentUser, root.0.as_str())]);
        let keys: Vec<String> = hosts.into_iter().map(|h| h.key).collect();
        assert_eq!(keys, want);
    }

    #[test]
    fn a_program_registered_with_a_browser_is_found_by_its_manifest() {
        let root = TestKey(format!(
            r"Software\OxidizeMessagingHostTest{}",
            std::process::id()
        ));
        let hosts = format!(r"{}\NativeMessagingHosts", root.0);
        let files = crate::backup::TestDir::new("oxidize messaging host test");
        let own = files.join("Example Studio").join("Quillmark");
        let other = files.join("Brightway Notes");
        fs::create_dir_all(own.join("browser")).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("notes.json"), "{}").unwrap();
        let text = |p: PathBuf| p.to_string_lossy().into_owned();
        // No name of a key says whose it is.
        let gone = text(own.join("browser").join("host.json"));
        set_test_value(&format!(r"{hosts}\first.host"), "", &gone);
        set_test_value(
            &format!(r"{hosts}\quillmark.notes"),
            "",
            &text(other.join("notes.json")),
        );
        set_test_value(&format!(r"{hosts}\quillmark.bare"), "", "host.json");
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .create_subkey(format!(r"{hosts}\quillmark.empty"))
            .unwrap();

        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = Some(own.clone());
        t.install_vouched = true;
        t.other_installs = vec![other.clone()];
        let found = |t: &ScanTarget| {
            let mut out = Vec::new();
            let read = messaging_hosts_in(Hive::CurrentUser, &hosts);
            scan_messaging_hosts(&read, t, &mut out);
            out
        };
        let only = vec![format!(r"{hosts}\first.host")];
        // The program is gone and its manifest with it.
        let out = found(&t);
        assert_eq!(subpaths(&out), only);
        assert_eq!(out[0].kind, LeftoverKind::RegistryKey);
        assert_eq!(out[0].confidence, Confidence::High);
        // The same while the manifest is still there.
        fs::write(&gone, "{}").unwrap();
        assert_eq!(subpaths(&found(&t)), only);
        // A key that goes whole takes it along.
        let mut out = vec![Leftover::reg_key(
            Hive::CurrentUser,
            root.0.to_uppercase(),
            Confidence::High,
            "",
        )];
        scan_messaging_hosts(&messaging_hosts_in(Hive::CurrentUser, &hosts), &t, &mut out);
        assert_eq!(out.len(), 1);
        // Only the name is known, as in a scan long after the removal.
        fs::remove_dir_all(&own).unwrap();
        t.install_location = None;
        t.install_vouched = false;
        assert_eq!(subpaths(&found(&t)), only);
        // A second program of that name is installed: the entry may be that one's.
        assert_eq!(found(&t)[0].confidence, Confidence::High);
        t.name_in_use = true;
        let out = found(&t);
        assert_eq!(subpaths(&out), only);
        assert_eq!(out[0].confidence, Confidence::Medium);
        t.vendor_dir = own.parent().map(Path::to_path_buf);
        assert_eq!(found(&t)[0].confidence, Confidence::Medium);
        fs::create_dir_all(own.join("browser")).unwrap();
        fs::write(&gone, "{}").unwrap();
        assert_eq!(found(&t)[0].confidence, Confidence::Medium);
        // In the program's own install folder it is this one's all the same.
        t.install_location = Some(own.clone());
        t.install_vouched = true;
        assert_eq!(found(&t)[0].confidence, Confidence::High);
        // Another program finds its own entry and not this one.
        let mut n = name_target("Brightway Notes", Some("Brightway Corporation"));
        n.install_location = Some(other.clone());
        n.install_vouched = true;
        n.other_installs = vec![own.clone()];
        assert_eq!(subpaths(&found(&n)), [format!(r"{hosts}\quillmark.notes")]);
    }

    #[test]
    fn a_task_or_autostart_into_a_folder_that_goes_goes_with_it() {
        let files = crate::backup::TestDir::new("oxidize_starts_into_removed_test");
        let vendor = files.join("Brightway");
        let updater = vendor.join("BrightwayUpdater");
        let exe = updater.join("1.2.3").join("updater.exe");
        let browser = vendor.join("Brightway Browser");
        let browser_exe = browser.join("browser.exe");
        for file in [&exe, &browser_exe] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, b"").unwrap();
        }
        let windows_exe = PathBuf::from(std::env::var("SystemRoot").unwrap())
            .join("System32")
            .join("notepad.exe");
        let task = |name: &str, exe: &Path| system::TaskInfo {
            name: name.to_string(),
            file: PathBuf::new(),
            command: Some(format!("\"{}\" --wake", exe.display())),
            exe: Some(exe.to_path_buf()),
        };
        let updater_task = r"\BrightwayUser\BrightwayUpdater\BrightwayUpdaterTaskUser1.2.3{00000000-0000-0000-0000-0000000000B2}";
        let tasks = vec![
            task(updater_task, &exe),
            task(r"\Brightway Browser Task", &browser_exe),
            task(r"\Windows Task", &windows_exe),
        ];
        let run = |name: &str, exe: &Path| {
            let data = format!("\"{}\" --wake", exe.display());
            (Hive::CurrentUser, RUN_KEYS[0].1, name.to_string(), data)
        };
        let runs = vec![
            run("BrightwayUpdaterTaskUser1.2.3", &exe),
            run("Brightway Browser", &browser_exe),
        ];

        // By their names and their files that are still there, neither says
        // whose it is.
        let t = name_target("BrightwayUpdater", None);
        let leaf = "BrightwayUpdaterTaskUser1.2.3";
        assert!(match_exe_item(leaf, Some(&exe), &t).is_none());
        assert!(match_run_value(leaf, &runs[0].3, &t).is_none());

        // The vendor's folder goes, but the browser is installed in it.
        let found = starts_into_removed(
            &tasks,
            &runs,
            std::slice::from_ref(&vendor),
            std::slice::from_ref(&browser),
        );
        let mut paths: Vec<String> = found.iter().map(|l| l.path.clone()).collect();
        paths.sort();
        let mut want = vec![
            Leftover::task(updater_task, &exe.to_string_lossy(), Confidence::High, "").path,
            Leftover::reg_value(Hive::CurrentUser, RUN_KEYS[0].1, leaf, Confidence::High, "").path,
        ];
        want.sort();
        assert_eq!(paths, want);
        assert!(found.iter().all(|l| l.confidence == Confidence::High));

        // With only the updater's own folder going, the same two go.
        let found = starts_into_removed(&tasks, &runs, std::slice::from_ref(&updater), &[]);
        assert_eq!(found.len(), 2);
        assert!(starts_into_removed(&tasks, &runs, &[], &[]).is_empty());
    }

    #[test]
    fn the_scan_takes_the_tasks_that_start_a_file_in_a_folder_that_goes() {
        let files = crate::backup::TestDir::new("oxidize_scan_starts_test");
        // Neither its name nor its file says whose the task is.
        let name = r"\Daily Wake";
        let listed_with = |folder: &Path, roots: Vec<PathBuf>| {
            let exe = folder.join("Updater").join("wake.exe");
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            fs::write(&exe, b"").unwrap();
            let snap = Snapshot::with_programs(Vec::new())
                .with_store_apps(Vec::new())
                .with_tasks(vec![system::TaskInfo {
                    name: name.to_string(),
                    file: PathBuf::new(),
                    command: Some(format!("\"{}\" --wake", exe.display())),
                    exe: Some(exe.clone()),
                }])
                .with_roots(roots);
            let t = name_target("Brightway Notes", Some("Brightway Corporation"));
            let want = Leftover::task(name, &exe.to_string_lossy(), Confidence::High, "").path;
            let items = scan_with(&t, false, &snap).items;
            (items.iter().any(|l| l.path == want), items)
        };

        // In the publisher's folder the program's is sure to go, so the task into it goes too.
        let proven = files.join("proven");
        let folder = proven.join("Brightway").join("Brightway Notes");
        let (listed, items) = listed_with(&folder, vec![proven.clone()]);
        assert!(listed, "{items:?}");

        // Found by its name alone the folder waits for the user, and the task stays.
        let named = files.join("named");
        let folder = named.join("Brightway Notes");
        let (listed, items) = listed_with(&folder, vec![named.clone()]);
        assert!(!listed, "{items:?}");
        assert!(
            items
                .iter()
                .any(|l| Path::new(&l.path) == folder && l.confidence == Confidence::Medium),
            "{items:?}"
        );

        // With the folder not found, the task stays.
        let (listed, items) = listed_with(&folder, Vec::new());
        assert!(!listed, "{items:?}");
    }

    #[test]
    fn a_short_form_of_an_installed_vendor_is_never_alone() {
        // A program published as "Quill" while the same company's programs
        // are listed as "Quillmark Systems Inc.": its key and folder are the
        // company's, not this program's.
        let mut t = name_target("Quill Tuner", Some("Quill"));
        t.registry = Some((
            "quill-tuner".to_string(),
            RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
        ));
        let own = listed("Quill Tuner", "quill-tuner", Some("Quill"));
        let sibling = listed(
            "Quillmark Armory",
            "quillmark-armory",
            Some("Quillmark Systems Inc."),
        );
        assert!(vendor_alone(&t, std::slice::from_ref(&own), &[]));
        assert!(!vendor_alone(&t, &[own, sibling], &[]));
    }

    #[test]
    fn a_store_app_of_the_vendor_keeps_the_vendors_key() {
        // The vendor's Store app still reads the vendor's key once the
        // classic program is gone.
        let mut t = name_target("Example Player", Some("Example Studio Inc."));
        t.registry = Some((
            "example-player".to_string(),
            RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
        ));
        let own = listed(
            "Example Player",
            "example-player",
            Some("Example Studio Inc."),
        );
        let programs = std::slice::from_ref(&own);
        let mut app = package("ExampleStudio.Sync", "Example Sync");
        app.publisher = Some("Example Studio Inc.".to_string());
        assert!(!vendor_alone(&t, programs, std::slice::from_ref(&app)));

        let mut other = package("Other.Tool", "Other Tool");
        other.publisher = Some("Other Vendor".to_string());
        assert!(vendor_alone(&t, programs, &[other]));

        // A sparse package only gives a program its identity.
        let mut sparse = app.clone();
        sparse.is_sparse = true;
        assert!(vendor_alone(&t, programs, &[sparse]));

        // The target's own package is no other app of the vendor's.
        t.package_family = Some(app.family_name.to_uppercase());
        assert!(vendor_alone(&t, programs, &[app]));
    }

    #[test]
    fn only_the_publishers_whole_name_is_its_key() {
        let t = name_target("Example Player", Some("Example Studio Inc."));
        assert!(is_publisher_exactly("Example Studio", &t));
        assert!(is_publisher_exactly("Example Studio Inc.", &t));
        // Part of the name is not the vendor's key.
        assert!(!is_publisher_exactly("Example", &t));
        assert!(!is_publisher_exactly("Studio", &t));
        assert!(!is_publisher_exactly("Example Studio Tools", &t));
    }

    #[test]
    fn vendor_word_is_dropped_from_product_tokens() {
        let t = name_target("Halvern Postbird (x64 en-US)", Some("Halvern"));
        assert_eq!(t.name_tokens, vec!["postbird".to_string()]);
        // The program's own folder is a strong match now.
        assert!(is_product_name("Postbird", &t));
        // A shared vendor folder is not.
        assert!(score_product("Halvern-1de4eec8", &t).is_none());
    }

    #[test]
    fn the_account_name_in_a_display_name_is_not_the_product() {
        let account = vec!["jdoe".to_string()];
        let vendor = vec!["example".to_string()];
        // "for jdoe" says whose copy it is: only the vendor word is left, and
        // the user's own folders named after the account are no match.
        assert_eq!(
            product_tokens_for("Example Player for jdoe", &vendor, &account),
            vec!["example".to_string()]
        );
        assert_eq!(
            product_tokens_for("Quillmark Studio for jdoe", &[], &account),
            vec!["quillmark".to_string(), "studio".to_string()]
        );
        // A program named only like the account keeps its name.
        assert_eq!(
            product_tokens_for("Jdoe", &[], &account),
            vec!["jdoe".to_string()]
        );
    }

    #[test]
    fn a_shortcut_inside_a_removed_folder_goes_with_it() {
        let fs = |kind, p: &str| {
            Leftover::fs(kind, PathBuf::from(p), Confidence::High, "x", None, false)
        };
        let mut items = vec![
            fs(LeftoverKind::File, r"C:\Menu\Quillmark\Quillmark.lnk"),
            fs(LeftoverKind::Directory, r"C:\Menu\Quillmark"),
            fs(LeftoverKind::File, r"C:\Desktop\Quillmark.lnk"),
            Leftover::reg_key(
                Hive::CurrentUser,
                r"Software\Quillmark",
                Confidence::High,
                "x",
            ),
        ];
        drop_files_inside_removed_folders(&mut items);
        let paths: Vec<&str> = items.iter().map(|l| l.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                r"C:\Menu\Quillmark",
                r"C:\Desktop\Quillmark.lnk",
                r"HKCU\Software\Quillmark"
            ]
        );
    }

    #[test]
    fn install_folder_tokens_leave_out_the_container() {
        // A winget package: the folder repeats the words of the path above it.
        let loc = Path::new(
            r"C:\Users\x\AppData\Local\Microsoft\WinGet\Packages\Sysglance-cli.Sysglance_Microsoft.Winget.Source_8wekyb3d8bbwe",
        );
        let tokens = folder_tokens(loc, loc.file_name().unwrap().to_str().unwrap());
        assert!(tokens.contains(&"sysglance".to_string()));
        assert!(!tokens.contains(&"microsoft".to_string()));
        assert!(!tokens.contains(&"winget".to_string()));

        // A plain install folder still gives up its name.
        let loc = Path::new(r"C:\Program Files\Marrowpad");
        assert_eq!(
            folder_tokens(loc, loc.file_name().unwrap().to_str().unwrap()),
            vec!["marrowpad".to_string()]
        );
    }

    #[test]
    fn a_product_named_folder_wins_over_the_vendor_reading() {
        // "Knot" by "The Knot Development Community": the publisher carries
        // the product word, and the folder is still Knot's own.
        let knot = name_target("Knot", Some("The Knot Development Community"));
        assert!(matches_publisher("Knot", &knot));
        assert!(is_exact_product("Knot", &knot));
        // A real vendor folder still is one.
        let belko = name_target("Belko", Some("Belko Software Inc"));
        assert!(matches_publisher("BelkoSoftware", &belko));
        assert!(!is_exact_product("BelkoSoftware", &belko));
    }

    #[test]
    fn a_folder_holding_a_longer_namesake_is_a_family_folder() {
        let root = crate::backup::TestDir::new("oxidize_namesake_test");
        fs::create_dir_all(root.join("Serpa").join("Serpa313")).unwrap();
        fs::create_dir_all(root.join("Knot").join("bin")).unwrap();

        let serpa = name_target("Serpa 3.13.7 (64-bit)", Some("Serpa Software Foundation"));
        assert!(holds_namesake_child(&root.join("Serpa"), &serpa));
        let knot = name_target("Knot", Some("The Knot Development Community"));
        assert!(!holds_namesake_child(&root.join("Knot"), &knot));
    }

    /// The machine-wide roots of a standard Windows install, not those of
    /// the machine running the tests.
    fn standard_roots() -> Vec<PathBuf> {
        [
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
        ]
        .map(PathBuf::from)
        .to_vec()
    }

    /// What a target reads from the system, with `programs` installed and
    /// no Store app, service or scheduled task.
    fn installed(programs: Vec<Program>) -> Snapshot {
        installed_under(standard_roots(), programs)
    }

    /// The same with the folders whose children are inspected.
    fn installed_under(roots: Vec<PathBuf>, programs: Vec<Program>) -> Snapshot {
        Snapshot::with_programs(programs)
            .with_store_apps(Vec::new())
            .with_services(Vec::new())
            .with_tasks(Vec::new())
            .with_roots(roots)
    }

    /// A target by name, with no program installed.
    fn named(name: &str, publisher: Option<&str>) -> ScanTarget {
        name_only_target_with(name, publisher, &installed(Vec::new()))
    }

    /// The target of `program`, the one program installed.
    fn built(program: &Program) -> ScanTarget {
        build_target_with(program, &installed(vec![program.clone()]))
    }

    #[test]
    fn name_only_target_guesses_the_vendor() {
        let t = named("Corvane Glide", None);
        assert_eq!(t.name_tokens, vec!["glide".to_string()]);
        assert!(matches_publisher("Corvane", &t));
        assert!(is_product_name("Glide", &t));
        let t = named("Ludra", None);
        assert_eq!(t.name_tokens, vec!["ludra".to_string()]);
        assert!(t.publisher.is_none());
    }

    #[test]
    fn a_removed_program_takes_its_publisher_from_the_backup_of_its_removal() {
        let root = std::env::temp_dir().join("oxidize_publisher_hint");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let file = root.join("settings.ini");
        fs::write(&file, b"x").unwrap();
        let mut session = crate::backup::BackupSession::new("Penwright").unwrap();
        session.quarantine(LeftoverKind::File, &file).unwrap();
        let registry = session.root().join("registry");
        fs::create_dir_all(&registry).unwrap();
        let text = "Windows Registry Editor Version 5.00\r\n\r\n\
            [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Penwright]\r\n\
            \"DisplayName\"=\"Penwright\"\r\n\
            \"Publisher\"=\"Inkhorn Software\"\r\n\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(registry.join("uninstall.reg"), bytes).unwrap();

        // Found in the backup, so the names Windows cached are never read.
        assert_eq!(
            crate::backup::recorded_publisher("Penwright").as_deref(),
            Some("Inkhorn Software")
        );
        let none = installed(Vec::new());
        let t = removed_program_target_with("Penwright", None, &none);
        assert_eq!(t.publisher.as_deref(), Some("Inkhorn Software"));
        // A publisher the user names comes first.
        let t = removed_program_target_with("Penwright", Some("Someone Else"), &none);
        assert_eq!(t.publisher.as_deref(), Some("Someone Else"));

        let base = crate::backup::backups_base().unwrap();
        let _ = fs::remove_dir_all(session.root());
        let _ = fs::remove_dir_all(&root);
        drop(crate::backup::TestCleanup(vec![base]));
    }

    #[test]
    fn vendor_only_name_keeps_its_token() {
        let t = name_target("Ludra", Some("Ostel Corporation"));
        assert_eq!(t.name_tokens, vec!["ludra".to_string()]);
        let t = name_target("Belko", Some("Belko Software Inc"));
        assert_eq!(t.name_tokens, vec!["belko".to_string()]);
    }

    #[test]
    fn exact_and_substring_matches() {
        let t = target();
        assert!(is_product_name("Corvane Glide", &t));
        assert!(is_product_name("Corvane Glide Beta", &t));
        // The vendor word is dropped, so the product word alone is the name.
        assert_eq!(t.name_tokens, vec!["glide".to_string()]);
        assert!(is_product_name("Glide", &t));
        // Two-word product: one word alone is only plausible.
        let two = name_target("Backdrop Engine", None);
        assert!(is_product_name("Backdrop Engine", &two));
        assert!(matches!(name_hit("Backdrop", &two), Some((false, _))));
    }

    #[test]
    fn one_word_matches_only_when_the_name_is_that_word() {
        // "Belko Update Service" is Belko's: the name really is one word.
        let belko = name_target("Belko", Some("Belko Software Inc"));
        assert!(is_product_name("Belko Update Service", &belko));

        // "Microsoft Visual C++ 2010 x64 Redistributable" boils down to
        // "visual", which is not what the product is called, so Visual
        // Studio's service is plausible at most.
        let vcredist = name_target(
            "Microsoft Visual C++ 2010  x64 Redistributable - 10.0.40219",
            Some("Microsoft Corporation"),
        );
        assert_eq!(vcredist.name_tokens, vec!["visual".to_string()]);
        assert!(matches!(
            name_hit("Visual Studio Installer Elevation Service", &vcredist),
            Some((false, _))
        ));

        // Version noise does not stop a name from being one word.
        let ward = name_target("Wardstone version 5.6.5.306", Some("Wardstone"));
        assert!(is_product_name("Wardstone Anti-Malware", &ward));
    }

    #[test]
    fn a_short_word_carries_no_name_on_its_own() {
        let sdk = name_target(
            "Microsoft .NET SDK 9.0.318 (x64)",
            Some("Microsoft Corporation"),
        );
        assert_eq!(sdk.name_tokens, vec!["sdk".to_string()]);
        assert!(score_product("Velloran FrameScope SDK", &sdk).is_none());

        // The same words on both sides still match, inside the vendor key
        // "Hubforge" the child "CLI" is the product.
        let cli = name_target("Hubforge CLI", Some("Hubforge, Inc."));
        assert_eq!(cli.name_tokens, vec!["cli".to_string()]);
        assert!(is_product_name("CLI", &cli));
        assert!(score_product("quill-cli-nodejs", &cli).is_none());
    }

    #[test]
    fn windows_own_service_hosts_are_left_alone() {
        assert!(windows_hosted_service(Path::new(
            r"C:\WINDOWS\system32\svchost.exe"
        )));
        assert!(windows_hosted_service(Path::new(
            r"C:\WINDOWS\System32\DriverStore\FileRepository\tavra.inf_amd64_1\tavra_service.exe"
        )));
        // A program that drops its own service binary in System32 still counts.
        assert!(!windows_hosted_service(Path::new(
            r"C:\WINDOWS\SysWOW64\backdropservice32.exe"
        )));
    }

    #[test]
    fn a_folder_that_holds_another_install_is_left_alone() {
        let root = crate::backup::TestDir::new("oxidize_shared_test");
        let game = root
            .join("Ludra")
            .join("library")
            .join("common")
            .join("game");
        fs::create_dir_all(&game).unwrap();

        let ludra = name_target("Ludra", Some("Ostel Corporation"));

        // On its own the folder is Ludra's, by name alone, so only Medium.
        let mut out = Vec::new();
        scan_dir_children(&root, &ludra, &[], false, &fs_roots(), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].confidence, Confidence::Medium);

        // With another program installed inside it, it is shared and stays.
        let mut out = Vec::new();
        scan_dir_children(
            &root,
            &ludra,
            std::slice::from_ref(&game),
            false,
            &fs_roots(),
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn a_longer_folder_name_is_never_high_for_the_shorter_product() {
        let root = crate::backup::TestDir::new("oxidize_longer_folder_test");
        fs::create_dir_all(root.join("Lumen Beta")).unwrap();
        fs::create_dir_all(root.join("Lumen")).unwrap();
        let lumen = name_target("Lumen", Some("Brightway"));

        let mut out = Vec::new();
        scan_dir_children(&root, &lumen, &[], false, &fs_roots(), &mut out);
        let conf = |leaf: &str| {
            out.iter()
                .find(|l| Path::new(&l.path).file_name().is_some_and(|n| n == leaf))
                .map(|l| l.confidence)
        };
        assert_eq!(conf("Lumen"), Some(Confidence::Medium), "{out:?}");
        assert_ne!(conf("Lumen Beta"), Some(Confidence::High), "{out:?}");
    }

    #[test]
    fn a_vendor_folder_holding_another_of_their_products_is_not_high() {
        let root = crate::backup::TestDir::new("oxidize_vendor_sibling_test");
        let mut t = name_target("Corvane Glide", Some("Corvane LLC"));
        t.brand = Some(normalize("Corvane"));
        t.brand_alone = true;
        let vendor = root.join("Corvane");
        fs::create_dir_all(vendor.join("Glide")).unwrap();
        fs::create_dir_all(vendor.join("Logs")).unwrap();
        fs::create_dir_all(vendor.join("CorvaneGlideUpdater")).unwrap();

        let whole = |out: &[Leftover]| {
            out.iter()
                .find(|l| {
                    Path::new(&l.path)
                        .file_name()
                        .is_some_and(|n| n == "Corvane")
                })
                .map(|l| l.confidence)
        };
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        assert_eq!(
            whole(&out),
            Some(Confidence::High),
            "only its own folders: {out:?}"
        );

        fs::create_dir_all(vendor.join("Corvane Studio")).unwrap();
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        assert_eq!(whole(&out), Some(Confidence::Medium), "{out:?}");
    }

    #[test]
    fn a_folder_another_program_records_as_its_own_is_left_alone() {
        let root = crate::backup::TestDir::new("oxidize_same_folder_test");
        let host = root.join("Example Editor");
        fs::create_dir_all(host.join("bin")).unwrap();
        let mut host_entry = listed("Example Editor", "example-editor", Some("Example Corp"));
        host_entry.install_location = Some(host.display().to_string());
        let mut addon = name_target("Example Editor Language Pack", Some("Example Corp"));
        addon.registry = Some((
            "example-editor-language-pack".to_string(),
            RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
        ));
        let others = std::slice::from_ref(&host);

        // The add-on records its host's folder: that folder is not its own.
        assert!(shared_install_folder(&host, &addon, others, &[]));

        // Nor is it taken by name from the folder it sits in.
        let editor = name_target("Example Editor", Some("Example Corp"));
        let mut out = Vec::new();
        scan_dir_children(&root, &editor, others, false, &[], &mut out);
        assert!(out.is_empty(), "{out:?}");

        // Nor as the recorded install folder.
        addon.install_location = Some(host.clone());
        let snap = Snapshot::with_programs(vec![host_entry]);
        let _ = snap.roots.set(Vec::new());
        let out = scan_filesystem(&addon, &snap);
        assert!(out.iter().all(|l| Path::new(&l.path) != host), "{out:?}");
    }

    #[test]
    fn an_install_folder_is_not_matched_by_its_own_name() {
        let program = |install: &str| Program {
            registry_key: "Foo Editor".to_string(),
            source: RegistrySource::new(Hive::LocalMachine, RegistryView::Native64),
            display_name: "Foo Editor".to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: Some(install.to_string()),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        };
        // A general folder recorded as the install location stays Medium.
        let t = built(&program(r"D:\Games"));
        assert_eq!(
            install_folder_score(Path::new(r"D:\Games"), &t).0,
            Confidence::Medium
        );
        // A folder that names the product is still the product's.
        let t = built(&program(r"D:\Apps\Foo Editor"));
        assert_eq!(
            install_folder_score(Path::new(r"D:\Apps\Foo Editor"), &t).0,
            Confidence::High
        );
    }

    fn registered(
        name: &str,
        install: Option<&str>,
        icon: Option<&str>,
        uninstall: Option<&str>,
    ) -> Program {
        Program {
            registry_key: format!("{name} test entry"),
            source: RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: install.map(str::to_string),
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
    fn what_runs_the_uninstall_is_not_the_programs_own() {
        // A Ludra game uninstalls through Ludra. Ludra's autostart value and
        // its firewall rules stay Ludra's.
        let ludra = r"C:\Program Files (x86)\Ludra\ludra.exe";
        let game_dir = r"C:\Program Files (x86)\Ludra\ludraapps\common\backdrop_engine";
        let game = registered(
            "Backdrop Engine",
            Some(game_dir),
            Some(r"C:\Program Files (x86)\Ludra\ludra\games\5b3bd0d9e5800b93.ico"),
            Some(&format!("\"{ludra}\" ludra://uninstall/431960")),
        );
        // Not this machine's programs: a real install of the game records the same folder.
        let game = built(&game);
        assert!(game.exe_names.is_empty(), "{:?}", game.exe_names);
        assert!(match_run_value("Ludra", &format!("\"{ludra}\" -silent"), &game).is_none());
        for rule in ["Ludra", "Ludra Web Helper"] {
            assert!(
                match_exe_item(rule, Some(Path::new(ludra)), &game).is_none(),
                "{rule}"
            );
        }
        // The game's own rule is still the game's.
        let launcher = PathBuf::from(game_dir).join("launcher.exe");
        assert!(matches!(
            match_exe_item("Backdrop Engine", Some(launcher.as_path()), &game),
            Some((Confidence::High, _))
        ));

        // Without a recorded folder: a client handed a link, a bare name
        // Windows looks up, the Windows folder, a shell.
        for uninstall in [
            r#""C:\Games\Client\client.exe" client://uninstall/7"#,
            r#"powershell.exe -ExecutionPolicy Bypass -File "C:\Program Files\Foo Editor\remove.ps1""#,
            r#""C:\Windows\System32\cmd.exe" /c "C:\Program Files\Foo Editor\remove.cmd""#,
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -File "C:\ProgramData\Foo\remove.ps1""#,
        ] {
            let t = built(&registered("Foo Editor", None, None, Some(uninstall)));
            assert!(t.exe_names.is_empty(), "{uninstall}: {:?}", t.exe_names);
        }
        // With one, nothing outside it.
        let t = built(&registered(
            "Foo Editor",
            Some(r"C:\Program Files\Foo Editor"),
            Some(r"C:\Program Files\Foo Editor\foo.exe,0"),
            Some(
                r#""C:\Program Files\PowerShell\7\pwsh.exe" -File "C:\Program Files\Foo Editor\remove.ps1""#,
            ),
        ));
        assert_eq!(t.exe_names, ["foo.exe"]);
    }

    #[test]
    fn a_programs_own_executables_are_still_its_own() {
        let icon = Some(r"C:\Program Files\Foo Editor\foo.exe,0");
        let uninstall = Some(r#""C:\Program Files\Foo Editor\uninst.exe" /S"#);
        // In the recorded install folder.
        let t = built(&registered(
            "Foo Editor",
            Some(r"C:\Program Files\Foo Editor"),
            icon,
            uninstall,
        ));
        assert_eq!(t.exe_names, ["foo.exe", "uninst.exe"]);
        // Without one, next to the program's own uninstaller.
        let t = built(&registered("Foo Editor", None, icon, uninstall));
        assert_eq!(t.exe_names, ["foo.exe", "uninst.exe"]);
        // An MSI product uninstalls through msiexec; its icon still counts.
        let t = built(&registered(
            "Foo Editor",
            None,
            icon,
            Some("MsiExec.exe /X{2D7E0D49-0001-0000-0000-000000000000}"),
        ));
        assert_eq!(t.exe_names, ["foo.exe"]);
    }

    #[test]
    fn a_vendor_folder_recorded_as_the_install_folder_owns_nothing() {
        // Intel is on the shipped vendor deny list, so this test keeps its real folder name.
        // Intel's radio driver records `Program Files (x86)\Intel`, where
        // the Driver & Support Assistant keeps its two services.
        let intel = PathBuf::from(r"C:\Program Files (x86)\Intel");
        let dsa = intel.join(r"Driver and Support Assistant\x86");
        let mut radio = registered(
            "Intel(R) Wireless Radio(R)",
            Some(r"C:\Program Files (x86)\Intel\"),
            None,
            Some("MsiExec.exe /I{00000020-0240-1033-84C8-B8D95FA3C8C3}"),
        );
        radio.publisher = Some("Intel Corporation".to_string());
        let runs = vec![
            (
                vec![
                    "XSAService".to_string(),
                    "Intel(R) Driver & Support Assistant".to_string(),
                ],
                dsa.join("XSAService.exe"),
            ),
            (
                vec![
                    "XSAUpdateService".to_string(),
                    "Intel(R) Driver & Support Assistant Updater".to_string(),
                ],
                dsa.join("XSAUpdateService.exe"),
            ),
        ];
        let snap = installed(vec![radio.clone()]);
        let t = build_target_from(&radio, Some(intel.clone()), &[], &runs, &snap);
        assert!(t.install_location.is_none(), "{:?}", t.install_location);
        for (names, exe) in &runs {
            for name in names {
                assert!(
                    match_exe_item(name, Some(exe.as_path()), &t).is_none(),
                    "{name}"
                );
            }
        }
        // Another program installed inside makes a folder shared too.
        let t = build_target_from(
            &radio,
            Some(intel.clone()),
            &[intel.join("Some Other Product")],
            &[],
            &snap,
        );
        assert!(t.install_location.is_none());
    }

    #[test]
    fn a_programs_own_install_folder_keeps_what_runs_from_it() {
        let dir = PathBuf::from(r"C:\Program Files\Foo Editor");
        let foo = registered(
            "Foo Editor",
            Some(r"C:\Program Files\Foo Editor"),
            Some(r"C:\Program Files\Foo Editor\foo.exe,0"),
            None,
        );
        // Its own service in a subfolder, another right inside.
        let runs = vec![
            (
                vec![
                    "FooEditorUpdate".to_string(),
                    "Foo Editor Update Service".to_string(),
                ],
                dir.join(r"updater\fooupdate.exe"),
            ),
            (vec!["FooSvc".to_string()], dir.join("foosvc.exe")),
        ];
        let snap = installed(vec![foo.clone()]);
        let t = build_target_from(&foo, Some(dir.clone()), &[], &runs, &snap);
        assert_eq!(t.install_location.as_deref(), Some(dir.as_path()));
        assert_eq!(t.exe_names, ["foo.exe"]);
        for (names, exe) in &runs {
            assert!(
                matches!(
                    match_exe_item(&names[0], Some(exe.as_path()), &t),
                    Some((Confidence::High, _))
                ),
                "{}",
                names[0]
            );
        }
    }

    #[test]
    fn a_service_with_its_file_in_the_windows_folder_is_the_programs() {
        let t = name_target("Example Wall", Some("Example Studio"));
        let file = system::windows_dir()
            .join("SysWOW64")
            .join("examplewall32.exe");
        let svc = |name: &str, exe: &Path| system::ServiceInfo {
            name: name.to_string(),
            display_name: None,
            image_path: exe.display().to_string(),
            exe: Some(exe.to_path_buf()),
        };
        let found = match_service(&svc("Example Wall Service", &file), &t).expect("its service");
        assert_eq!(found.kind, LeftoverKind::Service);
        assert!(found.reason.contains("its file stays"), "{}", found.reason);
        // Another's, and one Windows hosts, are not.
        assert!(match_service(&svc("Other Service", &file), &t).is_none());
        let host = system::windows_dir().join("System32").join("svchost.exe");
        assert!(match_service(&svc("Example Wall Service", &host), &t).is_none());
    }

    #[test]
    fn a_service_of_windows_with_a_file_of_its_own_is_left_alone() {
        let t = name_target("Example Spooler", Some("Example Studio"));
        let own = system::windows_dir().join("System32").join("spoolsv.exe");
        let svc = |exe: PathBuf| system::ServiceInfo {
            name: "Example Spooler".to_string(),
            display_name: Some("Example Spooler".to_string()),
            image_path: exe.display().to_string(),
            exe: Some(exe),
        };
        assert!(match_service(&svc(own), &t).is_none());
        // One of the program's own there, which does not say Microsoft, is still listed.
        let theirs = system::windows_dir()
            .join("System32")
            .join("examplespooler.exe");
        assert!(match_service(&svc(theirs), &t).is_some());
    }

    #[test]
    fn a_programs_service_that_windows_runs_for_it_is_listed() {
        let t = name_target("Example Player", Some("Example Studio"));
        let system32 = system::windows_dir().join("System32");
        let svc = |file: &str, rest: &str| {
            let exe = system32.join(file);
            system::ServiceInfo {
                name: "Example Player".to_string(),
                display_name: None,
                image_path: format!(r#""{}" {rest}"#, exe.display()),
                exe: Some(exe),
            }
        };
        for (file, rest) in [
            (
                "cmd.exe",
                r#"/c "C:\Program Files\Example Player\helper.cmd""#,
            ),
            (r"WindowsPowerShell\v1.0\powershell.exe", "-File helper.ps1"),
            ("wscript.exe", "helper.vbs"),
            // Not a host by name, but told to run a file of the program.
            (
                "spoolsv.exe",
                r#""C:\Program Files\Example Player\helper.exe""#,
            ),
        ] {
            let found = match_service(&svc(file, rest), &t);
            assert!(found.is_some(), "{file} {rest}");
        }
        let own = format!("-f {}", system32.join("helper.dll").display());
        for rest in ["", "-k group", own.as_str()] {
            assert!(
                match_service(&svc("spoolsv.exe", rest), &t).is_none(),
                "{rest}"
            );
        }
    }

    #[test]
    fn a_folder_of_the_programs_name_in_common_files_is_worth_a_look() {
        let base = crate::backup::TestDir::new("oxidize_common_files_test");
        let place = base.join("Common Files");
        for name in [
            "Example Wall",
            "Example Studio",
            "Example Wall Tools",
            "Microsoft",
        ] {
            fs::create_dir_all(place.join(name)).unwrap();
        }
        fs::write(place.join("Example Wall").join("driver.bin"), "1234").unwrap();
        let t = name_target("Example Wall", Some("Example Studio"));
        let places = [place.clone(), place.clone()];
        let found = scan_common_files(&places, &t, &[], &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(Path::new(&found[0].path), place.join("Example Wall"));
        assert_eq!(found[0].confidence, Confidence::Medium);
        // One another program is installed in is shared.
        let theirs = [place.join("Example Wall").join("Other Tool")];
        assert!(scan_common_files(&places, &t, &theirs, &[]).is_empty());
    }

    #[test]
    fn a_file_named_like_the_programs_elsewhere_is_not_the_programs() {
        let base = crate::backup::TestDir::new("oxidize_exe_name_test");
        let own = base.join("Example Runtime");
        fs::create_dir_all(&own).unwrap();
        let other = LocalDir::new("OxidizeExeNameTest");
        let theirs = other.join("bin").join("node.exe");
        fs::create_dir_all(theirs.parent().unwrap()).unwrap();
        fs::write(&theirs, "MZ").unwrap();
        let mut t = name_target("Example Runtime", Some("Example Foundation"));
        t.exe_names = vec!["node.exe".to_string()];
        t.install_location = Some(own.clone());
        t.install_vouched = true;

        // Another program's copy in its own folder is theirs.
        assert!(match_exe_item("Other App", Some(&theirs), &t).is_none());
        // The program's own copy, or one that is gone with it, is its own.
        assert!(matches!(
            match_exe_item("x", Some(&own.join("node.exe")), &t),
            Some((Confidence::High, _))
        ));
        // One that is gone elsewhere has only the file name: Medium.
        let gone = program_files().join(format!("OxidizeGoneTest{}", std::process::id()));
        assert!(matches!(
            match_exe_item("x", Some(&gone.join("node.exe")), &t),
            Some((Confidence::Medium, _))
        ));
    }

    #[test]
    fn what_runs_from_an_untrusted_install_folder_is_only_as_sure_as_the_folder() {
        // A tool that recorded a folder whose name says nothing about it,
        // holding another program's game that is still there.
        let base = crate::backup::TestDir::new("oxidize_untrusted_folder_test");
        let tools = base.join("Tools");
        let game = tools.join("OtherGame").join("game.exe");
        fs::create_dir_all(game.parent().unwrap()).unwrap();
        fs::write(&game, "MZ").unwrap();
        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = Some(tools.clone());
        assert!(own_install_folder(&t).is_none());
        let hit = match_exe_item("Other Game", Some(&game), &t);
        assert!(matches!(hit, Some((Confidence::Medium, _))), "{hit:?}");
        let hit = match_path_entry(game.parent().unwrap(), &t);
        assert!(matches!(hit, Some((Confidence::Medium, _))), "{hit:?}");
        // Once the folder is the program's own, so is what runs from it.
        t.install_vouched = true;
        let hit = match_exe_item("Other Game", Some(&game), &t);
        assert!(matches!(hit, Some((Confidence::High, _))), "{hit:?}");
    }

    #[test]
    fn what_points_at_a_gone_file_in_an_untrusted_folder_waits_for_the_user() {
        // The program is uninstalled; its folder went with it, and the
        // autostart, task, service and PATH entry point at nothing. Nobody
        // vouches for the folder, so they are as sure as the folder: Medium.
        let base = crate::backup::TestDir::new("oxidize_gone_untrusted_test");
        let tools = base.join("Tools");
        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = Some(tools.clone());
        t.exe_names = vec!["qm.exe".to_string()];
        assert!(own_install_folder(&t).is_none());
        let gone = tools.join("bin").join("qm.exe");
        for hit in [
            match_exe_item("Helper", Some(&gone), &t).map(|h| h.0),
            match_run_value("Helper", &format!("\"{}\" --tray", gone.display()), &t).map(|h| h.0),
            match_path_entry(&tools.join("bin"), &t).map(|h| h.0),
        ] {
            assert_eq!(hit, Some(Confidence::Medium));
        }
        // The exact name under the real publisher is still a proof there.
        let named = tools.join(r"Example Studio\Quillmark\quillmark.exe");
        assert_eq!(
            match_exe_item("Helper", Some(&named), &t).map(|h| h.0),
            Some(Confidence::High)
        );
        assert_eq!(
            match_path_entry(named.parent().unwrap(), &t).map(|h| h.0),
            Some(Confidence::High)
        );
        // Once the folder is the program's own, they go with it.
        t.install_vouched = true;
        assert_eq!(
            match_exe_item("Helper", Some(&gone), &t).map(|h| h.0),
            Some(Confidence::High)
        );
    }

    #[test]
    fn a_bare_program_name_is_never_a_missing_file() {
        let pwsh = built(&registered(
            "PowerShell 7-x64",
            Some(r"C:\Program Files\PowerShell\7"),
            Some(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            Some("MsiExec.exe /X{2D7E0D49-0001-0000-0000-000000000000}"),
        ));
        // Autostart values that run Windows PowerShell by its bare name.
        let runs = [
            (
                "ChatterPatch",
                r#"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\Users\x\start-chatter.ps1""#,
            ),
            (
                "Tiler",
                r#"powershell.exe -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath 'C:\Users\x\AppData\Local\Programs\Tiler\bin\tilerc.exe' -ArgumentList 'start' -WindowStyle Hidden""#,
            ),
        ];
        for (name, data) in runs {
            assert!(match_run_value(name, data, &pwsh).is_none(), "{name}");
        }
        // A scheduled task's command holds the bare name alone.
        assert!(match_exe_item("Tiler", Some(Path::new("powershell.exe")), &pwsh).is_none());

        // A bare name nothing answers to is unknown, not missing.
        let foo = name_target("Fooberry", None);
        assert!(match_run_value("Helper", "fooberry.exe --tray", &foo).is_none());
        assert!(match_exe_item("Helper", Some(Path::new("fooberry.exe")), &foo).is_none());
        // A full path that is gone still is, by its name alone.
        assert!(matches!(
            match_run_value(
                "Helper",
                r#""C:\Program Files\Fooberry\fooberry.exe" --tray"#,
                &foo
            ),
            Some((Confidence::Medium, _))
        ));
    }

    #[test]
    fn one_word_of_a_longer_name_claims_nothing_on_its_own() {
        // `AppData\Local\vessel-secrets-engine` is Vessel's.
        let engine = name_target("Backdrop Engine", Some("Backdrop Engine Team"));
        assert_eq!(engine.name_tokens, ["backdrop", "engine"]);
        assert!(score_product("vessel-secrets-engine", &engine).is_none());
        // Its own leftovers are named after it.
        for name in ["Backdrop Engine", "backdrop_engine", "BackdropEngine"] {
            assert!(is_product_name(name, &engine), "{name}");
        }
        assert!(matches!(name_hit("Backdrop", &engine), Some((false, _))));

        // A one-word name stays one, whatever words its install folder adds:
        // Velloran App's own self-update task still is its.
        let mut velapp = registered(
            "Velloran App 11.0.9.251",
            Some(
                r"C:\Program Files\Velloran Corporation\Installer2\Display.VelApp.{EAB5A4EC-3E37-4254-9510-236A9B8FF631}",
            ),
            None,
            None,
        );
        velapp.publisher = Some("Velloran Corporation".to_string());
        let velapp = built(&velapp);
        assert!(velapp.name_tokens.len() > 1, "{:?}", velapp.name_tokens);
        assert!(score_product("Velloran App SelfUpdate_", &velapp).is_some());

        // The firewall rules for Serpa 3.13's `serpa.exe` are not the
        // launcher's, by their name or by their path.
        let serpa = r"C:\Users\x\AppData\Local\Programs\Serpa\Serpa313\serpa.exe";
        let launcher = name_target("Serpa Launcher", Some("Serpa Software Foundation"));
        assert!(score_product("serpa.exe", &launcher).is_none());
        assert!(match_exe_item("serpa.exe", Some(Path::new(serpa)), &launcher).is_none());
        assert!(is_product_name("Serpa Launcher", &launcher));
        // Serpa itself keeps them.
        let interpreter = name_target("Serpa 3.13.7 (64-bit)", Some("Serpa Software Foundation"));
        assert!(is_product_name("serpa.exe", &interpreter));
    }

    #[test]
    fn the_one_word_left_of_a_longer_name_is_not_the_whole_name() {
        // Every .NET Desktop Runtime boils down to "desktop"; the
        // `desktop.ini` files in Program Files, the Start Menu and on the
        // desktop are Windows'.
        let runtime = name_target(
            "Microsoft Windows Desktop Runtime - 8.0.23 (x64)",
            Some("Microsoft Corporation"),
        );
        assert_eq!(runtime.name_tokens, ["desktop"]);
        assert!(!is_exact_product("desktop", &runtime));
        assert!(!is_product_name("desktop", &runtime));
        // Tavra's "Driver & Support Assistant" and ZQ's updater task.
        let dsa = name_target("Tavra\u{ae} Driver & Support Assistant", Some("Tavra"));
        assert_eq!(dsa.name_tokens, ["support"]);
        assert!(!is_product_name(
            "ZQ Support Solutions Framework Updater",
            &dsa,
        ));
        // Their own names still match, the whole name with more around it
        // too: Tavra's folder, ZQ's own updater task.
        for name in [
            "Tavra Driver & Support Assistant",
            "Driver and Support Assistant",
        ] {
            assert!(is_product_name(name, &dsa), "{name}");
        }
        let zq = name_target("ZQ Support Solutions Framework", Some("ZQ Inc."));
        assert!(is_product_name(
            "ZQ Support Solutions Framework Updater",
            &zq,
        ));
        assert!(is_product_name(
            "Microsoft Windows Desktop Runtime - 8.0.23 (x64)",
            &runtime,
        ));
    }

    #[test]
    fn unrelated_names_do_not_match() {
        let t = target();
        assert!(score_product("Halvern Ember", &t).is_none());
        assert!(score_product("9-Zap", &t).is_none());
    }

    #[test]
    fn publisher_is_detected_for_descent() {
        let t = target();
        assert!(matches_publisher("Corvane", &t));
        assert!(!matches_publisher("Halvern", &t));
    }

    #[test]
    fn denylists_protect_system_locations() {
        assert!(fs_denied("Windows"));
        assert!(fs_denied("Common Files"));
        assert!(reg_denied("Microsoft"));
        assert!(!fs_denied("Corvane"));
        assert!(path_within_shared_dir(Path::new(
            r"C:\Program Files\Common Files\Vendor"
        )));
        assert!(!path_within_shared_dir(Path::new(
            r"C:\Program Files\BelkoSoftware"
        )));
    }

    #[test]
    fn word_boundary_prevents_concatenation_false_positive() {
        let tolk = name_target("Tolk", Some("Tolk Video Communications, Inc."));
        assert!(score_product("TolkIt", &tolk).is_none());
        assert!(is_product_name("Tolk", &tolk));
    }

    #[test]
    fn single_generic_token_is_never_high() {
        let orb = name_target("Orb media player", Some("Orblan"));
        assert_eq!(orb.name_tokens, vec!["orb".to_string()]);
        assert!(score_product("Windows Media Player", &orb).is_none());
    }

    #[test]
    fn publisher_only_folder_descends_not_flagged() {
        let belko = name_target("Belko", Some("Belko Software Inc"));
        assert!(matches_publisher("BelkoSoftware", &belko));
        assert!(is_product_name("Belko-Browser", &belko));
    }

    #[test]
    fn dir_contains_is_boundary_aware() {
        assert!(dir_contains(
            r"c:\program files\vendor",
            r"c:\program files\vendor\productb"
        ));
        assert!(!dir_contains(
            r"c:\program files\app",
            r"c:\program files\apple"
        ));
        assert!(!dir_contains(
            r"c:\program files\app",
            r"c:\program files\app"
        ));
        assert!(!dir_contains(
            r"c:\program files\vendor\app",
            r"c:\program files\vendor"
        ));
    }

    #[test]
    fn a_share_root_is_protected_like_a_drive_root() {
        for root in [
            r"\\fileserver.invalid\apps",
            r"\\fileserver.invalid\apps\",
            r"\\?\UNC\fileserver.invalid\apps",
            r"\\.\UNC\fileserver.invalid\apps\",
        ] {
            assert!(is_protected_path(Path::new(root)), "{root}");
        }
        // Below a share root the guard looks the path up, so the rule is asked for the form it then reads.
        assert!(!read_guards().is_protected(
            &guard_form(Path::new(r"\\fileserver.invalid\apps\Foo Editor")),
            &[]
        ));
        let mut p = player();
        p.install_location = Some(r"\\fileserver.invalid\apps\".to_string());
        assert!(built(&p).install_location.is_none());
    }

    #[test]
    fn protected_paths_are_never_deletable() {
        assert!(is_protected_path(Path::new("C:\\")));
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let local = Path::new(&local);
            assert!(is_protected_path(&local.join("Packages")));
            // Oxidize's own folder and everything in it, the backups first.
            assert!(is_protected_path(&local.join("Oxidize")));
            assert!(is_protected_path(&local.join("OXIDIZE")));
            assert!(is_protected_path(
                &local
                    .join("Oxidize")
                    .join("backups")
                    .join("2026-10-17 Example")
            ));
            // A folder that only starts with the name is not it.
            assert!(!is_protected_path(&local.join("Oxidize Tools")));
        }
        assert!(is_protected_path(Path::new("D:\\")));
        if let Some(windir) = env_dir("windir") {
            assert!(is_protected_path(&windir));
            assert!(is_protected_path(&windir.join("System32")));
        }
        if let Some(pf) = env_dir("ProgramFiles") {
            assert!(is_protected_path(&pf));
        }
        assert!(!is_protected_path(Path::new(
            r"C:\Program Files\Some Vendor\Some App"
        )));
    }

    #[test]
    fn a_path_not_there_yet_is_read_the_way_windows_will_read_it() {
        let windir = env_dir("windir").unwrap().to_string_lossy().to_string();
        let (drive, rest) = windir.split_at(2);
        let rest = rest.trim_start_matches('\\');
        let new_file = "oxidize-guard-test.dll";
        for written in [
            format!(r"{drive}\\{rest}\System32\{new_file}"),
            format!(r"{drive}\.\{rest}\System32\{new_file}"),
            format!(r"{drive}\{rest}\.\System32\{new_file}"),
            format!(r"{drive}\oxidize-no-such-folder\..\{rest}\System32\{new_file}"),
            format!(r"{drive}/{rest}//System32/{new_file}"),
        ] {
            assert!(!Path::new(&written).exists(), "{written}");
            assert!(is_protected_path(Path::new(&written)), "{written}");
        }
        // Cleaned up, a path outside the protected trees stays outside them.
        assert!(!is_protected_path(Path::new(&format!(
            r"{drive}\Program Files\\Some Vendor\.\Some App"
        ))));
    }

    #[test]
    fn a_protected_folder_written_as_windows_reads_it_is_protected() {
        let windir = env_dir("windir").unwrap().to_string_lossy().to_string();
        let new_file = "oxidize-guard-test.dll";
        let mut written = vec![
            format!(r"{windir}."),
            format!(r"{windir} "),
            format!(r"{windir}. ."),
            format!(r"{windir}.\System32"),
            format!(r"{windir} \System32\{new_file}"),
            format!(r"\\?\{windir}"),
            format!(r"\\?\{windir}\System32\{new_file}"),
            format!(r"\\.\{windir}"),
            format!(r"\\.\{windir}\System32\{new_file}"),
        ];
        if let Some(pf) = env_dir("ProgramFiles") {
            let short = short_name(&pf).to_string_lossy().to_string();
            assert!(short.contains('~'), "no short name for {}", pf.display());
            written.push(short.clone());
            written.push(format!(r"\\?\{short}"));
        }
        // A file not there yet below a short name in the Windows folder; servicing leaves some folders
        // there without one, so take the first that has it.
        let store = [
            Path::new(&windir).to_path_buf(),
            Path::new(&windir).join("System32"),
        ]
        .iter()
        .flat_map(|d| fs::read_dir(d).unwrap().flatten())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| short_name(&e.path()))
        .find(|s| {
            s.file_name()
                .is_some_and(|n| n.to_string_lossy().contains('~'))
        })
        .map(|s| s.to_string_lossy().to_string())
        .expect("no folder with a short name in the Windows folder");
        written.push(format!(r"{store}\{new_file}"));
        for p in &written {
            assert!(is_protected_path(Path::new(p)), "{p}");
        }
        assert!(!is_protected_path(Path::new(
            r"C:\Program Files\Some Vendor\Some App."
        )));
        assert!(!is_protected_path(Path::new(
            r"\\?\C:\Program Files\Some Vendor\Some App"
        )));
    }

    #[test]
    fn a_path_not_there_yet_behind_a_junction_is_read_where_the_junction_leads() {
        let base = std::env::temp_dir().join("oxidize_guard_new_behind_junction_test");
        let link = base.join("windows link");
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(env_dir("windir").unwrap())
            .output()
            .unwrap();
        assert!(made.status.success());
        let written = [
            link.join(r"System32\oxidize-guard-test.dll"),
            link.join(r"oxidize-no-such-folder\oxidize-guard-test.dll"),
        ];
        let seen: Vec<_> = written
            .iter()
            .map(|p| (p.exists(), is_protected_path(p)))
            .collect();
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&base);
        for (p, (exists, protected)) in written.iter().zip(seen) {
            assert!(!exists, "{}", p.display());
            assert!(protected, "{}", p.display());
        }
    }

    #[test]
    fn the_folders_windows_keeps_for_the_user_are_never_deletable() {
        let known = system::known_folders();
        // Windows answers for these on every machine.
        assert!(known.len() >= 20, "{known:?}");
        for folder in known {
            assert!(is_protected_path(&folder), "{}", folder.display());
            // A folder inside one is not the folder itself, except in the
            // Windows folder, where nothing is.
            assert_eq!(
                is_protected_path(&folder.join("Example Vendor Leftover")),
                system::in_windows_dir(&folder),
                "{}",
                folder.display()
            );
        }
        let profile = env_dir("USERPROFILE").unwrap();
        for name in ["Downloads", "Saved Games", "Music", "Pictures", "Videos"] {
            assert!(is_protected_path(&profile.join(name)), "{name}");
        }
        let local = env_dir("LOCALAPPDATA").unwrap();
        assert!(is_protected_path(&local.parent().unwrap().join("LocalLow")));
        assert!(is_protected_path(local.parent().unwrap()));
        assert!(is_protected_path(&std::env::temp_dir()));
    }

    #[test]
    fn a_kept_folder_that_moves_into_the_install_folder_is_seen_by_the_next_scan() {
        let base = crate::backup::TestDir::new("oxidize_moved_documents_test");
        let lumen = base.join("Lumen");
        let documents = lumen.join("Documents");
        fs::create_dir_all(&documents).unwrap();
        let entry = registered("Lumen", Some(&lumen.to_string_lossy()), None, None);
        // Each round is a scan of its own in the same process.
        let offered = || {
            let snap = installed_under(Vec::new(), vec![entry.clone()]);
            let target = build_target_with(&entry, &snap);
            scan_filesystem(&target, &snap)
                .iter()
                .any(|l| Path::new(&l.path) == lumen)
        };
        assert!(offered());
        let kept = KeptInTest::add(&documents);
        assert!(!offered());
        drop(kept);
        assert!(offered());
    }

    #[test]
    fn a_kept_folder_behind_a_junction_protects_what_holds_it() {
        let base = crate::backup::TestDir::new("oxidize_holds_junction_test");
        let junction = |link: &Path, to: &Path| {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(to)
                .output()
                .unwrap();
            assert!(made.status.success());
        };
        // The kept folder is a junction in the install folder, its files lie elsewhere.
        let (lumen, away) = (base.join("Lumen"), base.join("Away").join("Files"));
        fs::create_dir_all(&lumen).unwrap();
        fs::create_dir_all(&away).unwrap();
        junction(&lumen.join("Documents"), &away);
        let _first = KeptInTest::add(&lumen.join("Documents"));
        // The install folder is known by a junction to where it is.
        let (real, link) = (base.join("Foo Editor"), base.join("Foo Link"));
        fs::create_dir_all(real.join("Pictures")).unwrap();
        junction(&link, &real);
        let _second = KeptInTest::add(&real.join("Pictures"));
        forget_guards();
        for p in [&lumen, &base.join("Away"), &real, &link] {
            assert!(is_protected_path(p), "{}", p.display());
            assert!(!is_kept_folder(p), "{}", p.display());
        }
        assert!(!is_protected_path(&base.join("Other")));
    }

    #[test]
    fn every_accounts_profile_is_protected_and_so_are_its_folders() {
        let accounts = system::account_profiles();
        let own = env_dir("USERPROFILE").unwrap();
        assert!(
            accounts
                .iter()
                .any(|a| system::path_under(&own, &a.profile)),
            "this account is not in the list"
        );
        for a in accounts {
            for p in [
                a.profile.clone(),
                a.profile.join("Documents"),
                a.profile.join("Desktop"),
                a.profile.join(guards::OWN_FOLDER).join("backups"),
            ] {
                assert!(is_protected_path(&p), "{}", p.display());
            }
        }
    }

    #[test]
    fn a_root_of_windows_on_another_drive_is_no_install_folder() {
        for root in [r"D:\Program Files", r"D:\Program Files (x86)", r"D:\Users"] {
            let entry = registered("Lumen", Some(root), None, None);
            assert!(is_protected_path(Path::new(root)), "{root}");
            assert_eq!(built(&entry).install_location, None, "{root}");
        }
    }

    #[test]
    fn a_file_of_the_users_on_the_desktop_is_never_a_leftover() {
        let base = crate::backup::TestDir::new("oxidize_desktop_test");
        let desk = base.join("Desktop");
        fs::create_dir_all(&desk).unwrap();
        let tag = format!("Quillmark{}", std::process::id());
        let file = desk.join(format!("{tag} notes.docx"));
        fs::write(&file, "x").unwrap();
        let t = name_target(&tag, None);
        let place = Place {
            name_shared: false,
            desktop: true,
        };
        let mut out = Vec::new();
        // The stand-in desktop is the scan root, as the real one is among `fs_roots`.
        scan_children(&desk, &t, &[], place, std::slice::from_ref(&desk), &mut out);
        assert!(!out.iter().any(|l| Path::new(&l.path) == file), "{out:?}");
    }

    #[test]
    fn downloads_and_the_desktop_hold_the_users_own_folders() {
        for folder in system::user_file_folders() {
            assert!(in_user_files(&folder), "{}", folder.display());
            assert!(in_user_files(&folder.join("Installers")));
        }
        let profile = env_dir("USERPROFILE").unwrap();
        assert!(in_user_files(&profile.join("Downloads").join("Setups")));
        assert!(!in_user_files(&profile.join("Documents").join("Vendor")));
        assert!(!in_user_files(Path::new(
            r"C:\Program Files\Example Vendor"
        )));
    }

    #[test]
    fn a_root_behind_a_junction_is_protected_where_it_really_is() {
        let base = crate::backup::TestDir::new("oxidize_guard_junction_test");
        let real = base.join("real root");
        fs::create_dir_all(real.join("Vendor")).unwrap();
        let link = base.join("linked root");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .unwrap();
        assert!(made.status.success());
        // The root is known by its junction, and asked about by its real
        // name, by the junction, and written with forward slashes.
        let roots = [link.clone()];
        assert!(is_protected_path_in(&real, &roots));
        assert!(is_protected_path_in(&link, &roots));
        let slashed = PathBuf::from(link.to_string_lossy().replace('\\', "/"));
        assert!(is_protected_path_in(&slashed, &roots));
        assert!(is_protected_path_in(&real, &[slashed]));
        // What is inside it is still only a folder.
        assert!(!is_protected_path_in(&real.join("Vendor"), &roots));
        assert!(!is_protected_path_in(&link.join("Vendor"), &roots));
    }

    #[test]
    fn contains_subslice_is_word_aligned() {
        let hay = vec![
            "corvane".to_string(),
            "glide".to_string(),
            "beta".to_string(),
        ];
        assert!(contains_subslice(
            &hay,
            &["corvane".to_string(), "glide".to_string()]
        ));
        assert!(!contains_subslice(
            &hay,
            &["glide".to_string(), "corvane".to_string()]
        ));
        assert!(!contains_subslice(
            &["tolkit".to_string()],
            &["tolk".to_string()]
        ));
    }

    #[test]
    fn dangling_paths_that_name_the_product_match() {
        let t = target();
        let gone = Path::new(r"C:\Program Files\Corvane\Glide\Application\glide.exe");
        assert!(path_names_product(gone, &t));
        assert!(!path_names_product(
            Path::new(r"C:\Program Files\Halvern Ember\ember.exe"),
            &t
        ));
    }

    /// The Store app Windows lists as "Game Speech Window", package
    /// `Microsoft.XboxSpeechToTextOverlay`.
    fn game_speech_window() -> ScanTarget {
        let mut app = crate::packages::fake::package(
            "Microsoft.XboxSpeechToTextOverlay",
            "Game Speech Window",
        );
        app.publisher = Some("Microsoft Corporation".to_string());
        crate::packages::scan_target(&app)
    }

    #[test]
    fn one_word_of_a_store_apps_name_matches_nothing() {
        let t = game_speech_window();
        assert_eq!(t.name_tokens, ["game", "speech", "window"]);

        // `AppData\Local\speech` holds Windows' speech data.
        assert!(score_product("speech", &t).is_none());
        assert!(!is_exact_product("speech", &t));
        // Starwake's firewall rules, by their name and by their program.
        for rule in [
            "Starwake Kiln Game 64-bit (TCP-In)",
            "Starwake Kiln Game 64-bit (TCP-Out)",
        ] {
            assert!(match_exe_item(rule, None, &t).is_none(), "{rule}");
        }
        assert!(!path_names_product(
            Path::new(r"C:\Program Files\Kiln Games\Starwake\Downloaded\Starwake.x64.exe"),
            &t
        ));
        for other in ["Game", "Games", "Window", "Speech Recognition", "Game Bar"] {
            assert!(score_product(other, &t).is_none(), "{other}");
        }

        // A program of that name keeps its rule: one word is plausible.
        let program = name_target("Game Speech Window", Some("Microsoft Corporation"));
        assert!(matches!(name_hit("speech", &program), Some((false, _))));
    }

    #[test]
    fn a_store_app_is_found_by_its_package_identity_or_whole_name() {
        let t = game_speech_window();
        for name in [
            "XboxSpeechToTextOverlay",
            "Microsoft.XboxSpeechToTextOverlay",
            "Microsoft.XboxSpeechToTextOverlay_8wekyb3d8bbwe",
            "Game Speech Window",
            "GameSpeechWindow",
            "Game Speech Window Cache",
        ] {
            assert!(is_product_name(name, &t), "{name}");
        }

        // One word of the identity is no name either: `ohmylark.cli` does not
        // claim a folder "cli", but its shown name still claims `oh-my-lark`.
        let mut lark = crate::packages::fake::package("ohmylark.cli", "Oh My Lark");
        lark.publisher = Some("Wren Collective".to_string());
        let lark = crate::packages::scan_target(&lark);
        assert!(score_product("cli", &lark).is_none());
        assert!(is_product_name("oh-my-lark", &lark));

        // A one-word shown name claims the folder of that name, not every
        // folder that has the word in it.
        let terminal = crate::packages::scan_target(&crate::packages::fake::package(
            "Microsoft.WindowsTerminal",
            "Windows Terminal",
        ));
        assert_eq!(terminal.name_tokens, ["terminal"]);
        for name in ["Windows Terminal", "WindowsTerminal"] {
            assert!(is_product_name(name, &terminal), "{name}");
        }
        for name in ["Terminal", "Terminal Icons"] {
            assert!(score_product(name, &terminal).is_none(), "{name}");
        }
    }

    #[test]
    fn a_store_apps_folders_are_found_by_identity_not_by_one_word() {
        let root = crate::backup::TestDir::new("oxidize_store_scan_test");
        for folder in [
            "speech",
            "Games",
            "XboxSpeechToTextOverlay",
            "Game Speech Window",
        ] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }

        let mut out = Vec::new();
        scan_dir_children(
            &root,
            &game_speech_window(),
            &[],
            false,
            &fs_roots(),
            &mut out,
        );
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
        assert_eq!(found, ["Game Speech Window", "XboxSpeechToTextOverlay"]);
        assert!(out.iter().all(|l| l.confidence == Confidence::Medium));
    }

    /// A machine-wide install that keeps each build in its own folder below
    /// the vendor's: `Program Files\Brightway\Versions\version-<hash>`, with
    /// the uninstaller in there and no folder named after the product.
    const BUILD: &str = "version-cec3ad5889b447cf";

    fn program_files() -> PathBuf {
        env_dir("ProgramFiles").expect("ProgramFiles")
    }

    fn vendor_program(name: &str, key: &str, loc: &Path, exe: &str) -> Program {
        Program {
            registry_key: key.to_string(),
            source: RegistrySource::new(Hive::LocalMachine, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: None,
            publisher: Some("Brightway Corporation".to_string()),
            install_date: None,
            install_location: Some(loc.display().to_string()),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: Some(format!("\"{}\" -uninstall", loc.join(exe).display())),
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    fn player_loc() -> PathBuf {
        program_files()
            .join("Brightway")
            .join("Versions")
            .join(BUILD)
    }

    fn player() -> Program {
        vendor_program(
            "Brightway Player",
            "brightway-player-admin",
            &player_loc(),
            "BrightwayPlayerInstaller.exe",
        )
    }

    /// The target the uninstall builds, with `others` registered next to it.
    fn player_target(others: Vec<Program>) -> ScanTarget {
        let mut programs = vec![player()];
        programs.extend(others);
        let snap = Snapshot::with_programs(programs);
        build_target_from(&player(), Some(player_loc()), &[], &[], &snap)
    }

    #[test]
    fn the_brand_comes_from_what_the_entry_agrees_on() {
        let t = player_target(vec![listed(
            "Other Tool",
            "other-tool",
            Some("Other Vendor"),
        )]);
        assert_eq!(t.brand.as_deref(), Some("brightway"));
        assert!(t.brand_alone);
        // The build id is no word of the product's.
        assert!(
            !t.name_tokens.iter().any(|w| w.contains("cec3")),
            "{:?}",
            t.name_tokens
        );
        assert!(folder_tokens(&player_loc(), BUILD).is_empty());

        // One source alone is no brand, and neither are the common words.
        let mut bare = player();
        bare.publisher = None;
        bare.install_location = None;
        bare.uninstall_string = None;
        bare.registry_key = "{6A1F0E52-0000-0000-0000-000000000000}".to_string();
        assert_eq!(derive_brand(&bare, None, &install_roots()), None);
        let generic = vendor_program(
            "Media Player",
            "media-player",
            &program_files().join("Player").join("app-1.0"),
            "Update.exe",
        );
        let mut generic = generic;
        generic.publisher = Some("Studio Launcher Inc.".to_string());
        assert_eq!(
            derive_brand(
                &generic,
                generic.install_location.as_deref().map(Path::new),
                &install_roots()
            ),
            None
        );
    }

    #[test]
    fn a_build_folder_below_the_vendors_folder_is_the_programs_with_the_vendors_folder() {
        let t = player_target(Vec::new());
        assert!(t.install_vouched);
        assert_eq!(own_install_folder(&t), Some(player_loc().as_path()));
        assert_eq!(t.vendor_dir, Some(program_files().join("Brightway")));
        assert_eq!(owned_folders(&t).len(), 2);

        // The vendor's folders and keys, by the brand or the publisher's name.
        for name in [
            "Brightway",
            "brightway",
            "Brightway Corporation",
            "Brightway Corp.",
        ] {
            assert!(is_brand_name(name, &t), "{name}");
        }
        // A sibling product's folder is not the vendor's own.
        for name in ["Brightway Studio", "Brightwayish", "Other Vendor"] {
            assert!(!is_brand_name(name, &t), "{name}");
        }
        // Something of the vendor's that runs from its folder is the program's.
        let helper = program_files().join(r"Brightway\Helper\helper.exe");
        assert!(matches!(
            match_exe_item("Brightway Helper", Some(helper.as_path()), &t),
            Some((Confidence::High, _))
        ));
        // Once the folder is gone, a path into it names the program.
        let gone = program_files().join(r"Brightway\Versions\version-0000\StudioBeta.exe");
        assert!(path_names_product(&gone, &t));
    }

    #[test]
    fn a_vendor_folder_around_the_install_folder_holding_another_product_is_not_the_programs() {
        let vendor = LocalDir::new("Brightway");
        let loc = vendor.join("Versions").join(BUILD);
        fs::create_dir_all(&loc).unwrap();
        let player = vendor_program(
            "Brightway Player",
            "brightway-player-admin",
            &loc,
            "BrightwayPlayerInstaller.exe",
        );
        let snap = installed(vec![player.clone()]);
        let t = build_target_from(&player, Some(loc.clone()), &[], &[], &snap);
        assert_eq!(t.vendor_dir.as_deref(), Some(&*vendor));
        fs::create_dir_all(vendor.join("Brightway Studio")).unwrap();
        let t = build_target_from(&player, Some(loc), &[], &[], &snap);
        assert_eq!(t.vendor_dir, None);
    }

    /// The scan of a folder `Corvane` that holds `entries` (a folder ends in `\`) for the program "Corvane Glide", with every folder it lists and how sure.
    fn vendor_folder_with(
        entries: &[&str],
        change: impl Fn(&Path, &mut ScanTarget),
    ) -> Vec<(String, Confidence, String)> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = crate::backup::TestDir::new(&format!("oxidize_vendor_folder_test_{n}"));
        fs::create_dir_all(base.join("Corvane")).unwrap();
        for entry in entries {
            let path = entry
                .split('\\')
                .filter(|part| !part.is_empty())
                .fold(base.join("Corvane"), |p, part| p.join(part));
            if entry.ends_with('\\') {
                fs::create_dir_all(&path).unwrap();
            } else {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, "x").unwrap();
            }
        }
        let mut t = target();
        t.brand = Some("corvane".to_string());
        t.brand_alone = true;
        change(&base, &mut t);
        as_it_is_now(&mut t);
        let snap = installed_under(vec![base.to_path_buf()], Vec::new());
        let whole = norm_path_key(&base);
        let mut found: Vec<_> = scan_filesystem(&t, &snap)
            .into_iter()
            .map(|l| {
                let key = norm_path_key(Path::new(&l.path));
                (key[whole.len() + 1..].to_string(), l.confidence, l.reason)
            })
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }

    fn graded(found: &[(String, Confidence, String)]) -> Vec<(&str, Confidence)> {
        found.iter().map(|(p, c, _)| (p.as_str(), *c)).collect()
    }

    const BOTH: [(&str, Confidence); 2] = [
        ("corvane", Confidence::Medium),
        (r"corvane\glide", Confidence::High),
    ];

    #[test]
    fn a_vendor_folder_with_anything_unknown_in_it_is_asked_about() {
        for other in [
            "Quill\\",
            "R\\",
            "Data\\",
            "Shared\\",
            "Projects\\",
            "Downloads\\",
            "Player\\",
            "Studio\\",
            "letter.odt",
            "notes.txt",
        ] {
            let found = vendor_folder_with(&["Glide\\", "Logs\\", other], |_, _| ());
            assert_eq!(graded(&found), BOTH, "{other}");
            let name = other.trim_end_matches('\\');
            assert!(found[0].2.contains(name), "{}", found[0].2);
        }
        let found = vendor_folder_with(&["Glide\\", "Quill\\", "Data\\", "a.txt"], |_, _| ());
        assert!(found[0].2.contains("Data and 2 more"), "{}", found[0].2);
    }

    #[test]
    fn a_vendor_folder_with_only_what_is_known_goes_whole() {
        for known in [
            &["Glide\\", "Logs\\"][..],
            &["Glide\\", "glide.log", "glide.exe", "Crash Reports\\"][..],
            &["Corvane Glide\\", "CorvaneGlideInstaller\\"][..],
            &[][..],
        ] {
            let found = vendor_folder_with(known, |_, _| ());
            assert_eq!(graded(&found), [("corvane", Confidence::High)], "{known:?}");
        }
    }

    #[test]
    fn the_install_folder_in_the_vendors_folder_does_not_make_the_rest_known() {
        let installed_below = |base: &Path, t: &mut ScanTarget| {
            t.install_location = Some(base.join("Corvane").join("Glide"));
            t.install_vouched = true;
            t.vendor_dir = Some(base.join("Corvane"));
        };
        let found = vendor_folder_with(&["Glide\\bin\\", "Quill\\"], installed_below);
        assert_eq!(graded(&found), BOTH);
        let found = vendor_folder_with(&["Glide\\bin\\", "Logs\\"], installed_below);
        assert_eq!(graded(&found), [("corvane", Confidence::High)]);
        // The vendor's folder itself is recorded as the install folder.
        let recorded = |base: &Path, t: &mut ScanTarget| {
            t.install_location = Some(base.join("Corvane"));
            t.install_vouched = true;
        };
        let found = vendor_folder_with(&["Glide\\", "Quill\\"], recorded);
        assert_eq!(graded(&found), BOTH);
        // A folder on the way to the install folder is known by what is in it.
        let deep = |base: &Path, t: &mut ScanTarget| {
            t.install_location = Some(base.join("Corvane").join("Versions").join("v-3f2a"));
            t.install_vouched = true;
        };
        let found = vendor_folder_with(&["Versions\\v-3f2a\\"], deep);
        assert_eq!(found[0].1, Confidence::High);
        let found = vendor_folder_with(&["Versions\\v-3f2a\\", "Versions\\Quill\\"], deep);
        assert_eq!(
            (found[0].0.as_str(), found[0].1),
            ("corvane", Confidence::Medium)
        );
        assert!(found[0].2.contains(r"Versions\Quill"), "{}", found[0].2);
    }

    #[test]
    fn a_folder_that_cannot_be_read_is_not_known() {
        let dir = crate::backup::TestDir::new("oxidize_vendor_unreadable_test");
        // Listing a file as a folder fails with another word than "not there".
        fs::create_dir_all(&*dir).unwrap();
        fs::write(dir.join("Corvane"), "x").unwrap();
        let mut t = target();
        t.brand = Some("corvane".to_string());
        t.brand_alone = true;
        assert!(!vendor_folder_strangers(&dir.join("Corvane"), &t).is_empty());
        assert!(vendor_folder_strangers(&dir.join("Gone"), &t).is_empty());
    }

    #[test]
    fn one_word_of_the_programs_name_is_another_name() {
        let studio = |_: &Path, t: &mut ScanTarget| {
            let named = name_target("Corvane Glide Studio", Some("Corvane LLC"));
            t.display_name = named.display_name;
            t.name_tokens = named.name_tokens;
        };
        for (folder, conf) in [
            ("Studio", Confidence::Medium),
            ("Glide", Confidence::Medium),
            ("Glide Studio", Confidence::High),
        ] {
            let found = vendor_folder_with(&[&format!("{folder}\\")], studio);
            assert_eq!(
                (found[0].0.as_str(), found[0].1),
                ("corvane", conf),
                "{folder}"
            );
        }
    }

    #[test]
    fn the_first_word_of_the_publishers_name_proves_no_folder_by_itself() {
        let longer = |t: &mut ScanTarget| t.publisher = Some("Corvane Tree Software".to_string());
        let found = vendor_folder_with(&["Glide\\"], |_, t| longer(t));
        assert_eq!(found[0].1, Confidence::Medium, "{found:?}");
        // The install folder lies in it: the second proof.
        let found = vendor_folder_with(&["Glide\\"], |base, t| {
            longer(t);
            t.install_location = Some(base.join("Corvane").join("Glide"));
        });
        assert_eq!(graded(&found), [("corvane", Confidence::High)]);
        let mut t = target();
        t.brand = Some("corvane".to_string());
        t.brand_alone = true;
        assert!(brand_proves_name("corvane", &t));
        longer(&mut t);
        assert!(!brand_proves_name("corvane", &t));
        t.install_location = Some(Path::new("Corvane").join("Glide"));
        assert!(brand_proves_name("Corvane", &t));
    }

    #[test]
    fn a_folder_of_the_vendors_that_came_after_the_first_look_is_seen() {
        let base = crate::backup::TestDir::new("oxidize_vendor_late_test");
        let dir = base.join("Corvane");
        fs::create_dir_all(dir.join("Glide")).unwrap();
        let mut t = target();
        t.vendor_dir = Some(dir.clone());
        as_it_is_now(&mut t);
        assert_eq!(t.vendor_dir.as_deref(), Some(dir.as_path()));
        fs::create_dir_all(dir.join("Quill")).unwrap();
        let late = dir.join("Quill").join("quill.exe");
        as_it_is_now(&mut t);
        // It is asked about, and what lies in it proves nothing any more.
        assert_eq!((&t.vendor_dir, &t.vendor_dir_asked), (&None, &Some(dir)));
        assert!(!owned_folders(&t)
            .iter()
            .any(|d| system::path_under(&late, d)));
    }

    #[test]
    fn the_answer_about_a_folder_holds_for_every_find_of_it() {
        let folder = |path: &str, conf, names: &[&str]| {
            let mut l = Leftover::fs(
                LeftoverKind::Directory,
                PathBuf::from(path),
                conf,
                "folder",
                None,
                false,
            );
            let names = names.iter().map(|n| n.to_string()).collect();
            l.held = Some(Arc::new(Held {
                names,
                ..Held::default()
            }));
            l
        };
        let mut items = vec![
            folder(r"D:\Apps\Corvane", Confidence::High, &[]),
            folder(r"D:\Apps\Corvane", Confidence::Medium, &["Quill"]),
            folder(r"D:\Apps", Confidence::High, &[]),
            folder(r"D:\Apps\Corvane\Glide", Confidence::High, &[]),
        ];
        lower_what_is_asked_about(&mut items);
        let conf: Vec<_> = items.iter().map(|l| l.confidence).collect();
        use Confidence::{High, Medium};
        assert_eq!(conf, [Medium, Medium, Medium, High]);
    }

    /// A program Quillmark installed in a folder of its own, its files changed on one day.
    struct Quillmark {
        base: crate::backup::TestDir,
        target: ScanTarget,
    }

    impl Quillmark {
        fn new(tag: &str, files: &[&str]) -> Quillmark {
            let base = crate::backup::TestDir::new(&format!("oxidize_install_look_{tag}"));
            let mut target = name_target("Quillmark", Some("Example Studio"));
            target.install_location = Some(base.join("Example Studio").join("Quillmark"));
            let q = Quillmark { base, target };
            q.write("quillmark.exe", 10);
            for file in files {
                q.write(file, 10);
            }
            q
        }

        fn path(&self, file: &str) -> PathBuf {
            let loc = self.target.install_location.clone().unwrap();
            file.split('\\').fold(loc, |dir, part| dir.join(part))
        }

        /// Write a file that was changed `days` before a fixed day.
        fn write(&self, file: &str, days: u64) {
            let path = self.path(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "x").unwrap();
            let at = std::time::Duration::from_secs(1_700_000_000 - days * 86_400);
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + at).unwrap();
        }

        /// The next scan of the same target: the folders it lists, how sure and why.
        fn scan(&mut self) -> Vec<Leftover> {
            as_it_is_now(&mut self.target);
            let snap = installed_under(vec![self.base.to_path_buf()], Vec::new());
            scan_filesystem(&self.target, &snap)
        }

        fn install_folder(&mut self) -> (Confidence, String) {
            let loc = self.path("");
            let found = self.scan();
            let item = found
                .iter()
                .find(|l| system::path_under(&loc, Path::new(&l.path)));
            let item = item.unwrap_or_else(|| panic!("{found:?}"));
            (item.confidence, item.reason.clone())
        }
    }

    #[test]
    fn an_install_folder_with_a_persons_files_is_asked_about() {
        let mut q = Quillmark::new("plan", &[r"help\index.html"]);
        assert_eq!(q.install_folder().0, Confidence::High);
        q.write(r"My Projects\plan.odt", 1);
        let (conf, why) = q.install_folder();
        assert_eq!(conf, Confidence::Medium);
        assert!(why.contains(r"My Projects\plan.odt"), "{why}");
        q.write("drawing.qmk", 1);
        assert!(q.install_folder().1.contains("and 1 more"));
    }

    fn located_as(name: &str, publisher: &str, folder: &str) -> Program {
        let key = name.to_lowercase().replace(' ', "-");
        let mut p = listed(name, &key, Some(publisher));
        p.install_location = Some(folder.to_string());
        p
    }

    /// A folder link as `mklink /J` makes it.
    fn link_folder(link: &Path, to: &Path) {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(to)
            .output()
            .unwrap();
        assert!(made.status.success());
    }

    #[test]
    fn a_vendor_of_whom_other_accounts_cannot_be_read_is_asked_about_where_all_share() {
        let base = crate::backup::TestDir::new("oxidize_others_unread");
        let shared = base.join("Corvane");
        fs::create_dir_all(shared.join("Glide")).unwrap();
        let mut t = name_target("Corvane Glide", Some("Corvane"));
        t.brand = Some("corvane".to_string());
        t.brand_alone = true;
        let sure = "nothing else of theirs is installed";
        // A folder of this account's own profile is nobody else's.
        let own = env_dir("LOCALAPPDATA").unwrap().join("OxidizeNoSuchVendor");
        for (unread, conf) in [(false, Confidence::High), (true, Confidence::Medium)] {
            t.others_unread = unread;
            let place = PathBuf::from(r"C:\ProgramData\Corvane");
            assert_eq!(vendor_folder_grade(&place, &t, sure).0, conf);
            assert_eq!(vendor_folder_grade(&own, &t, sure).0, Confidence::High);
            let asked = |hive| vendor_key_doubt(hive, "Corvane", &t).is_some();
            assert_eq!(asked(Hive::LocalMachine), unread);
            assert!(!asked(Hive::CurrentUser));
        }
        // Nothing is proven by lying in such a folder either.
        t.vendor_dir = Some(PathBuf::from(r"C:\ProgramData\Corvane"));
        as_it_is_now(&mut t);
        assert!(t.vendor_dir.is_none() && t.vendor_dir_asked.is_some());
    }

    #[test]
    fn a_folder_on_the_desktop_named_like_vendor_and_program_is_a_persons() {
        let desktop = crate::backup::TestDir::new("oxidize_desktop_vendor");
        let drafts = desktop.join("Brightway").join("Lumen");
        fs::create_dir_all(&drafts).unwrap();
        let mut t = name_target("Lumen", Some("Brightway Software"));
        t.package_family = Some("none".to_string());
        let grade = |desktop_place| {
            let mut out = Vec::new();
            let place = Place {
                name_shared: false,
                desktop: desktop_place,
            };
            scan_children(&desktop, &t, &[], place, &[desktop.to_path_buf()], &mut out);
            assert_eq!(out.len(), 1, "{out:?}");
            out[0].confidence
        };
        assert_eq!(grade(false), Confidence::High);
        assert_eq!(grade(true), Confidence::Medium);
        fs::write(drafts.join("chapter.odt"), "x").unwrap();
        assert_eq!(grade(true), Confidence::Low);
    }

    #[test]
    fn a_copy_another_account_may_have_counts_where_all_share() {
        let shared = Path::new(r"C:\ProgramData\Brightway\Lumen");
        let own = env_dir("LOCALAPPDATA").unwrap().join("Brightway");
        let counts = |hive: Hive, unread: bool, dir: &Path| {
            let mut t = name_target("Lumen", Some("Brightway"));
            t.others_unread = unread;
            let source =
                crate::model::RegistrySource::new(hive, crate::model::RegistryView::Native64);
            t.registry = Some(("lumen".to_string(), source));
            another_copy_may_use(dir, &t)
        };
        assert!(counts(Hive::CurrentUser, true, shared));
        assert!(!counts(Hive::CurrentUser, true, &own));
        assert!(!counts(Hive::CurrentUser, false, shared));
        // Installed for everybody, so nobody needs a copy of their own.
        assert!(!counts(Hive::LocalMachine, true, shared));
        // Of a program that is gone nobody knows for whom it was installed.
        let mut gone = name_target("Lumen", Some("Brightway"));
        gone.others_unread = true;
        assert!(another_copy_may_use(shared, &gone));
    }

    #[test]
    fn a_store_app_of_the_name_counts_as_a_program_of_the_name() {
        let lumen = located_as("Lumen", "Brightway", r"D:\Brightway\Lumen");
        let in_use = |apps: Vec<Package>| {
            let snap = |programs: Vec<Program>| {
                Snapshot::with_somebody_else(OtherAccounts::default(), Vec::new(), programs)
                    .with_store_apps(apps.clone())
                    .with_services(Vec::new())
                    .with_tasks(Vec::new())
            };
            let gone = snap(Vec::new());
            let by_name = name_only_target_with("Lumen", Some("Brightway"), &gone);
            let whole = build_target_with(&lumen, &snap(vec![lumen.clone()]));
            assert_eq!(by_name.name_in_use, whole.name_in_use);
            whole.name_in_use
        };
        let app = |name: &str| {
            let mut app = crate::packages::fake::package(&format!("Brightway.{name}"), name);
            app.publisher = Some("Brightway".to_string());
            app
        };
        assert!(!in_use(Vec::new()));
        assert!(!in_use(vec![app("Quill")]));
        assert!(in_use(vec![app("Lumen")]));
        // A package that only gives the program its identity is the program.
        let mut own = app("Lumen");
        own.is_sparse = true;
        assert!(!in_use(vec![own]));
    }

    #[test]
    fn an_older_version_beside_the_installed_one_is_the_programs() {
        let base = crate::backup::TestDir::new("oxidize_older_version");
        let glide = base.join("Corvane").join("Glide");
        for dir in ["2.1.0", "2.0.9"] {
            fs::create_dir_all(glide.join(dir)).unwrap();
        }
        let mut t = name_target("Glide", Some("Corvane"));
        t.version = Some("2.1.0".to_string());
        t.install_location = Some(glide.join("2.1.0"));
        t.install_vouched = true;
        let strangers = || vendor_folder_strangers(&base.join("Corvane"), &t);
        assert!(strangers().is_empty(), "{:?}", strangers());
        fs::create_dir_all(glide.join("2024")).unwrap();
        assert_eq!(strangers().len(), 1);
    }

    #[test]
    fn the_folder_of_the_icon_is_one_the_entry_names() {
        let base = crate::backup::TestDir::new("oxidize_icon_folder");
        let loc = base.join("Tidewell");
        fs::create_dir_all(loc.join("bin")).unwrap();
        fs::write(loc.join("bin").join("tidewell.exe"), "x").unwrap();
        let mut p = located_as("Tidewell", "Harbor", &loc.to_string_lossy());
        let mut persons = |icon: Option<String>| {
            p.display_icon = icon;
            let snap =
                Snapshot::with_somebody_else(OtherAccounts::default(), Vec::new(), vec![p.clone()])
                    .with_store_apps(Vec::new())
                    .with_services(Vec::new())
                    .with_tasks(Vec::new());
            install_look(&build_target_with(&p, &snap)).persons.len()
        };
        assert_eq!(persons(None), 1);
        let icon = loc.join("bin").join("tidewell.exe");
        assert_eq!(persons(Some(format!("{},0", icon.display()))), 0);
    }

    #[test]
    fn what_another_account_installed_counts_and_is_never_listed() {
        let glide = located_as("Corvane Glide", "Corvane", r"D:\Corvane\Glide");
        let mut quill = located_as("Corvane Quill", "Corvane", r"D:\Corvane\Quill");
        quill.registry_key = format!(r"S-1-5-21-1-2-3-1002\{}", quill.registry_key);
        let accounts = OtherAccounts {
            programs: vec![quill.clone()],
            unread: false,
        };
        let look = |accounts| {
            let snap = Snapshot::with_somebody_else(accounts, Vec::new(), vec![glide.clone()])
                .with_store_apps(Vec::new())
                .with_services(Vec::new())
                .with_tasks(Vec::new());
            build_target_with(&glide, &snap)
        };
        assert!(look(OtherAccounts::default()).other_installs.is_empty());
        let with = look(accounts);
        assert_eq!(with.other_installs, [PathBuf::from(r"D:\Corvane\Quill")]);
        assert!(!with.brand_alone && with.vendor_dir.is_none());
        assert!(registry::of_another_account(&quill) && !registry::of_another_account(&glide));
    }

    #[test]
    fn a_program_in_a_folder_that_holds_documents_still_owns_what_leads_there() {
        let base = crate::backup::TestDir::new("oxidize_owner_with_documents");
        let (ours, theirs) = (base.join("Quillmark"), base.join("Sketchbox"));
        let documents = theirs.join("Documents");
        for dir in [&ours, &documents] {
            fs::create_dir_all(dir).unwrap();
        }
        for exe in [ours.join("quillmark.exe"), theirs.join("sketchbox.exe")] {
            fs::write(exe, "x").unwrap();
        }
        let _kept = KeptInTest::add(&documents);
        forget_guards();
        // The folder itself is protected now, and its program is its owner all the same.
        assert!(is_protected_path(&theirs));
        let quillmark = located_as("Quillmark", "Example Studio", &ours.to_string_lossy());
        let sketchbox = located_as("Sketchbox", "Somebody", &theirs.to_string_lossy());

        let root = r"Software\OxidizeOwnerWithDocumentsTest";
        struct Gone(&'static str);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = registry::delete_key_tree(Hive::CurrentUser, self.0);
            }
        }
        let _gone = Gone(root);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(root).unwrap();
        let text = |p: PathBuf| p.to_string_lossy().into_owned();
        key.set_value("Path", &text(ours.join("quillmark.exe")))
            .unwrap();
        let (sub, _) = hkcu.create_subkey(format!(r"{root}\Shared")).unwrap();
        sub.set_value("Library", &text(theirs.join("Library")))
            .unwrap();

        let sure = |programs: Vec<Program>| {
            let snap = Snapshot::with_somebody_else(OtherAccounts::default(), Vec::new(), programs)
                .with_store_apps(Vec::new())
                .with_services(Vec::new())
                .with_tasks(Vec::new())
                .with_roots(vec![base.to_path_buf()]);
            let mut target = build_target_with(&quillmark, &snap);
            target.install_vouched = true;
            key_proof(Hive::CurrentUser, root, &target).is_some()
        };
        assert!(sure(vec![quillmark.clone()]));
        assert!(!sure(vec![quillmark.clone(), sketchbox]));
    }

    #[test]
    fn the_folder_of_an_entry_without_a_name_is_somebodys() {
        let glide = located_as("Corvane Glide", "Corvane", r"D:\Corvane\Glide");
        let folders = |folder: &str| {
            let mut part = located_as("", "Corvane", folder);
            part.registry_key = "part".to_string();
            let own = vec![glide.clone()];
            let snap = Snapshot::with_somebody_else(OtherAccounts::default(), vec![part], own);
            snap.others_folders(Some(&(glide.registry_key.clone(), glide.source)))
        };
        let inner = r"D:\Corvane\Glide\Quill";
        assert_eq!(folders(inner), [PathBuf::from(inner)]);
        // A part of the program that records the same folder is the program.
        assert!(folders(r"d:\corvane\glide\").is_empty());
    }

    #[test]
    fn a_link_does_not_hide_who_is_installed_inside() {
        let base = crate::backup::TestDir::new("oxidize_linked_inside");
        let (glide, quill) = (base.join("Glide"), base.join("Glide").join("Quill"));
        fs::create_dir_all(&quill).unwrap();
        let (to_quill, to_glide) = (base.join("Q"), base.join("G"));
        link_folder(&to_quill, &quill);
        link_folder(&to_glide, &glide);
        let holds = |dir: &Path, dirs: &[PathBuf]| {
            let key = norm_path_key(dir);
            dirs.iter().any(|d| holds_install(&key, &norm_path_key(d)))
        };
        let own = fs::canonicalize(&glide).unwrap();
        // Quill recorded by a link that leads into Glide.
        assert!(holds(
            &own,
            &with_real_folders(vec![to_quill], std::slice::from_ref(&glide))
        ));
        // Glide recorded by a link, Quill by its real place.
        assert!(holds(
            &to_glide,
            &with_real_folders(vec![quill], std::slice::from_ref(&to_glide))
        ));
        let by_link = located_as("Quill", "Somebody", &base.join("Q").to_string_lossy());
        assert!(holds(&own, &installed(vec![by_link]).others_folders(None)));
        let elsewhere = base.join("Else");
        fs::create_dir_all(&elsewhere).unwrap();
        assert!(!holds(
            &to_glide,
            &with_real_folders(vec![elsewhere], std::slice::from_ref(&to_glide))
        ));
    }

    #[test]
    fn a_shortcut_proves_a_folder_only_when_it_leads_nowhere_else() {
        use crate::lnk::tests::write_shortcut;
        let base = crate::backup::TestDir::new("oxidize_shortcut_proof");
        let home = base.join("Glide");
        let other = base.join("Quill").join("quill.exe");
        let menu = base.join("Menu");
        for dir in [&home, &menu, &other.parent().unwrap().to_path_buf()] {
            fs::create_dir_all(dir).unwrap();
        }
        let exe = home.join("glide.exe");
        fs::write(&exe, "x").unwrap();
        write_shortcut(&menu.join("Glide.lnk"), &exe.to_string_lossy());
        let mut t = name_target("Corvane Glide", Some("Corvane"));
        t.install_location = Some(home);
        t.install_vouched = true;
        assert!(folder_proof(&menu, &t).is_some());
        // To a file that is gone: nobody's.
        write_shortcut(&menu.join("Quill.lnk"), &other.to_string_lossy());
        assert!(folder_proof(&menu, &t).is_some());
        fs::write(&other, "x").unwrap();
        assert!(folder_proof(&menu, &t).is_none());
        fs::remove_file(menu.join("Quill.lnk")).unwrap();
        assert!(folder_proof(&menu, &t).is_some());
        t.name_in_use = true;
        assert!(folder_proof(&menu, &t).is_none());
    }

    #[test]
    fn a_path_proves_a_key_only_when_it_leads_nowhere_else() {
        let base = crate::backup::TestDir::new("oxidize_key_proof");
        let home = base.join("Glide");
        let other = base.join("Quill");
        for dir in [&home, &other] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("app.exe"), "x").unwrap();
        }
        let root = r"Software\OxidizeKeyProofTest";
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        struct Gone(&'static str);
        impl Drop for Gone {
            fn drop(&mut self) {
                let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
                let _ = hkcu.delete_subkey_all(self.0);
            }
        }
        let _gone = Gone(root);
        let (key, _) = hkcu.create_subkey(root).unwrap();
        let path = |dir: &Path| dir.join("app.exe").to_string_lossy().into_owned();
        key.set_value("Path", &path(&home)).unwrap();
        let mut t = name_target("Corvane Glide", Some("Corvane"));
        t.install_location = Some(home.clone());
        t.install_vouched = true;
        let proof = |t: &ScanTarget| key_proof(Hive::CurrentUser, root, t).is_some();
        assert!(proof(&t));
        t.name_in_use = true;
        assert!(!proof(&t));
        t.name_in_use = false;
        let (sub, _) = hkcu.create_subkey(format!(r"{root}\Plugins")).unwrap();
        sub.set_value("Host", &path(&other)).unwrap();
        assert!(!proof(&t));
    }

    #[test]
    fn a_word_of_the_install_folder_finds_nothing_by_itself() {
        let t = built(&located_as("Foo Editor", "Foo Works", r"D:\Games"));
        assert_eq!(t.folder_words, ["games"]);
        assert!(score_product("Halvern Games", &t).is_none());
        assert!(score_product("Games", &t).is_none());
        assert!(!is_exact_product("Games", &t));
        assert!(score_product("Foo Editor", &t).is_some());
        // Its name has no word that counts, so nothing is found by a name at all.
        let t = built(&located_as("Setup", "Foo Works", r"D:\Games"));
        assert!(score_product("Games", &t).is_none() && !is_exact_product("Games", &t));
        // A word of the name as well as of the folder is the name's.
        let t = built(&located_as("Quillmark", "Foo Works", r"D:\Quillmark"));
        assert!(t.folder_words.is_empty() && score_product("Quillmark", &t).is_some());
    }

    #[test]
    fn only_a_folder_with_the_programs_name_speaks_for_what_leads_into_it() {
        // A folder of another name may hold more than this program.
        let t = built(&located_as("Foo Editor", "Foo Works", r"D:\Apps\Xylo"));
        assert_eq!(t.folder_words, ["xylo"]);
        assert!(own_install_folder(&t).is_none());
        assert!(!is_product_name("Xylo", &t));
        let t = built(&located_as(
            "Foo Editor",
            "Foo Works",
            r"D:\Apps\Foo Editor",
        ));
        assert!(path_goes_with_program(
            Path::new(r"D:\Apps\Foo Editor\start.exe"),
            &t
        ));
    }

    #[test]
    fn a_scan_by_another_account_lists_no_profile() {
        let base = crate::backup::TestDir::new("oxidize_reach_scan");
        let roots = ["admin", "mara", "ProgramData"].map(|p| base.join(p));
        for root in &roots {
            fs::create_dir_all(root.join("Quillmark").join("Logs")).unwrap();
        }
        let target = name_target("Quillmark", Some("Example Studio"));
        let look = || {
            let snap = installed_under(roots.to_vec(), Vec::new());
            let report = scan_with(&target, false, &snap);
            let found = report
                .items
                .iter()
                .filter(|l| l.kind == LeftoverKind::Directory);
            let found: Vec<PathBuf> = found.map(|l| PathBuf::from(&l.path)).collect();
            (found, report.machine_only)
        };
        let (all, alone) = look();
        assert_eq!((all.len(), alone), (3, false));
        let _run = crate::reach::test_machine_only(roots[..2].to_vec());
        assert_eq!(look(), (vec![roots[2].join("Quillmark")], true));
    }

    #[test]
    fn every_find_of_a_scan_carries_what_was_installed_then() {
        let q = Quillmark::new("seen", &[]);
        let snap = installed_under(vec![q.base.to_path_buf()], Vec::new());
        let items = scan_with(&q.target, false, &snap).items;
        assert!(!items.is_empty());
        assert!(items.iter().all(|l| l.seen.is_some()), "{items:?}");
    }

    #[test]
    fn logs_and_settings_do_not_make_the_install_folder_a_question() {
        let mut q = Quillmark::new("logs", &[]);
        for file in ["quillmark.log", "quillmark.ini", "settings.json"] {
            q.write(file, 1);
        }
        assert_eq!(q.install_folder().0, Confidence::High);
    }

    #[test]
    fn no_other_proof_lifts_an_install_folder_with_a_persons_files() {
        let mut q = Quillmark::new("proofs", &[]);
        q.write("notes.txt", 1);
        q.target.install_vouched = true;
        q.target.vendor_dir = Some(q.base.join("Example Studio"));
        let found = q.scan();
        assert!(!found.is_empty());
        for item in &found {
            assert_eq!(item.confidence, Confidence::Medium, "{item:?}");
        }
        let own = own_install_folder(&q.target).unwrap();
        assert!(is_asked_about(own, &found));
        // With nothing of a person's in it, it goes, and nothing asks.
        let mut q = Quillmark::new("proofs_clean", &[]);
        q.target.install_vouched = true;
        let found = q.scan();
        assert!(!is_asked_about(
            own_install_folder(&q.target).unwrap(),
            &found
        ));
    }

    #[test]
    fn after_the_uninstaller_only_what_was_known_as_shipped_goes() {
        let mut q = Quillmark::new("after_help", &[r"help\index.html"]);
        assert_eq!(q.install_folder().0, Confidence::High);
        fs::remove_file(q.path("quillmark.exe")).unwrap();
        assert_eq!(q.install_folder().0, Confidence::High);
        // A target that never saw the program there knows nothing as shipped.
        let mut late = q.target.clone();
        late.first_look = Arc::default();
        late.known = Arc::default();
        as_it_is_now(&mut late);
        assert!(install_look(&late).reason().is_some());

        let mut q = Quillmark::new("after_projects", &[]);
        q.write(r"My Projects\drawing.qmk", 1);
        assert_eq!(q.install_folder().0, Confidence::Medium);
        fs::remove_file(q.path("quillmark.exe")).unwrap();
        assert_eq!(q.install_folder().0, Confidence::Medium);
        // The first look holds even when the file is gone since.
        fs::remove_file(q.path(r"My Projects\drawing.qmk")).unwrap();
        assert_eq!(q.install_folder().0, Confidence::Medium);
    }

    /// Quillmark by Example Studio for all users, with no install folder in its entry.
    fn no_folder_recorded(q: &Quillmark, uninstall: &str) -> (Program, Snapshot) {
        let mut p = listed("Quillmark", "Quillmark", Some("Example Studio"));
        p.source.hive = Hive::LocalMachine;
        p.uninstall_string = Some(uninstall.to_string());
        let snap = installed_under(vec![q.base.to_path_buf()], vec![p.clone()]);
        (p, snap)
    }

    /// How sure the scan is of Quillmark's folder.
    fn sure_of_its_folder(q: &Quillmark, uninstall: &str) -> Confidence {
        let (p, snap) = no_folder_recorded(q, uninstall);
        let found = scan_filesystem(&build_target_with(&p, &snap), &snap);
        let loc = q.path("");
        let item = found
            .iter()
            .find(|l| system::path_under(&loc, Path::new(&l.path)));
        item.unwrap_or_else(|| panic!("{found:?}")).confidence
    }

    /// The ways an entry with no install folder names its uninstaller.
    fn uninstallers(q: &Quillmark) -> [String; 3] {
        q.write("uninstall.exe", 10);
        q.write(r"uninst\setup.exe", 10);
        [
            format!("\"{}\"", q.path("uninstall.exe").display()),
            format!("\"{}\"", q.path(r"uninst\setup.exe").display()),
            "MsiExec.exe /X{6A1F0E52-0000-0000-0000-000000000000}".to_string(),
        ]
    }

    #[test]
    fn a_folder_of_a_program_that_is_gone_is_asked_about_for_a_persons_file() {
        // Outside the temp folder, which lies in AppData: data folders have a guard of their own.
        let here = std::env::current_dir().unwrap().join("target");
        let base = here.join(format!("oxidize_gone_{}", std::process::id()));
        struct Gone(PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = Gone(base);
        let loc = base.0.join("Example Studio").join("Quillmark");
        fs::create_dir_all(&loc).unwrap();
        fs::write(loc.join("quillmark.dll"), "x").unwrap();
        fs::write(loc.join("readme.txt"), "x").unwrap();
        let folder = || {
            let snap = installed_under(vec![base.0.clone()], Vec::new());
            let mut t = name_only_target_with("Quillmark", Some("Example Studio"), &snap);
            // Whoever else has an account on the PC the test runs on.
            t.others_unread = false;
            let found = scan_filesystem(&t, &snap);
            let item = found
                .iter()
                .find(|l| system::path_under(&loc, Path::new(&l.path)));
            let item = item.unwrap_or_else(|| panic!("{found:?}"));
            (item.confidence, item.reason.clone())
        };
        assert_eq!(folder().0, Confidence::High);
        for file in ["plan.odt", "summer.jpg", "drawing.blend"] {
            fs::write(loc.join(file), "x").unwrap();
            let (conf, why) = folder();
            assert_eq!(conf, Confidence::Medium, "{file}");
            assert!(why.contains(file), "{why}");
            fs::remove_file(loc.join(file)).unwrap();
        }
    }

    #[test]
    fn a_reason_names_one_file_and_the_json_lists_each() {
        let q = Quillmark::new("listed", &[]);
        let (p, _) = no_folder_recorded(&q, "MsiExec.exe /X{6A1F0E52-0000-0000-0000-000000000000}");
        let snap = installed_under(vec![q.base.to_path_buf()], vec![p.clone()]);
        let item = |target: &ScanTarget| {
            let found = scan_filesystem(target, &snap);
            let item = found.into_iter().find(|l| Path::new(&l.path) == q.path(""));
            serde_json::to_value(item.expect("the folder is listed")).unwrap()
        };
        let clean = build_target_with(&p, &snap);
        assert!(item(&clean).get("own_files_list").is_none());
        assert!(own_files_in(&clean).is_empty());
        q.write("alps.jpg", 3);
        q.write("plan.odt", 1);
        q.write("zoo.jpg", 2);
        let full = build_target_with(&p, &snap);
        let json = item(&full);
        let why = json["reason"].as_str().unwrap();
        assert!(why.contains("plan.odt and 2 more"), "{why}");
        let each = ["alps.jpg", "plan.odt", "zoo.jpg"].map(|f| q.path(f));
        assert_eq!(json["own_files_list"], serde_json::json!(each));
        assert_eq!(own_files_in(&full), each);
    }

    #[test]
    fn a_program_installed_for_one_account_is_looked_into_when_it_is_gone() {
        let q = Quillmark::new("one_account", &[]);
        let root = q.base.join("AppData").join("Local").join("Programs");
        let loc = root.join("Example Studio").join("Quillmark");
        fs::create_dir_all(&loc).unwrap();
        fs::write(loc.join("quillmark.dll"), "x").unwrap();
        let folder = || {
            let snap = installed_under(vec![root.clone()], Vec::new());
            let mut t = name_only_target_with("Quillmark", Some("Example Studio"), &snap);
            t.others_unread = false;
            let found = scan_filesystem(&t, &snap);
            let item = found.iter().find(|l| Path::new(&l.path) == loc);
            let item = item.unwrap_or_else(|| panic!("{found:?}"));
            (item.confidence, item.reason.clone())
        };
        assert_eq!(folder().0, Confidence::High);
        fs::write(loc.join("drawing.blend"), "x").unwrap();
        let (conf, why) = folder();
        assert_eq!(conf, Confidence::Medium);
        assert!(why.contains("drawing.blend"), "{why}");
    }

    #[test]
    fn a_folder_that_waits_for_a_yes_names_a_persons_file_too() {
        // Outside the temp folder, which lies in AppData.
        let here = std::env::current_dir().unwrap().join("target");
        let base = here.join(format!("oxidize_waits_{}", std::process::id()));
        struct Gone(PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = Gone(base);
        let loc = base.0.join("Quillmark");
        fs::create_dir_all(loc.join("bin")).unwrap();
        fs::write(loc.join("bin").join("core.dll"), "x").unwrap();
        for publisher in [None, Some("Example Studio")] {
            let folder = || {
                let snap = installed_under(vec![base.0.clone()], Vec::new());
                let t = name_only_target_with("Quillmark", publisher, &snap);
                let found = scan_filesystem(&t, &snap);
                let item = found.iter().find(|l| Path::new(&l.path) == loc);
                let item = item.unwrap_or_else(|| panic!("{found:?}"));
                (item.confidence, item.reason.clone())
            };
            let (conf, before) = folder();
            assert_eq!(conf, Confidence::Medium);
            assert!(!before.contains("your own"), "{before}");
            fs::write(loc.join("plan.odt"), "x").unwrap();
            let (conf, why) = folder();
            assert_eq!(conf, Confidence::Medium);
            // Why it waited is still told.
            assert!(
                why.starts_with(&before) && why.contains("plan.odt"),
                "{why}"
            );
            fs::remove_file(loc.join("plan.odt")).unwrap();
        }
    }

    #[test]
    fn a_program_of_another_name_is_told_and_the_grade_stays() {
        let q = Quillmark::new(
            "tools",
            &["quillmark.dll", "unins000.exe", r"bin\updater.exe"],
        );
        let (p, _) = no_folder_recorded(&q, "MsiExec.exe /X{6A1F0E52-0000-0000-0000-000000000000}");
        let snap = installed_under(vec![q.base.to_path_buf()], vec![p.clone()]);
        let gone = installed_under(vec![q.base.to_path_buf()], Vec::new());
        let folder = |by_name: bool| {
            let (target, snap) = if by_name {
                let mut t = name_only_target_with("Quillmark", Some("Example Studio"), &gone);
                t.others_unread = false;
                (t, &gone)
            } else {
                (build_target_with(&p, &snap), &snap)
            };
            let found = scan_filesystem(&target, snap);
            let item = found.into_iter().find(|l| Path::new(&l.path) == q.path(""));
            item.expect("the folder is listed")
        };
        for by_name in [false, true] {
            let plain = folder(by_name);
            assert_eq!(plain.confidence, Confidence::High);
            assert!(!plain.reason.contains("your own"), "{}", plain.reason);
        }
        for tool in ["mytool.exe", r"tools\mytool.exe"] {
            q.write(tool, 1);
            for by_name in [false, true] {
                let item = folder(by_name);
                assert_eq!(item.confidence, Confidence::High, "{tool}");
                assert!(
                    item.reason.contains(&format!("also holds {tool},")),
                    "{}",
                    item.reason
                );
                let listed = &item.held.as_ref().unwrap().own_files;
                assert_eq!(listed, &BTreeSet::from([q.path("").join(tool)]));
            }
            fs::remove_file(q.path(tool)).unwrap();
        }
    }

    #[test]
    fn an_unclaimed_folder_names_a_persons_file() {
        let q = Quillmark::new("unclaimed", &["quillmark.dll"]);
        let root = q.base.join("AppData").join("Local").join("Programs");
        let dir = root.join("Quillmark");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("quillmark.exe"), "x").unwrap();
        let t = name_only_target_with("Quillmark", None, &installed_under(vec![root], Vec::new()));
        let look = |target: Option<&ScanTarget>, conf| {
            look_into_unclaimed(&dir, target, conf, "its name".to_string())
        };
        for target in [Some(&t), None] {
            let (conf, why, held) = look(target, Confidence::High);
            assert_eq!((conf, why.as_str()), (Confidence::High, "its name"));
            assert!(held.own_files.is_empty());
        }
        fs::write(dir.join("plan.odt"), "x").unwrap();
        for target in [Some(&t), None] {
            for (was, is) in [
                (Confidence::High, Confidence::Medium),
                (Confidence::Medium, Confidence::Medium),
                (Confidence::Low, Confidence::Low),
            ] {
                let (conf, why, held) = look(target, was);
                assert_eq!(conf, is);
                assert!(why.contains("holds plan.odt,"), "{why}");
                let listed = &held.own_files;
                assert_eq!(listed, &BTreeSet::from([dir.join("plan.odt")]));
            }
        }
        // Where programs only keep their data a database or a cache is no person's.
        let data = q.base.join("AppData").join("Roaming").join("Quillmark");
        fs::create_dir_all(data.join("Cache")).unwrap();
        fs::write(data.join("library.db"), "x").unwrap();
        fs::write(data.join("Cache").join("cover.jpg"), "x").unwrap();
        let look = || look_into_unclaimed(&data, Some(&t), Confidence::High, String::new());
        assert_eq!(look().0, Confidence::High);
        fs::write(data.join("letters.zip"), "x").unwrap();
        let (conf, why, _) = look();
        assert_eq!(conf, Confidence::Medium);
        assert!(why.contains("letters.zip"), "{why}");
    }

    #[test]
    fn a_program_that_put_itself_into_appdata_is_looked_into_whole() {
        let q = Quillmark::new("in_appdata", &[]);
        let root = q.base.join("AppData").join("Local");
        let loc = root.join("Example Studio").join("Quillmark");
        fs::create_dir_all(&loc).unwrap();
        fs::write(loc.join("library.db"), "x").unwrap();
        let grade = |target: &ScanTarget| {
            let (conf, _, held) =
                look_into_unclaimed(&loc, Some(target), Confidence::High, String::new());
            (conf, held.own_files.len())
        };
        let snap = installed_under(vec![root.clone()], Vec::new());
        let fresh = || name_only_target_with("Quillmark", Some("Example Studio"), &snap);
        // Only its data lies there.
        assert_eq!(grade(&fresh()), (Confidence::High, 0));
        // An installer it keeps for its next version is not the program.
        fs::create_dir_all(loc.join("updates")).unwrap();
        fs::write(loc.join("updates").join("Quillmark.exe"), "x").unwrap();
        fs::write(loc.join("quillmark-setup.exe"), "x").unwrap();
        assert_eq!(grade(&fresh()), (Confidence::High, 0));
        // The program is there.
        fs::write(loc.join("quillmark.exe"), "x").unwrap();
        fs::remove_file(loc.join("library.db")).unwrap();
        let t = fresh();
        assert_eq!(grade(&t), (Confidence::High, 0));
        // It was there: an earlier look of the same run saw it.
        fs::remove_file(loc.join("quillmark.exe")).unwrap();
        fs::write(loc.join("scene.qmk"), "x").unwrap();
        assert_eq!(grade(&t), (Confidence::Medium, 1));
        assert_eq!(grade(&fresh()), (Confidence::High, 0));
        // Its entry named its uninstaller there.
        let mut entry = fresh();
        entry.program_folders = vec![loc.clone()];
        assert_eq!(grade(&entry), (Confidence::Medium, 1));
    }

    #[test]
    fn a_tool_beside_the_program_is_no_proof_of_what_was_shipped() {
        let q = Quillmark::new("beside", &[]);
        let snap = installed_under(vec![q.base.to_path_buf()], Vec::new());
        for file in ["drawing.blend", "notes.db"] {
            fs::write(q.path(file), "x").unwrap();
        }
        fs::remove_file(q.path("quillmark.exe")).unwrap();
        fs::write(q.path("quillmark.dll"), "x").unwrap();
        fs::write(q.path("mytool.exe"), "x").unwrap();
        // The program's own file is older than all of them.
        q.write("quillmark.dll", 30);
        let mut t = name_only_target_with("Quillmark", Some("Example Studio"), &snap);
        // As its entry told it: the test may run in a temp folder below AppData.
        t.program_folders = vec![q.path("")];
        let (conf, _, held) =
            look_into_unclaimed(&q.path(""), Some(&t), Confidence::High, String::new());
        assert_eq!(conf, Confidence::Medium);
        assert_eq!(held.own_files.len(), 3, "{:?}", held.own_files);
    }

    #[test]
    fn a_tool_in_the_recorded_folder_is_no_proof_of_what_was_shipped() {
        use std::os::windows::fs::FileTimesExt;
        let mut q = Quillmark::new("recorded_tool", &["sea.pak"]);
        let put = |q: &Quillmark, file: &str, days: u64| {
            q.write(file, days);
            let file = fs::OpenOptions::new().write(true).open(q.path(file));
            let at = std::time::Duration::from_secs(1_700_000_000 - days * 86_400);
            let made = fs::FileTimes::new().set_created(std::time::UNIX_EPOCH + at);
            file.unwrap().set_times(made).unwrap();
        };
        put(&q, "quillmark.exe", 300);
        put(&q, "sea.pak", 300);
        put(&q, "mytool.exe", 1);
        assert_eq!(q.install_folder().0, Confidence::High);
        put(&q, "drawing.blend", 1);
        put(&q, "notes.db", 1);
        let (conf, why) = q.install_folder();
        assert_eq!(conf, Confidence::Medium, "{why}");
        // Both came at once, so either may be the one that is named.
        assert!(why.contains(" and 1 more"), "{why}");
        // The program itself gone, as after its uninstaller.
        fs::remove_file(q.path("quillmark.exe")).unwrap();
        assert_eq!(q.install_folder().0, Confidence::Medium);
    }

    /// What the scan makes of the folder at `loc`, and what is said before the uninstaller runs.
    fn told(p: &Program, snap: &Snapshot, loc: &Path) -> (Confidence, Option<String>) {
        let t = build_target_with(p, snap);
        let found = scan_filesystem(&t, snap);
        let item = found
            .iter()
            .find(|l| system::path_under(loc, Path::new(&l.path)));
        let item = item.unwrap_or_else(|| panic!("{found:?}"));
        let line = may_hold_own_files(&t).map(|(_, file)| file.unwrap_or_default());
        (item.confidence, line)
    }

    #[test]
    fn whatever_the_entry_records_a_folder_with_a_persons_file_is_not_sure() {
        let q = Quillmark::new("records", &["uninstall.exe"]);
        let uninstall = q.path("uninstall.exe").display().to_string();
        let studio = q.base.join("Example Studio");
        let recorded = [
            // The vendor's folder, where another program lies too.
            (studio.clone(), true),
            // One that is gone, as the program was moved.
            (q.base.join("Before").join("Quillmark"), false),
            // The folder of all programs.
            (q.base.to_path_buf(), false),
        ];
        fs::create_dir_all(studio.join("Lumen").join("bin")).unwrap();
        fs::write(studio.join("Lumen").join("bin").join("lumen.exe"), "x").unwrap();
        fs::write(studio.join("Lumen").join("lumen.dat"), "x").unwrap();
        for (folder, shared) in recorded {
            let at = folder.display().to_string();
            let (mut p, _) = no_folder_recorded(&q, &format!("\"{uninstall}\""));
            p.install_location = Some(at.clone());
            let lumen = studio.join("Lumen").display().to_string();
            let mut programs = vec![p.clone()];
            if shared {
                programs.push(located_as("Lumen", "Brightway", &lumen));
            }
            let snap = || installed_under(vec![q.base.to_path_buf()], programs.clone());
            // Nothing of the other program is told as a person's.
            assert_eq!(
                told(&p, &snap(), &q.path("")),
                (Confidence::High, None),
                "{at}"
            );
            q.write("plan.odt", 1);
            let (conf, line) = told(&p, &snap(), &q.path(""));
            assert_eq!(conf, Confidence::Medium, "{at}");
            assert!(line.is_some_and(|l| l.ends_with("plan.odt")), "{at}");
            fs::remove_file(q.path("plan.odt")).unwrap();
        }
    }

    #[test]
    fn of_two_folders_with_the_name_the_one_with_a_persons_file_is_not_sure() {
        let q = Quillmark::new("two", &[]);
        let roots = [q.base.join("first"), q.base.join("second")];
        let locs = roots
            .each_ref()
            .map(|r| r.join("Example Studio").join("Quillmark"));
        for loc in &locs {
            fs::create_dir_all(loc).unwrap();
            fs::write(loc.join("quillmark.exe"), "x").unwrap();
        }
        let (p, _) = no_folder_recorded(&q, "MsiExec.exe /X{6A1F0E52-0000-0000-0000-000000000000}");
        let snap = || installed_under(roots.to_vec(), vec![p.clone()]);
        assert_eq!(told(&p, &snap(), &locs[1]), (Confidence::High, None));
        fs::write(locs[1].join("plan.odt"), "x").unwrap();
        let named = Some("plan.odt".to_string());
        assert_eq!(told(&p, &snap(), &locs[1]), (Confidence::Medium, named));
        assert_eq!(told(&p, &snap(), &locs[0]).0, Confidence::High);
    }

    #[test]
    fn what_came_with_the_program_is_known_after_its_uninstaller_in_every_sure_folder() {
        // The entry records the vendor's folder, so the program's own is sure by its name alone.
        let q = Quillmark::new("remembered", &["shapes.dat"]);
        let studio = q.base.join("Example Studio");
        fs::create_dir_all(studio.join("Lumen")).unwrap();
        let (mut p, _) =
            no_folder_recorded(&q, "MsiExec.exe /X{6A1F0E52-0000-0000-0000-000000000000}");
        p.install_location = Some(studio.display().to_string());
        let lumen = located_as(
            "Lumen",
            "Brightway",
            &studio.join("Lumen").display().to_string(),
        );
        let snap = installed_under(vec![q.base.to_path_buf()], vec![p.clone(), lumen]);
        let mut t = build_target_with(&p, &snap);
        let mut sure = |snap: &Snapshot| {
            as_it_is_now(&mut t);
            let found = scan_filesystem(&t, snap);
            let item = found.iter().find(|l| Path::new(&l.path) == q.path(""));
            item.unwrap_or_else(|| panic!("{found:?}")).confidence
        };
        assert_eq!(sure(&snap), Confidence::High);
        fs::remove_file(q.path("quillmark.exe")).unwrap();
        assert_eq!(sure(&snap), Confidence::High);
        // One that came while the uninstaller ran is nobody's to take.
        q.write("drawing.qmk", 0);
        assert_eq!(sure(&snap), Confidence::Medium);
    }

    #[test]
    fn a_folder_no_entry_records_is_asked_about_for_a_persons_file() {
        let q = Quillmark::new("unrecorded", &[]);
        let ways = uninstallers(&q);
        for way in &ways {
            assert_eq!(sure_of_its_folder(&q, way), Confidence::High, "{way}");
        }
        q.write("plan.odt", 1);
        for way in &ways {
            assert_eq!(sure_of_its_folder(&q, way), Confidence::Medium, "{way}");
        }
    }

    #[test]
    fn a_persons_file_is_named_where_no_entry_records_the_folder() {
        let q = Quillmark::new("unrecorded_said", &[]);
        let ways = uninstallers(&q);
        let said = |way: &str| {
            let (p, snap) = no_folder_recorded(&q, way);
            may_hold_own_files(&build_target_with(&p, &snap)).map(|(_, file)| file)
        };
        for way in &ways {
            assert_eq!(said(way), None, "{way}");
        }
        q.write("plan.odt", 1);
        for way in &ways {
            assert_eq!(said(way), Some(Some("plan.odt".to_string())), "{way}");
        }
        // Where installers keep their own files nothing is a person's.
        let cache = q.base.join("Package Cache").join("{6A1F}");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("state.rsm"), "x").unwrap();
        fs::write(cache.join("setup.exe"), "x").unwrap();
        let mut p = listed("Lumen", "Lumen", None);
        p.uninstall_string = Some(format!("\"{}\"", cache.join("setup.exe").display()));
        let snap = installed_under(vec![q.base.to_path_buf()], vec![p.clone()]);
        assert_eq!(may_hold_own_files(&build_target_with(&p, &snap)), None);
    }

    #[test]
    fn a_persons_file_is_named_in_a_folder_another_program_lies_in() {
        let q = Quillmark::new("shared_said", &[]);
        q.write("plan.odt", 1);
        q.write(r"Lumen\lumen.exe", 10);
        let loc = |file: &str| q.path(file).display().to_string();
        let p = located_as("Quillmark", "Example Studio", &loc(""));
        let other = located_as("Lumen", "Brightway", &loc("Lumen"));
        let snap = installed_under(vec![q.base.to_path_buf()], vec![p.clone(), other]);
        let t = build_target_with(&p, &snap);
        // The folder still proves nothing.
        assert_eq!(t.install_location, None);
        let (_, file) = may_hold_own_files(&t).expect("it is said");
        assert_eq!(file.as_deref(), Some("plan.odt"));
    }

    #[test]
    fn a_program_right_among_a_persons_files_is_told_before_its_uninstaller_runs() {
        let profile = env_dir("USERPROFILE").unwrap();
        let said = |dir: &Path| {
            let p = located_as("Quillmark", "Example Studio", &dir.display().to_string());
            let t = build_target_with(&p, &installed(vec![p.clone()]));
            assert_eq!(t.install_location, None);
            may_hold_own_files(&t)
        };
        for dir in [profile.join("Documents"), profile.clone()] {
            assert_eq!(said(&dir), Some((dir, None)));
        }
        // Where all programs are installed it would say nothing true of this one.
        assert_eq!(said(&program_files()), None);
    }

    #[test]
    fn the_file_changed_last_is_named_with_how_many_more() {
        let mut q = Quillmark::new("latest", &[]);
        q.write(r"Docs\manual.pdf", 20);
        q.write("zebra.xlsx", 5);
        q.write("thesis.docx", 1);
        as_it_is_now(&mut q.target);
        let (_, file) = may_hold_own_files(&q.target).expect("it is said");
        assert_eq!(file.as_deref(), Some("thesis.docx and 2 more"));
    }

    #[test]
    fn a_persons_file_in_the_install_folder_is_named_before_the_uninstaller_runs() {
        let q = Quillmark::new("warned", &[r"help\index.html"]);
        assert_eq!(may_hold_own_files(&q.target), None);
        let mut q = Quillmark::new("warned_plan", &[]);
        q.write("plan.odt", 1);
        let found = Some((q.path(""), Some("plan.odt".to_string())));
        assert_eq!(may_hold_own_files(&q.target), found);
        // The uninstaller runs in a folder named otherwise too.
        q.target.display_name = "Lumen".to_string();
        assert_eq!(may_hold_own_files(&q.target), found);
    }

    #[test]
    fn an_install_folder_among_a_persons_files_or_too_big_to_read_is_asked_about() {
        let q = Quillmark::new("among", &[r"help\index.html"]);
        let loc = q.path("");
        let look = |persons: &[PathBuf], most| look_into(&loc, &q.target, None, persons, most);
        assert_eq!(look(&[], 100).reason(), None);
        assert!(look(&[q.base.to_path_buf()], 100).reason().is_some());
        assert_eq!(look(&[q.base.join("Else")], 100).reason(), None);
        assert!(look(&[], 2).reason().unwrap().contains("too many"));
        let gone = look_into(&loc.join("gone"), &q.target, None, &[], 100);
        assert_eq!(gone.reason(), None);
    }

    #[test]
    fn the_folders_a_person_keeps_files_in_are_known() {
        let profile = env_dir("USERPROFILE").unwrap();
        let folders = system::persons_folders();
        for name in guards::PERSONS_FOLDERS {
            let folder = profile.join(name).join("Quillmark");
            assert!(within_any(&folder, &folders), "{name}");
        }
        assert!(!within_any(
            &profile.join("AppData").join("Quillmark"),
            &folders
        ));
    }

    #[test]
    fn a_folder_in_the_install_folder_that_cannot_be_read_is_asked_about() {
        let q = Quillmark::new("unreadable", &[r"help\index.html"]);
        let help = q.path("help");
        let user = std::env::var("USERNAME").unwrap();
        let rights = |args: [&str; 2]| {
            let done = std::process::Command::new("icacls")
                .arg(&help)
                .args(args)
                .output()
                .unwrap();
            assert!(done.status.success(), "{done:?}");
        };
        rights(["/deny", &format!("{user}:(RD)")]);
        let look = look_into(&q.path(""), &q.target, None, &[], 100);
        rights(["/remove:d", &user]);
        assert!(look.reason().unwrap().contains("cannot be read"));
    }

    #[test]
    fn the_folders_of_the_programs_entry_are_its_own() {
        let mut q = Quillmark::new("entry", &[]);
        q.target.version = Some("1.0.9".to_string());
        q.target.entry_folders = vec![q.path("bin"), q.base.join("Else")];
        let folders = ["bin", "app-1.0.9", "app-1.0.8", "My Tools"].map(String::from);
        let own: Vec<String> = own_folders_below(&q.path(""), &q.target, &folders)
            .into_iter()
            .collect();
        assert_eq!(own, ["", "app-1.0.8", "app-1.0.9", "bin"]);
    }

    /// A test's own folder right below `%LOCALAPPDATA%`, where programs keep
    /// their folders, removed when the test ends, passed or failed.
    struct LocalDir(PathBuf);

    impl LocalDir {
        fn new(name: &str) -> LocalDir {
            let path = env_dir("LOCALAPPDATA")
                .expect("LOCALAPPDATA")
                .join(format!("{name}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            LocalDir(path)
        }
    }

    impl Drop for LocalDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for LocalDir {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    #[test]
    fn a_product_key_keeps_the_hosts_other_programs_registered_in_it() {
        let root = TestKey(format!(
            r"Software\OxidizeProductKeyTest{}",
            std::process::id()
        ));
        let files = crate::backup::TestDir::new("oxidize_product_key_test");
        let manifest = files.join("Other Tool").join("org.other.helper.json");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(&manifest, "{}").unwrap();

        // The browser's key under its vendor's, with a host another program
        // registered in it next to the browser's own host and settings.
        let browser = format!(r"{}\Brightway\Lumen", root.0);
        set_test_value(
            &format!(r"{browser}\NativeMessagingHosts\org.other.helper"),
            "",
            &manifest.display().to_string(),
        );
        set_test_value(
            &format!(r"{browser}\NativeMessagingHosts\com.brightway.lumen"),
            "",
            "lumen-host.json",
        );
        set_test_value(
            &format!(r"{browser}\PreferenceMACs\Default"),
            "homepage",
            "0A1B",
        );

        let t = name_target("Lumen", Some("Brightway LLC"));
        // Whether the vendor's key is taken as the vendor's or only looked
        // into, the other program's host stays.
        for vendor_alone in [false, true] {
            let mut out = Vec::new();
            scan_software_root(Hive::CurrentUser, &root.0, &t, vendor_alone, &mut out);
            assert_eq!(
                subpaths(&out),
                vec![
                    format!(r"{browser}\NativeMessagingHosts\com.brightway.lumen"),
                    format!(r"{browser}\PreferenceMACs"),
                ],
                "{vendor_alone}"
            );
        }

        // Without the other program's host, the browser's key goes whole.
        registry::delete_key_tree(
            Hive::CurrentUser,
            &format!(r"{browser}\NativeMessagingHosts\org.other.helper"),
        )
        .unwrap();
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &root.0, &t, false, &mut out);
        assert_eq!(subpaths(&out), vec![browser.clone()]);
    }

    #[test]
    fn a_longer_product_name_is_another_product() {
        let root = TestKey(format!(
            r"Software\OxidizeLongerNameTest{}",
            std::process::id()
        ));
        let vendor = format!(r"{}\Brightway", root.0);
        set_test_value(&format!(r"{}\Lumen for Testing", root.0), "usagestats", "1");
        set_test_value(
            &format!(r"{vendor}\Lumen for Testing\BLBeacon"),
            "version",
            "1.2",
        );
        set_test_value(&format!(r"{vendor}\Lumen\BLBeacon"), "version", "1.2");
        set_test_value(
            &format!(r"{vendor}\Lumen-Browser\BLBeacon"),
            "version",
            "1.2",
        );

        let mut t = name_target("Lumen", Some("Brightway LLC"));
        for vendor_alone in [false, true] {
            let mut out = Vec::new();
            scan_software_root(Hive::CurrentUser, &root.0, &t, vendor_alone, &mut out);
            assert_eq!(
                subpaths(&out),
                vec![format!(r"{vendor}\Lumen")],
                "{vendor_alone}"
            );
        }

        // The name its own install folder carries is the program's too.
        t.install_location = Some(program_files().join(r"Brightway\Lumen-Browser\Application"));
        for vendor_alone in [false, true] {
            let mut out = Vec::new();
            scan_software_root(Hive::CurrentUser, &root.0, &t, vendor_alone, &mut out);
            assert_eq!(
                subpaths(&out),
                vec![
                    format!(r"{vendor}\Lumen"),
                    format!(r"{vendor}\Lumen-Browser")
                ],
                "{vendor_alone}"
            );
        }
    }

    #[test]
    fn a_file_in_another_programs_folder_is_theirs() {
        // A test tool's own copies of the browser, one there and two gone,
        // in its folder below `%LOCALAPPDATA%`.
        let tools = LocalDir::new("OxidizeOthersFolderTest");
        let there = tools.join(r"lumen-1243\lumen-win64\lumen.exe");
        fs::create_dir_all(there.parent().unwrap()).unwrap();
        fs::write(&there, "MZ").unwrap();
        let gone = tools.join(r"lumen-1234\lumen-win64\lumen.exe");
        let shell = tools.join(r"lumen_headless_shell-1234\lumen-headless-shell.exe");

        let mut t = name_target("Lumen", Some("Brightway LLC"));
        for round in ["by name", "with its install record"] {
            for exe in [&there, &gone, &shell] {
                let name = exe.file_name().unwrap().to_str().unwrap();
                let hit = match_exe_item(name, Some(exe), &t);
                assert!(hit.is_none(), "{round}, {}: {hit:?}", exe.display());
                assert!(!path_names_product(exe, &t), "{round}, {}", exe.display());
            }
            t.install_location = Some(program_files().join(r"Brightway\Lumen\Application"));
            t.exe_names = vec!["lumen.exe".to_string()];
        }

        // A folder of the program's own name in there is the program's, as a
        // game's folder in a store's library is the game's.
        let own = tools.join(r"library\common\Lumen\lumen.exe");
        assert!(path_names_product(&own, &t));
        // So is that folder once it is gone, even with nothing below it.
        let own_folder = tools.join(r"library\common\Lumen");
        assert!(path_names_product(&own_folder, &t));
        assert!(matches!(
            match_exe_item("lumen.exe", Some(&own), &t),
            Some((Confidence::Medium, _))
        ));
        // A path into the vendor's folder that is gone still names it.
        let t = name_target("Lumen", Some("Brightway LLC"));
        let vendors = program_files().join(r"Brightway\Lumen\lumen.exe");
        assert!(path_names_product(&vendors, &t));
    }

    #[test]
    fn a_folder_that_cannot_be_looked_at_is_not_a_gone_one() {
        let store = LocalDir::new("OxidizeUnreadFolderTest");
        let circle = system::tests::circle(&store.join("library"));
        let own = store.join(r"library\Lumen Browser");
        let t = name_target("Lumen Browser", Some("Brightway LLC"));
        // Gone, a folder of the program's name in a store's library was the program's.
        assert!(!in_others_folder(&own.join("lumen.exe"), &t));
        // There but not to be looked into, it is still the store's.
        system::tests::junction_unchecked(&own, &circle);
        assert!(in_others_folder(&own.join("lumen.exe"), &t));
    }

    /// `p` with each part that has a short 8.3 name written that way.
    fn short_name(p: &Path) -> PathBuf {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;
        let wide: Vec<u16> = p
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut buf = vec![0u16; 32_768];
        let n = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
        assert!(
            n > 0 && n < buf.len(),
            "{}: {}",
            p.display(),
            std::io::Error::last_os_error()
        );
        PathBuf::from(String::from_utf16_lossy(&buf[..n]))
    }

    #[test]
    fn a_short_path_is_read_by_its_long_names() {
        // The program's own folder in a test tool's library below
        // `%LOCALAPPDATA%`, written with the short names Windows keeps for
        // long ones, as a record made from a short `%TEMP%` holds it.
        let tools = LocalDir::new("OxidizeShortPathTest");
        let own = tools.join(r"library\common\Lumen Browser\lumen.exe");
        fs::create_dir_all(own.parent().unwrap()).unwrap();
        fs::write(&own, "MZ").unwrap();
        let short = short_name(&own);
        assert_ne!(short, own, "no short names on this volume");

        // A folder of the program's name that is there in another tool's
        // folder is that tool's, read from either form.
        let mut t = name_target("Lumen Browser", Some("Brightway LLC"));
        assert!(in_others_folder(&own, &t));
        assert!(in_others_folder(&short, &t), "{}", short.display());
        assert!(!path_names_product(&short, &t), "{}", short.display());
        // Recorded as the program's install folder, it is the program's.
        t.install_location = Some(own.parent().unwrap().to_path_buf());
        assert!(path_names_product(&own, &t));
        assert!(path_names_product(&short, &t), "{}", short.display());
        assert!(!in_others_folder(&short, &t), "{}", short.display());

        // The same root and the same folder names below it, from either side.
        let roots = install_roots();
        assert_eq!(below_root(&short, &roots), below_root(&own, &roots));
        let short_tools = short_name(&tools);
        assert_eq!(
            below_root(&own, std::slice::from_ref(&short_tools)).map(|(_, s)| s),
            Some(
                ["library", "common", "Lumen Browser", "lumen.exe"]
                    .map(String::from)
                    .to_vec()
            )
        );
        assert!(system::path_under(&short, &tools));
        assert!(system::path_under(&own, &short_tools));
    }

    #[test]
    fn a_short_install_folder_is_shared_with_the_installs_in_it() {
        // A vendor folder that another program is installed in, recorded
        // with short names on one side and long names on the other.
        let tools = LocalDir::new("OxidizeShortSharedTest");
        let loc = tools.join(r"Brightway Software");
        let other = loc.join(r"Lumen Updater Service");
        fs::create_dir_all(&other).unwrap();
        let short_loc = short_name(&loc);
        let short_other = short_name(&other);
        assert_ne!(short_loc, loc, "no short names on this volume");

        let t = name_target("Lumen Browser", Some("Brightway LLC"));
        assert!(shared_install_folder(
            &loc,
            &t,
            std::slice::from_ref(&other),
            &[]
        ));
        assert!(
            shared_install_folder(&short_loc, &t, std::slice::from_ref(&other), &[]),
            "{}",
            short_loc.display()
        );
        assert!(
            shared_install_folder(&loc, &t, std::slice::from_ref(&short_other), &[]),
            "{}",
            short_other.display()
        );
    }

    #[test]
    fn an_install_folder_written_as_windows_reads_it_is_shared_with_the_installs_in_it() {
        // The vendor folder with a trailing dot or space, or the extended-length
        // prefix, on one side: Windows reads each as the same folder.
        let loc = PathBuf::from(r"C:\Program Files\Brightway Software");
        let other = loc.join("Lumen Updater Service");
        let t = name_target("Lumen Browser", Some("Brightway LLC"));
        for written in [
            r"C:\Program Files\Brightway Software.",
            r"C:\Program Files\Brightway Software ",
            r"C:\Program Files\Brightway Software. .",
            r"C:\Program Files.\Brightway Software",
            r"\\?\C:\Program Files\Brightway Software",
            r"\\?\c:\program files\brightway software\",
            r"\\.\C:\Program Files\Brightway Software",
            r"\\.\C:\Program Files\Brightway Software.",
        ] {
            let written = Path::new(written);
            assert!(
                shared_install_folder(written, &t, std::slice::from_ref(&other), &[]),
                "{}",
                written.display()
            );
        }
        for written in [
            r"C:\Program Files\Brightway Software\Lumen Updater Service.",
            r"\\?\C:\Program Files\Brightway Software\Lumen Updater Service ",
            r"\\.\C:\Program Files\Brightway Software\Lumen Updater Service",
            r"\\.\c:\program files\brightway software\lumen updater service. ",
        ] {
            assert!(
                shared_install_folder(&loc, &t, &[PathBuf::from(written)], &[]),
                "{written}"
            );
        }
        assert!(shared_install_folder(
            Path::new(r"\\fileserver\apps\Brightway Software"),
            &t,
            &[PathBuf::from(
                r"\\?\UNC\fileserver\apps\Brightway Software\Lumen Updater Service"
            )],
            &[]
        ));
        let unc = Path::new(r"\\fileserver\apps\Brightway Software");
        assert!(shared_install_folder(
            unc,
            &t,
            &[PathBuf::from(
                r"\\.\UNC\fileserver\apps\Brightway Software\Lumen Updater Service"
            )],
            &[]
        ));
        assert!(shared_install_folder(
            Path::new(r"\\.\UNC\fileserver\apps\Brightway Software."),
            &t,
            &[unc.join("Lumen Updater Service")],
            &[]
        ));
        // Read that way, another folder stays another folder.
        assert!(!shared_install_folder(
            Path::new(r"C:\Program Files\Brightway."),
            &t,
            std::slice::from_ref(&other),
            &[]
        ));
        assert!(!shared_install_folder(
            Path::new(r"C:\Program Files\Brightway Software\..\Lumen"),
            &t,
            std::slice::from_ref(&other),
            &[]
        ));
    }

    #[test]
    fn a_file_or_folder_there_named_like_the_program_in_anothers_folder_is_theirs() {
        // Another tool's own file and folder that carry the program's name.
        let tools = LocalDir::new("OxidizeNamedLikeTest");
        let file = tools.join(r"data\Lumen");
        let folder = tools.join("Lumen");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "x").unwrap();
        fs::create_dir_all(&folder).unwrap();
        let t = name_target("Lumen", Some("Brightway LLC"));
        for p in [&file, &folder] {
            assert!(!path_names_product(p, &t), "{}", p.display());
        }
        // A program named like a file, extension and all: that file is theirs.
        let script = tools.join(r"lib\lumen.js");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, "x").unwrap();
        let js = name_target("Lumen.js", Some("Brightway LLC"));
        assert!(!path_names_product(&script, &js));
        // What is in that folder is theirs too, there or gone.
        let plugin = folder.join("plugin.dll");
        fs::write(&plugin, "MZ").unwrap();
        for p in [plugin, folder.join(r"old\plugin.dll")] {
            assert!(!path_names_product(&p, &t), "{}", p.display());
        }
        // Once a folder of that name is gone, it and what was in it are the
        // program's, as a game's gone folder in a store's library is.
        for gone in [r"old\Lumen", r"old\Lumen\plugin.dll"] {
            assert!(path_names_product(&tools.join(gone), &t), "{gone}");
        }
    }

    #[test]
    fn a_vendor_key_naming_such_a_file_or_folder_of_anothers_stays() {
        let tools = LocalDir::new("OxidizeNamedLikeKeyTest");
        let folder = tools.join("Lumen");
        let script = tools.join(r"lib\lumen.js");
        let plugin = folder.join("plugin.dll");
        fs::create_dir_all(&folder).unwrap();
        fs::write(&plugin, "MZ").unwrap();
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, "x").unwrap();

        let id = std::process::id();
        for (program, value, there) in [
            ("Lumen", "DataDir", &folder),
            ("Lumen", "Plugin", &plugin),
            ("Lumen.js", "Script", &script),
        ] {
            let root = TestKey(format!(r"Software\OxidizeNamedLikeKeyTest{value}{id}"));
            let vendor = format!(r"{}\Brightway", root.0);
            set_test_value(&vendor, value, &format!("\"{}\"", there.display()));
            set_test_value(&format!(r"{vendor}\{program}"), "Theme", "dark");

            let t = name_target(program, Some("Brightway Corporation"));
            let mut out = Vec::new();
            scan_software_root(Hive::CurrentUser, &root.0, &t, true, &mut out);
            assert_eq!(subpaths(&out), vec![format!(r"{vendor}\{program}")]);
        }
    }

    #[test]
    fn a_vendor_folder_keeps_the_other_channels_and_installs_in_it() {
        // The program's folder next to a test build's, a channel's that is
        // installed and one that is not, each with a profile in it.
        let root = crate::backup::TestDir::new("oxidize_channel_folder_test");
        for dir in [
            r"Brightway\Lumen\User Data",
            r"Brightway\Lumen for Testing\User Data",
            r"Brightway\Lumen Beta\Application",
            r"Brightway\Lumen Beta\User Data",
            r"Brightway\Lumen Canary\User Data",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let beta = root.join(r"Brightway\Lumen Beta\Application");
        let mut t = name_target("Lumen", Some("Brightway LLC"));
        t.install_location = Some(program_files().join(r"Brightway\Lumen\Application"));

        for others in [vec![beta.clone()], vec![root.join(r"Brightway\Lumen Beta")]] {
            let mut out = Vec::new();
            scan_dir_children(&root, &t, &others, false, &fs_roots(), &mut out);
            let found: Vec<&str> = out.iter().map(|l| l.path.as_str()).collect();
            assert_eq!(
                found,
                [root.join(r"Brightway\Lumen").display().to_string()],
                "{}",
                others[0].display()
            );
        }

        // A folder of the program's own name that another program is
        // installed in is shared, so it stays whole.
        let updater = root.join(r"Brightway\Lumen\Updater");
        fs::create_dir_all(&updater).unwrap();
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[beta, updater], false, &fs_roots(), &mut out);
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn a_channel_build_leaves_the_stable_builds_folder_in_the_vendor_folder() {
        // The Beta is scanned. The stable build is installed elsewhere, so
        // its profile here holds no install, and its name is only part of
        // the Beta's.
        let root = crate::backup::TestDir::new("oxidize_mirror_folder_test");
        for dir in [
            r"Brightway\Lumen\User Data",
            r"Brightway\Brightway Lumen\User Data",
            r"Brightway\Lumen Beta\User Data",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut t = name_target("Lumen Beta", Some("Brightway LLC"));
        t.install_location = Some(program_files().join(r"Brightway\Lumen Beta\Application"));
        let stable = program_files().join(r"Brightway\Lumen\Application");
        let programs = [
            listed("Lumen Beta", "lumen-beta", Some("Brightway LLC")),
            listed("Lumen", "lumen", Some("Brightway LLC")),
            listed("Quillmark", "quillmark", None),
        ];
        t.shorter_namesakes = shorter_namesakes(&t, &programs);
        assert_eq!(t.shorter_namesakes, vec![vec!["lumen".to_string()]]);

        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[stable], false, &fs_roots(), &mut out);
        let found: Vec<&str> = out.iter().map(|l| l.path.as_str()).collect();
        assert_eq!(
            found,
            [root.join(r"Brightway\Lumen Beta").display().to_string()]
        );

        // The vendor key's children are judged by the same rule.
        assert!(key_names_product("Lumen", &t).is_none());
        assert!(key_names_product("Brightway Lumen", &t).is_none());
        assert!(key_names_product("Lumen Beta", &t).is_some());
    }

    fn lumen_root(name: &str) -> crate::backup::TestDir {
        let root = crate::backup::TestDir::new(name);
        for dir in ["Lumen", "Brightway Lumen", "Lumen Beta"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("Lumen.lnk"), b"").unwrap();
        root
    }

    fn found_names(out: &[Leftover]) -> Vec<String> {
        let mut names: Vec<String> = out
            .iter()
            .map(|l| {
                Path::new(&l.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_channel_build_leaves_the_stable_builds_folders_and_shortcut_in_a_root() {
        let root = lumen_root("oxidize_root_namesake_test");
        let mut t = name_target("Lumen Beta", Some("Brightway LLC"));
        t.install_location = Some(program_files().join(r"Brightway\Lumen Beta\Application"));
        let programs = [
            listed("Lumen Beta", "lumen-beta", Some("Brightway LLC")),
            listed("Lumen", "lumen", Some("Brightway LLC")),
        ];
        t.shorter_namesakes = shorter_namesakes(&t, &programs);
        assert_eq!(t.shorter_namesakes, vec![vec!["lumen".to_string()]]);

        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        assert_eq!(found_names(&out), ["Lumen Beta"]);
    }

    #[test]
    fn a_program_installed_alone_keeps_its_shorter_folders_and_shortcut_in_a_root() {
        let root = lumen_root("oxidize_root_alone_test");
        let mut t = name_target("Lumen Beta", Some("Brightway LLC"));
        t.install_location = Some(program_files().join(r"Brightway\Lumen Beta\Application"));
        assert!(t.shorter_namesakes.is_empty());

        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        assert_eq!(
            found_names(&out),
            ["Brightway Lumen", "Lumen", "Lumen Beta", "Lumen.lnk"]
        );
    }

    #[test]
    fn a_stable_build_named_with_its_vendor_keeps_its_folder_and_key() {
        // The stable build has no publisher and carries the vendor's word in its name.
        let root = crate::backup::TestDir::new("oxidize_vendor_namesake_test");
        for dir in [
            r"Brightway\Brightway Lumen\User Data",
            r"Brightway\Lumen Beta\User Data",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut t = name_target("Lumen Beta", Some("Brightway LLC"));
        t.install_location = Some(program_files().join(r"Brightway\Lumen Beta\Application"));
        let stable = program_files().join(r"Brightway\Lumen\Application");
        let programs = [
            listed("Lumen Beta", "lumen-beta", Some("Brightway LLC")),
            listed("Brightway Lumen", "lumen", None),
        ];
        t.shorter_namesakes = shorter_namesakes(&t, &programs);

        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[stable], false, &fs_roots(), &mut out);
        let found: Vec<&str> = out.iter().map(|l| l.path.as_str()).collect();
        assert_eq!(
            found,
            [root.join(r"Brightway\Lumen Beta").display().to_string()]
        );
        assert_eq!(t.shorter_namesakes, vec![vec!["lumen".to_string()]]);
        assert!(key_names_product("Brightway Lumen", &t).is_none());
        assert!(key_names_product("Lumen", &t).is_none());
        assert!(key_names_product("Lumen Beta", &t).is_some());
        assert!(key_names_product("Brightway Lumen Beta", &t).is_some());
    }

    #[test]
    fn programs_named_with_the_vendor_that_are_no_shorter_namesake_leave_the_key() {
        let mut t = name_target("Lumen Beta", Some("Brightway LLC"));
        let programs = [
            listed("Brightway Lumen Beta", "lumen-beta-user", None),
            listed("Brightway Lumen Studio", "lumen-studio", None),
        ];
        t.shorter_namesakes = shorter_namesakes(&t, &programs);
        assert!(t.shorter_namesakes.is_empty());
        for name in ["Lumen", "Lumen Beta", "Brightway Lumen Beta"] {
            assert!(key_names_product(name, &t).is_some(), "{name}");
        }
    }

    #[test]
    fn a_store_channel_build_leaves_the_stable_builds_folder_in_the_vendor_folder() {
        let root = crate::backup::TestDir::new("oxidize_store_namesake_test");
        for dir in [
            r"Brightway\Lumen\User Data",
            r"Brightway\Lumen Beta\User Data",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut app = crate::packages::fake::package("Brightway.LumenBeta", "Lumen Beta");
        app.publisher = Some("Brightway LLC".to_string());
        let stable = program_files().join(r"Brightway\Lumen\Application");
        let report = crate::commands::store_app_leftovers(&app, None, |t| {
            let mut out = Vec::new();
            scan_dir_children(
                &root,
                t,
                std::slice::from_ref(&stable),
                false,
                &fs_roots(),
                &mut out,
            );
            out
        });
        let found: Vec<&str> = report.items.iter().map(|l| l.path.as_str()).collect();
        assert_eq!(
            found,
            [root.join(r"Brightway\Lumen Beta").display().to_string()]
        );

        let t = crate::packages::scan_target(&app);
        for name in ["Lumen", "Brightway Lumen"] {
            assert!(key_names_product(name, &t).is_none(), "{name}");
        }
    }

    #[test]
    fn a_target_learns_the_installed_programs_named_with_part_of_its_name() {
        let beta = listed("Lumen Beta", "lumen-beta", Some("Brightway LLC"));
        let snap = Snapshot::with_programs(vec![
            beta.clone(),
            listed("Lumen", "lumen", Some("Brightway LLC")),
            listed("Lumen Beta", "lumen-beta-user", Some("Brightway LLC")),
        ]);
        let lumen = vec![vec!["lumen".to_string()]];
        assert_eq!(build_target_with(&beta, &snap).shorter_namesakes, lumen);
        let by_name = name_only_target_with("Lumen Beta", Some("Brightway LLC"), &snap);
        assert_eq!(by_name.shorter_namesakes, lumen);
        let alone = Snapshot::with_programs(vec![beta.clone()]);
        assert!(build_target_with(&beta, &alone)
            .shorter_namesakes
            .is_empty());
    }

    #[test]
    fn a_program_installed_alone_keeps_its_key_with_part_of_its_name() {
        let t = name_target("Lumen Studio", Some("Brightway LLC"));
        assert!(key_names_product("Lumen", &t).is_some());
    }

    #[test]
    fn a_vendor_key_holding_only_a_shorter_key_goes_whole_when_the_programs_file_has_that_name() {
        let root = TestKey(format!(
            r"Software\OxidizeShortVendor{}",
            std::process::id()
        ));
        let vendor = format!(r"{}\Brightway", root.0);
        set_test_value(&format!(r"{vendor}\Lumen"), "Theme", "dark");
        let mut t = name_target("Lumen Studio", Some("Brightway LLC"));
        let scan = |t: &ScanTarget| -> Vec<(String, Confidence)> {
            let mut out = Vec::new();
            scan_software_root(Hive::CurrentUser, &root.0, t, true, &mut out);
            out.iter()
                .map(|l| (l.subpath.clone().unwrap_or_default(), l.confidence))
                .collect()
        };
        // It may be the key of their product Lumen.
        assert_eq!(scan(&t), [(format!(r"{vendor}\Lumen"), Confidence::Low)]);
        t.exe_names = vec!["lumen.exe".to_string()];
        assert_eq!(scan(&t), [(vendor.clone(), Confidence::High)]);
    }

    #[test]
    fn a_top_level_key_with_part_of_the_programs_name_is_listed() {
        let root = TestKey(format!(r"Software\OxidizeShortTop{}", std::process::id()));
        set_test_value(&format!(r"{}\Lumen", root.0), "Theme", "dark");
        let t = name_target("Lumen Studio", Some("Brightway LLC"));
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &root.0, &t, true, &mut out);
        assert_eq!(subpaths(&out), vec![format!(r"{}\Lumen", root.0)]);
    }

    #[test]
    fn the_user_folder_counts_the_exact_name_and_nothing_else() {
        let t = name_target("Quillmark", None);
        let home = crate::backup::TestDir::new("oxidize_user_folder_test");
        for dir in [
            ".quillmark",
            "Quillmark",
            ".quillmark-backup",
            "Quillmark Notes",
            r".config\quillmark",
            r".config\quillmark-extra",
            r".config\other",
        ] {
            fs::create_dir_all(home.join(dir)).unwrap();
        }
        for file in [
            "quillmark.json",
            ".quillmark.toml",
            "quillmark.txt",
            "quillmark.docx",
            "quillmark-notes.json",
            r".config\quillmark.yaml",
            r".config\other.yaml",
        ] {
            fs::write(home.join(file), "x").unwrap();
        }

        let mut out = Vec::new();
        scan_user_folder(&home, &t, &[], &fs_roots(), &mut out);
        let mut found: Vec<(String, Confidence)> =
            out.iter().map(|l| (l.path.clone(), l.confidence)).collect();
        found.sort();
        let mut want: Vec<(String, Confidence)> = [
            (".quillmark", Confidence::Medium),
            (".quillmark.toml", Confidence::Medium),
            ("Quillmark", Confidence::Medium),
            ("quillmark.json", Confidence::Medium),
            (r".config\quillmark", Confidence::Medium),
            (r".config\quillmark.yaml", Confidence::Medium),
        ]
        .into_iter()
        .map(|(path, level)| (home.join(path).display().to_string(), level))
        .collect();
        want.sort();
        assert_eq!(found, want);

        // Only the name says whose they are: nothing here is sure to be ours.
        assert_eq!(out.len(), want.len());
        assert!(out.iter().all(|l| l.confidence == Confidence::Medium));
    }

    #[test]
    fn a_folder_of_the_programs_name_with_a_persons_files_is_never_taken_by_medium() {
        let t = name_target("Cloudnest", Some("Foo Works"));
        for holder in ["", ".config"] {
            for (file, conf) in [
                ("report.docx", Confidence::Low),
                ("notes.db", Confidence::Low),
                ("settings.json", Confidence::Medium),
            ] {
                let home = crate::backup::TestDir::new("oxidize_synced_folder");
                let dir = home.join(holder).join("Cloudnest");
                fs::create_dir_all(dir.join("Work")).unwrap();
                fs::write(dir.join("Work").join(file), "x").unwrap();
                let mut out = Vec::new();
                scan_user_folder(&home, &t, &[], &[], &mut out);
                assert_eq!(out.len(), 1, "{out:?}");
                assert_eq!(
                    out[0].confidence, conf,
                    "{holder} {file}: {}",
                    out[0].reason
                );
            }
        }
    }

    #[test]
    fn a_folder_on_the_desktop_with_a_persons_files_is_never_taken_by_medium() {
        let t = name_target("Cloudnest", Some("Foo Works"));
        let root = crate::backup::TestDir::new("oxidize_desktop_folder");
        let dir = root.join("Cloudnest");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.docx"), "x").unwrap();
        let grade = |desktop| {
            let place = Place {
                name_shared: false,
                desktop,
            };
            let mut out = Vec::new();
            scan_children(&root, &t, &[], place, &[], &mut out);
            out[0].confidence
        };
        assert_eq!(grade(true), Confidence::Low);
        assert_eq!(grade(false), Confidence::Medium);
    }

    #[test]
    fn a_folder_that_cannot_be_looked_through_is_not_taken_by_medium() {
        let home = crate::backup::TestDir::new("oxidize_synced_much");
        fs::create_dir_all(home.join("Cloudnest")).unwrap();
        let t = name_target("Cloudnest", Some("Foo Works"));
        let grade =
            |dir: &str| by_name_alone(&home.join(dir), &t, Confidence::Medium, String::new()).0;
        assert_eq!(grade("Cloudnest"), Confidence::Medium);
        fs::write(home.join("Cloudnest").join("film.mp4"), "x").unwrap();
        assert_eq!(grade("Cloudnest"), Confidence::Low);
    }

    #[test]
    fn the_user_folder_keeps_what_many_programs_share() {
        let home = crate::backup::TestDir::new("oxidize_user_shared_test");
        for name in USER_FOLDER_SHARED {
            fs::create_dir_all(home.join(format!(".{name}"))).unwrap();
            fs::create_dir_all(home.join(name)).unwrap();
        }
        for name in USER_FOLDER_SHARED {
            let t = name_target(name, None);
            let mut out = Vec::new();
            scan_user_folder(&home, &t, &[], &fs_roots(), &mut out);
            assert!(out.is_empty(), "{name}: {} found", out.len());
        }

        // A program installed inside a folder of the name keeps that folder.
        let t = name_target("Quillmark", None);
        let own = home.join(".quillmark");
        fs::create_dir_all(own.join("other")).unwrap();
        let mut out = Vec::new();
        scan_user_folder(&home, &t, &[own.join("other")], &fs_roots(), &mut out);
        assert!(out.is_empty(), "{} found", out.len());

        let profile = env_dir("USERPROFILE").unwrap();
        assert!(is_protected_path(&profile.join(".config")));
        assert!(!is_protected_path(
            &profile.join(".config").join("quillmark")
        ));
    }

    #[test]
    fn the_user_folder_keeps_a_folder_another_program_is_installed_as() {
        let home = crate::backup::TestDir::new("oxidize_user_install_eq_test");
        let other = home.join(".quillmark");
        fs::create_dir_all(other.join("bin")).unwrap();
        let t = name_target("Quillmark", None);
        let mut out = Vec::new();
        scan_user_folder(
            &home,
            &t,
            std::slice::from_ref(&other),
            &fs_roots(),
            &mut out,
        );
        assert!(out.is_empty(), "{} found", out.len());
    }

    #[test]
    fn the_vendors_folders_go_whole_and_the_start_menu_folder_is_not_windows() {
        let t = player_target(Vec::new());
        let root = crate::backup::TestDir::new("oxidize_brand_test");
        // `AppData\Local\Brightway` holds a longer namesake; that does not
        // make it a family folder when nothing else carries the name.
        for dir in [
            r"Brightway\Crash Reports\brightway-player",
            r"Brightway\logs",
            r"Brightway\BrightwayPlayerInstaller",
            r"Other Vendor\Brightway",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        let found: Vec<(String, Confidence)> =
            out.iter().map(|l| (l.path.clone(), l.confidence)).collect();
        assert_eq!(
            found,
            [(
                root.join("Brightway").display().to_string(),
                Confidence::High
            )]
        );

        // The same for a scan by the word alone.
        let word = named("brightway", None);
        let mut out = Vec::new();
        scan_dir_children(&root, &word, &[], false, &fs_roots(), &mut out);
        assert!(out
            .iter()
            .any(|l| Path::new(&l.path) == root.join("Brightway")));
        drop(root);

        // The Start menu sits in `Microsoft\Windows`; a vendor's folder in it
        // is still the vendor's, and Windows' own folders still are not.
        if let Some(data) = env_dir("ProgramData") {
            let menu = data.join(r"Microsoft\Windows\Start Menu\Programs");
            assert!(!shared_dir(&menu.join("Brightway")));
            for windows in [
                "Windows PowerShell",
                "WindowsPowerShell",
                "Administrative Tools",
                "Accessibility",
                r"Brightway\Microsoft Tools",
            ] {
                assert!(shared_dir(&menu.join(windows)), "{windows}");
            }
            assert!(shared_dir(&data.join(r"Microsoft\Brightway")));
            assert!(shared_dir(&program_files().join(r"Common Files\Brightway")));
        }
        // Outside the Start menu nothing changes.
        assert!(!shared_dir(&program_files().join("WindowsTerminalTools")));
    }

    #[test]
    fn a_vendor_folder_something_runs_from_is_only_medium() {
        let dir = program_files().join("Brightway");
        let folder = || {
            vec![Leftover::fs(
                LeftoverKind::Directory,
                dir.clone(),
                Confidence::High,
                VENDOR_FOLDER,
                None,
                false,
            )]
        };
        let driver = dir.join(r"Driver\brightwaysvc.exe");
        let mut items = folder();
        demote_where_run(&mut items, &[driver.as_path()]);
        assert_eq!(items[0].confidence, Confidence::Medium);

        let elsewhere = program_files().join(r"Other Tool\svc.exe");
        let mut items = folder();
        demote_where_run(&mut items, &[elsewhere.as_path()]);
        assert_eq!(items[0].confidence, Confidence::High);
    }

    #[test]
    fn a_path_that_climbs_out_is_below_nothing() {
        let climbing = program_files().join(r"Brightway\..\Example\App");
        assert!(below_root(&climbing, &install_roots()).is_none());
        let snap = Snapshot::with_programs(vec![player()]);
        let t = build_target_from(&player(), Some(climbing), &[], &[], &snap);
        assert!(!t.install_vouched);
        assert_eq!(t.vendor_dir, None);
    }

    #[test]
    fn a_verbatim_name_with_a_trailing_dot_or_space_is_another_folder() {
        // Behind `\\?\` Windows keeps `Brightway.` as written, a folder apart
        // from `Brightway`, and a plain path to it would name the other one.
        let roots = install_roots();
        let verbatim =
            |tail: &str| PathBuf::from(format!(r"\\?\{}\{tail}", program_files().display()));
        for tail in [
            r"Brightway.\Versions\App",
            r"Brightway \Versions\App",
            r"Brightway. .\Versions\App",
            r"Brightway\Versions.\App",
        ] {
            let p = verbatim(tail);
            assert_ne!(
                norm_path_key(&p),
                norm_path_key(&program_files().join(tail.replace(['.', ' '], "")))
            );
            assert!(below_root(&p, &roots).is_none(), "{}", p.display());
        }
        let mut dotted = player();
        let loc = verbatim(&format!(r"Brightway.\Versions\{BUILD}"));
        dotted.install_location = Some(loc.to_string_lossy().into_owned());
        let snap = Snapshot::with_programs(vec![dotted.clone()]);
        let t = build_target_from(&dotted, Some(loc), &[], &[], &snap);
        assert_eq!(t.vendor_dir, None);
        // Without such a name the verbatim path is the plain one.
        let (root, segments) = below_root(&verbatim(r"Brightway\Versions\App"), &roots).unwrap();
        assert_eq!(
            norm_path_key(&root.join(&segments[0])),
            norm_path_key(&program_files().join("Brightway"))
        );
    }

    #[test]
    fn a_device_path_is_below_no_root() {
        // `\\.\UNC\server\share` has more parts than `\\server\share`, so the
        // names below a root would be counted from the wrong place.
        let roots = install_roots();
        for p in [
            PathBuf::from(format!(r"\\.\{}\Brightway\App", program_files().display())),
            PathBuf::from(r"\\.\UNC\fileserver\apps\Brightway\App"),
        ] {
            assert!(below_root(&p, &roots).is_none(), "{}", p.display());
        }
    }

    #[test]
    fn a_launchers_folder_is_not_the_brand_of_what_it_uninstalls() {
        // A game registered under the launcher's key, uninstalled by the
        // launcher from the launcher's folder, by another publisher.
        let launcher = program_files().join("Brightway");
        let mut game = vendor_program(
            "Tidewater Quest",
            "Brightway App 4417",
            &launcher,
            "BrightwayLauncher.exe",
        );
        game.install_location = None;
        game.publisher = Some("Harbor Games Ltd".to_string());
        assert_eq!(derive_brand(&game, None, &install_roots()), None);
        // With its own vendor's word in its name and publisher, that is its
        // brand, never the launcher's.
        game.publisher = Some("Tidewater Games Ltd".to_string());
        assert_eq!(
            derive_brand(&game, None, &install_roots()).as_deref(),
            Some("tidewater")
        );
    }

    #[test]
    fn a_store_app_of_the_vendor_keeps_the_vendors_folders() {
        let target = |apps: Vec<Package>| {
            let snap = Snapshot::with_programs(vec![player()]).with_store_apps(apps);
            build_target_from(&player(), Some(player_loc()), &[], &[], &snap)
        };
        let mut other = package("Other.Tool", "Other Tool");
        other.publisher = Some("Other Vendor".to_string());
        let t = target(vec![other]);
        assert!(t.brand_alone);
        assert!(is_brand_name("Brightway", &t));

        let mut studio = package("Brightway.Studio", "Brightway Studio");
        studio.publisher = Some("Brightway Corporation".to_string());
        let t = target(vec![studio]);
        assert_eq!(t.brand.as_deref(), Some("brightway"));
        assert!(!t.brand_alone);
        assert_eq!(t.vendor_dir, None);
        for name in ["Brightway", "Brightway Corporation"] {
            assert!(!is_brand_name(name, &t), "{name}");
        }

        // Only its identity carries the brand: still the vendor's.
        let mut sync = package("Brightway.Sync", "Sync");
        sync.publisher = None;
        sync.installed_path = None;
        assert!(!target(vec![sync.clone()]).brand_alone);

        // A sparse package is a program's identity, counted with the programs.
        let mut sparse = sync;
        sparse.is_sparse = true;
        assert!(target(vec![sparse]).brand_alone);
    }

    #[test]
    fn with_no_store_app_list_the_vendor_is_never_alone() {
        let snap = Snapshot::with_programs(vec![player()]).with_unlisted_store_apps();
        let t = build_target_from(&player(), Some(player_loc()), &[], &[], &snap);
        assert_eq!(t.brand.as_deref(), Some("brightway"));
        assert!(!t.brand_alone);
        assert_eq!(t.vendor_dir, None);
        assert!(!vendor_alone_in(&t, &snap));

        let listed = Snapshot::with_programs(vec![player()]).with_store_apps(Vec::new());
        let t = build_target_from(&player(), Some(player_loc()), &[], &[], &listed);
        assert!(t.brand_alone);
        assert!(vendor_alone_in(&t, &listed));
    }

    #[test]
    fn another_installed_product_of_the_vendor_keeps_the_vendors_folders() {
        // Its own build folder next to ours: ours is still ours, the vendor's
        // folder and everything named after the vendor stay.
        let studio_loc = program_files().join(r"Brightway\Versions\version-0aa1bb2cc3dd4ee5");
        let studio = vendor_program(
            "Brightway Studio",
            "brightway-studio",
            &studio_loc,
            "BrightwayStudioInstaller.exe",
        );
        let t = player_target(vec![studio.clone()]);
        assert_eq!(t.brand.as_deref(), Some("brightway"));
        assert!(!t.brand_alone);
        // The build folder may hold the other product's files without its
        // entry saying so: it is not vouched for either.
        assert!(!t.install_vouched);
        assert_eq!(own_install_folder(&t), None);
        assert_eq!(t.vendor_dir, None);
        for name in ["Brightway", "Brightway Corporation"] {
            assert!(!is_brand_name(name, &t), "{name}");
        }
        let studio_exe = studio_loc.join("BrightwayStudio.exe");
        assert!(match_exe_item("Brightway Studio", Some(studio_exe.as_path()), &t).is_none());
        assert!(!path_names_product(&studio_exe, &t));

        // Both in one build folder: that folder is not ours alone.
        let shared = vendor_program(
            "Brightway Studio",
            "brightway-studio",
            &player_loc(),
            "BrightwayStudioInstaller.exe",
        );
        let t = player_target(vec![shared]);
        assert!(!t.install_vouched);
        assert_eq!(own_install_folder(&t), None);
        assert_eq!(t.vendor_dir, None);

        // A folder with a longer namesake stays when another program carries
        // the name.
        let word = named("brightway", None);
        assert!(name_in_use(&word, &[studio]));
    }

    #[test]
    fn an_install_folder_without_a_drive_and_root_is_no_install_folder() {
        for recorded in [
            r"C:\",
            "C:",
            r"C:/",
            "Quillmark",
            r".\Quillmark",
            r"..\x",
            r#""C:\""#,
        ] {
            let mut p = player();
            p.install_location = Some(recorded.to_string());
            let t = built(&p);
            assert!(
                t.install_location.is_none(),
                "{recorded}: {:?}",
                t.install_location
            );
        }
        let mut p = player();
        p.install_location = Some(r#""D:\Games\Example Player\""#.to_string());
        let t = built(&p);
        assert_eq!(
            t.install_location.as_deref(),
            Some(Path::new(r"D:\Games\Example Player"))
        );
    }

    #[test]
    fn a_file_on_a_drive_that_is_not_there_is_not_missing() {
        // A letter Windows has no drive for, told without a probe that would reconnect a mapped drive.
        let used = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
        let Some(letter) = ('M'..='Z').find(|l| used & (1 << (*l as u8 - b'A')) == 0) else {
            return;
        };
        let t = name_target("Quillmark", Some("Example Studio"));
        let away = PathBuf::from(format!(r"{letter}:\Apps\Quillmark\quillmark.exe"));
        assert!(!exe_missing(&away));
        assert!(match_exe_item("Helper", Some(&away), &t).is_none());
        let gone = std::env::temp_dir().join(r"Quillmark\quillmark.exe");
        assert!(exe_missing(&gone));
    }

    #[test]
    fn one_vendor_name_starts_another_only_at_a_word() {
        assert!(same_vendor(
            "Example Studio",
            "Example Studio Games Pty Ltd"
        ));
        assert!(same_vendor("Example Studio Inc.", "EXAMPLE STUDIO"));
        assert!(same_vendor("ExampleStudio", "Example Studio"));
        assert!(same_vendor("ExampleStudio", "ExampleStudio Games"));
        assert!(!same_vendor("Quill", "Quillmark Systems"));
        assert!(!same_vendor("Quillmark Systems", "Quill"));
        assert!(!same_vendor("Inc.", "Quill Inc."));
        assert!(!same_vendor("", "Quill"));
    }

    #[test]
    fn a_shared_root_or_a_generic_name_vouches_for_nothing() {
        // Recorded as Program Files itself: protected, so not recorded at all.
        let mut at_root = player();
        at_root.install_location = Some(program_files().display().to_string());
        let t = build_target_with(&at_root, &Snapshot::with_programs(vec![at_root.clone()]));
        assert!(t.install_location.is_none());
        assert!(!t.install_vouched);
        assert_eq!(t.vendor_dir, None);

        // A general folder outside the install roots, named otherwise.
        let games = PathBuf::from(r"D:\Games");
        let mut general = player();
        general.install_location = Some(games.display().to_string());
        let snap = Snapshot::with_programs(vec![general.clone()]);
        let t = build_target_from(&general, Some(games), &[], &[], &snap);
        assert!(!t.install_vouched);
        assert_eq!(own_install_folder(&t), None);

        // A generic display name with a generic folder: no brand, no claim.
        let loc = program_files().join(r"Player\Versions").join(BUILD);
        let mut generic = vendor_program("Player", "player", &loc, "Setup.exe");
        generic.publisher = None;
        let snap = Snapshot::with_programs(vec![generic.clone()]);
        let t = build_target_from(&generic, Some(loc), &[], &[], &snap);
        assert_eq!(t.brand, None);
        assert!(!t.install_vouched);
        assert_eq!(t.vendor_dir, None);
        assert!(!is_brand_name("Player", &t));
    }

    /// A root like `Program Files`: a few hundred unrelated folders, the
    /// product's own folder, its vendor folder and a family folder.
    fn many_folders(name: &str, unrelated: usize) -> crate::backup::TestDir {
        let root = crate::backup::TestDir::new(name);
        for i in 0..unrelated {
            fs::create_dir_all(root.join(format!("Unrelated Tool {i}")).join("bin")).unwrap();
        }
        fs::create_dir_all(root.join("Tindral Notes")).unwrap();
        fs::create_dir_all(root.join("Quillhaven").join("Tindral Notes")).unwrap();
        fs::create_dir_all(root.join("Quillhaven").join("Other Product")).unwrap();
        fs::create_dir_all(root.join("Tindral Notes Kit").join("TindralNotes2")).unwrap();
        root
    }

    #[test]
    fn a_root_of_many_folders_yields_only_the_products_own() {
        let root = many_folders("oxidize_many_folders_test", 300);
        let target = name_target("Tindral Notes", Some("Quillhaven"));
        let mut out = Vec::new();
        scan_dir_children(&root, &target, &[], true, &fs_roots(), &mut out);
        let mut found: Vec<String> = out
            .iter()
            .map(|l| {
                Path::new(&l.path)
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        found.sort();
        assert_eq!(found, [r"Quillhaven\Tindral Notes", "Tindral Notes"]);
    }

    /// Times the walk of one large root. Run with
    /// `cargo test --lib many_folders_timing -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn many_folders_timing() {
        let root = many_folders("oxidize_many_folders_timing", 2000);
        let target = name_target("Tindral Notes", Some("Quillhaven"));
        let roots = fs_roots();
        let start = std::time::Instant::now();
        for _ in 0..20 {
            let mut out = Vec::new();
            scan_dir_children(&root, &target, &[], true, &roots, &mut out);
            assert_eq!(out.len(), 2);
        }
        eprintln!("20 walks of 2000 folders: {:?}", start.elapsed());
    }

    #[test]
    fn a_name_alone_is_never_high() {
        let t = name_target("Corvane Glide", Some("Corvane LLC"));
        for name in [
            "Corvane Glide",
            "Glide",
            "Corvane Glide Beta",
            "CorvaneGlide",
        ] {
            assert!(is_product_name(name, &t), "{name}");
            assert!(
                matches!(score_product(name, &t), Some((Confidence::Medium, _))),
                "{name}"
            );
            assert_ne!(
                folder_score(name, &t).map(|f| f.0),
                Some(Confidence::High),
                "{name}"
            );
        }
        // A version or an architecture beside the exact name is still it.
        assert!(is_exact_with_version("Corvane Glide 2.1", &t));
        assert!(is_exact_with_version("Glide x64", &t));
        assert!(!is_exact_with_version("Glide Pro", &t));
    }

    #[test]
    fn the_exact_name_in_the_publishers_folder_is_sure_and_nothing_less() {
        let root = crate::backup::TestDir::new("oxidize_publisher_proof_test");
        for dir in [
            r"Brightway\Lumen",
            r"Brightway\Lumen 2",
            r"Brightway\Lumen Pro",
            r"Brightway\Lumen Studio",
            "Lumen",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let conf = |out: &[Leftover], leaf: &str| {
            let want = root.join(leaf);
            out.iter()
                .find(|l| Path::new(&l.path) == want)
                .map(|l| l.confidence)
        };
        let lumen = name_target("Lumen", Some("Brightway"));
        let mut out = Vec::new();
        scan_dir_children(&root, &lumen, &[], false, &fs_roots(), &mut out);
        assert_eq!(conf(&out, r"Brightway\Lumen"), Some(Confidence::High));
        assert_eq!(conf(&out, r"Brightway\Lumen 2"), Some(Confidence::High));
        // A longer name under the publisher is another product's, at best Medium.
        for longer in [r"Brightway\Lumen Pro", r"Brightway\Lumen Studio"] {
            assert_ne!(conf(&out, longer), Some(Confidence::High), "{out:?}");
        }
        // Without the publisher's folder the name is all there is.
        assert_eq!(conf(&out, "Lumen"), Some(Confidence::Medium));

        // Installed twice: another entry has the name, so the folder proves nothing.
        let mut out = Vec::new();
        scan_dir_children(&root, &lumen, &[], true, &fs_roots(), &mut out);
        assert_eq!(conf(&out, r"Brightway\Lumen"), Some(Confidence::Medium));

        // A publisher other programs share proves the vendor, not the product.
        let mut shared = name_target("Lumen", Some("Brightway"));
        shared.vendor_is_shared = true;
        let mut out = Vec::new();
        scan_dir_children(&root, &shared, &[], false, &fs_roots(), &mut out);
        assert_ne!(conf(&out, r"Brightway\Lumen"), Some(Confidence::High));
    }

    #[test]
    fn the_bare_name_beside_another_installed_program_is_no_proof() {
        for (own, stays, theirs) in [
            ("Lumen Pro", "Lumen", vec!["Lumen"]),
            ("Lumen (x64)", "Lumen (x86)", vec!["Lumen", "Lumen x86"]),
            ("Lumen 3", "Lumen 3.5", vec!["Lumen 3.5"]),
            ("Lumen 2023 Pro", "Lumen 2023", vec!["Lumen 2023"]),
        ] {
            let stays = listed(stays, "stays", Some("Brightway"));
            let t = name_only_target_with(own, Some("Brightway"), &installed(vec![stays]));
            assert!(t.name_in_use, "{own}");
            assert!(is_exact_with_version(own, &t), "{own}");
            for name in theirs {
                assert!(!is_exact_with_version(name, &t), "{own}: {name}");
            }
        }
    }

    fn set_test_list(key: &str, name: &str, entries: &[String]) {
        let (k, _) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .create_subkey(key)
            .unwrap();
        k.set_value(name, &entries.to_vec()).unwrap();
    }

    #[test]
    fn a_list_value_or_a_doubled_separator_into_another_programs_folder_keeps_the_key() {
        let root = crate::backup::TestDir::new("oxidize_others_list_test");
        let studio_dir = root.join("Lumen Studio");
        fs::create_dir_all(&studio_dir).unwrap();
        let studio_exe = studio_dir.join("studio.exe");
        fs::write(&studio_exe, b"").unwrap();
        let keys = TestKey(format!(r"Software\OxidizeOthersList{}", std::process::id()));
        let lumen_key = format!(r"{}\Brightway\Lumen", keys.0);
        let mut studio = listed("Lumen Studio", "lumen-studio", Some("Brightway"));
        studio.install_location = Some(studio_dir.display().to_string());
        let mut t = name_only_target_with("Lumen", Some("Brightway"), &installed(vec![studio]));
        let in_program_files = program_files().join(r"Brightway\Lumen Studio");
        t.other_installs = vec![studio_dir.clone(), in_program_files];
        let exe = studio_exe.display().to_string();
        let plain = |s: &str| s.to_string();
        // A list value, the other program's file first, in the middle and last.
        for (i, entries) in [
            vec![exe.clone(), plain("theme=dark"), plain("1")],
            vec![plain("theme=dark"), exe.clone(), plain("1")],
            vec![plain("theme=dark"), plain("1"), exe.clone()],
        ]
        .iter()
        .enumerate()
        {
            let key = format!(r"{lumen_key}\Studio{i}");
            set_test_list(&key, "Paths", entries);
            assert!(
                names_others_file(Hive::CurrentUser, &key, &t),
                "{entries:?}"
            );
            assert!(holds_others(Hive::CurrentUser, &key, &t), "{entries:?}");
        }
        // Doubled separators, also with forward slashes, in quotes and with a variable.
        let doubled = exe.replace('\\', r"\\");
        let dir = studio_dir.display().to_string();
        for (i, data) in [
            doubled.clone(),
            format!("\"{doubled}\""),
            exe.replace('\\', "/"),
            exe.replace('\\', "//"),
            format!("\"{}\"", dir.replace('\\', "//")),
            format!(r"{}\\", dir.replace('\\', r"\\")),
            r"%ProgramFiles%\\Brightway\\Lumen Studio\\studio.exe".to_string(),
            r"%ProgramFiles%/Brightway//Lumen Studio".to_string(),
        ]
        .iter()
        .enumerate()
        {
            let key = format!(r"{lumen_key}\Doubled{i}");
            set_test_value(&key, "Path", data);
            assert!(names_others_file(Hive::CurrentUser, &key, &t), "{data}");
            let list = format!(r"{lumen_key}\DoubledList{i}");
            set_test_list(&list, "Paths", &[plain("x"), data.clone()]);
            assert!(names_others_file(Hive::CurrentUser, &list, &t), "{data}");
        }
        assert!(holds_others(Hive::CurrentUser, &lumen_key, &t));
        // A list of the user's own files, there and no program's, does not keep the program's key.
        let docs = root.join("Docs");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("a.lum"), b"").unwrap();
        let recent = format!(r"{lumen_key}\Recent");
        set_test_list(
            &recent,
            "Files",
            &[docs.join("a.lum").display().to_string()],
        );
        assert!(!names_others_file(Hive::CurrentUser, &recent, &t));
        // A doubled path into the program's own folder stays its own.
        let own = root.join("BWX").join("L5");
        let doubled_own = own
            .join("lumen.exe")
            .display()
            .to_string()
            .replace('\\', r"\\");
        assert!(system::path_under(Path::new(&doubled_own), &own));
    }

    #[test]
    fn a_value_inside_another_programs_folder_keeps_the_key() {
        let root = crate::backup::TestDir::new("oxidize_others_file_test");
        let studio_dir = root.join("Lumen Studio");
        fs::create_dir_all(&studio_dir).unwrap();
        let studio_exe = studio_dir.join("studio.exe");
        fs::write(&studio_exe, b"").unwrap();
        let keys = TestKey(format!(r"Software\OxidizeOthersFile{}", std::process::id()));
        let lumen_key = format!(r"{}\Brightway\Lumen", keys.0);
        let studio_key = format!(r"{lumen_key}\Studio");
        set_test_value(&studio_key, "Path", &studio_exe.display().to_string());
        let mut studio = listed("Lumen Studio", "lumen-studio", Some("Brightway"));
        studio.install_location = Some(studio_dir.display().to_string());
        let mut t = name_only_target_with("Lumen", Some("Brightway"), &installed(vec![studio]));
        t.other_installs = vec![studio_dir.clone()];
        // `Lumen Studio` carries the name, but the file is the installed program's.
        assert!(names_others_file(Hive::CurrentUser, &studio_key, &t));
        // So is its folder written as a plain value, and a file of it that is gone.
        let dir_key = format!(r"{lumen_key}\Dir");
        set_test_value(
            &dir_key,
            "InstallDir",
            &format!(r"{}\", studio_dir.display()),
        );
        assert!(names_others_file(Hive::CurrentUser, &dir_key, &t));
        let gone_key = format!(r"{lumen_key}\Gone");
        let gone = studio_dir.join("app-1.4.0").join("studio.exe");
        set_test_value(&gone_key, "Path", &format!("\"{}\"", gone.display()));
        assert!(names_others_file(Hive::CurrentUser, &gone_key, &t));
        assert!(holds_others(Hive::CurrentUser, &lumen_key, &t));
        assert!(key_proof(Hive::CurrentUser, &studio_key, &t).is_none());
    }

    #[test]
    fn a_second_copy_of_the_program_keeps_its_key() {
        let keys = TestKey(format!(r"Software\OxidizeTwin{}", std::process::id()));
        for leaf in ["Lumen", "Lumen 2023"] {
            set_test_value(&format!(r"{}\Brightway\{leaf}", keys.0), "theme", "dark");
        }
        let conf = |out: &[Leftover], leaf: &str| {
            let want = format!(r"{}\Brightway\{leaf}", keys.0);
            out.iter()
                .find(|l| {
                    l.subpath
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&want))
                })
                .map(|l| l.confidence)
        };
        // One copy per user, one per machine.
        let mut machine = listed("Lumen", "lumen", Some("Brightway"));
        machine.source = RegistrySource::new(Hive::LocalMachine, RegistryView::Native64);
        let t = name_only_target_with("Lumen", Some("Brightway"), &installed(vec![machine]));
        assert!(!is_exact_with_version("Lumen", &t));
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, false, &mut out);
        assert_ne!(conf(&out, "Lumen"), Some(Confidence::High), "{out:?}");
        // Lumen 2023 removed, Lumen 2024 installed: its own version still proves.
        let newer = listed("Lumen 2024", "lumen-2024", Some("Brightway"));
        let t = name_only_target_with("Lumen 2023", Some("Brightway"), &installed(vec![newer]));
        assert!(is_exact_with_version("Lumen 2023", &t));
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, false, &mut out);
        assert_eq!(conf(&out, "Lumen 2023"), Some(Confidence::High), "{out:?}");
    }

    #[test]
    fn another_copy_whose_name_is_not_nearly_equal_takes_the_exact_name() {
        // Each removed program beside the one that stays, both by Brightway.
        let target = |removed: &str, stays: &str| {
            let other = listed(stays, "stays", Some("Brightway"));
            name_only_target_with(removed, Some("Brightway"), &installed(vec![other]))
        };
        let by_rules = |name: &str, t: &ScanTarget| {
            rules::version_is_own(
                name,
                &t.display_name,
                t.name_in_use,
                &t.namesakes,
                &t.kin_namesakes,
                &t.publisher_tokens,
            )
        };
        for (removed, stays) in rules::OTHER_COPY_ROWS {
            let t = target(removed, stays);
            assert!(
                !is_exact_with_version("Lumen", &t),
                "{removed} beside {stays}"
            );
            assert_eq!(
                under_publisher("Lumen", &t, Confidence::Medium),
                Confidence::Medium,
                "{removed} beside {stays}"
            );
            if is_exact_product("Lumen", &t) {
                assert!(!by_rules("Lumen", &t), "{removed} beside {stays}");
            }
        }
        for (removed, stays) in rules::OWN_NAME_ROWS {
            let t = target(removed, stays);
            assert!(
                is_exact_with_version(removed, &t),
                "{removed} beside {stays}"
            );
            assert!(by_rules(removed, &t), "{removed} beside {stays}");
            assert_eq!(
                under_publisher(removed, &t, Confidence::Medium),
                Confidence::High,
                "{removed} beside {stays}"
            );
        }
        for (removed, stays) in rules::HELD_NAME_ROWS {
            let t = target(removed, stays);
            assert!(
                !is_exact_with_version(removed, &t),
                "{removed} beside {stays}"
            );
            assert_eq!(
                under_publisher(removed, &t, Confidence::Medium),
                Confidence::Medium,
                "{removed} beside {stays}"
            );
        }
        // Lumen.NET holds `Lumen`, a full stop cutting the words.
        let t = target("Lumen", "Lumen.NET");
        assert!(!is_exact_with_version("Lumen", &t));
    }

    #[test]
    fn a_namesake_written_with_accents_or_in_short_words_is_asked_about() {
        // Each removed program beside a made-up one that stays, both by Brightway.
        let target = |removed: &str, stays: &str| {
            let other = listed(stays, "stays", Some("Brightway"));
            name_only_target_with(removed, Some("Brightway"), &installed(vec![other]))
        };
        for (removed, stays) in [
            ("Lumen", "Lumén Studio"),
            ("Lumén", "Lumen Viewer"),
            ("Team", "Team Viewer"),
            ("Go", "Go Studio"),
            ("Go", "Go"),
            ("VR", "VR Studio"),
            ("VR", "Brightway VR"),
        ] {
            let t = target(removed, stays);
            assert_eq!(t.namesakes, [stays.to_string()], "{removed} beside {stays}");
            assert!(t.name_in_use, "{removed} beside {stays}");
            assert!(
                !is_exact_with_version(removed, &t),
                "{removed} beside {stays}"
            );
            assert_eq!(
                under_publisher(removed, &t, Confidence::Medium),
                Confidence::Medium,
                "{removed} beside {stays}"
            );
            // A brand proves nothing while another program has the name.
            let mut branded = t.clone();
            branded.brand = Some("brightway".to_string());
            branded.brand_alone = true;
            assert!(
                proving_brand(&branded).is_none(),
                "{removed} beside {stays}"
            );
        }
        // The install folder of `scan_filesystem` is not taken whole while the name is in use.
        let stays = [listed("Go Studio", "stays", Some("Brightway"))];
        assert!(name_in_use(&name_target("Go", Some("Brightway")), &stays));
        // Alone, or beside a program whose name holds the short name only inside a word, nobody is asked.
        assert!(
            name_only_target_with("Go", Some("Brightway"), &installed(Vec::new()))
                .namesakes
                .is_empty()
        );
        assert!(target("Go", "Google Chrome").namesakes.is_empty());
        assert!(target("VR", "Overdrive").namesakes.is_empty());
    }

    #[test]
    fn the_vendors_key_is_not_taken_whole_beside_a_namesake_written_with_accents() {
        let keys = TestKey(format!(r"Software\OxidizeAccentName{}", std::process::id()));
        set_test_value(&format!(r"{}\Brightway\Lumen", keys.0), "theme", "dark");
        let stays = listed("Lumén", "stays", None);
        let t = name_only_target_with("Lumen Pro", Some("Brightway"), &installed(vec![stays]));
        assert!(t.name_in_use);
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, true, &mut out);
        assert!(
            out.iter().all(|l| l.confidence != Confidence::High),
            "{out:?}"
        );
    }

    #[test]
    fn the_vendors_key_is_not_taken_whole_beside_a_short_accented_namesake_in_one_word() {
        let keys = TestKey(format!(
            r"Software\OxidizeShortAccent{}",
            std::process::id()
        ));
        let vendor = format!(r"{}\Brightway", keys.0);
        set_test_value(&format!(r"{vendor}\Zoé"), "theme", "dark");
        let zoe = listed("Zoé", "zoe", Some("Brightway"));
        let stays = listed("ZoéStudio", "stays", None);
        let t = build_target_with(&zoe, &installed(vec![zoe.clone(), stays]));
        assert!(t.name_in_use);
        let mut out = Vec::new();
        take_vendor_key(Hive::CurrentUser, &vendor, "Brightway", &t, &mut out);
        assert!(
            out.iter()
                .all(|l| l.subpath.as_deref() != Some(vendor.as_str())
                    || l.confidence != Confidence::High),
            "{out:?}"
        );
    }

    #[test]
    fn an_installer_entry_with_no_folder_keeps_the_vendors_key_at_medium() {
        let keys = TestKey(format!(r"Software\OxidizeFoldless{}", std::process::id()));
        let vendor = format!(r"{}\Brightway", keys.0);
        set_test_value(&format!(r"{vendor}\Lumen"), "theme", "dark");
        let lumen = listed("Lumen", "lumen", Some("Brightway"));
        // Alone, the vendor's key goes whole.
        let t = build_target_with(&lumen, &installed(vec![lumen.clone()]));
        assert!(!t.foldless_kin);
        let mut out = Vec::new();
        take_vendor_key(Hive::CurrentUser, &vendor, "Brightway", &t, &mut out);
        assert_eq!(out[0].confidence, Confidence::High, "{out:?}");
        // An installer entry of Brightway's that records no folder, by publisher or by name.
        for (name, publisher, hidden) in [
            ("Brightway Helper", Some("Brightway"), false),
            ("Lumen Codecs", None, false),
            ("Lumen Codecs", None, true),
        ] {
            let mut msi = listed(name, "{5F0E6C3A-0000-4000-8000-000000000001}", publisher);
            msi.is_windows_installer = true;
            msi.is_system_component = hidden;
            // An icon in Windows' own folder tells no folder either.
            msi.display_icon = Some(r"C:\Windows\Installer\{5F0E6C3A}\icon.ico".to_string());
            let t = build_target_with(&lumen, &installed(vec![lumen.clone(), msi]));
            assert!(t.foldless_kin, "{name}");
            let mut out = Vec::new();
            take_vendor_key(Hive::CurrentUser, &vendor, "Brightway", &t, &mut out);
            // The vendor's key is Medium; the program's own subkey still goes on its own proof.
            let whole = out
                .iter()
                .find(|l| l.subpath.as_deref() == Some(vendor.as_str()))
                .map(|l| l.confidence);
            // An entry a person sees that has the program's name too: then the key is not offered whole at all.
            let level = (!t.name_in_use).then_some(Confidence::Medium);
            assert_eq!(whole, level, "{name}: {out:?}");
            assert_eq!(t.name_in_use, name == "Lumen Codecs" && !hidden);
        }
    }

    #[test]
    fn the_vendors_key_is_not_taken_whole_while_another_program_has_the_name() {
        let keys = TestKey(format!(r"Software\OxidizeNameInUse{}", std::process::id()));
        set_test_value(&format!(r"{}\Brightway\Lumen", keys.0), "theme", "dark");
        // The program that stays records no publisher.
        let stays = listed("Lumen", "stays", None);
        let t = name_only_target_with("Lumen Pro", Some("Brightway"), &installed(vec![stays]));
        assert!(t.name_in_use);
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, true, &mut out);
        let vendor = format!(r"{}\Brightway", keys.0);
        assert!(
            !out.iter().any(|l| l
                .subpath
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(&vendor))),
            "{out:?}"
        );
        assert!(
            out.iter().all(|l| l.confidence != Confidence::High),
            "{out:?}"
        );
    }

    #[test]
    fn another_products_subkey_stays_when_a_program_with_the_name_is_installed() {
        let keys = TestKey(format!(
            r"Software\OxidizeSharedVendor{}",
            std::process::id()
        ));
        let vendor = format!(r"{}\Brightway", keys.0);
        for product in ["Lumen", "Quillmark"] {
            set_test_value(&format!(r"{vendor}\{product}"), "theme", "dark");
        }
        let stays = listed("Lumen", "stays", None);
        let t = name_only_target_with("Lumen Pro", Some("Brightway"), &installed(vec![stays]));
        let mut out = Vec::new();
        take_vendor_key(Hive::CurrentUser, &vendor, "Brightway", &t, &mut out);
        // Whatever level is chosen, neither the vendor's key nor the other product's is on the list.
        for kept in [vendor.clone(), format!(r"{vendor}\Quillmark")] {
            assert!(
                out.iter()
                    .all(|l| l.subpath.as_deref() != Some(kept.as_str())),
                "{kept}: {out:?}"
            );
        }
    }

    #[test]
    fn another_version_of_the_program_is_another_program() {
        let root = crate::backup::TestDir::new("oxidize_other_version_test");
        let keys = TestKey(format!(
            r"Software\OxidizeOtherVersion{}",
            std::process::id()
        ));
        for dir in [
            r"Brightway\Lumen",
            r"Brightway\Lumen 2023",
            r"Brightway\Lumen 2024",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
            set_test_value(&format!(r"{}\{dir}", keys.0), "x", "1");
        }
        let newer = listed("Lumen 2024", "lumen-2024", Some("Brightway"));
        let t = name_only_target_with("Lumen 2023", Some("Brightway"), &installed(vec![newer]));
        assert!(t.name_in_use);
        assert!(is_exact_with_version("Lumen 2023", &t));
        assert!(is_exact_with_version("Lumen 2023 x64", &t));
        for other in ["Lumen 2024", "Lumen"] {
            assert!(!is_exact_with_version(other, &t), "{other}");
        }
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        let mut keys_out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, false, &mut keys_out);
        let conf = |out: &[Leftover], at: String| {
            out.iter()
                .find(|l| l.path.eq_ignore_ascii_case(&at))
                .map(|l| l.confidence)
        };
        for (leaf, want) in [
            (r"Brightway\Lumen 2023", Some(Confidence::High)),
            (r"Brightway\Lumen 2024", Some(Confidence::Medium)),
            (r"Brightway\Lumen", Some(Confidence::Medium)),
        ] {
            let dir = root.join(leaf).display().to_string();
            assert_eq!(conf(&out, dir), want, "{leaf}: {out:?}");
            let key = Leftover::reg_key(
                Hive::CurrentUser,
                format!(r"{}\{leaf}", keys.0),
                Confidence::Low,
                "",
            )
            .path;
            assert_eq!(conf(&keys_out, key), want, "{leaf}: {keys_out:?}");
        }
    }

    #[test]
    fn nothing_inside_another_programs_install_folder_is_a_proof() {
        let other = PathBuf::from(r"C:\Program Files\Brightway\Lumen 2024");
        let own = PathBuf::from(r"C:\Program Files\Brightway\Lumen 2023");
        let mut t = name_target("Lumen 2023", Some("Brightway"));
        t.install_location = Some(own.clone());
        let dir = |p: PathBuf| {
            Leftover::fs(
                LeftoverKind::Directory,
                p,
                Confidence::High,
                "x",
                None,
                false,
            )
        };
        let mut items = vec![
            dir(other.join("Plugins")),
            dir(own.join("Data")),
            dir(PathBuf::from(r"C:\Program Files\Brightway\Lumen 20245")),
        ];
        no_proof_inside_others(&mut items, &t, &[other]);
        let conf: Vec<Confidence> = items.iter().map(|l| l.confidence).collect();
        assert_eq!(
            conf,
            [Confidence::Medium, Confidence::High, Confidence::High]
        );
        // The program's vendor folder inside a folder another program records stays its own.
        t.vendor_dir = Some(PathBuf::from(r"C:\Program Files\Brightway"));
        let mut items = vec![dir(PathBuf::from(r"C:\Program Files\Brightway"))];
        no_proof_inside_others(&mut items, &t, &[PathBuf::from(r"C:\Program Files")]);
        assert_eq!(items[0].confidence, Confidence::High);
    }

    #[test]
    fn one_shared_word_does_not_make_the_install_folder_the_programs_own() {
        let mut t = name_target("Halvern Photo Studio", Some("Halvern"));
        t.install_location = Some(PathBuf::from(r"D:\Photo"));
        assert!(!install_folder_named(Path::new(r"D:\Photo"), &t));
        assert_eq!(
            install_folder_score(Path::new(r"D:\Photo"), &t).0,
            Confidence::Medium
        );
        assert_eq!(own_install_folder(&t), None);
        for own in ["Halvern Photo Studio", "Photo Studio", "PhotoStudio"] {
            assert!(install_folder_named(Path::new(own), &t), "{own}");
        }
        // The exact name stays the program's own where the vendor is shared.
        let mut corvane = name_target("Corvane", Some("Corvane Inc."));
        corvane.vendor_is_shared = true;
        assert!(install_folder_named(Path::new("Corvane"), &corvane));
    }

    #[test]
    fn a_folder_name_cut_down_to_one_word_needs_the_publishers_folder_above() {
        for (name, publisher, alone, under) in [
            (
                "Halvern Photo Studio",
                "Halvern Studio",
                r"D:\Photo",
                r"D:\Halvern\Photo",
            ),
            ("Halvern Photo", "Halvern", r"D:\Photo", r"D:\Halvern\Photo"),
            ("Example Games", "Example", r"D:\Games", r"D:\Example\Games"),
        ] {
            let t = name_target(name, Some(publisher));
            assert_eq!(
                install_folder_score(Path::new(alone), &t).0,
                Confidence::Medium,
                "{name} at {alone}"
            );
            assert_eq!(
                install_folder_score(Path::new(under), &t).0,
                Confidence::High,
                "{name} at {under}"
            );
        }
        for (name, publisher, alone, under) in [
            (
                "Example Games",
                "Example",
                r"D:\Old Games",
                r"D:\Example\Old Games",
            ),
            ("XY Games", "XY", r"D:\Games", r"D:\XY\Games"),
            (
                "Halvern Photo",
                "The Halvern Company",
                r"D:\Photo",
                r"D:\Halvern\Photo",
            ),
        ] {
            let t = name_target(name, Some(publisher));
            assert!(
                !install_folder_named(Path::new(alone), &t),
                "{name} at {alone}"
            );
            assert!(
                install_folder_named(Path::new(under), &t),
                "{name} at {under}"
            );
        }
        // A program named in one word keeps its folder anywhere.
        let lumen = name_target("Lumen", Some("Brightway"));
        assert!(install_folder_named(Path::new(r"D:\Lumen"), &lumen));
    }

    #[test]
    fn a_program_that_records_only_its_uninstaller_shares_the_folder() {
        let root = crate::backup::TestDir::new("oxidize_uninstaller_only_test");
        let lumen_dir = root.join("Lumen");
        let quill_dir = lumen_dir.join("plugins").join("quill");
        fs::create_dir_all(&quill_dir).unwrap();
        fs::write(quill_dir.join("uninst.exe"), b"").unwrap();
        fs::write(lumen_dir.join("uninst.exe"), b"").unwrap();
        let quoted = |p: PathBuf| format!("\"{}\"", p.display());
        let mut lumen = listed("Lumen", "lumen", Some("Brightway"));
        lumen.install_location = Some(lumen_dir.display().to_string());
        lumen.uninstall_string = Some(quoted(lumen_dir.join("uninst.exe")));
        let own = (lumen.registry_key.clone(), lumen.source);
        let t = name_target("Lumen", Some("Brightway"));
        let mut quill = listed("Quill", "quill", None);
        quill.uninstall_string = Some(quoted(quill_dir.join("uninst.exe")));
        let others = other_program_install_dirs(Some(&own), &[lumen.clone(), quill]);
        assert!(shared_install_folder(&lumen_dir, &t, &others, &[]));
        // Lumen's own uninstaller repeated by another entry, and msiexec, say nothing.
        let mut through_host = listed("Quill Extra", "quill-extra", None);
        through_host.uninstall_string = lumen.uninstall_string.clone();
        let mut msi = listed("Glide", "glide", None);
        msi.uninstall_string = Some("MsiExec.exe /X{00000000-0000-0000-0000-000000000000}".into());
        let others = other_program_install_dirs(Some(&own), &[lumen, through_host, msi]);
        assert!(!shared_install_folder(&lumen_dir, &t, &others, &[]));
    }

    #[test]
    fn a_publisher_written_apart_carries_the_brand() {
        let notes = listed(
            "Halvern Notes",
            "halvern-notes",
            Some("Bright Way Software"),
        );
        assert!(others_carry(
            "brightway",
            None,
            std::slice::from_ref(&notes)
        ));
        let other = listed("Halvern Notes", "halvern-notes", Some("Halvern"));
        assert!(!others_carry("brightway", None, &[other]));
    }

    #[test]
    fn a_piece_of_the_publishers_name_proves_no_brand() {
        for publisher in ["Nordlicht Labs", "Nordlicht Backup GmbH", "Backupland GmbH"] {
            let mut t = name_target("Backup Wizard", Some(publisher));
            t.brand = Some("backup".to_string());
            t.brand_alone = true;
            assert_eq!(proving_brand(&t), None, "{publisher}");
        }
        let mut t = name_target("Brightway Player", Some("Bright Way Software"));
        t.brand = Some("brightway".to_string());
        t.brand_alone = true;
        assert_eq!(proving_brand(&t), Some("brightway"));
        for (publisher, brand) in [
            ("Bright Way B.V.", "brightway"),
            ("BrightWay Software", "bright"),
            ("ExampleSoft", "example"),
            ("The Nordlicht Company", "nordlicht"),
        ] {
            let mut t = name_target("Player", Some(publisher));
            t.brand = Some(brand.to_string());
            t.brand_alone = true;
            assert_eq!(proving_brand(&t), Some(brand), "{publisher}");
        }
    }

    #[test]
    fn a_word_of_the_programs_own_name_is_no_brand_to_prove_with() {
        let loc = program_files().join("Backup Wizard");
        let mut wizard = vendor_program("Backup Wizard", "Backup Wizard", &loc, "BackupWizard.exe");
        wizard.publisher = Some("Nordlicht Labs".to_string());
        let t = build_target_from(
            &wizard,
            Some(loc.clone()),
            &[],
            &[],
            &installed(vec![wizard.clone()]),
        );
        assert_eq!(t.brand.as_deref(), Some("backup"));
        for name in ["Backup", "backup"] {
            assert!(!is_brand_name(name, &t), "{name}");
        }
        // Nor does the vendor's folder its install folder sits in.
        let nested = program_files().join(r"Backup\Wizard");
        let mut inner = vendor_program(
            "Backup Wizard",
            "Backup Wizard",
            &nested,
            "BackupWizard.exe",
        );
        inner.publisher = None;
        let t = build_target_from(
            &inner,
            Some(nested.clone()),
            &[],
            &[],
            &installed(vec![inner.clone()]),
        );
        assert!(!t.install_vouched);
        assert_eq!(t.vendor_dir, None);
        // A publisher that writes the brand apart still carries it.
        let mut spaced = name_target("Brightway Player", Some("Bright Way Software"));
        spaced.brand = Some("brightway".to_string());
        spaced.brand_alone = true;
        assert!(is_brand_name("Brightway", &spaced));
        // No publisher at all: nothing behind the brand either.
        wizard.publisher = None;
        let t = build_target_from(
            &wizard,
            Some(loc.clone()),
            &[],
            &[],
            &installed(vec![wizard.clone()]),
        );
        assert!(!is_brand_name("Backup", &t));
    }

    #[test]
    fn a_piece_of_the_publishers_name_proves_nothing() {
        let root = crate::backup::TestDir::new("oxidize_publisher_piece_test");
        let keys = TestKey(format!(
            r"Software\OxidizePublisherPiece{}",
            std::process::id()
        ));
        for dir in [r"Games\Lumen", r"Example\Lumen", r"Example Games\Lumen"] {
            fs::create_dir_all(root.join(dir)).unwrap();
            set_test_value(&format!(r"{}\{dir}", keys.0), "x", "1");
        }
        let t = name_target("Lumen", Some("Example Games"));
        assert!(!publisher_proves("Games", &t));
        assert!(publisher_proves("Example", &t));
        assert!(publisher_proves("Example Games", &t));
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        let mut keys_out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, false, &mut keys_out);
        let conf = |out: &[Leftover], at: String| {
            out.iter()
                .find(|l| l.path.eq_ignore_ascii_case(&at))
                .map(|l| l.confidence)
        };
        for (leaf, want) in [
            (r"Games\Lumen", Some(Confidence::Medium)),
            (r"Example\Lumen", Some(Confidence::High)),
            (r"Example Games\Lumen", Some(Confidence::High)),
        ] {
            let dir = root.join(leaf).display().to_string();
            assert_eq!(conf(&out, dir), want, "{leaf}: {out:?}");
            let key = Leftover::reg_key(
                Hive::CurrentUser,
                format!(r"{}\{leaf}", keys.0),
                Confidence::Low,
                "",
            )
            .path;
            assert_eq!(conf(&keys_out, key), want, "{leaf}: {keys_out:?}");
        }
    }

    #[test]
    fn a_guessed_publisher_proves_nothing() {
        let keys = TestKey(format!(
            r"Software\OxidizeGuessedVendor{}",
            std::process::id()
        ));
        set_test_value(&format!(r"{}\Backup\Wizard", keys.0), "x", "1");
        set_test_value(&format!(r"{}\Backup\Settings", keys.0), "x", "1");
        let t = named("Backup Wizard", None);
        assert!(t.publisher_guessed);
        assert!(!publisher_proves("Backup", &t));
        assert!(!vendor_alone_in(&t, &installed(Vec::new())));
        let mut out = Vec::new();
        scan_software_root(
            Hive::CurrentUser,
            &keys.0,
            &t,
            vendor_alone_in(&t, &installed(Vec::new())),
            &mut out,
        );
        assert!(
            out.iter().all(|l| l.confidence != Confidence::High),
            "{out:?}"
        );
        // A publisher the user names is no guess.
        let t = named("Backup Wizard", Some("Backup"));
        assert!(!t.publisher_guessed);
        assert!(publisher_proves("Backup", &t));
    }

    #[test]
    fn a_part_of_a_gone_programs_name_never_gives_it_a_folder() {
        let gone = [
            ("Quillmark Studio", None),
            ("Quillmark Studio", Some("Quillmark")),
            ("Quillmark Studio", Some("Inkhorn")),
            ("Quillmark Notes", None),
            ("Quillmark Player", None),
            ("Quillmark Tools", None),
        ];
        for (name, publisher) in gone {
            let t = named(name, publisher);
            let word = name.split(' ').nth(1).unwrap();
            for foreign in [
                word.to_string(),
                format!("Inkwell {word}"),
                format!("{word} Projects"),
                format!("Inkwell {word} Projects"),
            ] {
                assert_eq!(folder_score(&foreign, &t), None, "{foreign}: {name}");
                for hit in [
                    match_run_value(&foreign, "", &t),
                    match_exe_item(&foreign, None, &t),
                ] {
                    assert!(
                        hit.as_ref().is_none_or(|(c, _)| *c == Confidence::Low),
                        "{foreign}: {name}: {hit:?}"
                    );
                }
            }
            for own in [name.to_string(), name.replace(' ', "")] {
                let conf = folder_score(&own, &t).map(|(c, _)| c);
                assert_eq!(conf, Some(Confidence::Medium), "{own}: {publisher:?}");
            }
        }
        // A name that is one common word: a foreign word before it makes it another's.
        for (publisher, own) in [
            (None, &["Notes", "Notes 2", "Notes Beta"][..]),
            (Some("Quillmark"), &["Notes", "Quillmark Notes"][..]),
        ] {
            let t = named("Notes", publisher);
            assert_eq!(folder_score("Inkwell Notes", &t), None, "{publisher:?}");
            for name in own {
                let conf = folder_score(name, &t).map(|(c, _)| c);
                assert_eq!(conf, Some(Confidence::Medium), "{name}: {publisher:?}");
            }
        }
    }

    #[test]
    fn a_dropped_common_or_short_word_is_still_a_part_of_the_name() {
        let low = |gone: &str, publisher: Option<&str>, foreign: &[&str]| {
            let t = named(gone, publisher);
            for name in foreign {
                assert_eq!(
                    folder_score(name, &t),
                    None,
                    "{name}: {gone}, {publisher:?}"
                );
            }
            for own in [gone.to_string(), gone.replace(' ', "")] {
                let conf = folder_score(&own, &t).map(|(c, _)| c);
                assert_eq!(conf, Some(Confidence::Medium), "{own}: {publisher:?}");
            }
        };
        for publisher in [None, Some("Bramble Games"), Some("Bramble Games, Inc.")] {
            low(
                "Bramble Games Launcher",
                publisher,
                &[
                    "Bramble Games",
                    "Bramble",
                    "BrambleGames",
                    "Bramble Games Store",
                ],
            );
        }
        for publisher in [None, Some("Quillmark")] {
            low(
                "Quillmark Player",
                publisher,
                &["Quillmark", "Quillmark Editor", "Player"],
            );
        }
        for publisher in [None, Some("Bramble Games")] {
            low("Bramble Client", publisher, &["Bramble Games", "Bramble"]);
        }
        // A maker of two letters.
        for publisher in [None, Some("QM"), Some("QM Inc.")] {
            low("QM Smart", publisher, &["Smart", "Smart Switch"]);
            low(
                "QM Support Assistant",
                publisher,
                &["Support", "Support Tools"],
            );
        }
        // A foreign word before a longer name; a helper of the program's is not foreign.
        low(
            "Photo Studio",
            None,
            &["Inkwell Photo Studio", "InkwellPhotoStudio"],
        );
        let t = named("Quillmark Studio", None);
        assert!(folder_score("Uninstall Quillmark Studio", &t).is_some());

        // The program's own file has the word.
        let mut t = named("Quillo media player", Some("Example Org"));
        assert_eq!(folder_score("quillo", &t), None);
        t.exe_names = vec!["quillo.exe".to_string()];
        assert!(folder_score("quillo", &t).is_some());
    }

    #[test]
    fn the_makers_key_stays_while_a_key_in_it_has_only_a_part_of_the_name() {
        let keys = TestKey(format!(r"Software\OxidizePartBelow{}", std::process::id()));
        let maker = format!(r"{}\Quillmark", keys.0);
        let t = named("Quillmark Photo Studio", Some("Quillmark"));
        let scan = || {
            let mut out = Vec::new();
            scan_software_root(Hive::CurrentUser, &keys.0, &t, true, &mut out);
            out
        };
        let conf = |out: &[Leftover], key: &str| {
            let end = format!(r"\{maker}{key}").to_lowercase();
            out.iter()
                .find(|l| l.path.to_lowercase().ends_with(&end))
                .map(|l| l.confidence)
        };
        // Alone in it, the program takes the maker's key with it.
        set_test_value(&format!(r"{maker}\Photo Studio"), "x", "1");
        let out = scan();
        assert_eq!(conf(&out, ""), Some(Confidence::High), "{out:?}");
        // "Quillmark Photo" may be another product of theirs.
        set_test_value(&format!(r"{maker}\Photo"), "x", "1");
        let out = scan();
        assert_eq!(conf(&out, ""), None, "{out:?}");
        assert_eq!(conf(&out, r"\Photo"), Some(Confidence::Low), "{out:?}");
        assert_eq!(
            conf(&out, r"\Photo Studio"),
            Some(Confidence::High),
            "{out:?}"
        );
    }

    #[test]
    fn the_language_and_the_build_are_no_part_of_the_name() {
        for name in [
            "Halvern Postbird (x64 de)",
            "Halvern Postbird (x64 en-US)",
            "Halvern Postbird (en-US)",
            "Halvern Postbird 1.3.2 (x64) de-DE",
            "Halvern Postbird (64-bit)",
            "Halvern Postbird pt_BR",
        ] {
            let t = named(name, Some("Halvern"));
            let conf = folder_score("Halvern Postbird", &t).map(|(c, _)| c);
            assert_eq!(conf, Some(Confidence::Medium), "{name}");
            let root = crate::backup::TestDir::new("oxidize_language_in_name_test");
            let own = root.join("Halvern").join("Postbird");
            fs::create_dir_all(&own).unwrap();
            let mut out = Vec::new();
            scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
            let found = out.iter().find(|l| Path::new(&l.path) == own);
            assert_eq!(
                found.map(|l| l.confidence),
                Some(Confidence::High),
                "{name}: {out:?}"
            );
        }
        // Any other word says which product it is: what has the name without it may be another one's.
        for (n, name) in [
            "Halvern Postbird add-on",
            "Halvern Postbird (x64 dev)",
            "Halvern Postbird (add-on)",
            "Halvern Postbird web-server",
            "Halvern Postbird ai-tools",
            "Halvern Postbird (vr)",
            "Halvern Postbird (x64 vr)",
            "Halvern Postbird (x64 ai)",
            "Halvern Postbird web-UI",
            "Halvern Postbird (dev)",
            "Halvern Postbird (Studio)",
            "Halvern Postbird (Studio x64)",
            "Halvern Postbird VR",
            "Halvern Postbird go",
        ]
        .into_iter()
        .enumerate()
        {
            let t = named(name, Some("Halvern"));
            assert_eq!(folder_score("Halvern Postbird", &t), None, "{name}");
            let root = crate::backup::TestDir::new("oxidize_no_language_in_name_test");
            fs::create_dir_all(root.join("Halvern").join("Postbird")).unwrap();
            let mut out = Vec::new();
            scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
            let id = std::process::id();
            let keys = TestKey(format!(r"Software\OxidizeNoLanguage{id}_{n}"));
            set_test_value(&format!(r"{}\Halvern\Postbird", keys.0), "x", "1");
            scan_software_root(Hive::CurrentUser, &keys.0, &t, true, &mut out);
            assert!(!out.is_empty(), "{name}");
            for l in &out {
                assert_eq!(l.confidence, Confidence::Low, "{name}: {}", l.path);
            }
        }
    }

    #[test]
    fn a_part_of_a_name_in_another_products_key_is_that_products() {
        let keys = TestKey(format!(r"Software\OxidizeDeepPart{}", std::process::id()));
        let maker = format!(r"{}\Quillmark", keys.0);
        for key in [
            r"Studio",
            r"Painter\Studio",
            r"Painter\Panels\Studio",
            r"Extensions\Studio",
            r"Painter\Quillmark Studio",
        ] {
            set_test_value(&format!(r"{maker}\{key}"), "x", "1");
        }
        // Painter is another program, still installed.
        let painter = crate::backup::TestDir::new("oxidize_deep_part_test");
        fs::create_dir_all(&painter).unwrap();
        let exe = painter.join("painter.exe");
        fs::write(&exe, b"x").unwrap();
        for key in ["Painter", r"Painter\Panels"] {
            set_test_value(
                &format!(r"{maker}\{key}"),
                "Path",
                &exe.display().to_string(),
            );
        }
        let mut t = named("Quillmark Studio", Some("Quillmark"));
        t.other_installs = vec![painter.to_path_buf()];
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, true, &mut out);
        let conf = |key: &str| {
            let end = format!(r"\{maker}\{key}").to_lowercase();
            out.iter()
                .find(|l| l.path.to_lowercase().ends_with(&end))
                .map(|l| l.confidence)
        };
        assert_eq!(conf("Studio"), Some(Confidence::High), "{out:?}");
        for part in [
            r"Painter\Studio",
            r"Painter\Panels\Studio",
            r"Extensions\Studio",
        ] {
            assert!(
                conf(part).is_none_or(|c| c == Confidence::Low),
                "{part}: {out:?}"
            );
        }
        // Its whole name there is a name alone.
        assert_eq!(
            conf(r"Painter\Quillmark Studio"),
            Some(Confidence::Medium),
            "{out:?}"
        );
        for whole in ["", "Painter", "Extensions"] {
            assert_eq!(conf(whole), None, "{whole}: {out:?}");
        }
    }

    #[test]
    fn another_product_in_the_makers_folder_is_not_the_programs() {
        let root = crate::backup::TestDir::new("oxidize_makers_other_product_test");
        for dir in ["Paint Player", "Paint Editor", "Paint"] {
            fs::create_dir_all(root.join("Quillmark").join(dir)).unwrap();
        }
        let t = named("Quillmark Paint Player", Some("Quillmark"));
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        for l in &out {
            let own = Path::new(&l.path) == root.join("Quillmark").join("Paint Player");
            assert_eq!(
                l.confidence == Confidence::Low,
                !own,
                "{}: {:?}",
                l.path,
                l.confidence
            );
        }
        assert!(
            out.iter().any(|l| l.confidence != Confidence::Low),
            "{out:?}"
        );
    }

    #[test]
    fn a_scan_for_a_gone_program_leaves_a_strangers_things_low() {
        let root = crate::backup::TestDir::new("oxidize_part_of_a_name_test");
        let t = named("Quillmark Studio", None);
        let low = ["Inkwell Studio", "Studio"];
        let own = ["Quillmark Studio"];
        for name in low.iter().chain(&own) {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(format!("{name}.lnk")), b"x").unwrap();
        }
        fs::create_dir_all(root.join("Quillmark").join("Studio")).unwrap();
        let mut out = Vec::new();
        scan_dir_children(&root, &t, &[], false, &fs_roots(), &mut out);
        let conf = |out: &[Leftover], p: PathBuf| {
            out.iter()
                .find(|l| Path::new(&l.path) == p)
                .map(|l| l.confidence)
        };
        for (names, want) in [(&low[..], Confidence::Low), (&own[..], Confidence::Medium)] {
            for name in names {
                assert_eq!(conf(&out, root.join(name)), Some(want), "{name}");
                let link = root.join(format!("{name}.lnk"));
                assert_eq!(conf(&out, link), Some(want), "{name}.lnk");
            }
        }
        // The maker's word may stand on the folder above.
        let below = root.join("Quillmark").join("Studio");
        assert_eq!(conf(&out, below), Some(Confidence::Medium));

        // A piece of the publisher's name on the folder above says nothing.
        let piece = crate::backup::TestDir::new("oxidize_part_of_a_name_piece_test");
        fs::create_dir_all(piece.join("Games").join("Studio")).unwrap();
        let theirs = named("Quillmark Studio", Some("Example Games"));
        let mut out = Vec::new();
        scan_dir_children(&piece, &theirs, &[], false, &fs_roots(), &mut out);
        let below = piece.join("Games").join("Studio");
        assert_eq!(conf(&out, below), Some(Confidence::Low));

        // In the user's folder too.
        let home = crate::backup::TestDir::new("oxidize_part_of_a_name_home_test");
        fs::create_dir_all(home.join(".studio")).unwrap();
        fs::write(home.join("studio.json"), b"x").unwrap();
        let mut out = Vec::new();
        scan_user_folder(&home, &t, &[], &fs_roots(), &mut out);
        assert!(
            out.iter().all(|l| l.confidence == Confidence::Low),
            "{out:?}"
        );
    }

    #[test]
    fn a_scan_for_a_gone_program_leaves_a_strangers_key_low() {
        let keys = TestKey(format!(
            r"Software\OxidizePartOfAName{}",
            std::process::id()
        ));
        for key in [
            "Inkwell Studio",
            "Studio",
            "Quillmark Studio",
            r"Quillmark\Studio",
        ] {
            set_test_value(&format!(r"{}\{key}", keys.0), "x", "1");
        }
        let t = named("Quillmark Studio", None);
        let mut out = Vec::new();
        scan_software_root(Hive::CurrentUser, &keys.0, &t, false, &mut out);
        let conf = |key: &str| {
            let end = format!(r"{}\{key}", keys.0).to_lowercase();
            out.iter()
                .find(|l| l.path.to_lowercase().ends_with(&end))
                .map(|l| l.confidence)
        };
        assert!(
            conf("Inkwell Studio").is_none_or(|c| c == Confidence::Low),
            "{out:?}"
        );
        assert_eq!(conf("Studio"), Some(Confidence::Low), "{out:?}");
        assert_eq!(conf("Quillmark Studio"), Some(Confidence::Medium));
        assert_eq!(conf(r"Quillmark\Studio"), Some(Confidence::Medium));
    }

    #[test]
    fn two_products_of_one_publisher_with_alike_names_keep_apart() {
        let root = crate::backup::TestDir::new("oxidize_alike_products_test");
        fs::create_dir_all(root.join(r"Brightway\Lumen")).unwrap();
        fs::create_dir_all(root.join(r"Brightway\Lumen Studio")).unwrap();
        let studio = name_target("Lumen Studio", Some("Brightway"));
        let mut out = Vec::new();
        scan_dir_children(&root, &studio, &[], false, &fs_roots(), &mut out);
        let sure: Vec<&str> = out
            .iter()
            .filter(|l| l.confidence == Confidence::High)
            .map(|l| l.path.as_str())
            .collect();
        let own = root.join(r"Brightway\Lumen Studio").display().to_string();
        assert_eq!(sure, [own.as_str()], "{out:?}");
    }

    #[test]
    fn a_key_named_for_the_program_is_sure_only_with_a_path_into_its_folder() {
        let root = TestKey(format!(r"Software\OxidizeKeyProof{}", std::process::id()));
        let base = crate::backup::TestDir::new("oxidize_key_proof_test");
        let own = base.join("Quillmark");
        fs::create_dir_all(&own).unwrap();
        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = Some(own.clone());
        t.install_vouched = true;
        let quoted = |p: PathBuf| format!("\"{}\"", p.display());
        let cases = [
            ("a", "Quillmark", quoted(own.join("quillmark.exe"))),
            ("b", "Quillmark", "dark".to_string()),
            ("c", "Quillmark", quoted(base.join(r"Other Tool\tool.exe"))),
            ("d", "Settings", quoted(own.join("quillmark.exe"))),
        ];
        for (slot, key, value) in &cases {
            set_test_value(&format!(r"{}\{slot}\{key}", root.0), "Path", value);
        }
        let found = |slot: &str| {
            let mut out = Vec::new();
            let base_key = format!(r"{}\{slot}", root.0);
            scan_software_root(Hive::CurrentUser, &base_key, &t, false, &mut out);
            out.iter().map(|l| l.confidence).collect::<Vec<_>>()
        };
        // Its value holds a path in the install folder: a second proof.
        assert_eq!(found("a"), [Confidence::High]);
        // The name alone, or a path into another program's folder, is not.
        assert_eq!(found("b"), [Confidence::Medium]);
        assert_eq!(found("c"), [Confidence::Medium]);
        // The proof without the name finds nothing, as before.
        assert!(found("d").is_empty());
    }

    #[test]
    fn an_app_paths_entry_with_the_programs_file_name_is_sure_only_into_its_folder() {
        let root = TestKey(format!(r"Software\OxidizeAppPaths{}", std::process::id()));
        let base = crate::backup::TestDir::new("oxidize_app_paths_test");
        let own = base.join("Quillmark");
        fs::create_dir_all(&own).unwrap();
        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = Some(own.clone());
        t.install_vouched = true;
        t.exe_names = vec!["quillmark.exe".to_string()];
        let into_own = own.join("quillmark.exe").display().to_string();
        let elsewhere = format!(r"C:\OxidizeElsewhere{}\quillmark.exe", std::process::id());
        set_test_value(&format!(r"{}\a\quillmark.exe", root.0), "", &into_own);
        set_test_value(&format!(r"{}\b\quillmark.exe", root.0), "", &elsewhere);
        set_test_value(&format!(r"{}\c\quillmark.exe", root.0), "Path", "x");
        let found = |slot: &str| {
            let mut out = Vec::new();
            let base_key = format!(r"{}\{slot}", root.0);
            scan_app_paths(Hive::CurrentUser, &base_key, &t, &mut out);
            out.iter().map(|l| l.confidence).collect::<Vec<_>>()
        };
        assert_eq!(found("a"), [Confidence::High]);
        // The same file name pointing elsewhere, or nowhere, is the name alone.
        assert_eq!(found("b"), [Confidence::Medium]);
        assert_eq!(found("c"), [Confidence::Medium]);
    }

    #[test]
    fn a_program_on_a_drive_that_is_not_there_keeps_what_points_into_its_folder() {
        // A letter Windows has no drive for, told without a probe that would reconnect a mapped drive.
        let used = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
        let Some(letter) = ('M'..='Z').find(|l| used & (1 << (*l as u8 - b'A')) == 0) else {
            return;
        };
        let loc = PathBuf::from(format!(r"{letter}:\Apps\Quillmark"));
        let mut t = name_target("Quillmark", Some("Example Studio"));
        t.install_location = Some(loc.clone());
        t.install_vouched = true;
        let exe = loc.join("quillmark.exe");
        let hit = match_exe_item("Helper", Some(&exe), &t);
        assert!(matches!(hit, Some((Confidence::High, _))), "{hit:?}");
        // Named like it, outside its folder on that drive: not gone, so nothing.
        let away = PathBuf::from(format!(r"{letter}:\Other\Quillmark\quillmark.exe"));
        assert!(match_exe_item("Helper", Some(&away), &t).is_none());
    }

    #[test]
    fn a_missing_file_named_for_the_program_is_sure_only_in_its_vendors_folder() {
        let t = name_target("Quillmark", Some("Quill Labs"));
        let id = std::process::id();
        let named = PathBuf::from(format!(r"C:\Apps{id}\Quillmark\q.exe"));
        assert!(path_names_product(&named, &t));
        assert_eq!(named_path_confidence(&named, &t), Confidence::Medium);
        let longer = PathBuf::from(format!(r"C:\Apps{id}\Quill Labs\Quillmark Pro\q.exe"));
        assert_eq!(named_path_confidence(&longer, &t), Confidence::Medium);
        let vendor = PathBuf::from(format!(r"C:\Apps{id}\Quill Labs\Quillmark\q.exe"));
        assert_eq!(named_path_confidence(&vendor, &t), Confidence::High);
        let hit = match_run_value("Helper", &format!("\"{}\"", vendor.display()), &t);
        assert!(matches!(hit, Some((Confidence::High, _))), "{hit:?}");
    }
}
