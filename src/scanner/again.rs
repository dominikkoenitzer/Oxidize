//! Whose an item is, asked once more right before it goes. Between the list a person was shown and the removal another program may have moved in.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};

use super::*;

/// The programs and Store apps of one moment. `apps` is None when Windows could not list them.
#[derive(Debug, Clone)]
pub struct Installed {
    pub programs: Vec<Program>,
    pub apps: Option<Vec<Package>>,
}

impl Installed {
    /// What is installed now. An error when the programs cannot be read: then nobody can say whose an item is.
    pub fn now() -> Result<Installed> {
        #[cfg(test)]
        if let Some(installed) = TEST_NOW.with(|t| t.borrow().clone()) {
            return Ok(installed);
        }
        let mut programs = registry::read_installed_programs()
            .context("the installed programs could not be read, so nothing was removed")?;
        programs.extend(read_other_accounts().programs);
        Ok(Installed {
            programs,
            apps: read_store_apps(),
        })
    }
}

#[cfg(test)]
thread_local! {
    static TEST_NOW: RefCell<Option<Installed>> = const { RefCell::new(None) };
}

/// While it lives, this test thread's PC has nothing installed, whatever the real one has.
#[cfg(test)]
pub(crate) struct NothingInstalled(());

#[cfg(test)]
impl NothingInstalled {
    pub(crate) fn new() -> Self {
        let none = Installed {
            programs: Vec::new(),
            apps: Some(Vec::new()),
        };
        TEST_NOW.with(|t| *t.borrow_mut() = Some(none));
        Self(())
    }
}

#[cfg(test)]
impl Drop for NothingInstalled {
    fn drop(&mut self) {
        TEST_NOW.with(|t| *t.borrow_mut() = None);
    }
}

/// What a list was made from: the program it is about and all that was installed then.
#[derive(Debug, Clone)]
pub struct Seen {
    /// None for a folder that no program was found for.
    target: Option<ScanTarget>,
    /// The list held the item because no installed program claimed it.
    unclaimed: bool,
    /// The list held the item because this file or folder was gone.
    gone: Option<PathBuf>,
    /// The list held the item because this key had nothing in it.
    bare: Option<(Hive, String)>,
    then: Installed,
}

impl Seen {
    pub fn of_scan(target: &ScanTarget, then: Installed) -> Seen {
        Seen {
            target: Some(target.clone()),
            unclaimed: false,
            gone: None,
            bare: None,
            then,
        }
    }

    /// For what points at `gone`, which was not there.
    pub fn of_gone(gone: PathBuf) -> Seen {
        Seen {
            target: None,
            unclaimed: false,
            gone: Some(gone),
            bare: None,
            then: Installed {
                programs: Vec::new(),
                apps: None,
            },
        }
    }

    /// For a key that had nothing in it.
    pub fn of_bare(hive: Hive, subpath: &str) -> Seen {
        Seen {
            target: None,
            unclaimed: false,
            gone: None,
            bare: Some((hive, subpath.to_string())),
            then: Installed {
                programs: Vec::new(),
                apps: None,
            },
        }
    }

    /// For folders no installed program claimed, `target` the removed program each is taken for.
    pub fn of_unclaimed(target: Option<&ScanTarget>, then: Installed) -> Seen {
        Seen {
            target: target.cloned(),
            unclaimed: true,
            gone: None,
            bare: None,
            then,
        }
    }
}

/// What came to the PC since a list was made.
struct Since {
    /// The program itself, or one of its name, is installed again.
    itself: bool,
    /// Something of the same vendor came, or whether it did cannot be told.
    vendor: bool,
    /// The folders the newcomers record.
    dirs: Vec<PathBuf>,
    programs: Vec<Program>,
    apps: Vec<Package>,
}

fn key_of(p: &Program) -> (String, RegistrySource) {
    (p.registry_key.to_lowercase(), p.source)
}

impl Since {
    fn new(seen: &Seen, now: &Installed) -> Since {
        // An entry that names other folders than before is a newcomer in them.
        let entry = |p: &Program| {
            let paths = [&p.install_location, &p.uninstall_string, &p.display_icon];
            (key_of(p), paths.map(|s| s.clone()))
        };
        let own = seen.target.as_ref().and_then(|t| t.registry.as_ref());
        let own = own.map(|(key, source)| (key.to_lowercase(), *source));
        let is_own = |p: &Program| own.as_ref() == Some(&key_of(p));
        let shown: HashSet<_> = seen.then.programs.iter().map(entry).collect();
        let was_there = seen.then.programs.iter().any(is_own);
        let programs: Vec<Program> = now
            .programs
            .iter()
            .filter(|p| !shown.contains(&entry(p)))
            // There then and there now: it is the program itself.
            .filter(|p| !(was_there && is_own(p)))
            .cloned()
            .collect();
        let known = |a: &Package| {
            let then = seen.then.apps.iter().flatten();
            then.into_iter()
                .any(|t| t.family_name.eq_ignore_ascii_case(&a.family_name))
        };
        let apps: Vec<Package> = now
            .apps
            .iter()
            .flatten()
            .filter(|a| !a.is_sparse && !known(a))
            .cloned()
            .collect();
        let mut since = Since {
            itself: programs.iter().any(is_own),
            vendor: now.apps.is_none() && seen.then.apps.is_some(),
            dirs: with_real_folders(other_program_install_dirs(None, &programs), &[])
                .into_iter()
                .chain(
                    apps.iter()
                        .filter_map(|a| a.installed_path.as_ref())
                        .map(PathBuf::from),
                )
                .filter(|dir| !is_kept_folder(dir))
                .collect(),
            programs,
            apps,
        };
        if let Some(target) = &seen.target {
            // Installed again, the game goes by its own name: only the number in its key says it is the same.
            if let Some(id) = steam_app_id(&target.display_name) {
                let game = |p: &Program| steam_app_id(&p.registry_key) == Some(id);
                since.itself |= since.programs.iter().any(game);
            }
            let named = |a: &Package| {
                rules::carries_name(
                    &target.name_tokens,
                    &target.display_name,
                    &a.display_name,
                    a.publisher.as_deref(),
                )
            };
            // The own entry is left out of the namesakes, and counted above.
            since.itself |= name_in_use(target, &since.programs) || since.apps.iter().any(named);
            let publishers = since.programs.iter().map(|p| &p.publisher);
            since.vendor |= publishers
                .chain(since.apps.iter().map(|a| &a.publisher))
                .flatten()
                .any(|theirs| {
                    let mine = target.publisher.as_deref();
                    mine.is_some_and(|mine| may_be_same_vendor(theirs, mine))
                });
        }
        since
    }

    /// Is `item` somebody else's now?
    fn owns(&self, item: &Leftover, seen: &Seen) -> bool {
        self.itself
            || self.records_a_path(item)
            || (self.vendor && by_the_vendor(item, seen))
            || (seen.unclaimed
                && crate::orphans::claimed_by(Path::new(&item.path), &self.programs, &self.apps))
    }

    /// Does a newcomer record a path in the item, or does the item lie in or lead into its folder?
    fn records_a_path(&self, item: &Leftover) -> bool {
        let own_key = |p: &Program| {
            let key = p.uninstall_subpath().to_lowercase();
            let sub = item.subpath.as_deref().unwrap_or_default().to_lowercase();
            item.hive == Some(p.source.hive)
                && !sub.is_empty()
                && (holds_install(&sub, &key) || dir_contains(&key, &sub))
        };
        if self.programs.iter().any(own_key) {
            return true;
        }
        let dirs: Vec<String> = self.dirs.iter().map(|d| norm_path_key(d)).collect();
        if dirs.is_empty() {
            return false;
        }
        match (item.kind, item.hive, item.subpath.as_deref()) {
            (LeftoverKind::File | LeftoverKind::Directory, ..) => {
                let key = norm_path_key(Path::new(&item.path));
                dirs.iter()
                    .any(|d| holds_install(&key, d) || dir_contains(d, &key))
            }
            (LeftoverKind::RegistryKey, Some(hive), Some(sub)) => {
                let mut read = 0;
                key_leads_into(hive, sub, &dirs, 0, &mut read)
            }
            (_, hive, sub) => {
                let value = item.value_name.as_deref();
                let mut data = None;
                if let (Some(hive), Some(sub), Some(value)) = (hive, sub, value) {
                    data = registry::read_string(hive, sub, value);
                }
                [Some(item.path.clone()), item.name.clone(), data]
                    .into_iter()
                    .flatten()
                    .any(|t| leads_into(&t, &dirs))
            }
        }
    }
}

/// Does `text`, a command line or a path, name something in one of `dirs`?
fn leads_into(text: &str, dirs: &[String]) -> bool {
    let text = util::expand_env_vars(text)
        .to_lowercase()
        .replace('/', "\\");
    dirs.iter().any(|dir| {
        text.match_indices(dir.as_str()).any(|(at, _)| {
            let next = text[at + dir.len()..].chars().next();
            next.is_none_or(|c| matches!(c, '\\' | '"' | ',' | ';' | '|'))
        })
    })
}

/// Does a value in the key or below it name something in one of `dirs`? A key too deep or too big to read through is kept as if it did.
fn key_leads_into(hive: Hive, path: &str, dirs: &[String], depth: usize, read: &mut usize) -> bool {
    *read += 1;
    if depth > VENDOR_WALK_DEPTH || *read > VENDOR_WALK_KEYS {
        return true;
    }
    let lists = registry::enum_multi_values(hive, path);
    let texts = registry::enum_string_values(hive, path);
    texts
        .iter()
        .map(|(_, data)| data)
        .chain(lists.iter().flat_map(|(_, entries)| entries))
        .any(|data| leads_into(data, dirs))
        || registry::enum_subkeys(hive, path)
            .iter()
            .any(|name| key_leads_into(hive, &format!("{path}\\{name}"), dirs, depth + 1, read))
}

/// May the item have been listed because nothing else of the vendor was installed? Not when it has the program's own name or lies in its install folder.
fn by_the_vendor(item: &Leftover, seen: &Seen) -> bool {
    let Some(target) = &seen.target else {
        return true;
    };
    let path = Path::new(&item.path);
    let (leaf, own) = match item.kind {
        LeftoverKind::File | LeftoverKind::Directory => (
            path.file_name().map(|n| n.to_string_lossy().into_owned()),
            own_install_folder(target).is_some_and(|dir| system::path_under(path, dir)),
        ),
        LeftoverKind::RegistryKey => {
            let key = item.subpath.as_ref().unwrap_or(&item.path);
            (key.rsplit('\\').next().map(str::to_string), false)
        }
        // A value, a service or a task is listed for what it starts.
        _ => return false,
    };
    let leaf = leaf.unwrap_or_default();
    !own && (is_brand_name(&leaf, target) || !is_exact_with_version(&leaf, target))
}

/// One removal's second look: what is installed is read once, before the first item.
pub struct Again {
    now: Option<Installed>,
    since: RefCell<Vec<(Arc<Seen>, Arc<Since>)>>,
}

impl Again {
    /// Reads only when a list came with what it was made from: build output has no owner to ask about.
    pub fn new(items: &[Leftover], read: &dyn Fn() -> Result<Installed>) -> Result<Again> {
        let owned = |s: &Arc<Seen>| s.gone.is_none() && s.bare.is_none();
        let asked = items.iter().any(|l| l.seen.as_ref().is_some_and(owned));
        Ok(Again {
            now: if asked { Some(read()?) } else { None },
            since: RefCell::default(),
        })
    }

    /// Is `item` no longer what the list showed: somebody else's by now, or a folder that holds something new?
    pub fn changed(&self, item: &Leftover) -> bool {
        if let Some(gone) = item.seen.as_ref().and_then(|s| s.gone.as_deref()) {
            return !system::is_missing(gone);
        }
        if let Some((hive, key)) = item.seen.as_ref().and_then(|s| s.bare.as_ref()) {
            return !registry::is_bare_key(*hive, key) && !registry::key_absent(*hive, key);
        }
        let (Some(seen), Some(now)) = (&item.seen, &self.now) else {
            return false;
        };
        let known = |(s, _): &&(Arc<Seen>, Arc<Since>)| Arc::ptr_eq(s, seen);
        let found = self
            .since
            .borrow()
            .iter()
            .find(known)
            .map(|(_, s)| s.clone());
        let since = found.unwrap_or_else(|| {
            let since = Arc::new(Since::new(seen, now));
            self.since.borrow_mut().push((seen.clone(), since.clone()));
            since
        });
        since.owns(item, seen) || holds_something_new(item, seen)
    }
}

/// Is there something in the folder that nobody vouches for and the list did not name? Looked at now, right before the folder goes.
fn holds_something_new(item: &Leftover, seen: &Seen) -> bool {
    let Some(shown) = &item.held else {
        return false;
    };
    // A folder nobody knows has no program.
    let nobodys = || shown.looked.as_deref().map(named_as_its_folder);
    let Some(mut target) = seen.target.clone().or_else(nobodys) else {
        return false;
    };
    target.look = OnceLock::new();
    let mut names: BTreeSet<String> = shown
        .vendor_dirs
        .iter()
        .flat_map(|dir| vendor_folder_strangers(dir, &target))
        .collect();
    let mut tools = BTreeSet::new();
    if shown.install {
        let look = install_look(&target);
        names.extend(look.names());
        tools.extend(
            looked_into(&target)
                .iter()
                .flat_map(|dir| look.tools_in(dir)),
        );
    }
    if let Some(dir) = &shown.looked {
        let look = sure_look(dir, &target);
        names.extend(look.names());
        tools.extend(look.tools_in(dir));
    }
    !names.is_subset(&shown.names) || !tools.is_subset(&shown.own_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RegistryView;
    use crate::packages::fake::package;

    #[test]
    fn what_points_at_a_file_that_is_back_stays() {
        let base = crate::backup::TestDir::new("oxidize_gone_and_back");
        fs::create_dir_all(&*base).unwrap();
        let exe = base.join("harbor.exe");
        let mut run = Leftover::service("Harbor".to_string(), "", Confidence::High, "gone");
        run.seen = Some(Arc::new(Seen::of_gone(exe.clone())));
        // Nothing installed has to be read for it.
        let unread = || anyhow::bail!("the installed programs could not be read");
        let again = Again::new(std::slice::from_ref(&run), &unread).unwrap();
        assert!(!again.changed(&run));
        fs::write(&exe, "x").unwrap();
        assert!(again.changed(&run));
    }

    #[test]
    fn what_was_left_of_a_steam_game_stays_when_the_game_is_back() {
        let target = name_target("Steam App 9990001", None);
        let own = r"Software\Valve\Steam\Apps\9990001";
        let mut item = Leftover::reg_key(Hive::CurrentUser, own, Confidence::High, "test");
        let then = installed(&[], &[]);
        item.seen = Some(Arc::new(Seen::of_scan(&target, then)));
        let changed = |key: &str| {
            let mut game = program("Quillmark", "Lantern Row", r"D:\Games\Quillmark");
            game.registry_key = key.to_string();
            let now = || Ok(installed(&[&game], &[]));
            let again = Again::new(std::slice::from_ref(&item), &now).unwrap();
            again.changed(&item)
        };
        assert!(changed("Steam App 9990001"));
        assert!(!changed("Steam App 9990002"));
    }

    fn program(name: &str, publisher: &str, folder: &str) -> Program {
        Program {
            registry_key: name.to_lowercase().replace(' ', "-"),
            source: RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: None,
            publisher: Some(publisher.to_string()),
            install_date: None,
            install_location: Some(folder.to_string()),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    fn installed(programs: &[&Program], apps: &[&Package]) -> Installed {
        Installed {
            programs: programs.iter().map(|p| (*p).clone()).collect(),
            apps: Some(apps.iter().map(|a| (*a).clone()).collect()),
        }
    }

    const GLIDE: &str = r"C:\Program Files\Corvane\Glide";
    const VENDOR: &str = r"C:\Program Files\Corvane";
    const DATA: &str = r"C:\Users\me\AppData\Local\Corvane";
    const OWN_DATA: &str = r"C:\Users\me\AppData\Local\Corvane\Glide";

    fn glide() -> Program {
        program("Corvane Glide", "Corvane", GLIDE)
    }

    fn glide_target() -> ScanTarget {
        let mut t = name_target("Corvane Glide", Some("Corvane"));
        t.registry = Some((glide().registry_key, glide().source));
        t.install_location = Some(PathBuf::from(GLIDE));
        t.brand = Some("corvane".to_string());
        t
    }

    fn folder(path: &str) -> Leftover {
        let path = PathBuf::from(path);
        Leftover::fs(
            LeftoverKind::Directory,
            path,
            Confidence::High,
            "test",
            None,
            false,
        )
    }

    /// Which of `items`, shown when `then` was installed, stay when `now` is.
    fn stay(items: Vec<Leftover>, then: &Installed, now: Installed) -> Vec<String> {
        let seen = Arc::new(Seen::of_scan(&glide_target(), then.clone()));
        let items: Vec<Leftover> = items
            .into_iter()
            .map(|mut l| {
                l.seen = Some(seen.clone());
                l
            })
            .collect();
        let again = Again::new(&items, &|| Ok(now.clone())).unwrap();
        let kept = items.iter().filter(|l| again.changed(l));
        kept.map(|l| l.path.clone()).collect()
    }

    #[test]
    fn a_program_that_moved_in_keeps_its_folder_and_what_holds_it() {
        let quill = program("Quill", "Somebody Else", r"C:\Program Files\Corvane\Quill");
        let items = || vec![folder(VENDOR), folder(GLIDE), folder(DATA)];
        let then = installed(&[], &[]);
        assert_eq!(stay(items(), &then, installed(&[&quill], &[])), [VENDOR]);
        assert!(stay(items(), &then, installed(&[], &[])).is_empty());
        // There already when the list was shown: the person saw the list with it.
        let with = installed(&[&quill], &[]);
        assert!(stay(items(), &with, with.clone()).is_empty());
        // The same entry in another folder than before.
        let moved = program("Quill", "Somebody Else", OWN_DATA);
        let kept = stay(
            vec![folder(DATA), folder(OWN_DATA)],
            &with,
            installed(&[&moved], &[]),
        );
        assert_eq!(kept, [DATA, OWN_DATA]);
        // One that records a shared root owns nothing by it.
        let root = env_dir("ProgramFiles").unwrap();
        let rootish = program("Quill", "Somebody Else", &root.to_string_lossy());
        let below = vec![folder(&root.join("Corvane").to_string_lossy())];
        assert!(stay(below, &then, installed(&[&rootish], &[])).is_empty());
    }

    #[test]
    fn a_vendor_no_longer_alone_keeps_what_is_not_the_programs_by_name() {
        let quill = program("Quill", "Corvane GmbH", r"D:\Apps\Quill");
        let key = |path: &str| Leftover::reg_key(Hive::CurrentUser, path, Confidence::High, "test");
        let items = || {
            vec![
                folder(DATA),
                folder(OWN_DATA),
                folder(GLIDE),
                key(r"SOFTWARE\Corvane"),
                key(r"SOFTWARE\Corvane\Glide"),
            ]
        };
        let shared = [DATA.to_string(), items()[3].path.clone()];
        let then = installed(&[], &[]);
        assert_eq!(stay(items(), &then, installed(&[&quill], &[])), shared);
        // The same as a Store app.
        let mut app = package("Corvane.Quill", "Quill");
        app.publisher = Some("Corvane".to_string());
        assert_eq!(stay(items(), &then, installed(&[], &[&app])), shared);
        // Whether one came cannot be told.
        let unlisted = Installed {
            apps: None,
            ..installed(&[], &[])
        };
        assert_eq!(stay(items(), &then, unlisted.clone()), shared);
        assert!(stay(items(), &unlisted, unlisted.clone()).is_empty());
    }

    #[test]
    fn the_program_itself_is_nobody_else_unless_it_came_back() {
        let items = || vec![folder(GLIDE), folder(VENDOR), folder(DATA)];
        let (with, without) = (installed(&[&glide()], &[]), installed(&[], &[]));
        // Its uninstaller is skipped, so its entry is still there.
        assert!(stay(items(), &with, with.clone()).is_empty());
        assert_eq!(stay(items(), &without, with.clone()).len(), 3);
        // Its entry was written anew by its own update.
        let mut updated = glide();
        updated.uninstall_string = Some(format!(r"{GLIDE}\new.exe"));
        assert!(stay(items(), &with, installed(&[&updated], &[])).is_empty());
        // Under another key, and as a Store app.
        let mut other = glide();
        other.registry_key = "{another}".to_string();
        assert_eq!(stay(items(), &without, installed(&[&other], &[])).len(), 3);
        let app = package("Corvane.Glide", "Corvane Glide");
        assert_eq!(stay(items(), &without, installed(&[], &[&app])).len(), 3);
    }

    #[test]
    fn what_leads_into_a_newcomers_folder_stays() {
        let quill = program("Quill", "Somebody Else", r"D:\Apps\Quill");
        let starts = |exe: &str| {
            Leftover::service("CorvaneHelper".to_string(), exe, Confidence::High, "test")
        };
        let path = |dir: &str| {
            Leftover::path_entry(Hive::CurrentUser, dir.to_string(), Confidence::High, "test")
        };
        let items = vec![
            starts(r"D:\Apps\Quill\helper.exe"),
            starts(r"D:\Apps\Quillery\helper.exe"),
            path(r"D:/Apps/Quill"),
            path(r"D:\Apps"),
        ];
        let kept = [items[0].path.clone(), items[2].path.clone()];
        let now = installed(&[&quill], &[]);
        assert_eq!(stay(items, &installed(&[], &[]), now), kept);
    }

    #[test]
    fn a_key_that_names_a_newcomers_file_stays() {
        let root = r"Software\OxidizeAgainTest";
        struct Gone(&'static str);
        impl Drop for Gone {
            fn drop(&mut self) {
                let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
                let _ = hkcu.delete_subkey_all(self.0);
            }
        }
        let _gone = Gone(root);
        let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let below = format!(r"{root}\Glide\Engine");
        let (key, _) = hkcu.create_subkey(&below).unwrap();
        key.set_value("Path", &r"D:\Apps\Quill\engine.dll").unwrap();
        let item = || {
            let sub = format!(r"{root}\Glide");
            vec![Leftover::reg_key(
                Hive::CurrentUser,
                sub,
                Confidence::High,
                "test",
            )]
        };
        let then = installed(&[], &[]);
        let quill = program("Quill", "Somebody Else", r"D:\Apps\Quill");
        assert_eq!(stay(item(), &then, installed(&[&quill], &[])).len(), 1);
        let other = program("Quill", "Somebody Else", r"D:\Apps\Other");
        assert!(stay(item(), &then, installed(&[&other], &[])).is_empty());
    }

    #[test]
    fn a_folder_nobody_claimed_stays_once_somebody_does() {
        let mut item = folder(r"C:\Users\me\AppData\Roaming\Oldmark");
        let then = installed(&[], &[]);
        let back = program("Oldmark", "Somebody", r"D:\Apps\Oldmark");
        let app = package("Somebody.Oldmark", "Oldmark");
        let other = program("Quill", "Somebody Else", r"D:\Apps\Quill");
        let removed = name_target("Oldmark", None);
        for target in [None, Some(&removed)] {
            item.seen = Some(Arc::new(Seen::of_unclaimed(target, then.clone())));
            let items = [item.clone()];
            for (now, stays) in [
                (installed(&[&back], &[]), true),
                (installed(&[], &[&app]), true),
                (installed(&[&other], &[]), false),
                (installed(&[], &[]), false),
            ] {
                let again = Again::new(&items, &|| Ok(now.clone())).unwrap();
                assert_eq!(again.changed(&items[0]), stays, "{now:?}");
            }
        }
    }

    #[test]
    fn a_folder_found_by_name_that_got_a_persons_file_since_stays() {
        let base = crate::backup::TestDir::new("oxidize_again_by_name");
        let glide = base.join("Glide");
        fs::create_dir_all(&glide).unwrap();
        fs::write(glide.join("Corvane Glide.exe"), "x").unwrap();
        let mut target = glide_target();
        target.registry = None;
        target.install_location = None;
        let mut item = folder(&glide.to_string_lossy());
        item.held = Some(Arc::new(Held {
            looked: Some(glide.clone()),
            ..Held::default()
        }));
        let then = installed(&[], &[]);
        item.seen = Some(Arc::new(Seen::of_scan(&target, then.clone())));
        let items = [item];
        let again = Again::new(&items, &|| Ok(then.clone())).unwrap();
        assert!(!again.changed(&items[0]));
        // A program of another name that came since, too.
        fs::write(glide.join("mytool.exe"), "x").unwrap();
        assert!(again.changed(&items[0]));
        fs::remove_file(glide.join("mytool.exe")).unwrap();
        assert!(!again.changed(&items[0]));
        fs::write(glide.join("plan.odt"), "x").unwrap();
        assert!(again.changed(&items[0]));
    }

    #[test]
    fn a_folder_that_got_something_new_stays() {
        let base = crate::backup::TestDir::new("oxidize_again_content");
        let vendor = base.join("Corvane");
        fs::create_dir_all(vendor.join("Glide")).unwrap();
        fs::create_dir_all(vendor.join("Letters")).unwrap();
        let mut target = glide_target();
        target.install_location = Some(vendor.join("Glide"));
        let mut item = folder(&vendor.to_string_lossy());
        item.held = Some(Arc::new(Held {
            names: vendor_folder_strangers(&vendor, &target),
            own_files: BTreeSet::new(),
            vendor_dirs: vec![vendor.clone()],
            install: true,
            looked: None,
        }));
        let then = installed(&[], &[]);
        item.seen = Some(Arc::new(Seen::of_scan(&target, then.clone())));
        let items = [item];
        let again = Again::new(&items, &|| Ok(then.clone())).unwrap();
        // The person was shown `Letters` and said yes.
        assert!(!again.changed(&items[0]));
        fs::create_dir_all(vendor.join("Quill")).unwrap();
        assert!(again.changed(&items[0]));
        fs::remove_dir_all(vendor.join("Quill")).unwrap();
        fs::write(vendor.join("Glide").join("plan.odt"), "x").unwrap();
        assert!(again.changed(&items[0]));
        // Less than was shown is no change.
        fs::remove_file(vendor.join("Glide").join("plan.odt")).unwrap();
        fs::remove_dir_all(vendor.join("Letters")).unwrap();
        assert!(!again.changed(&items[0]));
    }
}
