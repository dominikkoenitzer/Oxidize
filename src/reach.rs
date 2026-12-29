//! Whose things a run may touch. Started as administrator with another account's password, it has that account's folders and registry in hand, not those of the person who sits there. Then only what belongs to the whole PC is its work.

use std::path::{Path, PathBuf};

use crate::model::{Hive, Leftover, LeftoverKind, Package, Program};
use crate::{registry, scanner, system};

/// Said wherever such a run shows or ends something.
pub const MACHINE_ONLY: &str = "This run is not under the account that is signed in, so it covers only what belongs to the whole PC. For the part of your own account, run Oxidize without administrator rights.";

/// Why such a run leaves one item alone.
pub const LEFT_OUT: &str = "belongs to one account, and this run covers only the whole PC";

/// What this run may touch.
#[derive(Debug, Clone, Default)]
pub struct Reach {
    /// None for a run that touches all it always did. Otherwise the folders of the PC's accounts, which stay out of it.
    accounts: Option<Vec<PathBuf>>,
}

impl Reach {
    /// `same` says whether the run is under the account that is signed in, None when Windows cannot tell. Without administrator rights nobody typed another password, so nothing changes there.
    pub fn of(
        elevated: bool,
        same: Option<bool>,
        accounts: impl FnOnce() -> Vec<PathBuf>,
    ) -> Reach {
        Reach {
            accounts: (elevated && same != Some(true)).then(accounts),
        }
    }

    /// The reach of this run.
    #[cfg(not(test))]
    pub fn now() -> Reach {
        let elevated = crate::safety::is_elevated();
        Reach::of(elevated, system::runs_as_session_user(), account_folders)
    }

    #[cfg(test)]
    pub fn now() -> Reach {
        TEST_REACH.with(|t| t.borrow().clone())
    }

    pub fn machine_only(&self) -> bool {
        self.accounts.is_some()
    }

    /// The sentence for a run that covers only a part.
    pub fn note(&self) -> Option<&'static str> {
        self.machine_only().then_some(MACHINE_ONLY)
    }

    /// Does `item` belong to an account, so that this run leaves it alone?
    pub fn leaves_out(&self, item: &Leftover) -> bool {
        let Some(accounts) = &self.accounts else {
            return false;
        };
        if item.hive == Some(Hive::CurrentUser) {
            return true;
        }
        match item.kind {
            LeftoverKind::File | LeftoverKind::Directory => {
                self.leaves_out_folder(Path::new(&item.path))
            }
            // What Windows keeps for one account of the machine lies under its number.
            LeftoverKind::RegistryKey | LeftoverKind::RegistryValue => item
                .subpath
                .as_ref()
                .is_some_and(|sub| sub.split('\\').any(registry::is_a_persons)),
            _ => {
                let texts = [Some(&item.path), item.name.as_ref()];
                let mut texts = texts.into_iter().flatten().map(|t| t.to_lowercase());
                texts.any(|text| {
                    accounts
                        .iter()
                        .map(|a| a.to_string_lossy().to_lowercase())
                        .any(|a| text.contains(&format!("{}\\", a.trim_end_matches('\\'))))
                })
            }
        }
    }

    /// The same for a file or folder by its path.
    pub fn leaves_out_folder(&self, path: &Path) -> bool {
        let accounts = self.accounts.as_ref();
        accounts.is_some_and(|accounts| scanner::within_any(path, accounts))
    }

    /// Why this run does not remove `program`: it is installed for one account.
    pub fn refuses_program(&self, program: &Program) -> Option<String> {
        (program.source.hive == Hive::CurrentUser)
            .then(|| self.refused(&program.display_name))
            .flatten()
    }

    /// Why this run does not remove a Store app: those are the running account's.
    pub fn refuses_app(&self, app: &Package) -> Option<String> {
        self.refused(&app.display_name)
    }

    fn refused(&self, name: &str) -> Option<String> {
        self.machine_only()
            .then(|| format!("{name} is installed for one account only. {MACHINE_ONLY}"))
    }
}

/// The folders of every account: its profile, what it moved elsewhere, and this account's own as the environment names them. Windows' own accounts have theirs in the Windows folder, which belongs to the machine.
#[cfg_attr(test, allow(dead_code))]
fn account_folders() -> Vec<PathBuf> {
    let own = ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"];
    system::account_profiles()
        .into_iter()
        .flat_map(|a| a.moved.into_iter().chain([a.profile]))
        .chain(own.iter().filter_map(|v| scanner::env_dir(v)))
        .filter(|dir| !system::in_windows_dir(dir))
        .collect()
}

#[cfg(test)]
thread_local! {
    static TEST_REACH: std::cell::RefCell<Reach> = const { std::cell::RefCell::new(Reach { accounts: None }) };
}

/// Give this test thread the reach of a run by another account until the guard is dropped.
#[cfg(test)]
pub(crate) fn test_machine_only(accounts: Vec<PathBuf>) -> impl Drop {
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            TEST_REACH.with(|t| *t.borrow_mut() = Reach::default());
        }
    }
    TEST_REACH.with(|t| *t.borrow_mut() = Reach::of(true, Some(false), || accounts));
    Back
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Confidence;
    use crate::packages::fake::package;
    use crate::safety::{remove_leftovers, ItemStatus, SafetyContext};

    fn folder(path: &str) -> Leftover {
        let kind = LeftoverKind::Directory;
        Leftover::fs(kind, path.into(), Confidence::High, "test", None, false)
    }

    #[test]
    fn only_an_administrators_run_without_a_clear_yes_covers_the_machine_alone() {
        for (elevated, same, alone) in [
            (true, Some(true), false),
            (true, Some(false), true),
            (true, None, true),
            (false, Some(true), false),
            (false, Some(false), false),
            (false, None, false),
        ] {
            let reach = Reach::of(elevated, same, Vec::new);
            assert_eq!(reach.machine_only(), alone, "{elevated} {same:?}");
            assert_eq!(reach.note().is_some(), alone);
            let key =
                |hive| Leftover::reg_key(hive, r"SOFTWARE\Quillmark", Confidence::High, "test");
            assert_eq!(reach.leaves_out(&key(Hive::CurrentUser)), alone);
            assert!(!reach.leaves_out(&key(Hive::LocalMachine)));
            assert_eq!(
                reach
                    .refuses_app(&package("Vendor.Notes", "Notes"))
                    .is_some(),
                alone
            );
        }
    }

    #[test]
    fn what_lies_in_or_starts_from_an_accounts_folder_is_that_accounts() {
        let accounts = || vec![r"C:\Users\admin".into(), r"C:\Users\mara".into()];
        let reach = Reach::of(true, Some(false), accounts);
        let service =
            |exe: &str| Leftover::service("Quill".to_string(), exe, Confidence::High, "test");
        let numbered = |sid: &str| {
            let key = format!(r"SOFTWARE\Microsoft\Installer\UserData\{sid}\Quillmark");
            Leftover::reg_key(Hive::LocalMachine, key, Confidence::High, "test")
        };
        for (item, left_out) in [
            (folder(r"C:\Users\admin\AppData\Local\Quillmark"), true),
            (folder(r"C:\Users\mara\AppData\Local\Quillmark"), true),
            (folder(r"C:\Users\Public\Quillmark"), false),
            (folder(r"C:\Users\marabel"), false),
            (folder(r"C:\ProgramData\Quillmark"), false),
            (
                service(r"C:\Users\mara\AppData\Local\Quillmark\q.exe"),
                true,
            ),
            (service(r"C:\Program Files\Quillmark\q.exe"), false),
            (numbered("S-1-5-21-1-2-3-1001"), true),
            (numbered("S-1-5-18"), false),
        ] {
            assert_eq!(reach.leaves_out(&item), left_out, "{}", item.path);
        }
    }

    #[test]
    fn a_removal_by_another_account_touches_no_profile() {
        let base = crate::backup::TestDir::new("oxidize_reach_removal");
        let places = ["admin", "mara", "ProgramData"].map(|p| base.join(p).join("Quillmark"));
        for place in &places {
            std::fs::create_dir_all(place.join("Logs")).unwrap();
        }
        let items: Vec<Leftover> = places
            .iter()
            .map(|p| folder(&p.to_string_lossy()))
            .collect();
        let mut ctx = SafetyContext {
            dry_run: true,
            make_backups: false,
            keep_emptied_parents: true,
        };
        let _run = test_machine_only(vec![base.join("admin"), base.join("mara")]);
        // The preview and the run say the same.
        for dry_run in [true, false] {
            ctx.dry_run = dry_run;
            let done = remove_leftovers(&items, "Quillmark", &ctx).unwrap();
            let refused =
                |i: usize| matches!(&done.items[i].status, ItemStatus::Failed(e) if e == LEFT_OUT);
            assert!(refused(0) && refused(1) && !refused(2), "{done:?}");
        }
        assert!(places[0].is_dir() && places[1].is_dir() && !places[2].exists());
        // A key of the running account, there or not, is not even looked at.
        let key = r"Software\OxidizeReachTest\None";
        let key = Leftover::reg_key(Hive::CurrentUser, key, Confidence::High, "test");
        let done = remove_leftovers(&[key], "Quillmark", &ctx).unwrap();
        assert_eq!((done.failed, done.skipped), (1, 0));
    }

    #[test]
    fn a_removal_by_another_account_names_the_same_emptied_folders_in_the_preview() {
        let base = crate::backup::TestDir::new("oxidize_reach_emptied");
        let places = ["admin", "mara", "Shared"].map(|p| base.join(p).join("Quillmark"));
        for place in &places {
            std::fs::create_dir_all(place.join("Logs")).unwrap();
        }
        let items: Vec<Leftover> = places
            .iter()
            .map(|p| folder(&p.to_string_lossy()))
            .collect();
        let _run = test_machine_only(vec![base.join("admin"), base.join("mara")]);
        let run = |dry_run| {
            let ctx = SafetyContext {
                dry_run,
                make_backups: false,
                keep_emptied_parents: false,
            };
            remove_leftovers(&items, "Quillmark", &ctx).unwrap()
        };
        let dry = run(true);
        let real = run(false);
        assert_eq!(dry.emptied_parents, [base.join("Shared")]);
        assert_eq!(real.emptied_parents, dry.emptied_parents);
        assert!(base.join("admin").is_dir() && base.join("mara").is_dir());
    }

    #[test]
    fn what_is_installed_for_one_account_is_not_offered_for_removal() {
        let program = |hive| Program {
            registry_key: "quillmark".to_string(),
            source: crate::model::RegistrySource::new(hive, crate::model::RegistryView::Native64),
            display_name: "Quillmark".to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: None,
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: Some(r#""C:\Apps\Quillmark\uninstall.exe" /S"#.to_string()),
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        };
        let plan = |hive| crate::uninstall::plan(&program(hive), false);
        assert!(plan(Hive::CurrentUser).is_ok());
        let _run = test_machine_only(Vec::new());
        assert!(plan(Hive::LocalMachine).is_ok());
        let why = plan(Hive::CurrentUser).unwrap_err().to_string();
        assert!(why.contains("without administrator rights"), "{why}");
        let app = package("Vendor.Notes", "Notes");
        let stop = crate::commands::package_stop(&app, None).unwrap();
        assert!(stop.0.contains("Notes is installed for one account only"));
    }
}
