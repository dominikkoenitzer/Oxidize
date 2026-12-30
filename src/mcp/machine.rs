//! What `oxidize mcp` works on: this PC, read through the engine, and the
//! engine's removal path for a plan the user approved.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::Result;

use super::{Inspect, Remove};
use crate::backup::{self, BackupInfo};
use crate::commands;
use crate::complete::{self, Closed, Running};
use crate::hunter::{self, HunterMatch};
use crate::model::{Leftover, Package, Program, ScanReport, ScanTarget};
use crate::orphans::{self, OrphanReport};
use crate::packages::{PackageStore, RemovalOutcome, WindowsPackageStore};
use crate::safety::{self, DeletionOutcome, SafetyContext};
use crate::uninstall::{self, Done, Ran, Started, UninstallPlan};
use crate::{registry, scanner, system};

/// This PC, read only.
pub struct ThisPc;

impl Inspect for ThisPc {
    fn programs(&self, system: bool) -> Vec<Program> {
        registry::enumerate_installed_programs(system)
    }

    fn store_apps(&self) -> Result<Vec<Package>> {
        WindowsPackageStore.list()
    }

    fn target(&self, program: &Program) -> ScanTarget {
        scanner::build_target(program)
    }

    fn target_by_name(&self, name: &str, publisher: Option<&str>) -> ScanTarget {
        scanner::removed_program_target(name, publisher)
    }

    fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport {
        scanner::scan(target, installed)
    }

    fn orphans(&self, programs: &[Program]) -> OrphanReport {
        orphans::sweep(programs)
    }

    fn trace(&self, query: &str, programs: &[Program]) -> Result<Vec<HunterMatch>> {
        let traced = hunter::trace(query, programs);
        match hunter::untraced(query, &traced, || self.store_apps().unwrap_or_default()) {
            Some(why) => anyhow::bail!(why),
            None => Ok(traced.matches),
        }
    }

    fn backups(&self) -> Result<Vec<BackupInfo>> {
        backup::list_backups()
    }

    fn backups_folder(&self) -> Option<PathBuf> {
        backup::backups_base().ok()
    }

    fn local_appdata(&self) -> Option<PathBuf> {
        scanner::env_dir("LOCALAPPDATA")
    }

    fn is_elevated(&self) -> bool {
        safety::is_elevated()
    }

    fn running(&self) -> Vec<Running> {
        system::running_processes()
    }

    fn machine_dirs(&self) -> Vec<PathBuf> {
        complete::machine_dirs()
    }

    fn uninstaller_stop(&self, plan: &UninstallPlan, starts: bool) -> Option<String> {
        uninstall::dry_run_stop(plan, starts).map(|stop| stop.0)
    }

    fn uninstaller_missing(&self, plan: &UninstallPlan) -> Option<String> {
        uninstall::missing_program(plan)
    }

    fn away(&self, dir: &Path) -> bool {
        system::out_of_reach(dir)
    }

    fn there(&self, dir: &Path) -> bool {
        !system::is_missing(dir)
    }

    fn package_stop(&self, app: &Package) -> Option<String> {
        let local = scanner::env_dir("LOCALAPPDATA");
        commands::package_stop(app, local.as_deref())
            .map(|stop| stop.0)
            .or_else(|| commands::documents_stop(app, local.as_deref(), &[]).map(|stop| stop.0))
    }
}

/// The steps `oxidize uninstall` takes, always with a backup. The
/// uninstaller gets no console input or output: those carry the protocol.
pub struct Remover;

/// How long an uninstaller is waited for. Someone may be clicking through
/// it, so the wait is long; one that is still running after it is reported
/// as running, and its leftovers stay.
pub const UNINSTALLER_RUN: Duration = Duration::from_secs(30 * 60);

/// How long the uninstall entry then has to go away.
pub const ENTRY_WAIT: Duration = Duration::from_secs(120);

impl Remove for Remover {
    fn uninstall(&self, plan: &UninstallPlan) -> Result<Ran> {
        uninstall::start(
            plan,
            Stdio::null(),
            Stdio::null(),
            Some(UNINSTALLER_RUN),
            || {
                format!(
                    "is still running after {} minutes; its leftovers stay until it has finished",
                    UNINSTALLER_RUN.as_secs() / 60
                )
            },
        )
    }

    fn wait_until_gone(&self, program: &Program, plan: &UninstallPlan, started: &Started) -> Done {
        uninstall::wait_for_completion(program, plan, ENTRY_WAIT, started)
    }

    fn remove_app(&self, app: &Package, before: &mut dyn FnMut() -> Result<()>) -> Result<bool> {
        // The plan's yes is none to a person's documents, so an app that holds some stays.
        let local = scanner::env_dir("LOCALAPPDATA");
        let removed =
            commands::remove_package(&WindowsPackageStore, app, local.as_deref(), &[], before)?;
        Ok(removed == RemovalOutcome::Removed)
    }

    fn close(&self, procs: &[Running]) -> Vec<Closed> {
        system::close_processes(procs, complete::CLOSE_GRACE)
    }

    fn remove_items(
        &self,
        items: &[Leftover],
        label: &str,
        backup: bool,
    ) -> Result<DeletionOutcome> {
        let ctx = SafetyContext {
            dry_run: false,
            make_backups: backup,
            keep_emptied_parents: false,
        };
        safety::remove_leftovers(items, label, &ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uninstaller_is_waited_for_as_long_as_the_plan_says() {
        let plan = UninstallPlan {
            argv: vec![system::system32("cmd.exe"), "/c".into(), "exit 0".into()],
            raw_args: None,
            quoted: true,
            is_msi: false,
            source: "test".into(),
            unattended: true,
            folders: Vec::new(),
            program: None,
        };
        let ran = Remover.uninstall(&plan).unwrap();
        assert!(ran.ended, "{ran:?}");
        assert!(!ran.said.contains("still running"), "{ran:?}");
        // `plan_removal` tells the user how long each wait is.
        let how = crate::mcp::HOW_IT_RUNS;
        assert!(how.contains("up to 30 minutes"), "{how}");
        assert!(how.contains("two minutes"), "{how}");
        assert_eq!(UNINSTALLER_RUN, Duration::from_secs(30 * 60));
        assert_eq!(ENTRY_WAIT, Duration::from_secs(120));
    }
}
