//! Why a program's own uninstaller did not do its work, so that a run can
//! lead on to the program's leftovers instead of ending there.

use serde::Serialize;

use super::{CLIENT_BROKEN, FOLDER_GONE, NO_COMMAND, UNINSTALLER_MISSING};

/// Which of them it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// It ran and ended with an error.
    Failed,
    /// Its file is gone, or no command is recorded.
    Missing,
    /// Windows Installer no longer has the package it uninstalls from.
    InstallerCache,
    /// The launcher it hands the job to does not start.
    NotStarted,
}

/// Why the uninstaller did not do its work, as a kind and a plain sentence.
/// One that was cancelled, still runs, lacks rights or is stopped by the
/// protected list is none of these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub kind: FailureKind,
    pub why: String,
}

/// Exit codes that say nothing failed: done, done with a restart, cancelled, or another installation in progress.
const NO_FAILURE: &[i32] = &[0, 3010, 1641, 1602, 1223, 1618, CTRL_C];
/// The console was closed or Ctrl+C was pressed.
const CTRL_C: i32 = 0xC000_013A_u32 as i32;
/// Windows Installer was suspended, is barred by a policy, or wants an administrator.
const MSI_NOT_ALLOWED: &[i32] = &[1604, 1625, 1730, 1925];
/// The source of the product is absent, or its package cannot be opened.
const MSI_CACHE: &[i32] = &[1612, 1619];

impl Failure {
    /// What the exit code of the uninstaller's first process says; `said` is that code in words.
    pub fn of_exit(code: Option<i32>, is_msi: bool, said: &str) -> Option<Failure> {
        let code = code?;
        if NO_FAILURE.contains(&code) || (is_msi && MSI_NOT_ALLOWED.contains(&code)) {
            return None;
        }
        if is_msi && MSI_CACHE.contains(&code) {
            return Some(Failure {
                kind: FailureKind::InstallerCache,
                why: format!(
                    "Windows Installer no longer has the file it uninstalls this program with ({code})."
                ),
            });
        }
        // Many uninstallers end with 1 when Cancel is pressed.
        let what = if code == 1 && !is_msi {
            "failed or was cancelled"
        } else {
            "failed"
        };
        Some(Failure {
            kind: FailureKind::Failed,
            why: format!("The uninstaller {what}: it {said}."),
        })
    }

    /// The missing uninstaller `why` tells of, when that is what keeps it from starting: not a file of another kind, nor a command that cannot be read.
    pub fn missing(why: &str) -> Option<Failure> {
        let sentence = if why == NO_COMMAND {
            "No uninstall command is recorded for this program.".to_string()
        } else if let Some(folder) = why.strip_prefix(FOLDER_GONE) {
            let folder = folder.trim_start_matches(": ");
            format!("The folder of this program, {folder}, is gone, so the launcher that would uninstall it was not opened.")
        } else if let Some(file) = why.strip_prefix(CLIENT_BROKEN) {
            return Some(Failure {
                kind: FailureKind::NotStarted,
                why: format!("The launcher that uninstalls this program does not start{file}"),
            });
        } else {
            let file = why.strip_prefix(UNINSTALLER_MISSING)?;
            format!("The uninstaller file is missing{file}")
        };
        Some(Failure {
            kind: FailureKind::Missing,
            why: sentence,
        })
    }
}

/// The uninstaller is not there. An error of its own, read by [`failure_of`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing(pub String);

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Missing {}

/// The failure a run that stopped with `e` leads on from: a missing uninstaller only. Every other error stays a stop.
pub fn failure_of(e: &anyhow::Error) -> Option<Failure> {
    super::carried::<Missing>(e).and_then(|m| Failure::missing(&m.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(code: i32, is_msi: bool) -> Option<FailureKind> {
        Failure::of_exit(Some(code), is_msi, "exited").map(|f| f.kind)
    }

    #[test]
    fn an_error_code_is_a_failure_and_a_missing_package_its_own_kind() {
        assert_eq!(kind(1, false), Some(FailureKind::Failed));
        assert_eq!(kind(1603, true), Some(FailureKind::Failed));
        assert_eq!(kind(1605, true), Some(FailureKind::Failed));
        assert_eq!(kind(1612, true), Some(FailureKind::InstallerCache));
        assert_eq!(kind(1619, true), Some(FailureKind::InstallerCache));
        // Only Windows Installer gives these codes their meaning.
        assert_eq!(kind(1612, false), Some(FailureKind::Failed));
    }

    #[test]
    fn a_code_many_uninstallers_end_a_cancel_with_is_not_called_a_failure_alone() {
        let why = |code, is_msi| Failure::of_exit(Some(code), is_msi, "ended").unwrap().why;
        assert_eq!(
            why(1, false),
            "The uninstaller failed or was cancelled: it ended."
        );
        assert_eq!(why(2, false), "The uninstaller failed: it ended.");
        assert_eq!(why(1, true), "The uninstaller failed: it ended.");
    }

    #[test]
    fn a_finished_cancelled_or_barred_uninstaller_has_not_failed() {
        for code in [0, 3010, 1641, 1602, 1223, 1618, -1073741510] {
            for is_msi in [false, true] {
                assert_eq!(kind(code, is_msi), None, "{code}");
            }
        }
        for code in [1604, 1625, 1730, 1925] {
            assert_eq!(kind(code, true), None, "{code}");
        }
        assert_eq!(Failure::of_exit(None, false, "ended"), None);
    }

    #[test]
    fn only_a_missing_uninstaller_leads_on_from_a_stop() {
        let gone = Missing(format!(r"{UNINSTALLER_MISSING}: C:\Example\uninstall.exe"));
        let e = anyhow::Error::from(gone).context("while uninstalling");
        let failure = failure_of(&e).expect("a missing uninstaller");
        assert_eq!(failure.kind, FailureKind::Missing);
        assert_eq!(
            failure.why,
            r"The uninstaller file is missing: C:\Example\uninstall.exe"
        );
        for stop in [
            super::super::NOT_STARTED,
            super::super::UNREADABLE,
            super::super::OUT_OF_REACH,
        ] {
            assert_eq!(Failure::missing(&format!("{stop}: x")), None);
        }
        let listed = super::super::ProtectedStop("listed".to_string());
        assert_eq!(failure_of(&listed.into()), None);
        assert_eq!(failure_of(&super::super::StillRunning.into()), None);
        assert_eq!(
            failure_of(&anyhow::anyhow!(super::super::NEEDS_ADMIN)),
            None
        );
    }
}
