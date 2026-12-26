//! When an uninstaller is done, and what the second look at the protected list makes of a run: plain functions, the PC given as closures.

use std::time::{Duration, Instant};

/// How the wait for an uninstaller to be done ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    /// Its entry is gone and nothing that looks like it runs any more.
    Gone,
    /// Nothing that looks like it runs, and its entry is still there.
    Registered,
    /// The time ran out while something that looks like it still ran.
    Running,
}

/// Wait while something that looks like the uninstaller runs (`alive`), up to `max`, then tell by `registered` whether its entry is still there. An entry that is gone ends no wait: a copy of the uninstaller in the temp folder can go on deleting after it.
pub fn until_done(
    registered: impl Fn() -> bool,
    alive: impl Fn() -> bool,
    max: Duration,
    pause: Duration,
) -> Done {
    let start = Instant::now();
    while alive() {
        if start.elapsed() >= max {
            return Done::Running;
        }
        std::thread::sleep(pause);
    }
    if registered() {
        Done::Registered
    } else {
        Done::Gone
    }
}

/// Does the process `pid` descend from `root`, which may have ended? A copy the uninstaller started, and what that copy started, counts as it. `parents` maps a process to the one that started it; a chain too long is a loop.
pub fn descends(pid: u32, root: u32, parents: &std::collections::HashMap<u32, u32>) -> bool {
    let mut at = pid;
    for _ in 0..64 {
        match parents.get(&at) {
            Some(&parent) if parent == root => return true,
            Some(&parent) if parent != at => at = parent,
            _ => return false,
        }
    }
    false
}

/// What the second look at the protected list makes of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum After {
    /// The uninstaller is done; true when its entry is gone.
    Done(bool),
    /// These entries, there before it started, are gone: the run ends here.
    ListedGone(Vec<String>),
    /// The wait ran out, so the list was looked at only up to then.
    StillRunning,
}

/// The run once it is `done`, given the listed entries that are `gone` since before it started. An entry that is gone outweighs everything else.
pub fn after(done: Done, gone: Vec<String>) -> After {
    if !gone.is_empty() {
        return After::ListedGone(gone);
    }
    match done {
        Done::Gone => After::Done(true),
        Done::Registered => After::Done(false),
        Done::Running => After::StillRunning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const PAUSE: Duration = Duration::from_millis(1);

    #[test]
    fn an_entry_that_goes_first_ends_no_wait_while_a_copy_still_runs() {
        // The entry is gone at the first look; a copy runs for three more looks.
        let looks = Cell::new(0);
        let alive = || {
            looks.set(looks.get() + 1);
            looks.get() <= 3
        };
        let done = until_done(|| false, alive, Duration::from_secs(5), PAUSE);
        assert_eq!(done, Done::Gone);
        assert_eq!(looks.get(), 4, "the wait ended while the copy ran");
    }

    #[test]
    fn a_wait_that_runs_out_is_still_running_whatever_the_entry_says() {
        for registered in [true, false] {
            let done = until_done(|| registered, || true, Duration::from_millis(20), PAUSE);
            assert_eq!(done, Done::Running);
        }
    }

    #[test]
    fn nothing_running_tells_by_the_entry() {
        let max = Duration::from_secs(5);
        assert_eq!(until_done(|| true, || false, max, PAUSE), Done::Registered);
        assert_eq!(until_done(|| false, || false, max, PAUSE), Done::Gone);
    }

    #[test]
    fn what_the_uninstaller_started_counts_as_it() {
        // 10 is the uninstaller, gone now; 11 its copy; 12 what the copy started; 20 another program.
        let parents = std::collections::HashMap::from([(11, 10), (12, 11), (20, 1), (30, 30)]);
        assert!(descends(11, 10, &parents));
        assert!(descends(12, 10, &parents));
        assert!(!descends(20, 10, &parents));
        assert!(!descends(30, 10, &parents));
        assert!(!descends(10, 10, &parents));
    }

    #[test]
    fn a_listed_entry_that_went_ends_the_run_whatever_else_holds() {
        let keep = vec![r"C:\Keep".to_string()];
        for done in [Done::Gone, Done::Registered, Done::Running] {
            assert_eq!(after(done, keep.clone()), After::ListedGone(keep.clone()));
        }
        assert_eq!(after(Done::Gone, Vec::new()), After::Done(true));
        assert_eq!(after(Done::Registered, Vec::new()), After::Done(false));
        assert_eq!(after(Done::Running, Vec::new()), After::StillRunning);
    }
}
