//! How a run of an uninstaller ended, as far as the runs after it are concerned: plain functions.

/// How one run ended, for the runs after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum End {
    /// It ran, or stopped in a way that leaves the protected list as it was.
    #[default]
    Ran,
    /// The protected list kept it from starting: nothing happened.
    NotStarted,
    /// An entry of the protected list went while it ran.
    ListedGone,
    /// The wait for it ran out, so a listed entry may still be going.
    StillRunning,
}

impl End {
    /// May anything start after a run that ended so?
    pub fn goes_on(self) -> bool {
        matches!(self, End::Ran | End::NotStarted)
    }
}

/// Run the steps `0..n` in order with `run`, which tells how each ended, and `look`, which tells before each later step how the list looks since the batch started; the first end after which nothing may start stops it. The steps never started come back, in order.
pub fn run_until_stopped(
    n: usize,
    mut look: impl FnMut() -> End,
    mut run: impl FnMut(usize) -> End,
) -> Vec<usize> {
    for i in 0..n {
        if i > 0 && !look().goes_on() {
            return (i..n).collect();
        }
        if !run(i).goes_on() {
            return (i + 1..n).collect();
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A batch whose steps end as `ends`: the steps started, then those never started.
    fn batch(ends: &[End]) -> (Vec<usize>, Vec<usize>) {
        let mut started = Vec::new();
        let untouched = run_until_stopped(
            ends.len(),
            || End::Ran,
            |i| {
                started.push(i);
                ends[i]
            },
        );
        (started, untouched)
    }

    #[test]
    fn an_entry_gone_between_two_steps_stops_the_batch_before_the_next() {
        // A delayed process of the second step takes the entry after it ended.
        let started = std::cell::RefCell::new(Vec::new());
        let looks = std::cell::Cell::new(0);
        let untouched = run_until_stopped(
            4,
            || {
                looks.set(looks.get() + 1);
                if started.borrow().len() >= 2 {
                    End::ListedGone
                } else {
                    End::Ran
                }
            },
            |i| {
                started.borrow_mut().push(i);
                End::Ran
            },
        );
        assert_eq!((started.into_inner(), untouched), (vec![0, 1], vec![2, 3]));
        assert_eq!(looks.get(), 2, "looked before each later step only");
    }

    #[test]
    fn a_listed_entry_gone_in_the_second_of_three_leaves_the_third_untouched() {
        let ends = [End::Ran, End::ListedGone, End::Ran];
        assert_eq!(batch(&ends), (vec![0, 1], vec![2]));
    }

    #[test]
    fn a_store_app_in_the_middle_that_took_a_listed_entry_stops_the_batch() {
        // A program, a Store app whose removal took the entry, a program, a Store app.
        let ends = [End::Ran, End::ListedGone, End::Ran, End::Ran];
        assert_eq!(batch(&ends), (vec![0, 1], vec![2, 3]));
    }

    #[test]
    fn the_last_one_leaves_nothing_untouched() {
        let ends = [End::Ran, End::Ran, End::ListedGone];
        assert_eq!(batch(&ends), (vec![0, 1, 2], Vec::new()));
    }

    #[test]
    fn a_stop_before_the_start_changed_nothing_so_the_batch_goes_on() {
        let ends = [End::Ran, End::NotStarted, End::Ran];
        assert_eq!(batch(&ends), (vec![0, 1, 2], Vec::new()));
    }

    #[test]
    fn a_wait_that_ran_out_stops_the_batch() {
        let ends = [End::Ran, End::StillRunning, End::Ran];
        assert_eq!(batch(&ends), (vec![0, 1], vec![2]));
    }

    #[test]
    fn only_a_listed_entry_gone_or_a_wait_that_ran_out_ends_a_batch() {
        assert!(End::Ran.goes_on());
        assert!(End::NotStarted.goes_on());
        assert!(!End::ListedGone.goes_on());
        assert!(!End::StillRunning.goes_on());
    }
}
