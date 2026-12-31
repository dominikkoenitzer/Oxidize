//! `oxidize clean`: temporary files, crash dumps, the Recycle Bin, browser
//! caches, the stores Windows cleans with its own tools, and folders of
//! programs that are gone.
//!
//! An analysis comes first and changes nothing. It counts every category
//! from the files themselves and says for each what would stay and why. The
//! cleaning then works from that analysis, for the categories the user
//! chose, and checks every file again right before it goes. Folders the user
//! protected are never entered. Folders of removed programs are deleted for
//! good, or with backups on go into a backup like any other leftover, so
//! they can be put back.

pub mod browsers;
pub mod build;
pub mod dead;
pub mod delivery;
pub mod dumps;
pub mod files;
pub mod jumplist;
pub mod old_windows;
pub mod protect;
pub mod recycle;
pub mod temp_root;
pub mod traces;
pub mod windows;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::ser::SerializeStruct;
use serde::Serialize;

use crate::documents;
use crate::model::{Confidence, Held, Leftover, LeftoverKind, Program};
use crate::orphans::OrphanFolder;
use crate::reach::Reach;
use crate::safety::{self, ItemStatus, SafetyContext};
use crate::scanner::again::Seen;
use crate::{scanner, util};

use files::{Candidate, Rule};
use protect::Protected;
use recycle::BinItem;
use temp_root::TempCheck;
use windows::Tools;

/// Temporary files have to be this old, in days, before they go.
pub const TEMP_DAYS: u64 = 7;
/// Recycle Bin items deleted at least this many days ago go, unless the
/// user picks another age.
pub const RECYCLE_DAYS: u64 = 30;
/// The name backups of a cleanup carry.
pub const BACKUP_LABEL: &str = "Clean up";
/// Said where something needs administrator rights.
pub const ELEVATE: &str = "Add --elevate to include it.";

const DAY: u64 = 86_400;

/// `days` as an age. A number of days too large to count in seconds is
/// forever, never a wrapped-around few seconds that would take everything.
fn days_ago(days: u64) -> Duration {
    Duration::from_secs(days.saturating_mul(DAY))
}

/// What the cleaner can clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Temp,
    CrashDumps,
    RecycleBin,
    BrowserCache,
    ComponentStore,
    DeliveryOptimization,
    WindowsOld,
    Orphans,
    BuildOutput,
}

impl Category {
    pub const ALL: [Category; 9] = [
        Category::Temp,
        Category::CrashDumps,
        Category::RecycleBin,
        Category::BrowserCache,
        Category::ComponentStore,
        Category::DeliveryOptimization,
        Category::WindowsOld,
        Category::Orphans,
        Category::BuildOutput,
    ];

    /// The id in JSON, also the command-line flag without its dashes.
    pub fn id(self) -> &'static str {
        match self {
            Category::Temp => "temp",
            Category::CrashDumps => "crash-dumps",
            Category::RecycleBin => "recycle-bin",
            Category::BrowserCache => "browser-cache",
            Category::ComponentStore => "component-store",
            Category::DeliveryOptimization => "delivery-optimization",
            Category::WindowsOld => "windows-old",
            Category::Orphans => "orphans",
            Category::BuildOutput => "build-output",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Category::Temp => "Temporary files",
            Category::CrashDumps => "Crash dumps and error reports",
            Category::RecycleBin => "Recycle Bin",
            Category::BrowserCache => "Browser caches",
            Category::ComponentStore => "Windows component store",
            Category::DeliveryOptimization => "Delivery Optimization cache",
            Category::WindowsOld => "Previous Windows installation",
            Category::Orphans => "Folders of removed programs",
            Category::BuildOutput => "Stale build output",
        }
    }

    /// One line on what goes.
    pub fn about(self) -> &'static str {
        match self {
            Category::Temp => "files in your temp folder and Windows' own not changed for 7 days",
            Category::CrashDumps => {
                "memory dumps of programs that crashed and queued error reports, not changed for 7 days"
            }
            Category::RecycleBin => "items you deleted, on every drive",
            Category::BrowserCache => {
                "cached pages, scripts and shaders; never cookies, history, sessions or logins"
            }
            Category::ComponentStore => {
                "superseded Windows components, removed by DISM the way Windows does it on a schedule"
            }
            Category::DeliveryOptimization => {
                "update files kept to share with other PCs, removed by Windows' own cmdlet"
            }
            Category::WindowsOld => {
                "the Windows from before the last upgrade; once it is gone there is no going back to it, and it can hold the only copy of a person's documents"
            }
            Category::Orphans => "folders no installed program claims",
            Category::BuildOutput => {
                "folders build and package tools mark as their cache, unchanged for 30 days and not in use; never in a git checkout with uncommitted work"
            }
        }
    }

    /// Whether what it removes can be put back from a backup, with backups
    /// on or off.
    pub fn backed_up(self, make_backups: bool) -> bool {
        make_backups && self == Category::Orphans
    }
}

/// Why something stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptReason {
    /// Changed within the last this many days.
    Recent(u64),
    /// Deleted within the last this many days.
    RecentlyDeleted(u64),
    InUse,
    Protected,
    /// A git repository, kept whole however old its files are.
    Repository,
    AccessDenied,
    Unreadable,
    NeedsAdmin,
    /// The browser of that name is running.
    Running(String),
    /// A jump list with pinned items; only its other items go.
    Pinned,
    /// Left out on the command line.
    LeftOut,
    /// In a git checkout that holds uncommitted work.
    Uncommitted,
    /// In a git checkout git could not be asked about.
    CheckoutUnknown,
    /// Claimed by a program that was installed after the folder was shown.
    Changed,
    /// Documents of a person's in the folder of a removed program.
    Documents,
    Failed(String),
    /// Not deleted, as the backup folder could not be made.
    NoBackup(safety::BackupRefused),
}

impl KeptReason {
    /// A stable name for scripts.
    pub fn code(&self) -> &'static str {
        match self {
            KeptReason::Recent(_) => "recent",
            KeptReason::RecentlyDeleted(_) => "recently_deleted",
            KeptReason::InUse => "in_use",
            KeptReason::Protected => "protected",
            KeptReason::Repository => "repository",
            KeptReason::AccessDenied => "access_denied",
            KeptReason::Unreadable => "unreadable",
            KeptReason::NeedsAdmin => "needs_admin",
            KeptReason::Running(_) => "running",
            KeptReason::Pinned => "pinned",
            KeptReason::LeftOut => "left_out",
            KeptReason::Uncommitted => "uncommitted",
            KeptReason::CheckoutUnknown => "checkout_unknown",
            KeptReason::Changed => "changed",
            KeptReason::Documents => "documents",
            // Scripts read a backup refusal as the failure it always was.
            KeptReason::Failed(_) | KeptReason::NoBackup(_) => "failed",
        }
    }

    pub fn text(&self) -> String {
        match self {
            KeptReason::Recent(days) => format!("changed in the last {days} days"),
            KeptReason::RecentlyDeleted(days) => format!("deleted in the last {days} days"),
            KeptReason::InUse => "in use by a running program".to_string(),
            KeptReason::Protected => "protected".to_string(),
            KeptReason::Repository => "git repository, kept whole".to_string(),
            KeptReason::AccessDenied => "access denied".to_string(),
            KeptReason::Unreadable => "could not be read".to_string(),
            KeptReason::NeedsAdmin => "needs administrator rights".to_string(),
            KeptReason::Running(name) => format!("{name} is running"),
            KeptReason::Pinned => "with pinned items".to_string(),
            KeptReason::LeftOut => "left out as asked".to_string(),
            KeptReason::Uncommitted => "in a git checkout with uncommitted work".to_string(),
            KeptReason::CheckoutUnknown => "in a git checkout git could not check".to_string(),
            KeptReason::Changed => safety::CHANGED.to_string(),
            KeptReason::Documents => "documents of your own".to_string(),
            KeptReason::Failed(e) => e.clone(),
            // Each front end says why and what to do in its own words.
            KeptReason::NoBackup(_) => "not deleted without a backup".to_string(),
        }
    }
}

/// Things that stay, with their reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub reason: KeptReason,
    pub count: usize,
    pub bytes: u64,
}

impl Serialize for Kept {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Kept", 4)?;
        st.serialize_field("code", self.reason.code())?;
        // Only the command line writes JSON, so a backup refusal keeps its flag there.
        let reason = match &self.reason {
            KeptReason::NoBackup(refused) => refused.to_string(),
            other => other.text(),
        };
        st.serialize_field("reason", &reason)?;
        st.serialize_field("count", &self.count)?;
        st.serialize_field("bytes", &self.bytes)?;
        st.end()
    }
}

/// What stays and why, as one line: "stays: 812 changed in the last 7 days
/// (1.2 GB), 14 in use by a running program (2.1 MB)".
pub fn stays_text(kept: &[Kept]) -> Option<String> {
    if kept.is_empty() {
        return None;
    }
    let parts: Vec<String> = kept
        .iter()
        .map(|k| {
            let mut s = if k.reason == KeptReason::Unreadable && k.count > 0 {
                // Folders and files both: say how many, not which kind.
                let noun = if k.count == 1 { "item" } else { "items" };
                format!("{} {noun} {}", k.count, k.reason.text())
            } else if k.reason == KeptReason::Repository && k.count > 0 {
                let noun = if k.count == 1 {
                    "git repository"
                } else {
                    "git repositories"
                };
                format!("{} {noun} kept whole", k.count)
            } else if let (KeptReason::Running(name), 1..) = (&k.reason, k.count) {
                format!("{} in use by {name}", k.count)
            } else if k.count > 0 {
                format!("{} {}", k.count, k.reason.text())
            } else {
                k.reason.text()
            };
            if k.bytes > 0 {
                s.push_str(&format!(" ({})", util::human_size(k.bytes)));
            }
            s
        })
        .collect();
    Some(format!("stays: {}", parts.join(", ")))
}

/// A folder no installed program claims.
#[derive(Debug, Clone, Serialize)]
pub struct OrphanItem {
    pub path: PathBuf,
    pub bytes: u64,
    pub modified: Option<String>,
    pub confidence: Confidence,
    pub reason: String,
    pub needs_admin: bool,
    /// Proven dead by the analysis, as `dead` tells it, and so free to be
    /// deleted outright.
    pub proven_dead: bool,
    /// What was installed when it was found unclaimed, to ask once more right before it goes.
    #[serde(skip)]
    pub seen: Option<Arc<Seen>>,
    /// What a look inside found. Written out are the files that may be a person's.
    #[serde(
        rename = "own_files_list",
        serialize_with = "crate::model::own_files_of",
        skip_serializing_if = "crate::model::holds_no_own_files"
    )]
    pub held: Option<Arc<Held>>,
}

/// What the analysis found in one category.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub category: Category,
    /// Bytes the cleaning would free, counted from the files.
    pub bytes: u64,
    /// Files, items or folders that would go.
    pub count: usize,
    /// False when only the tool can say what goes; the space freed is then
    /// measured afterwards.
    pub size_known: bool,
    /// What stays, and why.
    pub kept: Vec<Kept>,
    /// Facts worth knowing before choosing.
    pub notes: Vec<String>,
    /// Nothing, or not all of it, can be done without administrator rights.
    pub needs_admin: bool,
    /// Part of the safe set that is chosen unless the user says otherwise.
    pub preselected: bool,
    /// Not looked into, as it was not asked for.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
    /// Orphans only: each folder with how sure the match is.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<OrphanItem>,
    /// Crash dumps only: each dump that would go, with its program.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dumps: Vec<dumps::Dump>,
    /// Stale build output only: each folder that would go.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub build_folders: Vec<build::BuildFolder>,
    #[serde(skip)]
    work: Work,
    /// Browser caches only: the browsers whose caches it holds, asked again
    /// whether they run right before anything goes.
    #[serde(skip)]
    browsers: Vec<browsers::Browser>,
    /// Temp only: the temp folders walked, to ask again which of their folders a program runs from.
    #[serde(skip)]
    temp_roots: Vec<PathBuf>,
}

/// A category whose analysis stopped: something in it may be there to clean, so it counts as failed.
fn stopped(category: Category) -> Finding {
    let mut f = Finding::new(category);
    f.keep(
        KeptReason::Failed("not checked, its analysis stopped unexpectedly".into()),
        0,
        0,
    );
    f
}

impl Finding {
    /// A category with nothing found in it yet.
    pub fn new(category: Category) -> Self {
        Finding {
            category,
            bytes: 0,
            count: 0,
            size_known: true,
            kept: Vec::new(),
            notes: Vec::new(),
            needs_admin: false,
            preselected: false,
            skipped: false,
            folders: Vec::new(),
            dumps: Vec::new(),
            build_folders: Vec::new(),
            work: Work::None,
            browsers: Vec::new(),
            temp_roots: Vec::new(),
        }
    }

    /// Whether choosing it would do anything.
    pub fn actionable(&self) -> bool {
        match &self.work {
            Work::None => false,
            Work::Tool(_) => true,
            _ => self.count > 0,
        }
    }

    fn keep(&mut self, reason: KeptReason, count: usize, bytes: u64) {
        files::add(&mut self.kept, reason, count, bytes);
    }

    /// Why nothing here can be tried although something is left to try, or
    /// none: it needs administrator rights, or something in it failed.
    pub fn untried(&self) -> Option<String> {
        if self.actionable() || self.skipped {
            return None;
        }
        if self.kept.iter().any(|k| k.reason == KeptReason::NeedsAdmin) {
            return Some(ELEVATE.to_string());
        }
        self.kept
            .iter()
            .any(|k| matches!(k.reason, KeptReason::Failed(_)))
            .then(|| "could not be tried".to_string())
    }

    /// The line under it when not chosen: the flag that would take or try it, or else what keeps it.
    pub fn not_chosen_line(&self, named: bool) -> String {
        if !named && (self.actionable() || self.skipped || self.untried().is_some()) {
            return format!("add --{}", self.category.id());
        }
        if let Some(why) = self.untried() {
            return why;
        }
        let held: Vec<String> = self.kept.iter().map(|k| k.reason.text()).collect();
        if held.is_empty() {
            "nothing to clean here now".to_string()
        } else {
            format!("nothing can be cleaned here now: {}", held.join(", "))
        }
    }

    /// What keeps everything in it, in a word or two for a narrow column; none when nothing is kept.
    pub fn held_word(&self) -> Option<&'static str> {
        let word = |r: &KeptReason| match r {
            KeptReason::NeedsAdmin => (0, "needs administrator"),
            KeptReason::Failed(_) | KeptReason::NoBackup(_) => (1, "failed"),
            KeptReason::Running(_) | KeptReason::InUse => (2, "in use"),
            KeptReason::Protected => (3, "protected"),
            KeptReason::Recent(_) | KeptReason::RecentlyDeleted(_) => (4, "too recent"),
            KeptReason::LeftOut => (5, "left out"),
            _ => (6, "kept"),
        };
        self.kept
            .iter()
            .map(|k| word(&k.reason))
            .min()
            .map(|(_, w)| w)
    }

    fn take_walk(&mut self, walk: files::Walk, rule: Rule) {
        self.bytes += walk.bytes();
        self.count += walk.files();
        for k in walk.kept {
            self.keep(k.reason, k.count, k.bytes);
        }
        for note in walk.unsure {
            if !self.notes.contains(&note) {
                self.notes.push(note);
            }
        }
        match &mut self.work {
            Work::Files(groups) => groups.push((walk.candidates, rule)),
            other => *other = Work::Files(vec![(walk.candidates, rule)]),
        }
    }

    /// The groups of files taken so far.
    fn groups_taken(&self) -> usize {
        match &self.work {
            Work::Files(groups) => groups.len(),
            _ => 0,
        }
    }

    /// List the dumps among the groups taken since `from`, all walks of
    /// `root`.
    fn list_dumps(&mut self, root: &Path, from: usize) {
        if let Work::Files(groups) = &self.work {
            for (candidates, _) in groups.iter().skip(from) {
                self.dumps.extend(dumps::group(root, candidates));
            }
        }
    }

    /// Keep only the dumps named in `only`, when it names any, and leave
    /// the dumps of the programs in `skip`. What is left out stays, and is
    /// counted with its reason.
    fn narrow_dumps(&mut self, only: &[PathBuf], skip: &[String]) {
        let same =
            |a: &Path, b: &Path| crate::system::path_under(a, b) && crate::system::path_under(b, a);
        let of = |d: &dumps::Dump, name: &str| {
            d.program
                .as_deref()
                .is_some_and(|p| dumps::same_program(p, name))
        };
        for p in only {
            if !self.dumps.iter().any(|d| same(p, &d.path)) {
                self.notes
                    .push(format!("{} is not among the dumps found", p.display()));
            }
        }
        // A name that matches nothing may be misspelt, and the dumps it was meant for would go.
        let mut unmatched = false;
        for name in skip {
            if !self.dumps.iter().any(|d| of(d, name)) {
                unmatched = true;
                self.notes.push(format!(
                    "none of the dumps that would go is of {name}, so all of them stay"
                ));
            }
        }
        let leave = |d: &dumps::Dump| {
            unmatched
                || (!only.is_empty() && !only.iter().any(|p| same(p, &d.path)))
                || skip.iter().any(|name| of(d, name))
        };
        let (left, staying): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.dumps).into_iter().partition(leave);
        self.dumps = staying;
        if left.is_empty() {
            return;
        }
        for d in &left {
            self.bytes = self.bytes.saturating_sub(d.bytes);
            self.count = self.count.saturating_sub(d.files);
            self.keep(KeptReason::LeftOut, d.files, d.bytes);
        }
        if let Work::Files(groups) = &mut self.work {
            for (candidates, _) in groups.iter_mut() {
                candidates.retain(|c| {
                    !left
                        .iter()
                        .any(|d| crate::system::path_under(&c.path, &d.path))
                });
            }
        }
    }
}

/// What the cleaning works from, kept out of the JSON.
#[derive(Debug, Clone, Default)]
enum Work {
    #[default]
    None,
    Files(Vec<(Vec<Candidate>, Rule)>),
    Bin(Vec<BinItem>),
    /// A Windows tool does the work, and the folder it removes, if any, is
    /// checked afterwards.
    Tool(Option<PathBuf>),
    /// The chosen folders of `Finding::folders`.
    Folders,
    /// The folders of `Finding::build_folders`.
    Build,
}

/// The whole analysis.
#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub findings: Vec<Finding>,
    pub elevated: bool,
    pub recycle_bin_days: u64,
    /// The protected folders as the user wrote them.
    pub protected: Vec<String>,
    /// The run is not under the account that is signed in, so what belongs to an account is left out.
    pub machine_only: bool,
}

impl Analysis {
    pub fn finding(&self, c: Category) -> Option<&Finding> {
        self.findings.iter().find(|f| f.category == c)
    }

    /// Narrow the crash dumps to those named in `only`, when it names any,
    /// less those of the programs in `skip`, by file name with or without
    /// `.exe`. The rest stays, as left out.
    pub fn narrow_dumps(&mut self, only: &[PathBuf], skip: &[String]) {
        if only.is_empty() && skip.is_empty() {
            return;
        }
        if let Some(f) = self
            .findings
            .iter_mut()
            .find(|f| f.category == Category::CrashDumps)
        {
            f.narrow_dumps(only, skip);
        }
    }

    /// The safe set: what is chosen when the user picks nothing.
    pub fn default_choice(&self) -> Choice {
        self.choice(
            &self
                .findings
                .iter()
                .filter(|f| f.preselected)
                .map(|f| f.category)
                .collect::<Vec<_>>(),
            Confidence::High,
        )
    }

    /// The given categories, with the orphan folders at `level` or surer.
    pub fn choice(&self, categories: &[Category], level: Confidence) -> Choice {
        let folders = if categories.contains(&Category::Orphans) {
            self.finding(Category::Orphans)
                .map(|f| {
                    f.folders
                        .iter()
                        .filter(|o| o.confidence <= level)
                        .map(|o| o.path.clone())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Choice {
            categories: categories
                .iter()
                .copied()
                .filter(|c| self.finding(*c).is_some_and(Finding::actionable))
                .collect(),
            folders,
            outright: Vec::new(),
        }
    }

    /// The categories asked for by name that the choice leaves out although
    /// something in them could not be tried: it needs administrator rights,
    /// or its count failed. Each comes back as a cleaning that removed
    /// nothing, with what stays and why. Empty and protected ones do not.
    pub fn not_tried(&self, named: &[Category], choice: &Choice) -> Vec<Cleaned> {
        self.findings
            .iter()
            .filter(|f| named.contains(&f.category) && !choice.categories.contains(&f.category))
            .filter(|f| f.untried().is_some())
            .map(|f| {
                let mut c = Cleaned::new(f.category);
                for k in &f.kept {
                    c.keep(k.reason.clone(), k.count, k.bytes);
                }
                c.notes.extend(f.untried().filter(|why| why == ELEVATE));
                c
            })
            .collect()
    }

    /// The named categories left out with nothing failed or needing rights, each as a cleaning that removed nothing.
    pub fn held(&self, named: &[Category], choice: &Choice) -> Vec<Cleaned> {
        self.findings
            .iter()
            .filter(|f| named.contains(&f.category) && !choice.categories.contains(&f.category))
            .filter(|f| f.untried().is_none())
            .map(|f| {
                let mut c = Cleaned::new(f.category);
                for k in &f.kept {
                    c.keep(k.reason.clone(), k.count, k.bytes);
                }
                c.notes.extend(f.notes.iter().cloned());
                c
            })
            .collect()
    }

    /// The orphan folders at Medium that a choice leaves, which `--medium`
    /// would take. Counted only when the folders of removed programs were
    /// asked for by name.
    pub fn orphans_waiting(&self, named: &[Category], choice: &Choice) -> usize {
        if !named.contains(&Category::Orphans) {
            return 0;
        }
        self.finding(Category::Orphans).map_or(0, |f| {
            f.folders
                .iter()
                .filter(|o| o.confidence == Confidence::Medium && !choice.folders.contains(&o.path))
                .count()
        })
    }

    /// Have the chosen orphan folders that the analysis proved dead deleted
    /// outright, so their space comes back at once. With backups on, the
    /// others still go into a backup.
    pub fn delete_dead(&self, choice: &mut Choice) {
        choice.outright = self
            .finding(Category::Orphans)
            .map(|f| {
                f.folders
                    .iter()
                    .filter(|o| o.proven_dead && choice.folders.contains(&o.path))
                    .map(|o| o.path.clone())
                    .collect()
            })
            .unwrap_or_default();
    }

    /// The bytes a choice would free, where they are known.
    pub fn chosen_bytes(&self, choice: &Choice) -> u64 {
        choice
            .categories
            .iter()
            .filter_map(|c| self.finding(*c))
            .map(|f| match f.category {
                Category::Orphans => f
                    .folders
                    .iter()
                    .filter(|o| choice.folders.contains(&o.path))
                    .map(|o| o.bytes)
                    .sum(),
                _ => f.bytes,
            })
            .sum()
    }

    /// What each category holds, as totals to compare between runs.
    pub fn summary(&self) -> Summary {
        summarise(
            self.findings
                .iter()
                .map(|f| (f.category, f.bytes, f.count, f.kept.as_slice())),
        )
    }
}

/// What a cleaning freed, as totals to compare between runs.
pub fn cleaned_summary(done: &[Cleaned]) -> Summary {
    summarise(
        done.iter()
            .map(|c| (c.category, c.freed, c.removed, c.kept.as_slice())),
    )
}

/// Totals a script can compare between runs: bytes and count, before a
/// cleaning what would go and after it what went, and what the protected
/// list kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub bytes: u64,
    pub count: usize,
    pub protected: Tally,
    /// The same per category, by its id.
    pub categories: BTreeMap<&'static str, CategorySummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CategorySummary {
    pub bytes: u64,
    pub count: usize,
    pub protected: Tally,
}

/// A count of items and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub count: usize,
    pub bytes: u64,
}

fn summarise<'a>(rows: impl Iterator<Item = (Category, u64, usize, &'a [Kept])>) -> Summary {
    let mut sum = Summary::default();
    for (category, bytes, count, kept) in rows {
        let mut protected = Tally::default();
        for k in kept.iter().filter(|k| k.reason == KeptReason::Protected) {
            protected.count += k.count;
            protected.bytes += k.bytes;
        }
        sum.bytes += bytes;
        sum.count += count;
        sum.protected.count += protected.count;
        sum.protected.bytes += protected.bytes;
        sum.categories.insert(
            category.id(),
            CategorySummary {
                bytes,
                count,
                protected,
            },
        );
    }
    sum
}

/// What the user chose to clean.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choice {
    pub categories: Vec<Category>,
    /// The orphan folders, when `Orphans` is among the categories.
    pub folders: Vec<PathBuf>,
    /// Those of `folders` that are deleted outright instead of moved into a
    /// backup, each proven dead.
    pub outright: Vec<PathBuf>,
}

/// Where everything is. `this_pc` reads it from the environment; tests point
/// it into their own folders.
#[derive(Debug, Clone, Default)]
pub struct Places {
    pub user_temp: Option<PathBuf>,
    pub windows_temp: Option<PathBuf>,
    /// What both temp folders are checked against before anything in them
    /// is looked at, on top of this PC's own check.
    pub temp_check: TempCheck,
    /// Dump and report folders of this user.
    pub user_dumps: Vec<Spot>,
    /// Machine-wide dump and report folders, which need administrator
    /// rights.
    pub machine_dumps: Vec<Spot>,
    /// This user's `$Recycle.Bin\<SID>` folder on each drive.
    pub recycle_bins: Vec<PathBuf>,
    /// `%LOCALAPPDATA%` and `%APPDATA%`, where browsers keep their data.
    pub local_appdata: Option<PathBuf>,
    pub roaming_appdata: Option<PathBuf>,
    pub windows_old: Option<PathBuf>,
    /// The folders the component store and Delivery Optimization cleanups work in.
    pub component_store: Option<PathBuf>,
    pub delivery_cache: Vec<PathBuf>,
    /// The drive Windows is on, for measuring what a Windows tool freed.
    pub system_drive: Option<PathBuf>,
    /// Where stale build output is looked for: the user's profile.
    pub build_roots: Vec<PathBuf>,
    /// The places of the accounts are left out, as the run is not under the one signed in.
    pub machine_only: bool,
}

/// A folder or file of dumps, and which of its files count.
#[derive(Debug, Clone)]
pub struct Spot {
    pub path: PathBuf,
    pub extensions: Option<&'static [&'static str]>,
}

const DUMPS: &[&str] = &["dmp", "mdmp", "hdmp"];

impl Places {
    pub fn this_pc() -> Places {
        Self::everywhere().within(&Reach::now())
    }

    /// These places less those of an account, for a run that does not reach them.
    fn within(self, reach: &Reach) -> Places {
        if !reach.machine_only() {
            return self;
        }
        Places {
            user_temp: None,
            user_dumps: Vec::new(),
            recycle_bins: Vec::new(),
            local_appdata: None,
            roaming_appdata: None,
            build_roots: Vec::new(),
            machine_only: true,
            ..self
        }
    }

    fn everywhere() -> Places {
        let env = scanner::env_dir;
        let windir = crate::system::windows_dir();
        let local = env("LOCALAPPDATA");
        let program_data = env("ProgramData");
        let wer = |base: &Path| -> Vec<Spot> {
            ["ReportArchive", "ReportQueue"]
                .iter()
                .map(|n| Spot {
                    path: base.join(r"Microsoft\Windows\WER").join(n),
                    extensions: None,
                })
                .collect()
        };
        let mut user_dumps = Vec::new();
        if let Some(local) = &local {
            user_dumps.push(Spot {
                path: local.join("CrashDumps"),
                extensions: Some(DUMPS),
            });
            user_dumps.extend(wer(local));
        }
        let mut machine_dumps = Vec::new();
        if let Some(pd) = &program_data {
            machine_dumps.extend(wer(pd));
        }
        for (folder, ext) in [
            ("Minidump", Some(DUMPS)),
            ("LiveKernelReports", Some(DUMPS)),
        ] {
            machine_dumps.push(Spot {
                path: windir.join(folder),
                extensions: ext,
            });
        }
        machine_dumps.push(Spot {
            path: windir.join("MEMORY.DMP"),
            extensions: None,
        });
        Places {
            user_temp: Some(std::env::temp_dir()),
            windows_temp: Some(windir.join("Temp")),
            temp_check: TempCheck::this_pc(),
            user_dumps,
            machine_dumps,
            recycle_bins: recycle::current_sid()
                .map(|sid| recycle::bins(&sid))
                .unwrap_or_default(),
            local_appdata: local,
            roaming_appdata: env("APPDATA"),
            windows_old: windows::windows_old(),
            component_store: Some(windir.join("WinSxS")),
            delivery_cache: vec![
                windir.join(
                    r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization",
                ),
                windir.join(r"SoftwareDistribution\DeliveryOptimization"),
            ],
            system_drive: windir.ancestors().last().map(Path::to_path_buf),
            build_roots: env("USERPROFILE").into_iter().collect(),
            machine_only: false,
        }
    }
}

/// What an analysis is told besides the places.
pub struct Options<'a> {
    pub protected: &'a Protected,
    pub elevated: bool,
    pub now: SystemTime,
    /// Executables of the running processes.
    pub running: &'a [PathBuf],
    pub recycle_bin_days: u64,
    pub tools: &'a dyn Tools,
    /// The unclaimed folders, already scored.
    pub orphans: &'a (dyn Fn() -> Vec<OrphanItem> + Sync),
    pub asked: Asked,
}

/// What the analysis looks into only when asked, as it walks, runs git or
/// opens files for more than a count.
#[derive(Debug, Clone, Copy, Default)]
pub struct Asked {
    /// Build output: the walk of the profile, with git for the folders in a
    /// checkout.
    pub build_output: bool,
    /// Whether the high-confidence orphan folders are proven dead, which
    /// opens each file in them alone.
    pub dead: bool,
}

/// Look at every category. Changes nothing.
pub fn analyse(places: &Places, opts: &Options) -> Analysis {
    let mut findings = std::thread::scope(|s| {
        let jobs: Vec<std::thread::ScopedJoinHandle<'_, Finding>> = vec![
            s.spawn(|| temp(places, opts)),
            s.spawn(|| crash_dumps(places, opts)),
            s.spawn(|| recycle_bin(places, opts)),
            s.spawn(|| browser_cache(places, opts)),
            s.spawn(|| component_store(places, opts)),
            s.spawn(|| delivery_optimization(places, opts)),
            s.spawn(|| windows_old(places, opts)),
            s.spawn(|| orphans(opts)),
            s.spawn(|| build_output(places, opts)),
        ];
        jobs.into_iter()
            .zip(Category::ALL)
            .map(|(j, c)| j.join().unwrap_or_else(|_| stopped(c)))
            .collect::<Vec<_>>()
    });
    findings.sort_by_key(|f| f.category);
    say_once(findings.iter_mut().map(|f| &mut f.notes));
    Analysis {
        findings,
        elevated: opts.elevated,
        recycle_bin_days: opts.recycle_bin_days,
        protected: opts.protected.entries().to_vec(),
        machine_only: places.machine_only,
    }
}

fn temp(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::Temp);
    f.preselected = true;
    let rule = Rule {
        min_age: Some(days_ago(TEMP_DAYS)),
        extensions: None,
        probe_in_use: true,
    };
    // Without TMP and TEMP the temp folder Windows names is the profile,
    // and a variable can name any folder; only a real temp folder is
    // walked.
    let fit = |root: &PathBuf, f: &mut Finding, hint: &str| match temp_root::refusal(
        root,
        &places.temp_check,
    ) {
        None => true,
        Some(why) => {
            f.notes.push(format!(
                "{why}, not a temp folder; nothing in it was looked at{hint}"
            ));
            false
        }
    };
    let user_temp = places
        .user_temp
        .as_ref()
        .filter(|root| fit(root, &mut f, " (TMP and TEMP name the temp folder)"));
    if let Some(root) = user_temp {
        let busy = busy_folders(std::slice::from_ref(root), opts.running);
        let walk = files::walk_except(root, &rule, opts.protected, opts.now, None, &busy);
        f.take_walk(walk, rule);
        f.temp_roots.push(root.clone());
    }
    if let Some(root) = &places.windows_temp {
        // The user's own temp folder can be Windows' one or sit inside it on
        // some setups; it was counted already, so the walk passes over it.
        let (user, windows) = (user_temp.map(|u| protect::key_of(u)), protect::key_of(root));
        let counted = user
            .as_deref()
            .is_some_and(|u| u == windows || protect::under(&windows, u));
        let inside = user.filter(|u| protect::under(u, &windows));
        if !counted && root.is_dir() && fit(root, &mut f, "") {
            admin_walk(&mut f, root, rule, opts, inside.as_deref());
            f.temp_roots.push(root.clone());
        }
    }
    f
}

/// The folders right in one of the temp folders `roots` from which one of `running` runs, by their keys.
fn busy_folders(roots: &[PathBuf], running: &[PathBuf]) -> Vec<String> {
    let running: Vec<String> = running.iter().map(|exe| protect::key_of(exe)).collect();
    let roots: Vec<String> = roots.iter().map(|r| protect::key_of(r)).collect();
    let mut busy = Vec::new();
    for root in &roots {
        // A temp folder inside another is walked by itself, so its programs count only there.
        let nearest = |exe: &&String| {
            !roots
                .iter()
                .any(|r| r.len() > root.len() && protect::under(exe, r))
        };
        for exe in running
            .iter()
            .filter(|exe| protect::under(exe, root))
            .filter(nearest)
        {
            let below = exe[root.len()..].trim_start_matches('\\');
            if let Some((folder, _)) = below.split_once('\\') {
                busy.push(protect::child_key(root, std::ffi::OsStr::new(folder)));
            }
        }
    }
    busy.sort();
    busy.dedup();
    busy
}

/// Walk a machine-wide folder, all but `skip`. Without administrator rights
/// it is only counted, as what would need them.
fn admin_walk(f: &mut Finding, root: &Path, rule: Rule, opts: &Options, skip: Option<&str>) {
    // Of the machine's folders only Temp holds folders of programs.
    let busy = match f.category {
        Category::Temp => busy_folders(&[root.to_path_buf()], opts.running),
        _ => Vec::new(),
    };
    if opts.elevated {
        let walk = files::walk_except(root, &rule, opts.protected, opts.now, skip, &busy);
        f.take_walk(walk, rule);
        return;
    }
    let looked = Rule {
        probe_in_use: false,
        ..rule
    };
    let walk = files::walk_except(root, &looked, opts.protected, opts.now, skip, &busy);
    let (count, bytes) = (walk.files(), walk.bytes());
    for k in walk.kept {
        f.keep(k.reason, k.count, k.bytes);
    }
    if count > 0 {
        f.keep(KeptReason::NeedsAdmin, count, bytes);
        f.needs_admin = true;
    }
}

fn crash_dumps(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::CrashDumps);
    f.preselected = true;
    for spot in &places.user_dumps {
        let rule = Rule {
            min_age: Some(days_ago(TEMP_DAYS)),
            extensions: spot.extensions,
            probe_in_use: true,
        };
        let from = f.groups_taken();
        let walk = files::walk(&spot.path, &rule, opts.protected, opts.now);
        f.take_walk(walk, rule);
        f.list_dumps(&spot.path, from);
    }
    for spot in &places.machine_dumps {
        let rule = Rule {
            min_age: Some(days_ago(TEMP_DAYS)),
            extensions: spot.extensions,
            probe_in_use: true,
        };
        if spot.path.exists() {
            let from = f.groups_taken();
            admin_walk(&mut f, &spot.path, rule, opts, None);
            f.list_dumps(&spot.path, from);
        }
    }
    f
}

fn recycle_bin(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::RecycleBin);
    let days = opts.recycle_bin_days;
    let mut chosen = Vec::new();
    for bin in &places.recycle_bins {
        let items = recycle::read(bin, &mut f.kept);
        chosen.extend(recycle::select(
            items,
            days_ago(days),
            opts.protected,
            opts.now,
            &mut f.kept,
        ));
    }
    f.bytes = chosen.iter().map(|i| i.bytes).sum();
    f.count = chosen.len();
    f.notes
        .push(format!("only items deleted at least {days} days ago"));
    f.work = Work::Bin(chosen);
    f
}

fn browser_cache(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::BrowserCache);
    f.preselected = true;
    let Some(local) = &places.local_appdata else {
        return f;
    };
    let rule = Rule {
        min_age: None,
        extensions: None,
        probe_in_use: true,
    };
    let mut names = Vec::new();
    for b in browsers::installed(local, places.roaming_appdata.as_deref()) {
        let dirs = browsers::cache_dirs(&b);
        if dirs.is_empty() {
            continue;
        }
        if browsers::is_running(&b, opts.running) {
            let mut walk = files::Walk::default();
            for d in &dirs {
                let w = files::walk(
                    d,
                    &Rule {
                        probe_in_use: false,
                        ..rule
                    },
                    opts.protected,
                    opts.now,
                );
                walk.candidates.extend(w.candidates);
            }
            f.keep(
                KeptReason::Running(b.name.to_string()),
                walk.files(),
                walk.bytes(),
            );
            continue;
        }
        names.push(b.name);
        for d in &dirs {
            f.take_walk(files::walk(d, &rule, opts.protected, opts.now), rule);
        }
        f.browsers.push(b);
    }
    if !names.is_empty() {
        f.notes.push(names.join(", "));
    }
    f
}

fn component_store(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::ComponentStore);
    f.size_known = false;
    if places
        .component_store
        .as_ref()
        .is_some_and(|d| opts.protected.touches(d))
    {
        f.keep(KeptReason::Protected, 0, 0);
        return f;
    }
    if !opts.elevated {
        f.needs_admin = true;
        f.keep(KeptReason::NeedsAdmin, 0, 0);
        return f;
    }
    match opts.tools.component_store() {
        Ok(r) => {
            if let Some(n) = r.reclaimable_packages {
                f.notes.push(format!("{n} reclaimable packages"));
                f.count = n as usize;
            }
            if let Some(size) = &r.backups_and_disabled_features {
                f.notes.push(format!(
                    "Windows reports {size} in backups and disabled features"
                ));
            }
            if let Some(yes) = r.cleanup_recommended {
                f.notes.push(if yes {
                    "Windows recommends a cleanup".to_string()
                } else {
                    "Windows does not recommend a cleanup now".to_string()
                });
            }
            f.notes
                .push("the space freed is measured on the drive afterwards".into());
            f.work = Work::Tool(None);
        }
        Err(e) => f.keep(KeptReason::Failed(util::plain_reason(e.as_ref())), 0, 0),
    }
    f
}

fn delivery_optimization(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::DeliveryOptimization);
    match opts.tools.delivery_cache() {
        Ok((count, bytes)) => {
            let place = opts.tools.delivery_moved().place();
            let why = place
                .as_ref()
                .and_then(|p| delivery::kept_by(p, opts.protected));
            let mut folders = places.delivery_cache.clone();
            if let Some(delivery::Place::Folder(dir)) = place {
                folders.push(dir);
            }
            if why.is_some() || folders.iter().any(|d| opts.protected.touches(d)) {
                f.keep(KeptReason::Protected, count, bytes);
                f.notes.extend(why);
            } else if opts.elevated {
                f.count = count;
                f.bytes = bytes;
                if count > 0 {
                    f.work = Work::Tool(None);
                }
            } else if count > 0 {
                f.needs_admin = true;
                f.keep(KeptReason::NeedsAdmin, count, bytes);
            }
        }
        Err(e) => f.keep(KeptReason::Failed(util::plain_reason(e.as_ref())), 0, 0),
    }
    f
}

fn windows_old(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::WindowsOld);
    let Some(dir) = places.windows_old.as_ref().filter(|d| d.is_dir()) else {
        return f;
    };
    if opts.protected.touches(dir) {
        f.keep(KeptReason::Protected, 1, 0);
        return f;
    }
    let bytes = scanner::dir_size(dir);
    f.notes.push(
        "removing it ends the way back to the Windows you upgraded from; choose it only on purpose"
            .into(),
    );
    f.notes.push(old_windows::MAY_HOLD.into());
    f.notes.extend(old_windows::persons(dir).note());
    if opts.elevated {
        f.bytes = bytes;
        f.count = 1;
        f.work = Work::Tool(Some(dir.clone()));
    } else {
        f.needs_admin = true;
        f.keep(KeptReason::NeedsAdmin, 1, bytes);
    }
    f
}

fn orphans(opts: &Options) -> Finding {
    let mut f = Finding::new(Category::Orphans);
    for mut item in (opts.orphans)() {
        if opts.protected.touches(&item.path) {
            f.keep(KeptReason::Protected, 1, item.bytes);
            continue;
        }
        item.proven_dead = opts.asked.dead
            && item.confidence == Confidence::High
            && dead::proven_dead(&item.path, opts.now, opts.running);
        f.folders.push(item);
    }
    f.count = f.folders.len();
    f.bytes = f.folders.iter().map(|o| o.bytes).sum();
    let at = |c: Confidence| f.folders.iter().filter(|o| o.confidence == c).count();
    let (high, medium, low) = (
        at(Confidence::High),
        at(Confidence::Medium),
        at(Confidence::Low),
    );
    if f.count > 0 {
        f.notes.push(format!(
            "{high} high, {medium} medium, {low} low confidence"
        ));
    }
    f.preselected = high > 0;
    f.needs_admin = !opts.elevated && f.folders.iter().any(|o| o.needs_admin);
    f.work = Work::Folders;
    f
}

fn build_output(places: &Places, opts: &Options) -> Finding {
    let mut f = Finding::new(Category::BuildOutput);
    f.work = Work::Build;
    if !opts.asked.build_output {
        f.skipped = true;
        return f;
    }
    let skip: Vec<PathBuf> = [&places.user_temp, &places.windows_temp]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let mut check = build::Check {
        now: opts.now,
        protected: opts.protected,
        elevated: opts.elevated,
        tools: opts.tools,
        checkouts: Default::default(),
        ignored: Default::default(),
        running: opts.running,
        probe: false,
    };
    for dir in build::find(&places.build_roots, &skip, opts.protected) {
        // Some other program's tagged cache is not build output at all.
        if !build::made_by_a_tool(&dir, &mut check) {
            continue;
        }
        match build::assess(&dir, &mut check) {
            Ok(b) => f.build_folders.push(b),
            Err((reason, bytes)) => f.keep(reason, 1, bytes),
        }
    }
    f.count = f.build_folders.len();
    f.bytes = f.build_folders.iter().map(|b| b.bytes).sum();
    if f.count > 0 || !f.kept.is_empty() {
        f.notes.push(format!(
            "only folders with nothing changed for {} days",
            build::BUILD_DAYS
        ));
    }
    if opts.elevated
        && f.kept
            .iter()
            .any(|k| k.reason == KeptReason::CheckoutUnknown)
    {
        f.notes.push(
            "git is not asked with administrator rights, so folders in git checkouts stay".into(),
        );
    }
    f
}

/// Score unclaimed folders against programs that were removed. A folder
/// named the way the scanner's rules call a program's own is High; a
/// plausible match is Medium; every other one is Low, as `oxidize orphans`
/// lists it.
pub fn score_orphans(
    folders: &[OrphanFolder],
    removed: &[(String, Option<String>)],
    snap: &scanner::Snapshot,
) -> Vec<OrphanItem> {
    let targets: Vec<_> = removed
        .iter()
        .map(|(name, publisher)| scanner::name_only_target_with(name, publisher.as_deref(), snap))
        .collect();
    let then = snap.installed();
    let seen_for: Vec<Arc<Seen>> = targets
        .iter()
        .map(|t| Arc::new(Seen::of_unclaimed(Some(t), then.clone())))
        .collect();
    let seen_alone = Arc::new(Seen::of_unclaimed(None, then));
    folders
        .iter()
        .map(|f| {
            let name = f
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let best = targets
                .iter()
                .zip(&seen_for)
                .filter_map(|(t, seen)| {
                    let (c, why) = scanner::folder_score(&name, t)?;
                    Some((
                        c,
                        format!("{why}, a program that was removed"),
                        seen,
                        Some(t),
                    ))
                })
                .min_by_key(|(c, ..)| *c);
            let (confidence, reason, seen, target) = best.unwrap_or((
                Confidence::Low,
                "no installed program claims it".to_string(),
                &seen_alone,
                None,
            ));
            let (confidence, reason, held) =
                scanner::look_into_unclaimed(&f.path, target, confidence, reason);
            OrphanItem {
                needs_admin: safety::needs_elevation(&[folder_leftover(&f.path, f.size_bytes)]),
                path: f.path.clone(),
                bytes: f.size_bytes,
                modified: f.modified.clone(),
                confidence,
                reason,
                proven_dead: false,
                seen: Some(seen.clone()),
                held: Some(held),
            }
        })
        .collect()
}

/// The folder as the removal takes it, with what was installed when it was found.
fn orphan_leftover(o: &OrphanItem) -> Leftover {
    let mut item = Leftover::fs(
        LeftoverKind::Directory,
        o.path.clone(),
        o.confidence,
        o.reason.clone(),
        Some(o.bytes),
        o.bytes == 0,
    );
    item.seen = o.seen.clone();
    item.held = o.held.clone();
    item
}

fn folder_leftover(path: &Path, bytes: u64) -> Leftover {
    Leftover::fs(
        LeftoverKind::Directory,
        path.to_path_buf(),
        Confidence::Low,
        "folder of a removed program",
        Some(bytes),
        bytes == 0,
    )
}

/// Programs known to have been removed: those Oxidize removed, from its
/// backups, and those Windows Installer removed, from its events. Names
/// still installed are left out.
pub fn removed_programs(installed: &[Program]) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    if let Ok(backups) = crate::backup::list_backups_unsized() {
        for b in backups {
            if !b.unreadable && !b.program.is_empty() && b.program != BACKUP_LABEL {
                out.push((b.program, None));
            }
        }
    }
    out.extend(installer_removals());
    let installed: Vec<Vec<String>> = installed
        .iter()
        .map(|p| util::significant_tokens(&p.display_name))
        .collect();
    let mut seen = Vec::new();
    out.retain(|(name, _)| {
        let tokens = util::significant_tokens(name);
        let keep = !tokens.is_empty() && !installed.contains(&tokens) && !seen.contains(&tokens);
        seen.push(tokens);
        keep
    });
    out
}

/// The wevtutil query for the last 300 removals Windows Installer logged.
const INSTALLER_EVENTS: &[&str] = &[
    "qe",
    "Application",
    "/q:*[System[Provider[@Name='MsiInstaller'] and (EventID=1034)]]",
    "/f:xml",
    "/c:300",
    "/rd:true",
    "/uni:true",
];

/// Products Windows Installer reports as removed, newest first.
fn installer_removals() -> Vec<(String, Option<String>)> {
    let mut cmd = std::process::Command::new(crate::system::system32("wevtutil.exe"));
    cmd.args(INSTALLER_EVENTS);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(out) = cmd.stdin(std::process::Stdio::null()).output() else {
        return Vec::new();
    };
    parse_installer_removals(&installer_events_text(&out.stdout))
}

/// What the `INSTALLER_EVENTS` query printed to a pipe.
fn installer_events_text(bytes: &[u8]) -> String {
    // UTF-16 with a byte order mark; the ANSI code page is what wevtutil writes without /uni.
    crate::system::code_page_text(bytes, ::windows::Win32::Globalization::CP_ACP)
}

/// Product name and manufacturer from each 1034 event that reports
/// success.
fn parse_installer_removals(xml: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for event in xml.split("<EventData>").skip(1) {
        let event = event.split("</EventData>").next().unwrap_or("");
        let data: Vec<String> = event
            .split("<Data>")
            .skip(1)
            .map(|d| unescape(d.split("</Data>").next().unwrap_or("")))
            .collect();
        let (Some(name), Some(status)) = (data.first(), data.get(3)) else {
            continue;
        };
        if status != "0" || name.is_empty() {
            continue;
        }
        let maker = data
            .get(4)
            .filter(|m| !m.is_empty() && *m != "(NULL)")
            .cloned();
        out.push((name.clone(), maker));
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// What cleaning one category did.
#[derive(Debug, Clone, Serialize)]
pub struct Cleaned {
    pub category: Category,
    /// Bytes freed. For folders moved into a backup, the bytes moved.
    pub freed: u64,
    /// Files, items or folders that went.
    pub removed: usize,
    pub kept: Vec<Kept>,
    /// The backup the removed folders went into.
    pub backup: Option<String>,
    pub notes: Vec<String>,
}

impl Cleaned {
    fn new(category: Category) -> Self {
        Cleaned {
            category,
            freed: 0,
            removed: 0,
            kept: Vec::new(),
            backup: None,
            notes: Vec::new(),
        }
    }

    fn keep(&mut self, reason: KeptReason, count: usize, bytes: u64) {
        files::add(&mut self.kept, reason, count, bytes);
    }

    /// Something chosen could not be done for another reason than the rules.
    pub fn failed(&self) -> bool {
        self.kept
            .iter()
            .any(|k| matches!(k.reason, KeptReason::Failed(_) | KeptReason::NoBackup(_)))
    }
}

/// How a cleaning runs.
pub struct CleanOptions<'a> {
    pub protected: &'a Protected,
    pub now: SystemTime,
    pub elevated: bool,
    /// True with `--backup`; otherwise removed folders are deleted for good.
    pub make_backups: bool,
    pub tools: &'a dyn Tools,
    pub system_drive: Option<PathBuf>,
    /// The folders Windows' own tools clear, asked about again right before.
    pub component_store: Option<PathBuf>,
    pub delivery_cache: Vec<PathBuf>,
}

/// Clean what was chosen, from the analysis. Every file is checked again
/// right before it goes.
pub fn clean(analysis: &Analysis, choice: &Choice, opts: &CleanOptions) -> Vec<Cleaned> {
    let mut out = Vec::new();
    for f in &analysis.findings {
        if !choice.categories.contains(&f.category) {
            continue;
        }
        let mut c = Cleaned::new(f.category);
        match &f.work {
            Work::None => {}
            Work::Files(groups) => {
                // A browser started since the analysis has its cache open;
                // what is in it stays, the way it would have at the analysis.
                let started: Vec<&browsers::Browser> = if f.browsers.is_empty() {
                    Vec::new()
                } else {
                    let running = opts.tools.running_exes();
                    f.browsers
                        .iter()
                        .filter(|b| browsers::is_running(b, &running))
                        .collect()
                };
                // The same for a program started from a folder in Temp.
                let busy = if f.temp_roots.is_empty() {
                    Vec::new()
                } else {
                    busy_folders(&f.temp_roots, &opts.tools.running_exes())
                };
                for (candidates, rule) in groups {
                    let mut left = Vec::new();
                    for cand in candidates {
                        let in_use = |b: &String| cand.key == *b || protect::under(&cand.key, b);
                        if busy.iter().any(in_use) {
                            if !cand.dir {
                                c.keep(KeptReason::InUse, 1, cand.bytes);
                            }
                            continue;
                        }
                        match started
                            .iter()
                            .find(|b| crate::system::path_under(&cand.path, &b.data))
                        {
                            // Its folders stay with it, and are no files.
                            Some(_) if cand.dir => {}
                            Some(b) => {
                                c.keep(KeptReason::Running(b.name.to_string()), 1, cand.bytes)
                            }
                            None => left.push(cand.clone()),
                        }
                    }
                    let done = files::delete(&left, rule, opts.protected, opts.now);
                    c.freed += done.freed;
                    c.removed += done.files;
                    for k in done.kept {
                        c.keep(k.reason, k.count, k.bytes);
                    }
                    for note in done.unsure {
                        if !c.notes.contains(&note) {
                            c.notes.push(note);
                        }
                    }
                }
            }
            Work::Bin(items) => {
                let (freed, gone) = recycle::delete(items, opts.protected, &mut c.kept);
                c.freed = freed;
                c.removed = gone;
            }
            Work::Tool(dir) => run_tool(f, dir.as_deref(), &mut c, opts),
            Work::Folders => clean_folders(f, choice, &mut c, opts),
            Work::Build => clean_build(f, &mut c, opts),
        }
        // What the analysis left out stays too, and is reported with what
        // the cleaning itself had to leave.
        for k in &f.kept {
            c.keep(k.reason.clone(), k.count, k.bytes);
        }
        let met: Vec<String> = f
            .notes
            .iter()
            .filter(|n| protect::Checker::is_note(n) && !c.notes.contains(n))
            .cloned()
            .collect();
        c.notes.extend(met);
        out.push(c);
    }
    say_once(out.iter_mut().map(|c| &mut c.notes));
    out
}

/// Each note on an entry of the list that cannot be checked once per run, where it is met first.
fn say_once<'a>(notes: impl Iterator<Item = &'a mut Vec<String>>) {
    let mut said = std::collections::HashSet::new();
    for n in notes {
        n.retain(|note| !protect::Checker::is_note(note) || said.insert(note.clone()));
    }
}

fn run_tool(f: &Finding, dir: Option<&Path>, c: &mut Cleaned, opts: &CleanOptions) {
    if !opts.elevated {
        c.keep(KeptReason::NeedsAdmin, f.count, f.bytes);
        return;
    }
    let mut cleared: Vec<PathBuf> = match f.category {
        Category::ComponentStore => opts.component_store.iter().cloned().collect(),
        Category::DeliveryOptimization => opts.delivery_cache.clone(),
        _ => dir.map(Path::to_path_buf).into_iter().collect(),
    };
    let mut why = None;
    if f.category == Category::DeliveryOptimization {
        match opts.tools.delivery_moved().place() {
            Some(delivery::Place::Folder(dir)) => cleared.push(dir),
            Some(place) => {
                let now = protect::load_for_clean().ok();
                let mut lists = std::iter::once(opts.protected).chain(&now);
                why = lists.find_map(|list| delivery::kept_by(&place, list));
            }
            None => {}
        }
    }
    // The list as it was, then read again now; one that cannot be used keeps the folder.
    let why = cleared
        .iter()
        .find_map(|d| protect::refusal(d, false))
        .or(why);
    if why.is_some() || cleared.iter().any(|d| opts.protected.touches(d)) {
        c.keep(KeptReason::Protected, f.count, f.bytes);
        c.notes.extend(why);
        return;
    }
    let free = || {
        opts.system_drive
            .as_deref()
            .and_then(|d| opts.tools.free_bytes(d))
    };
    let before = free();
    let result = match f.category {
        Category::ComponentStore => opts.tools.component_cleanup(),
        Category::DeliveryOptimization => opts.tools.delete_delivery_cache(),
        Category::WindowsOld => opts.tools.remove_windows_old(),
        _ => Ok(()),
    };
    if let Err(e) = result {
        c.keep(
            KeptReason::Failed(util::plain_reason(e.as_ref())),
            f.count,
            f.bytes,
        );
        return;
    }
    match f.category {
        Category::DeliveryOptimization => match opts.tools.delivery_cache() {
            Ok((count, bytes)) => {
                let left = count.min(f.count);
                c.freed = f.bytes.saturating_sub(bytes);
                c.removed = f.count - left;
                if left > 0 {
                    c.keep(
                        KeptReason::Failed("still there afterwards".to_string()),
                        left,
                        bytes.min(f.bytes),
                    );
                }
            }
            // Without what is left, neither the bytes nor the files that went are known.
            Err(_) => c
                .notes
                .push("not measured, as the cache could not be read again".to_string()),
        },
        _ => {
            if let (Some(b), Some(a)) = (before, free()) {
                c.freed = a.saturating_sub(b);
            }
            c.notes
                .push("measured as the change in free space on the drive".to_string());
            let gone = |d: &Path| {
                std::fs::symlink_metadata(d)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            };
            match dir {
                Some(d) if !gone(d) => c.keep(
                    KeptReason::Failed("still there afterwards".to_string()),
                    f.count,
                    f.bytes.saturating_sub(c.freed),
                ),
                _ => c.removed = f.count,
            }
        }
    }
}

fn clean_folders(f: &Finding, choice: &Choice, c: &mut Cleaned, opts: &CleanOptions) {
    // Whether a folder is still dead is asked again now, with what runs now.
    let running = if choice.outright.is_empty() {
        Vec::new()
    } else {
        opts.tools.running_exes()
    };
    let mut backed = Vec::new();
    let (mut gone, mut revived) = (0, 0);
    for o in f
        .folders
        .iter()
        .filter(|o| choice.folders.contains(&o.path))
    {
        if opts.protected.touches(&o.path) {
            c.keep(KeptReason::Protected, 1, o.bytes);
            continue;
        }
        let item = orphan_leftover(o);
        if choice.outright.contains(&o.path) {
            if o.confidence == Confidence::High && dead::proven_dead(&o.path, opts.now, &running) {
                gone += remove_dirs(&[(item, o.bytes)], false, false, c);
                continue;
            }
            revived += 1;
        }
        backed.push((item, o.bytes));
    }
    let moved = remove_dirs(&backed, opts.make_backups, false, c);
    if moved > 0 && c.backup.is_some() {
        c.notes.push(
            "moved into the backup; the space comes back once the backup is deleted".to_string(),
        );
    }
    if moved > 0 && !opts.make_backups {
        c.notes
            .push("deleted for good, backups are off".to_string());
    }
    if revived > 0 && opts.make_backups {
        c.notes.push(format!(
            "{revived} no longer proven dead, so into the backup instead"
        ));
    }
    if gone > 0 {
        c.notes
            .push(format!("{gone} proven dead, deleted without a backup"));
    }
}

/// Build output is made again by the tool that made it, so it is deleted
/// outright, each folder checked again right before it goes.
fn clean_build(f: &Finding, c: &mut Cleaned, opts: &CleanOptions) {
    let running = opts.tools.running_exes();
    let mut check = build::Check {
        now: opts.now,
        protected: opts.protected,
        elevated: opts.elevated,
        tools: opts.tools,
        checkouts: Default::default(),
        ignored: Default::default(),
        running: &running,
        probe: true,
    };
    for b in &f.build_folders {
        match build::assess(&b.path, &mut check) {
            Ok(now) => {
                let item = Leftover::fs(
                    LeftoverKind::Directory,
                    now.path,
                    Confidence::High,
                    "stale build output",
                    Some(now.bytes),
                    now.bytes == 0,
                );
                remove_dirs(&[(item, now.bytes)], false, true, c);
            }
            Err((reason, bytes)) => c.keep(reason, 1, bytes),
        }
    }
}

/// Remove whole folders, each with its size, into a backup or for good.
/// Says how many went.
fn remove_dirs(
    items: &[(Leftover, u64)],
    make_backups: bool,
    keep_emptied_parents: bool,
    c: &mut Cleaned,
) -> usize {
    if items.is_empty() {
        return 0;
    }
    let ctx = SafetyContext {
        dry_run: false,
        make_backups,
        keep_emptied_parents,
    };
    let leftovers: Vec<Leftover> = items.iter().map(|(l, _)| l.clone()).collect();
    let mut removed = 0;
    match safety::remove_leftovers(&leftovers, BACKUP_LABEL, &ctx) {
        Ok(outcome) => {
            for (item, (_, bytes)) in outcome.items.iter().zip(items) {
                match &item.status {
                    ItemStatus::Removed | ItemStatus::RemovedAfterRestart => {
                        c.freed += bytes;
                        removed += 1;
                    }
                    ItemStatus::Failed(e) => c.keep(KeptReason::Failed(e.clone()), 1, *bytes),
                    ItemStatus::Changed => c.keep(KeptReason::Changed, 1, *bytes),
                    ItemStatus::DocumentsKept(stay) => {
                        let stays = documents::bytes(stay);
                        c.freed += bytes.saturating_sub(stays);
                        c.keep(KeptReason::Documents, stay.len(), stays);
                    }
                    ItemStatus::AlreadyGone | ItemStatus::WouldRemove => {}
                }
            }
            if outcome.backup_name.is_some() {
                c.backup = outcome.backup_name;
            }
        }
        Err(e) if safety::BackupRefused::of(&e).is_some() => {
            if let Some(refused) = safety::BackupRefused::of(&e) {
                let bytes = items.iter().map(|(_, b)| b).sum();
                c.keep(KeptReason::NoBackup(refused.clone()), items.len(), bytes);
            }
        }
        Err(e) => c.keep(
            KeptReason::Failed(util::plain_reason(e.as_ref())),
            items.len(),
            items.iter().map(|(_, b)| b).sum(),
        ),
    }
    c.removed += removed;
    removed
}

/// The analysis of this PC, read the way the command line and the window
/// both do it.
pub fn analyse_this_pc(
    protected: &Protected,
    recycle_bin_days: u64,
    asked: Asked,
) -> (Places, Analysis) {
    let places = Places::this_pc();
    let running = crate::system::running_exes();
    let tools = windows::WindowsTools;
    let source = || {
        let programs = crate::registry::enumerate_installed_programs(true);
        let folders = crate::orphans::unclaimed_folders(&programs);
        let removed = removed_programs(&programs);
        let snap = scanner::Snapshot::with_programs(programs);
        score_orphans(&folders, &removed, &snap)
    };
    let opts = Options {
        protected,
        elevated: safety::is_elevated(),
        now: SystemTime::now(),
        running: &running,
        recycle_bin_days,
        tools: &tools,
        orphans: &source,
        asked,
    };
    let analysis = analyse(&places, &opts);
    (places, analysis)
}

/// Build output in `places` alone, for an analysis that left it out.
pub fn build_output_this_pc(places: &Places, protected: &Protected) -> Finding {
    let running = crate::system::running_exes();
    let opts = Options {
        protected,
        elevated: safety::is_elevated(),
        now: SystemTime::now(),
        running: &running,
        recycle_bin_days: RECYCLE_DAYS,
        tools: &windows::WindowsTools,
        orphans: &Vec::<OrphanItem>::new,
        asked: Asked {
            build_output: true,
            dead: false,
        },
    };
    build_output(places, &opts)
}

/// Clean on this PC.
pub fn clean_this_pc(
    places: &Places,
    analysis: &Analysis,
    choice: &Choice,
    protected: &Protected,
    make_backups: bool,
) -> Vec<Cleaned> {
    let tools = windows::WindowsTools;
    clean(
        analysis,
        choice,
        &CleanOptions {
            protected,
            now: SystemTime::now(),
            elevated: safety::is_elevated(),
            make_backups,
            tools: &tools,
            system_drive: places.system_drive.clone(),
            component_store: places.component_store.clone(),
            delivery_cache: places.delivery_cache.clone(),
        },
    )
}

#[cfg(test)]
mod tests;
