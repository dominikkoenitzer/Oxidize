//! Command handlers: wire the engine together and print results. All
//! user-facing text lives here so the lower layers stay quiet.

/// `println!` through [`crate::out`]: once the reader of stdout has gone the
/// rest is left out and the command goes on, where `std`'s would panic.
macro_rules! println {
    () => {
        $crate::out::write(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::out::write(format_args!("{}\n", format_args!($($arg)*)))
    };
}

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::json;

use crate::backup;
use crate::clean::traces::{self, TraceFinding};
use crate::clean::{self, Analysis, Category, Choice, Cleaned, Finding};
use crate::cli::{
    BackupsArgs, CleanArgs, Cli, Commands, LevelOpts, ListArgs, OrphansArgs, ProtectArgs,
    RestoreArgs, ScanArgs, SortKey, TraceArgs, UninstallArgs,
};
use crate::documents::{self, Document};
use crate::exit::{self, Failure};
use crate::model::{
    Confidence, Group, Leftover, Package, Program, ScanReport, ScanTarget, SignatureKind,
};
use crate::packages::{
    self, package_guard, PackageStore, Refusal, RemovalOutcome, WindowsPackageStore,
};
use crate::reach::{Reach, MACHINE_ONLY};
use crate::safety::{DeletionOutcome, ItemOutcome, ItemStatus, SafetyContext};
use crate::{
    complete, hunter, orphans, registry, restore, safety, scanner, system, term, uninstall, util,
};

struct Global {
    dry_run: bool,
    yes: bool,
    json: bool,
    /// `--backup`: keep a backup of what is removed. Off by default.
    backup: bool,
}

impl Global {
    /// The run flags as given: no backup unless `--backup` is.
    fn from_cli(cli: &Cli) -> Global {
        Global {
            dry_run: cli.dry_run,
            yes: cli.yes,
            json: cli.json,
            backup: cli.backup,
        }
    }

    fn safety(&self) -> SafetyContext {
        SafetyContext {
            dry_run: self.dry_run,
            make_backups: self.backup,
            keep_emptied_parents: false,
        }
    }

    /// Ask, unless `-y` was given. JSON mode never prompts.
    fn confirm(&self, question: &str, default_yes: bool) -> bool {
        if self.yes {
            return true;
        }
        if self.json {
            return false;
        }
        term::confirm_or_yes(question, default_yes)
    }

    /// The question that is only about a person's own documents. `-y` is the yes to the rest and never to them, so with it, as with JSON, nothing is asked and they stay.
    fn documents_question(&self, found: &[Document]) -> Option<String> {
        let asks = !self.yes && !self.json && !self.dry_run;
        documents::question(found, self.backup).filter(|_| asks)
    }

    /// The documents that may go with a Store app: those in its data folder, once their own question was answered yes. None where nothing is asked, or where the app stays anyway.
    fn agreed_app_documents(
        &self,
        app: &Package,
        local: Option<&std::path::Path>,
        ask: impl Fn(&str) -> bool,
    ) -> Vec<Document> {
        // A folder that cannot be read stops the removal itself.
        let found = app_documents(app, local).unwrap_or_default();
        if self.documents_question(&found).is_none() || package_stop(app, local).is_some() {
            return Vec::new();
        }
        list_documents(&found, "in its data folder");
        println!();
        match documents::app_question(&found) {
            Some(q) if ask(&q) => found,
            _ => Vec::new(),
        }
    }
}

pub fn dispatch(cli: Cli) -> Result<()> {
    let g = Global::from_cli(&cli);
    match &cli.command {
        Commands::List(args) => cmd_list(args, &g),
        Commands::Uninstall(args) => cmd_uninstall(args, &g),
        Commands::Scan(args) => cmd_scan(args, &g),
        Commands::Orphans(args) => cmd_orphans(args, &g),
        Commands::Trace(args) => cmd_trace(args, &g),
        Commands::Backups(args) => cmd_backups(args, &g),
        Commands::Restore(args) => cmd_restore(args, &g),
        Commands::Clean(args) => cmd_clean(args, &g),
        Commands::Protect(args) => cmd_protect(args, &g),
        Commands::Mcp => {
            mcp_takes_no_run_flags(&g)?;
            crate::mcp::serve()
        }
    }
}

/// `oxidize mcp` serves until the assistant goes away, and its removals are
/// planned and shown one by one, each plan saying whether it keeps a backup.
/// A `--dry-run` it ignored would let an assistant remove for real on a
/// server started to try things out, and an ignored `--backup` would let a
/// removal go for good, so the flags that steer a single run are refused.
fn mcp_takes_no_run_flags(g: &Global) -> Result<()> {
    let given: Vec<&str> = [
        (g.dry_run, "--dry-run"),
        (g.yes, "--yes"),
        (g.backup, "--backup"),
    ]
    .into_iter()
    .filter_map(|(on, flag)| on.then_some(flag))
    .collect();
    if given.is_empty() {
        return Ok(());
    }
    Err(Failure::usage(format!(
        "oxidize mcp does not take {}: the assistant previews with plan_removal, \
         every plan it applies is asked for, and a plan keeps a backup when it asks for one",
        given.join(" or ")
    ))
    .into())
}

// list
// ----

fn cmd_list(args: &ListArgs, g: &Global) -> Result<()> {
    let programs = if args.store {
        Vec::new()
    } else {
        registry::enumerate_installed_programs(args.system)
    };
    let rows = list_rows(programs, WindowsPackageStore.list(), args)?;

    if g.json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    if rows.is_empty() {
        term::info("Nothing matched.");
        return Ok(());
    }

    let show_date = matches!(args.sort, SortKey::Date);
    print_list(&rows, show_date);
    println!();
    println!("{}", term::dim(&list_footer(&rows)));
    Ok(())
}

/// The rows `list` shows: `programs` as read with `args.system`, the Store
/// apps unless Windows could not list them, filtered and sorted.
pub(crate) fn list_rows(
    programs: Vec<Program>,
    packages: Result<Vec<Package>>,
    args: &ListArgs,
) -> Result<Vec<Listed>> {
    let mut rows: Vec<Listed> = Vec::new();
    if !args.store {
        rows.extend(programs.into_iter().map(|p| Listed::Program(p.into())));
    }
    match packages {
        Ok(packages) => rows.extend(store_rows(&packages, args.system)),
        Err(e) if args.store => return Err(e),
        // The programs are still worth listing.
        Err(e) => term::warn(&format!(
            "Store apps left out: {}",
            util::plain_error(e.as_ref())
        )),
    }
    if let Some(filter) = &args.filter {
        let needle = filter.to_lowercase();
        rows.retain(|r| r.matches(&needle));
    }
    sort_rows(&mut rows, args.sort);
    Ok(rows)
}

/// One entry of `list`: a program from the registry or a Store app. As JSON
/// it is the program or package with a `kind` in front.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(crate) enum Listed {
    Program(ListedProgram),
    Store {
        #[serde(flatten)]
        package: Package,
        /// Why the guard keeps the app, `None` when it may go.
        protected: Option<Refusal>,
    },
}

/// A program as `list` prints it: its fields, and the id that picks this one
/// entry where another has the same registry id, as `HKCU\ID`.
#[derive(Debug, Serialize)]
pub(crate) struct ListedProgram {
    #[serde(flatten)]
    program: Program,
    qualified_id: String,
}

impl From<Program> for ListedProgram {
    fn from(program: Program) -> Self {
        let qualified_id = qualified_id(&program);
        ListedProgram {
            program,
            qualified_id,
        }
    }
}

impl std::ops::Deref for ListedProgram {
    type Target = Program;

    fn deref(&self) -> &Program {
        &self.program
    }
}

impl Listed {
    fn name(&self) -> &str {
        match self {
            Listed::Program(p) => &p.display_name,
            Listed::Store { package, .. } => &package.display_name,
        }
    }

    fn version(&self) -> &str {
        match self {
            Listed::Program(p) => p.display_version.as_deref().unwrap_or(""),
            Listed::Store { package, .. } => &package.version,
        }
    }

    fn publisher(&self) -> &str {
        match self {
            Listed::Program(p) => p.publisher.as_deref(),
            Listed::Store { package, .. } => package.publisher.as_deref(),
        }
        .unwrap_or("")
    }

    fn size_bytes(&self) -> Option<u64> {
        match self {
            Listed::Program(p) => p.size_bytes(),
            Listed::Store { .. } => None,
        }
    }

    fn date(&self) -> &str {
        match self {
            Listed::Program(p) => p.install_date.as_deref(),
            Listed::Store { package, .. } => package.installed_date.as_deref(),
        }
        .unwrap_or("")
    }

    /// Where the entry comes from, when that is not the registry.
    fn source(&self) -> &'static str {
        match self {
            Listed::Program(_) => "",
            Listed::Store { .. } => "store",
        }
    }

    /// `needle` is lower-cased. A Store app also answers to its identity name.
    fn matches(&self, needle: &str) -> bool {
        let identity = match self {
            Listed::Program(_) => "",
            Listed::Store { package, .. } => &package.name,
        };
        [self.name(), self.publisher(), identity]
            .iter()
            .any(|s| s.to_lowercase().contains(needle))
    }
}

/// The Store apps `list` shows, each with the guard's verdict. The guard sees
/// every package, so one that a hidden Windows package needs is still kept.
/// Packages signed as part of Windows show only with `system`.
fn store_rows(packages: &[Package], system: bool) -> Vec<Listed> {
    packages
        .iter()
        .filter(|p| system || p.signature != SignatureKind::System)
        .map(|p| Listed::Store {
            package: p.clone(),
            protected: package_guard(p, packages).err(),
        })
        .collect()
}

fn sort_rows(rows: &mut [Listed], key: SortKey) {
    match key {
        SortKey::Name => rows.sort_by_key(|r| r.name().to_lowercase()),
        SortKey::Size => rows.sort_by_key(|r| std::cmp::Reverse(r.size_bytes().unwrap_or(0))),
        SortKey::Date => rows.sort_by(|a, b| b.date().cmp(a.date())),
        // Entries without a publisher sort last, not first.
        SortKey::Publisher => rows.sort_by_key(|r| {
            let name = r.publisher().to_lowercase();
            (name.is_empty(), name)
        }),
    }
}

fn print_list(rows: &[Listed], show_date: bool) {
    let name_w = column_width(rows.iter().map(Listed::name), 48);
    let ver_w = column_width(rows.iter().map(Listed::version), 16);
    let pub_w = column_width(rows.iter().map(Listed::publisher), 28);
    let source_w = column_width(rows.iter().map(Listed::source), 5);
    // Store apps have no size; a list of only them drops the empty column.
    let show_size = rows.iter().any(|r| matches!(r, Listed::Program(_)));

    for r in rows {
        let mut line = format!(
            "{}  {}  {}",
            fit(r.name(), name_w),
            term::dim(&fit(r.version(), ver_w)),
            fit(r.publisher(), pub_w),
        );
        if show_size {
            let size = r.size_bytes().map(util::human_size).unwrap_or_default();
            line.push_str(&format!("  {size:>9}"));
        }
        if source_w > 0 {
            line.push_str(&format!("  {}", fit(r.source(), source_w)));
        }
        if show_date {
            line.push_str(&format!("  {}", fit(r.date(), 10)));
        }
        if let Listed::Store {
            protected: Some(reason),
            ..
        } = r
        {
            line.push_str(&term::dim(&format!("  protected: {reason}")));
        }
        println!("{}", line.trim_end());
    }
}

/// `12 programs`, or `12 programs, 30 Store apps (18 protected)`.
fn list_footer(rows: &[Listed]) -> String {
    let apps = rows.iter().filter(|r| !r.source().is_empty()).count();
    let programs = rows.len() - apps;
    let protected = rows
        .iter()
        .filter(|r| {
            matches!(
                r,
                Listed::Store {
                    protected: Some(_),
                    ..
                }
            )
        })
        .count();
    let mut parts = Vec::new();
    if programs > 0 {
        let word = if programs == 1 { "program" } else { "programs" };
        parts.push(format!("{programs} {word}"));
    }
    if apps > 0 {
        let word = if apps == 1 { "Store app" } else { "Store apps" };
        let mut part = format!("{apps} {word}");
        if protected > 0 {
            part.push_str(&format!(" ({protected} protected)"));
        }
        parts.push(part);
    }
    parts.join(", ")
}

fn column_width<'a>(values: impl Iterator<Item = &'a str>, cap: usize) -> usize {
    values
        .map(|v| v.chars().count())
        .max()
        .unwrap_or(0)
        .min(cap)
}

/// Pad or truncate to exactly `width` characters.
fn fit(s: &str, width: usize) -> String {
    let count = s.chars().count();
    if count <= width {
        format!("{s}{}", " ".repeat(width - count))
    } else if width <= 1 {
        s.chars().take(width).collect()
    } else {
        let mut out: String = s.chars().take(width - 1).collect();
        out.push('~');
        out
    }
}

// scan
// ----

fn cmd_scan(args: &ScanArgs, g: &Global) -> Result<()> {
    let programs = registry::enumerate_installed_programs(true);
    // Nothing changes before the scan, so one reading serves every step.
    let snap = scanner::Snapshot::with_programs(programs.clone());
    let installed = scan_subject(
        &programs,
        || WindowsPackageStore.list().unwrap_or_default(),
        &args.target,
    )?;
    let (target, label) = match installed {
        Some(program) => (
            scanner::build_target_with(program, &snap),
            program.display_name.clone(),
        ),
        None => {
            let hint = match &args.publisher {
                Some(_) => None,
                None => scanner::publisher_hint(&args.target),
            };
            let publisher = args
                .publisher
                .clone()
                .or_else(|| hint.as_ref().map(|(p, _)| p.clone()));
            let target = scanner::name_only_target(&args.target, publisher.as_deref());
            refuse_wordless(&args.target, &target)?;
            if !g.json {
                println!(
                    "{}",
                    term::dim(&format!(
                        "\"{}\" is not installed, scanning by name",
                        args.target
                    ))
                );
                if let Some((publisher, source)) = &hint {
                    let from = match source {
                        scanner::PublisherSource::Backup => "an earlier removal",
                        scanner::PublisherSource::CachedName => "the names Windows cached",
                    };
                    println!(
                        "{}",
                        term::dim(&format!("publisher {publisher}, from {from}"))
                    );
                }
            }
            (target, args.target.clone())
        }
    };
    let installed = installed.is_some();

    let report = scanner::scan_with(&target, installed, &snap);

    if args.remove && installed && !g.dry_run {
        if g.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "report": report, "removal": null }))?
            );
        } else {
            render_report(&report);
        }
        let message = format!(
            "{label} is still installed. Uninstall it first: oxidize uninstall \"{label}\""
        );
        return Err(Failure::new("error", exit::ERROR, message, g.json).into());
    }

    if g.json && !args.remove {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if !g.json {
        render_report(&report);
    }

    if args.remove {
        let removal = remove_from_report(&report, &label, &args.levels, g)?;
        if g.json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({ "report": report, "removal": removal_json(&removal) })
                )?
            );
        }
        let selected = selected_leftovers(&report, &args.levels).len();
        removal_verdict(selected, removal.as_ref(), g)?;
    } else if !report.is_empty() && !report.installed {
        let hint = remove_hint(&args.target, args.publisher.as_deref(), &report.items);
        println!();
        println!("{}", term::dim(&hint));
    }
    Ok(())
}

/// What `scan` looks for: the installed program `name` resolves to, or
/// `None` when nothing installed answers to it and the scan goes by name. A
/// name only a Store app answers to is refused; `packages` is asked for the
/// apps only then.
pub(crate) fn scan_subject<'a>(
    programs: &'a [Program],
    packages: impl FnOnce() -> Vec<Package>,
    name: &str,
) -> Result<Option<&'a Program>> {
    match resolve_target(programs, name) {
        Ok(program) => Ok(Some(program)),
        Err(Resolve::Ambiguous(msg)) => Err(Failure::ambiguous(msg).into()),
        Err(Resolve::NotFound) => {
            if let Some(app) = store_app_named(&packages(), name) {
                bail!("{}", store_app_refusal(name, app));
            }
            Ok(None)
        }
    }
}

/// Refuses a scan by name that nothing can match: no name word, no publisher word, and a whole name under the scanner's 3-character floor.
pub(crate) fn refuse_wordless(name: &str, target: &ScanTarget) -> Result<()> {
    if target.name_tokens.is_empty()
        && target.publisher_tokens.is_empty()
        && util::normalize(&target.display_name).len() < 3
    {
        bail!(
            "\"{name}\" has no word to search by, as it is too short; give the name Windows listed it under, or its publisher"
        );
    }
    Ok(())
}

/// The line under a scan's list with the command that removes it, by the same name and publisher so it finds the same items.
fn remove_hint(name: &str, publisher: Option<&str>, found: &[Leftover]) -> String {
    let publisher = publisher
        .map(|p| format!(" --publisher \"{p}\""))
        .unwrap_or_default();
    let command = format!("oxidize scan \"{name}\"{publisher} --remove");
    match found.iter().map(|l| l.confidence).min() {
        Some(Confidence::High) => format!("Remove the high-confidence items: {command}"),
        Some(Confidence::Low) => format!(
            "Nothing is high confidence. Review the list; {command} --all removes the low items too."
        ),
        _ => format!(
            "Nothing is high confidence. Review the list; {command} --medium removes the medium items too."
        ),
    }
}

// uninstall
// ---------

fn cmd_uninstall(args: &UninstallArgs, g: &Global) -> Result<()> {
    // Nobody is there to click through an uninstaller's pages.
    let silent = args.silent || g.yes || g.json;
    let how = How {
        silent,
        keep: args.keep,
        use_uninstaller: args.use_uninstaller,
    };
    let programs = registry::enumerate_installed_programs(true);
    let env = StoreEnv::windows();
    let packages = installed_store_apps(env.store, g);
    if let [target] = args.targets.as_slice() {
        return match resolve_any(&programs, &packages, target) {
            Ok(Resolved::Program(program)) => {
                let program = program.clone();
                uninstall_program(&program, &how, &args.levels, g)
            }
            Ok(Resolved::Store(app)) => {
                if let Err(reason) = package_guard(app, &packages) {
                    bail!("{}", kept(app, &reason));
                }
                uninstall_package(&env, app, args.keep, &args.levels, g)
            }
            Err(resolve) => Err(resolve.into_failure(target).into()),
        };
    }
    let batch = plan_batch(&programs, &packages, &args.targets, silent)?;
    uninstall_batch(&env, &batch, &how, &args.levels, g)
}

/// How `uninstall` goes about a program.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct How {
    pub silent: bool,
    /// Show the leftovers but remove nothing.
    pub keep: bool,
    /// Run the vendor's uninstaller even when Oxidize could do without it.
    pub use_uninstaller: bool,
}

/// A program of a batch with the command that uninstalls it.
#[derive(Debug)]
pub(crate) struct Planned {
    pub program: Program,
    pub plan: uninstall::UninstallPlan,
}

/// One entry of a batch: a program and its uninstaller, or a Store app the
/// guard lets go.
#[derive(Debug)]
pub(crate) enum Step {
    Program(Planned),
    Store(Package),
}

impl Step {
    fn name(&self) -> &str {
        match self {
            Step::Program(b) => &b.program.display_name,
            Step::Store(app) => &app.display_name,
        }
    }
}

/// Resolve every name and plan every step before anything runs. Any name
/// that matches nothing or several, any program without an uninstall
/// command and any Store app the guard keeps stops the whole batch. The
/// order is the order of the names; a program or app named twice runs once.
pub(crate) fn plan_batch(
    programs: &[Program],
    packages: &[Package],
    targets: &[String],
    silent: bool,
) -> Result<Vec<Step>> {
    let mut planned: Vec<Step> = Vec::new();
    let mut problems = Vec::new();
    let mut code = None;
    for target in targets {
        match resolve_any(programs, packages, target) {
            Ok(Resolved::Program(program)) => {
                let seen = planned
                    .iter()
                    .any(|s| matches!(s, Step::Program(b) if same_program(&b.program, program)));
                if seen {
                    continue;
                }
                match uninstall::plan(program, silent) {
                    Ok(plan) => planned.push(Step::Program(Planned {
                        program: program.clone(),
                        plan,
                    })),
                    Err(e) => problems.push(format!("{}: {e:#}", program.display_name)),
                }
            }
            Ok(Resolved::Store(app)) => {
                let seen = planned.iter().any(
                    |s| matches!(s, Step::Store(a) if a.family_name.eq_ignore_ascii_case(&app.family_name)),
                );
                if seen {
                    continue;
                }
                match package_guard(app, packages) {
                    Ok(()) => planned.push(Step::Store(app.clone())),
                    Err(reason) => problems.push(kept(app, &reason)),
                }
            }
            Err(resolve) => {
                let failure = resolve.into_failure(target);
                code = code.or(Some(failure.code));
                problems.push(failure.message);
            }
        }
    }
    if !problems.is_empty() {
        let message = format!(
            "nothing was uninstalled. Fix these first:\n{}",
            problems.join("\n")
        );
        return Err(match code {
            Some(code) => Failure::new(code, exit::ERROR, message, false).into(),
            None => anyhow::anyhow!(message),
        });
    }
    Ok(planned)
}

/// The state of a step of a batch that a stop left untouched.
const NOT_STARTED: &str = "not started";

/// Why the guard keeps a Store app, as one line.
fn kept(app: &Package, reason: &Refusal) -> String {
    format!("{} stays: {reason}", app.display_name)
}

/// `2 programs`, `1 Store app`, `2 programs and 1 Store app`.
fn kinds(programs: usize, apps: usize) -> String {
    let program = format!(
        "{programs} {}",
        if programs == 1 { "program" } else { "programs" }
    );
    let app = format!(
        "{apps} {}",
        if apps == 1 { "Store app" } else { "Store apps" }
    );
    match (programs, apps) {
        (_, 0) => program,
        (0, _) => app,
        _ => format!("{program} and {app}"),
    }
}

/// The same Uninstall entry: one id can exist in more than one hive or view.
pub(crate) fn same_program(a: &Program, b: &Program) -> bool {
    a.id() == b.id() && a.source == b.source
}

/// The line under a program of a plan that is not in its folder, there before the question and before a run that asks none.
fn not_there_in_plan(
    b: &Planned,
    target: &ScanTarget,
    there: &dyn Fn(&Path) -> bool,
) -> Option<String> {
    complete::not_there(&b.program, target, &b.plan, there)
        .map(|dir| complete::not_there_line(&dir))
}

/// The line under a program of a plan whose uninstaller may delete a person's files.
fn own_files(b: &Planned, target: &Option<ScanTarget>) -> Option<String> {
    target
        .as_ref()
        .and_then(|t| complete::own_files_line(t, &b.plan))
}

/// Each file the line `said` speaks of, for JSON: the line names one and how many more.
fn own_files_list(target: Option<&ScanTarget>, said: &Option<String>) -> Vec<PathBuf> {
    match (target, said) {
        (Some(target), Some(_)) => scanner::own_files_in(target),
        _ => Vec::new(),
    }
}

/// Show the whole plan, ask once, then uninstall the programs and remove the
/// Store apps one after another, each with its own leftover scan, removal
/// and backup.
fn uninstall_batch(
    env: &StoreEnv,
    batch: &[Step],
    how: &How,
    levels: &LevelOpts,
    g: &Global,
) -> Result<()> {
    let keep = how.keep;
    // Capture every footprint before the first uninstaller runs: one of them
    // may take a later program along.
    let targets: Vec<Option<ScanTarget>> = batch
        .iter()
        .map(|s| match s {
            Step::Program(b) => Some(scanner::build_target(&b.program)),
            Step::Store(_) => None,
        })
        .collect();
    let n = batch.len();
    let apps = batch.iter().filter(|s| matches!(s, Step::Store(_))).count();
    let programs = n - apps;
    // Read once, before the question that confirms what is ended.
    let running = if programs > 0 && !keep {
        (env.running)()
    } else {
        Vec::new()
    };
    let ends: Vec<Vec<complete::Running>> = targets
        .iter()
        .map(|t| {
            t.as_ref()
                .map(|t| ends_for(t, &running, env.has_window, how))
                .unwrap_or_default()
        })
        .collect();

    if !g.json {
        let head = if n == 1 {
            kinds(programs, apps)
        } else {
            format!("{}, one after another", kinds(programs, apps))
        };
        println!("{}", term::bold(&head));
        for (i, step) in batch.iter().enumerate() {
            match step {
                Step::Program(b) => {
                    println!("  {}. {}", i + 1, program_head(&b.program));
                    println!("     {}", term::dim(&b.plan.display()));
                    let there = |dir: &Path| !crate::system::is_missing(dir);
                    if let Some(line) = targets[i]
                        .as_ref()
                        .filter(|_| !keep)
                        .and_then(|t| not_there_in_plan(b, t, &there))
                    {
                        println!("     {line}");
                    }
                    if let Some(line) = own_files(b, &targets[i]) {
                        println!("     {line}");
                    }
                    for line in ends_in_plan(&ends[i]) {
                        println!("     {}", term::dim(&line));
                    }
                }
                Step::Store(app) => {
                    println!("  {}. {}", i + 1, package_head(app));
                    println!("     {}", term::dim(&package_command(app)));
                }
            }
        }
        if apps > 0 {
            println!();
            println!("{STORE_APP_WARNING}");
        }
    }

    let question = match (programs, apps) {
        (1, 0) => "Run the uninstaller?".to_string(),
        (_, 0) => format!("Run {programs} uninstallers?"),
        (0, 1) => "Remove the Store app?".to_string(),
        (0, _) => format!("Remove {apps} Store apps?"),
        _ => format!(
            "Run {} and remove {}?",
            if programs == 1 {
                "1 uninstaller".to_string()
            } else {
                format!("{programs} uninstallers")
            },
            kinds(0, apps)
        ),
    };
    // A Store app's removal has no backup, so Enter means no.
    if !g.dry_run && !g.confirm(&question, apps == 0) {
        if g.json {
            let programs: Vec<_> = batch
                .iter()
                .zip(&targets)
                .map(|(s, t)| match s {
                    Step::Program(b) => json!({ "kind": "program", "program": b.program, "command": b.plan.display(), "own_files": own_files(b, t), "own_files_list": own_files_list(t.as_ref(), &own_files(b, t)), "cancelled": true }),
                    Step::Store(app) => json!({ "kind": "store", "program": app, "command": package_command(app), "cancelled": true }),
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "programs": programs,
                    "uninstalled": 0,
                    "failed": 0,
                    "cancelled": true,
                    "untouched": [],
                }))?
            );
        } else {
            term::info("Cancelled.");
        }
        return Err(Failure::cancelled("Cancelled.", true).into());
    }

    let (mut targets, mut ends) = (targets, ends);
    let mut runs: Vec<ProgramRun> = Vec::with_capacity(n);
    // One note for the whole batch: an entry gone or unreadable since its start stops it before the next step, whoever took it.
    let noted = if g.dry_run {
        Vec::new()
    } else {
        // A list that cannot be read stops every removal, so no step of the batch starts.
        clean::protect::existing_entries()
            .map_err(|e| uninstall::ProtectedStop(format!("Nothing was uninstalled: {e:#}")))?
    };
    let mut between: Option<anyhow::Error> = None;
    let look = || match uninstall::check_after(&noted) {
        Ok(()) => uninstall::End::Ran,
        Err(e) => {
            let end = uninstall::end_of(&e);
            between = Some(e);
            end
        }
    };
    // A listed entry gone, or a wait that ran out, ends the batch: nothing after it starts.
    let untouched = uninstall::run_until_stopped(n, look, |i| {
        let (step, target, ends) = (&batch[i], targets[i].take(), std::mem::take(&mut ends[i]));
        if !g.json {
            println!();
            println!(
                "{}",
                term::bold(&format!("[{}/{n}] {}", i + 1, step.name()))
            );
        }
        // The terminal gets plain words; the JSON keeps the whole chain apart.
        let failed = |e: &anyhow::Error| {
            if !g.json {
                term::error(&util::plain_error(e.as_ref()));
            }
        };
        // One failing does not stop the others, unless it ends the batch.
        let run = match step {
            Step::Program(b) => {
                let target = target.unwrap_or_else(|| scanner::build_target(&b.program));
                // An earlier uninstaller may have taken this one along; its
                // own would then fail or run on a half-removed install.
                let already_gone = !g.dry_run && !uninstall::still_installed(&b.program);
                run_uninstall(
                    &b.program,
                    &target,
                    &b.plan,
                    already_gone,
                    None,
                    ends,
                    how,
                    levels,
                    g,
                )
                .unwrap_or_else(|e| {
                    failed(&e);
                    ProgramRun::stopped(&b.program, &b.plan, &e)
                })
            }
            Step::Store(app) => {
                // A lookup that fails counts as registered: the removal then
                // says what is wrong.
                let already_gone =
                    !g.dry_run && !env.store.is_registered(&app.family_name).unwrap_or(true);
                let mut closed = Vec::new();
                run_package(env, app, already_gone, keep, levels, g, &mut closed).unwrap_or_else(
                    |e| {
                        failed(&e);
                        stopped_app(env, app, &e, &closed)
                    },
                )
            }
        };
        let end = run.end;
        runs.push(run);
        end
    });
    // What was found gone between two steps is told with the step it followed.
    if let (Some(e), Some(last)) = (between, runs.last_mut()) {
        failed_after(&e, g);
        last.ended_with(&e);
    }
    let untouched: Vec<&Step> = untouched.into_iter().map(|i| &batch[i]).collect();

    if g.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&batch_json(&runs, &untouched, g.dry_run))?
        );
    } else {
        print_batch_summary(&runs, &untouched, g.dry_run);
    }
    let failed: Vec<&ProgramRun> = runs.iter().filter(|r| r.failed(g.dry_run)).collect();
    if let Some(first) = failed.first() {
        // The batch exits like the first run that failed.
        let first = first.failure(g.json);
        let mut message = format!(
            "{} of {} did not uninstall cleanly",
            failed.len(),
            kinds(programs, apps)
        );
        if !untouched.is_empty() {
            message.push_str(&format!(", {} not started", untouched.len()));
        }
        return Err(Failure::new(first.code, first.exit, message, g.json).into());
    }
    Ok(())
}

/// A listed entry found gone or unreadable between two steps, said as a step's own error is.
fn failed_after(e: &anyhow::Error, g: &Global) {
    if !g.json {
        term::error(&util::plain_error(e.as_ref()));
    }
}

/// A Store app whose run ended in `e`, after closing `closed`. A listed entry gone after Windows removed the app still counts the app as gone.
fn stopped_app(
    env: &StoreEnv,
    app: &Package,
    e: &anyhow::Error,
    closed: &[complete::Closed],
) -> ProgramRun {
    let mut run = ProgramRun::stopped_package(app, e, closed);
    if run.end == uninstall::End::ListedGone {
        run.gone = env.store.is_registered(&app.family_name).is_ok_and(|r| !r);
        run.json["still_installed"] = json!(!run.gone);
        if run.gone {
            run.json["uninstaller"] = json!("removed by Windows");
        }
    }
    run
}

/// A step of a batch that never started, as JSON: what `programs` would have named.
fn untouched_json(step: &Step) -> serde_json::Value {
    match step {
        Step::Program(b) => {
            json!({ "kind": "program", "program": b.program, "command": b.plan.display() })
        }
        Step::Store(app) => {
            json!({ "kind": "store", "program": app, "command": package_command(app) })
        }
    }
}

/// A batch as JSON: every program's own result in the order they ran, each
/// with `failed`, then the counts, then the steps a stop left `untouched`.
fn batch_json(runs: &[ProgramRun], untouched: &[&Step], dry_run: bool) -> serde_json::Value {
    let programs: Vec<_> = runs
        .iter()
        .map(|r| {
            let mut entry = r.json.clone();
            entry["failed"] = json!(r.failed(dry_run));
            entry
        })
        .collect();
    json!({
        "programs": programs,
        "uninstalled": runs.iter().filter(|r| r.gone).count(),
        "failed": runs.iter().filter(|r| r.failed(dry_run)).count(),
        "cancelled": false,
        "untouched": untouched.iter().map(|s| untouched_json(s)).collect::<Vec<_>>(),
    })
}

/// One line per program: its state, its leftovers, its backup; then those a stop left `untouched`.
fn print_batch_summary(runs: &[ProgramRun], untouched: &[&Step], dry_run: bool) {
    println!();
    println!("{}", term::bold("Summary"));
    let names = runs
        .iter()
        .map(|r| r.name.as_str())
        .chain(untouched.iter().map(|s| s.name()));
    let name_w = column_width(names, 40);
    let states = runs
        .iter()
        .map(|r| r.state(dry_run))
        .chain(untouched.iter().map(|_| NOT_STARTED));
    let state_w = column_width(states, 16);
    for r in runs {
        let state = fit(r.state(dry_run), state_w);
        let state = if r.failed(dry_run) {
            term::red(&state)
        } else if r.gone {
            term::green(&state)
        } else {
            term::dim(&state)
        };
        let mut line = format!(
            "  {}  {state}  {}",
            fit(&r.name, name_w),
            r.leftovers(dry_run)
        );
        if let Some(name) = r.removal.as_ref().and_then(|o| o.backup_name.as_ref()) {
            line.push_str(&term::dim(&format!("  backup \"{name}\"")));
        }
        println!("{line}");
    }
    for step in untouched {
        let state = fit(NOT_STARTED, state_w);
        println!("  {}  {}", fit(step.name(), name_w), term::dim(&state));
    }
    if let (Some(last), false) = (runs.last(), untouched.is_empty()) {
        println!();
        let names: Vec<&str> = untouched.iter().map(|s| s.name()).collect();
        term::warn(&format!(
            "The batch stopped after {}, so nothing more was started: {}.",
            last.name,
            names.join(", ")
        ));
    }
    println!();
    let n = runs.len() + untouched.len();
    if dry_run {
        println!("{}", term::dim("dry run: nothing was changed"));
        return;
    }
    let gone = runs.iter().filter(|r| r.gone).count();
    let failed = runs.iter().filter(|r| r.failed(dry_run)).count();
    let mut parts = vec![format!("{gone} of {n} uninstalled")];
    if failed > 0 {
        parts.push(format!("{failed} failed"));
    }
    if !untouched.is_empty() {
        parts.push(format!("{} {NOT_STARTED}", untouched.len()));
    }
    println!("{}", parts.join(", "));
    if runs
        .iter()
        .any(|r| r.removal.as_ref().is_some_and(|o| o.backup_name.is_some()))
    {
        println!("{}", term::dim("Undo one: oxidize restore \"<backup>\""));
    }
}

/// Uninstall, then scan and offer to remove the leftovers. Shared with
/// `trace --uninstall`.
fn uninstall_program(program: &Program, how: &How, levels: &LevelOpts, g: &Global) -> Result<()> {
    // Capture the footprint before the entry disappears.
    // One reading of the machine for the target and the first scan.
    let snap = scanner::Snapshot::new();
    let target = scanner::build_target_with(program, &snap);
    let plan = uninstall::plan_or_none(program, how.silent)?;

    let running = if how.keep {
        Vec::new()
    } else {
        system::running_processes()
    };
    let ends = ends_for(&target, &running, &system::has_window, how);
    let own_files = complete::own_files_line(&target, &plan);
    if !g.json {
        println!("{}", program_head(program));
        if plan.argv.is_empty() {
            println!("  {}", term::dim(uninstall::NO_COMMAND));
        } else {
            println!("  {}", term::dim(&plan.display()));
        }
        if let Some(line) = &own_files {
            println!("  {line}");
        }
        for line in ends_in_plan(&ends) {
            println!("  {}", term::dim(&line));
        }
    }

    let question = if how.keep {
        "Run the uninstaller?"
    } else {
        "Remove it completely? Running copies are asked to close first."
    };
    if !g.dry_run && !g.confirm(question, true) {
        if g.json {
            let json_out = json!({ "kind": "program", "program": program, "command": plan.display(), "own_files": own_files, "own_files_list": own_files_list(Some(&target), &own_files), "cancelled": true });
            println!("{}", serde_json::to_string_pretty(&json_out)?);
        } else {
            term::info("Cancelled.");
        }
        return Err(Failure::cancelled("Cancelled.", true).into());
    }

    let run = run_uninstall(
        program,
        &target,
        &plan,
        false,
        Some(snap),
        ends,
        how,
        levels,
        g,
    )?;
    if g.json {
        println!("{}", serde_json::to_string_pretty(&run.json)?);
    }
    if run.json["cancelled"] == json!(true) {
        return Err(Failure::cancelled("Cancelled.", true).into());
    }
    if run.failed(g.dry_run) {
        return Err(run.failure(g.json).into());
    }
    Ok(())
}

/// The plan's lines for the processes a confirmed removal ends.
fn ends_in_plan(ends: &[complete::Running]) -> Vec<String> {
    ends.iter()
        .map(|p| {
            format!(
                "ends {}, which has no window to be asked through",
                p.exe.display()
            )
        })
        .collect()
}

/// What a confirmed removal of the program ends: what runs from its own
/// folder with no window. `--keep` closes nothing, so it ends nothing.
fn ends_for(
    target: &ScanTarget,
    running: &[complete::Running],
    has_window: &dyn Fn(u32) -> bool,
    how: &How,
) -> Vec<complete::Running> {
    if how.keep {
        return Vec::new();
    }
    complete::to_end(running, target, std::process::id(), has_window)
}

/// The program's name in bold, then its version and publisher.
fn program_head(program: &Program) -> String {
    let mut head = term::bold(&program.display_name);
    let mut extra = Vec::new();
    if let Some(v) = &program.display_version {
        extra.push(v.clone());
    }
    if let Some(p) = &program.publisher {
        extra.push(p.clone());
    }
    if !extra.is_empty() {
        head.push_str(&term::dim(&format!("  {}", extra.join(", "))));
    }
    head
}

/// `e` as plain words, and as its whole chain when that says more.
fn error_parts(e: &anyhow::Error) -> (String, Option<String>) {
    let plain = util::plain_error(e.as_ref());
    let chain = format!("{e:#}");
    let chain = (chain != plain).then_some(chain);
    (plain, chain)
}

/// Add the whole chain next to the plain "error" of `json`.
fn set_error_chain(json: &mut serde_json::Value, chain: Option<String>) {
    if let Some(chain) = chain {
        json["error_chain"] = json!(chain);
    }
}

/// What one uninstall did, for the JSON output and a batch summary.
struct ProgramRun {
    name: String,
    json: serde_json::Value,
    /// The Uninstall entry is gone afterwards.
    gone: bool,
    /// Leftovers the scan found.
    found: usize,
    removal: Option<DeletionOutcome>,
    /// Why the uninstall stopped, when it did.
    error: Option<String>,
    /// Items at the chosen level the second scan still found.
    left: usize,
    /// How it ended for the runs after it in a batch.
    end: uninstall::End,
}

impl ProgramRun {
    /// An uninstall that stopped with an error before it finished.
    fn stopped(program: &Program, plan: &uninstall::UninstallPlan, e: &anyhow::Error) -> Self {
        let (error, chain) = error_parts(e);
        let mut json = json!({ "kind": "program", "program": program, "command": plan.display(), "error": error });
        set_error_chain(&mut json, chain);
        ProgramRun {
            name: program.display_name.clone(),
            json,
            gone: false,
            found: 0,
            removal: None,
            error: Some(error),
            left: 0,
            end: uninstall::end_of(e),
        }
    }

    /// A Store app whose removal stopped with an error.
    /// A Store app whose run ended in `e`, after closing `closed`.
    fn stopped_package(app: &Package, e: &anyhow::Error, closed: &[complete::Closed]) -> Self {
        let (error, chain) = error_parts(e);
        let mut json = json!({ "kind": "store", "program": app, "command": package_command(app), "error": error });
        set_error_chain(&mut json, chain);
        if !closed.is_empty() {
            json["closed"] = json!(closed);
        }
        ProgramRun {
            name: app.display_name.clone(),
            json,
            gone: false,
            found: 0,
            removal: None,
            error: Some(error),
            left: 0,
            end: uninstall::end_of(e),
        }
    }

    /// A listed entry found gone or unreadable after this run ended: it ends the batch here, with its words beside the run's own.
    fn ended_with(&mut self, e: &anyhow::Error) {
        let (plain, chain) = error_parts(e);
        let chain = chain.unwrap_or_else(|| plain.clone());
        let (error, whole) = match self.error.take() {
            Some(own) => {
                let own_chain = self.json["error_chain"]
                    .as_str()
                    .unwrap_or(&own)
                    .to_string();
                (format!("{own} {plain}"), format!("{own_chain} {chain}"))
            }
            None => (plain, chain),
        };
        self.json["error"] = json!(error);
        if let Some(json) = self.json.as_object_mut() {
            json.remove("error_chain");
        }
        set_error_chain(&mut self.json, (whole != error).then_some(whole));
        self.error = Some(error);
        self.end = uninstall::end_of(e);
    }

    /// An error, an entry still registered after its uninstaller, a
    /// leftover that could not be removed or one the second scan still found.
    fn failed(&self, dry_run: bool) -> bool {
        self.error.is_some()
            || (!dry_run && !self.gone)
            || self.removal.as_ref().is_some_and(|o| o.failed > 0)
            || (!dry_run && self.left > 0)
    }

    /// One line on why a run counts as failed.
    fn why_failed(&self) -> String {
        if let Some(e) = &self.error {
            return e.clone();
        }
        if !self.gone {
            return format!("{} is still installed", self.name);
        }
        let failed = self.removal.as_ref().map_or(0, |o| o.failed);
        if failed > 0 {
            return format!(
                "{} of {} could not be removed",
                plural(failed, "item", "items"),
                self.name
            );
        }
        let are = if self.left == 1 { "is" } else { "are" };
        format!(
            "{} of {} {are} still there",
            plural(self.left, "item", "items"),
            self.name
        )
    }

    /// [`Self::why_failed`] as a typed error: still installed (exit 3), an
    /// incomplete removal (exit 4), or a plain error.
    fn failure(&self, reported: bool) -> Failure {
        let why = self.why_failed();
        if self.json["cancelled"] == json!(true) {
            Failure::cancelled("Cancelled.", reported)
        } else if self.error.is_some() {
            Failure::new("error", exit::ERROR, why, reported)
        } else if !self.gone {
            Failure::still_installed(why, reported)
        } else {
            Failure::incomplete(why, reported)
        }
    }

    fn state(&self, dry_run: bool) -> &'static str {
        if self.error.is_some() {
            "failed"
        } else if dry_run {
            "dry run"
        } else if self.gone {
            "uninstalled"
        } else {
            "still registered"
        }
    }

    /// What became of the leftovers, or why the program stopped.
    fn leftovers(&self, dry_run: bool) -> String {
        if let Some(e) = &self.error {
            return e.clone();
        }
        match &self.removal {
            Some(o) if dry_run => format!(
                "{} would be removed",
                plural(
                    o.attempted + o.emptied_parents.len() + o.emptied_keys.len(),
                    "leftover",
                    "leftovers",
                )
            ),
            // Removal was offered and declined.
            Some(o) if o.attempted == 0 && o.documents.is_empty() => {
                format!("{} kept", plural(self.found, "leftover", "leftovers"))
            }
            Some(o) => {
                let emptied = o.emptied_parents.len() + o.emptied_keys.len();
                let mut parts = vec![format!(
                    "{} removed",
                    plural(o.deleted + emptied, "leftover", "leftovers")
                )];
                if o.skipped > 0 {
                    parts.push(format!("{} already gone", o.skipped));
                }
                if o.failed > 0 {
                    parts.push(format!("{} failed", o.failed));
                }
                parts.extend(kept_part(o.kept));
                parts
                    .extend(documents::count_text(&o.documents).map(|what| format!("{what} kept")));
                parts.join(", ")
            }
            None if self.found == 0 => "no leftovers".to_string(),
            None if !dry_run && !self.gone => "leftovers not removed".to_string(),
            None => format!("{} kept", plural(self.found, "leftover", "leftovers")),
        }
    }
}

/// Run a confirmed plan the complete way: close what runs from the
/// program's folders, run its uninstaller only when Oxidize cannot do without
/// it, remove the leftovers at `levels` and scan again. `target` is the
/// footprint captured before anything ran, `snap` the reading of the
/// machine it was built from, when that is still current. `ends` are the
/// windowless processes the plan named and the confirmation covered.
#[allow(clippy::too_many_arguments)]
fn run_uninstall(
    program: &Program,
    target: &ScanTarget,
    plan: &uninstall::UninstallPlan,
    already_gone: bool,
    snap: Option<scanner::Snapshot>,
    ends: Vec<complete::Running>,
    how: &How,
    levels: &LevelOpts,
    g: &Global,
) -> Result<ProgramRun> {
    if how.keep {
        return run_uninstall_keep(program, target, plan, already_gone, g);
    }
    let name = &program.display_name;
    let level = levels.threshold();
    // An uninstaller someone clicks through gets the time it needs.
    let wait = uninstall::leave_wait(plan.unattended, g.yes, g.json, complete::VENDOR_WAIT);
    let pc = CliPc {
        g,
        wait,
        first: std::cell::RefCell::new(snap),
        ends,
        agreed: false,
    };
    let opts = complete::Options {
        level,
        dry_run: g.dry_run,
        use_uninstaller: how.use_uninstaller,
        shown: None,
        without_uninstaller: None,
    };
    let mut out = complete::remove_completely(&pc, program, target, plan, &opts);
    if let Some(lead) = out.lead.clone().filter(|_| !g.json) {
        let shown = selected_leftovers(&lead.report, levels);
        if show_lead(name, &lead, &shown, g) {
            // A second run of its own, for the list that was just agreed to.
            let pc = CliPc { agreed: true, ..pc };
            let opts = complete::Options {
                shown: Some(shown),
                without_uninstaller: Some(lead.why.kind),
                ..opts
            };
            out = complete::remove_completely(&pc, program, target, plan, &opts);
        }
    }
    let v = &out.verdict;

    let mut json_out = complete_json(program, plan, &out, level, g.dry_run);
    let own_files = out
        .vendor
        .runs()
        .then(|| complete::own_files_line(target, plan))
        .flatten();
    json_out["own_files_list"] = json!(own_files_list(Some(target), &own_files));
    json_out["own_files"] = json!(own_files);
    let cancelled = out
        .removal
        .as_ref()
        .is_some_and(|o| declined(out.selected.len(), o, g.dry_run));
    if cancelled {
        json_out["cancelled"] = json!(true);
    }

    if !g.json {
        print_complete(name, &out, g.dry_run);
    }
    Ok(ProgramRun {
        name: name.clone(),
        json: json_out,
        gone: !g.dry_run && !v.still_installed,
        found: out.report.total(),
        removal: out.removal.clone(),
        error: out.error.clone(),
        // What changed since it was shown stays on purpose, and is named.
        left: v
            .remaining
            .iter()
            .filter(|l| !out.removal.as_ref().is_some_and(|o| o.stayed(l)))
            .count(),
        end: out.end,
    })
}

/// What a failed or missing uninstaller leaves to do: why, and how the program stands.
fn lead_lines(name: &str, lead: &complete::Lead) -> [String; 2] {
    [lead.why.why.clone(), lead.stands(name)]
}

/// The question that is only about removing the list of a failed uninstaller.
fn lead_question(name: &str, items: usize, lead: &complete::Lead, backup: bool) -> String {
    let what = plural(items, "item", "items");
    let how = if lead.program_gone {
        format!("Remove {what}")
    } else {
        format!("Remove {what} of {name} without its own uninstaller")
    };
    if backup {
        format!("{how}? Backups are kept for restore.")
    } else {
        format!("{how} permanently?")
    }
}

/// Show the list a failed or missing uninstaller leads to and ask about it. The yes to the uninstall never covers it and neither does `-y`; Enter means no.
fn show_lead(name: &str, lead: &complete::Lead, shown: &[Leftover], g: &Global) -> bool {
    println!();
    for line in lead_lines(name, lead) {
        term::warn(&line);
    }
    // Only what the question is about, so the yes is to exactly this list.
    render_report(&ScanReport {
        items: shown.to_vec(),
        ..lead.report.clone()
    });
    if !lead.place_known {
        return false;
    }
    if shown.is_empty() || !lead_asks(g) {
        println!();
        term::info(if g.dry_run {
            "dry run: the real run asks before it removes any of these."
        } else {
            "Nothing of it was removed. Without -y, Oxidize asks whether to remove these items."
        });
        return false;
    }
    if safety::needs_elevation(shown) && !safety::is_elevated() {
        term::warn(
            "some items need administrator rights; run from an elevated terminal or add --elevate",
        );
    }
    let ctx = g.safety();
    print_documents(&documents::in_items(shown));
    let (folders, keys) = safety::would_empty(shown, ctx.keep_emptied_parents);
    let emptied = print_emptied(&folders, &keys);
    println!();
    let question = lead_question(name, shown.len() + emptied, lead, ctx.make_backups);
    let yes = term::confirm(&question, false);
    if !yes {
        term::info("Nothing of it was removed.");
    }
    yes
}

/// May the question about a failed uninstaller's list be asked? Nobody answers it for the person.
fn lead_asks(g: &Global) -> bool {
    !g.yes && !g.json && !g.dry_run
}

/// A complete removal as JSON. Stable fields for scripts: `nothing_left`,
/// `still_installed`, `remaining`, `below_level`, `closed`, `uninstaller`,
/// `uninstaller_step`, `removal`, `seconds`; a dry run has `would_close`,
/// `would_end` and `would_remove` instead.
fn complete_json(
    program: &Program,
    plan: &uninstall::UninstallPlan,
    out: &complete::Outcome,
    level: Confidence,
    dry_run: bool,
) -> serde_json::Value {
    let v = &out.verdict;
    let mut json_out = json!({
        "kind": "program",
        "program": program,
        "command": plan.display(),
        "uninstaller_step": out.vendor,
        "not_there": out.not_there,
        "level": level.label(),
        "report": out.report,
        "machine_only": out.report.machine_only,
        "seconds": (out.seconds * 10.0).round() / 10.0,
    });
    if dry_run {
        json_out["would_close"] = json!(out.would_close);
        json_out["would_end"] = json!(out.would_end);
        // Why the uninstaller would not start because of the protected list, in a new field.
        json_out["would_stop"] = json!(out.would_stop);
        json_out["would_remove"] = json!(out.selected);
        // What goes because the removal leaves it empty, in new fields.
        let (folders, keys) = out
            .removal
            .as_ref()
            .map(|o| (o.emptied_parents.clone(), o.emptied_keys.clone()))
            .unwrap_or_default();
        json_out["would_empty_folders"] = json!(folders
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>());
        json_out["would_empty_keys"] = json!(keys);
    } else {
        json_out["closed"] = json!(out.closed);
        json_out["uninstaller"] = match (&out.vendor, &out.uninstaller) {
            (complete::VendorStep::Skip { reason }, _) => json!(format!("skipped, {reason}")),
            (_, Some(how)) => json!(how),
            (_, None) => json!(null),
        };
        json_out["still_installed"] = json!(v.still_installed);
        json_out["remaining"] = json!(v.remaining);
        json_out["below_level"] = json!(v.below_level);
        json_out["kept"] = json!(v.kept);
        // Found after the start only, so it was not removed; also among `remaining`.
        json_out["unseen"] = json!(out.unseen);
        json_out["nothing_left"] = json!(out.complete());
    }
    if out.removal.is_some() {
        json_out["removal"] = removal_json(&out.removal);
    }
    if let Some(e) = &out.error {
        json_out["error"] = json!(e);
    }
    if let Some(lead) = &out.lead {
        json_out["uninstaller_failed"] = lead_json(lead);
    }
    set_error_chain(&mut json_out, out.error_chain.clone());
    json_out
}

/// A failed or missing uninstaller in a new field: which it is, and the list a person can say yes to in a terminal or the window. Nothing of it was removed.
fn lead_json(lead: &complete::Lead) -> serde_json::Value {
    json!({
        "kind": lead.why.kind,
        "why": lead.why.why,
        "program_gone": lead.program_gone,
        "place_known": lead.place_known,
        "items": lead.report.items,
    })
}

/// The end of a complete removal in words.
fn print_complete(name: &str, out: &complete::Outcome, dry_run: bool) {
    let v = &out.verdict;
    if dry_run {
        if let Some(stop) = &out.would_stop {
            println!();
            term::warn(stop);
        }
        if !out.would_close.is_empty() {
            println!();
            println!("{}", term::dim("would close"));
            for p in &out.would_close {
                if out.would_end.contains(p) {
                    let why = term::dim(", no window to be asked through: it would be ended");
                    println!("  {}{why}", p.exe.display());
                } else {
                    println!("  {}", p.exe.display());
                }
            }
        }
        return;
    }
    for c in out
        .closed
        .iter()
        .filter(|c| c.how == complete::CloseHow::Failed)
    {
        term::warn(&format!(
            "could not close {}: {}",
            c.exe,
            c.error.as_deref().unwrap_or("unknown error")
        ));
    }
    // A failed uninstaller's reason stands above its list already.
    if let Some(e) = out.error.as_ref().filter(|_| out.lead.is_none()) {
        term::error(e);
    }
    println!();
    if out.complete() {
        println!(
            "{}  {}",
            term::green("Nothing left."),
            term::dim(&format!("{:.1} s", out.seconds))
        );
    } else if out.uninstaller_left_it_registered() && out.lead.is_none() {
        term::warn(&format!(
            "{name} is still registered. The uninstaller may have been cancelled or is still running."
        ));
    } else if out.entry_stays() {
        term::warn(&format!(
            "{name} stays in the list of installed programs, as a part of it is still there."
        ));
    }
    say_part(out.report.machine_only);
    if let Some(kept) = out.removal.as_ref().and_then(|o| kept_part(o.kept)) {
        println!("{kept}");
    }
    print_documents(out.removal.as_ref().map_or(&[], |o| &o.documents));
    if !v.remaining.is_empty() {
        println!("{}", term::bold("Still there"));
        print_items(&v.remaining, true);
    }
    if let Some(line) = unseen_line(name, &out.unseen) {
        println!("{line}");
    }
    if v.below_level > 0 {
        println!(
            "{}",
            term::dim(&format!(
                "{} lower-confidence items were kept; add --medium or --all to include them",
                v.below_level
            ))
        );
    }
    if let Some(backup) = out.removal.as_ref().and_then(|o| o.backup_name.as_ref()) {
        println!(
            "{}",
            term::dim(&format!("Undo: oxidize restore \"{backup}\""))
        );
    }
}

/// What stays because it was on no list when the removal began, and the command that removes it.
fn unseen_line(name: &str, unseen: &[Leftover]) -> Option<String> {
    let flag = match unseen.iter().map(|l| l.confidence).max()? {
        Confidence::High => "",
        Confidence::Medium => " --medium",
        Confidence::Low => " --all",
    };
    let n = plural(unseen.len(), "item", "items");
    let (was, stays, them) = if unseen.len() == 1 {
        ("was", "stays", "it")
    } else {
        ("were", "stay", "them")
    };
    Some(format!(
        "{n} {was} not on the list before the removal and {stays}. Remove {them}: oxidize scan \"{name}\" --remove{flag}"
    ))
}

/// This PC for the command line: says what it does as it goes and asks
/// before it removes anything, unless told yes.
struct CliPc<'a> {
    g: &'a Global,
    wait: Duration,
    /// The reading the target was built from, for the first scan only:
    /// later scans must see what the removal changed.
    first: std::cell::RefCell<Option<scanner::Snapshot>>,
    /// The windowless processes the confirmed plan named to end.
    ends: Vec<complete::Running>,
    /// The list was shown and agreed to by its own question, so no other one is asked.
    agreed: bool,
}

impl complete::Pc for CliPc<'_> {
    fn only_lists(&self) -> bool {
        self.g.dry_run
    }

    fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport {
        match self.first.borrow_mut().take() {
            Some(snap) => scanner::scan_with(target, installed, &snap),
            None => scanner::scan(target, installed),
        }
    }

    fn still_installed(&self, program: &Program) -> bool {
        uninstall::still_installed(program)
    }

    fn running(&self) -> Vec<complete::Running> {
        system::running_processes()
    }

    fn close(&self, procs: &[complete::Running]) -> Vec<complete::Closed> {
        if !self.g.json {
            let n = procs.len();
            println!(
                "Closing {n} running {}.",
                if n == 1 { "process" } else { "processes" }
            );
        }
        system::close_processes(procs, complete::CLOSE_GRACE)
    }

    fn may_end(&self) -> Vec<complete::Running> {
        self.ends.clone()
    }

    fn end(&self, procs: &[complete::Running]) -> Vec<complete::Closed> {
        if !self.g.json {
            for p in procs {
                println!(
                    "Ending {}, which has no window to be asked through.",
                    p.exe.display()
                );
            }
        }
        system::end_processes(procs)
    }

    fn run_uninstaller(&self, plan: &uninstall::UninstallPlan) -> Result<uninstall::Ran> {
        use std::process::Stdio;
        // With --json our output is the result; the uninstaller gets none.
        let io = || {
            if self.g.json {
                Stdio::null()
            } else {
                Stdio::inherit()
            }
        };
        // Someone clicking through it gets all the time they need; one that
        // runs on its own is not waited for longer than the flow allows.
        let max = uninstall::wait_limit(plan.unattended, self.g.yes, self.g.json, self.wait);
        let ran = uninstall::start(plan, io(), io(), max, || {
            format!("was still running after {} s", self.wait.as_secs())
        })?;
        if !self.g.json {
            println!("Uninstaller {}.", ran.said);
        }
        Ok(ran)
    }

    fn wait_until_gone(
        &self,
        program: &Program,
        plan: &uninstall::UninstallPlan,
        started: &uninstall::Started,
    ) -> uninstall::Done {
        if !self.g.json && !plan.is_msi && uninstall::still_installed(program) {
            println!("{}", term::dim("waiting for the uninstaller to finish"));
        }
        let done = uninstall::wait_for_completion(program, plan, self.wait, started);
        if !self.g.json && done == uninstall::Done::Gone {
            println!("{} is no longer registered.", program.display_name);
        }
        done
    }

    fn remove(&self, items: &[Leftover], label: &str) -> Result<DeletionOutcome> {
        if self.agreed {
            return remove_agreed(items, label, self.g);
        }
        if !self.g.json {
            render_report(&ScanReport {
                machine_only: false,
                program_name: label.to_string(),
                installed: false,
                items: items.to_vec(),
            });
        }
        if self.g.dry_run {
            // The list above says what would go and why; the folders and keys it empties come after it.
            let outcome = safety::remove_leftovers(items, label, &self.g.safety())?;
            if !self.g.json {
                print_documents(&outcome.documents);
                let emptied = print_emptied(&outcome.emptied_parents, &outcome.emptied_keys);
                println!();
                println!(
                    "{}",
                    term::dim(&would_remove_line(
                        &plural(outcome.attempted + emptied, "item", "items"),
                        self.g.backup
                    ))
                );
            }
            return Ok(outcome);
        }
        remove_items(items, label, self.g)
    }

    fn remove_more(
        &self,
        items: &[Leftover],
        label: &str,
        earlier: &DeletionOutcome,
    ) -> Result<DeletionOutcome> {
        // The removal was agreed to already; these are Windows' records of
        // what it took, which only show once it is gone.
        if !self.g.json && !self.agreed {
            println!();
            println!("{}", term::dim("found once the files were gone"));
            render_report(&ScanReport {
                machine_only: false,
                program_name: label.to_string(),
                installed: false,
                items: items.to_vec(),
            });
        }
        let outcome = safety::remove_leftovers_into(
            items,
            label,
            &self.g.safety(),
            earlier.backup_dir.as_deref(),
        )?;
        if !self.g.json {
            print_outcome(&outcome);
        }
        Ok(outcome)
    }

    fn machine_dirs(&self) -> Vec<PathBuf> {
        complete::machine_dirs()
    }

    fn decided(&self, vendor: &complete::VendorStep) {
        if self.g.json || self.g.dry_run {
            if !self.g.json {
                let line = match vendor {
                    complete::VendorStep::Run { .. } => "dry run: the uninstaller would run",
                    complete::VendorStep::Skip { .. } => {
                        "dry run: the uninstaller would be skipped"
                    }
                };
                println!("{}", term::dim(line));
            }
            return;
        }
        match vendor {
            complete::VendorStep::Skip { reason } => {
                println!("{}", term::dim(&format!("Uninstaller skipped: {reason}.")));
            }
            complete::VendorStep::Run { silent, .. } => {
                if !silent {
                    println!(
                        "{}",
                        term::dim("The uninstaller may ask questions in its own window.")
                    );
                }
            }
        }
    }
}

/// `--keep`: run a confirmed plan, wait for it, then scan and show the
/// leftovers without removing them. A program that is `already_gone` goes
/// straight to its leftovers.
fn run_uninstall_keep(
    program: &Program,
    target: &ScanTarget,
    plan: &uninstall::UninstallPlan,
    already_gone: bool,
    g: &Global,
) -> Result<ProgramRun> {
    let name = &program.display_name;
    let own_files = complete::own_files_line(target, plan);
    let mut json_out = json!({ "kind": "program", "program": program, "command": plan.display(), "own_files": own_files, "own_files_list": own_files_list(Some(target), &own_files) });

    let mut gone = false;
    if g.dry_run {
        // As the run would: a missing uninstaller file is told before the list is looked at.
        let stop = (!already_gone && uninstall::missing_program(plan).is_none())
            .then(|| uninstall::stop_for(plan))
            .flatten();
        if !g.json {
            println!("{}", term::dim("dry run: the uninstaller was not started"));
            if let Some(stop) = &stop {
                term::warn(&stop.0);
            }
        }
        // Why the real run would not start it, in a new field; that run looks again all the same.
        json_out["would_stop"] = json!(stop.map(|s| s.0));
    } else if already_gone {
        if !g.json {
            println!("{name} is no longer registered, so its uninstaller was not started.");
        }
        gone = true;
        json_out["uninstaller"] = json!("not started, no longer registered");
        json_out["still_installed"] = json!(false);
    } else {
        // With --json our output is the result; the uninstaller gets none.
        let io: fn() -> std::process::Stdio = if g.json {
            std::process::Stdio::null
        } else {
            std::process::Stdio::inherit
        };
        let max = uninstall::wait_limit(plan.unattended, g.yes, g.json, complete::VENDOR_WAIT);
        let ran = match uninstall::start(plan, io(), io(), max, || {
            format!(
                "was still running after {} s",
                complete::VENDOR_WAIT.as_secs()
            )
        }) {
            Ok(ran) => ran,
            Err(e) => return keep_without_uninstaller(program, target, plan, e, g),
        };
        if !g.json {
            println!("Uninstaller {}.", ran.said);
        }
        if uninstall::still_installed(program) && !plan.is_msi && !g.json {
            println!("{}", term::dim("waiting for the uninstaller to finish"));
        }
        // An entry of the protected list gone once it is done, or a wait that ran out, ends it here.
        let looked = ran.gone(|| {
            let wait = uninstall::leave_wait(plan.unattended, g.yes, g.json, complete::VENDOR_WAIT);
            uninstall::wait_for_completion(program, plan, wait, ran.started())
        });
        json_out["uninstaller"] = json!(ran.said);
        gone = match looked {
            Ok(gone) => gone,
            Err(e) => {
                // What ran and whether the program is still registered are kept beside the error.
                let mut run = ProgramRun::stopped(program, plan, &e);
                run.gone = !uninstall::still_installed(program);
                run.json["uninstaller"] = json!(ran.said);
                run.json["still_installed"] = json!(!run.gone);
                if !g.json {
                    term::error(&util::plain_error(e.as_ref()));
                }
                return Ok(run);
            }
        };
        json_out["still_installed"] = json!(!gone);
        if !g.json {
            if gone {
                println!("{name} is no longer registered.");
            } else {
                term::warn(&format!(
                    "{name} is still registered. The uninstaller may have been cancelled or is still running."
                ));
            }
        }
    }

    // Still registered means the scan would list the live install.
    let installed = !gone && !g.dry_run;
    let report = scanner::scan(target, installed);
    if !g.json {
        render_report(&report);
    }
    json_out["report"] = json!(report);

    Ok(ProgramRun {
        name: name.clone(),
        json: json_out,
        gone,
        found: report.total(),
        removal: None,
        error: None,
        left: 0,
        end: uninstall::End::Ran,
    })
}

/// `--keep` with a missing uninstaller: the list it leads to is shown and nothing is asked. Any other error stays one.
fn keep_without_uninstaller(
    program: &Program,
    target: &ScanTarget,
    plan: &uninstall::UninstallPlan,
    e: anyhow::Error,
    g: &Global,
) -> Result<ProgramRun> {
    let pc = complete::ThisPc {
        safety: g.safety(),
        quiet: true,
    };
    let lead = uninstall::failure_of(&e)
        .and_then(|why| complete::lead_on(&pc, program, target, plan, why, None));
    let Some(lead) = lead else {
        return Err(e);
    };
    if !g.json {
        for line in lead_lines(&program.display_name, &lead) {
            term::warn(&line);
        }
        render_report(&lead.report);
    }
    let mut run = ProgramRun::stopped(program, plan, &e);
    run.found = lead.report.total();
    run.json["still_installed"] = json!(true);
    run.json["uninstaller_failed"] = lead_json(&lead);
    Ok(run)
}

/// Said before any Store app is removed, whatever the flags.
pub(crate) const STORE_APP_WARNING: &str =
    "Removing a Store app deletes its data with it; reinstalling means the Store. \
     The removal itself cannot be backed up, only the leftovers found after it.";

/// What removing a Store app works with: the package store, the folder the
/// apps keep their data in, the scan by name for everything else, and the
/// processes the app runs.
struct StoreEnv<'a> {
    store: &'a dyn PackageStore,
    /// `%LOCALAPPDATA%`, whose `Packages` folder holds the apps' data.
    local_appdata: Option<PathBuf>,
    scan_by_name: fn(&ScanTarget) -> Vec<Leftover>,
    /// Every running process with a known image.
    running: &'a dyn Fn() -> Vec<complete::Running>,
    /// Does the process have a window it can be asked to close through?
    has_window: &'a dyn Fn(u32) -> bool,
    /// Ask these processes to close through their windows; none is ended.
    close: &'a dyn Fn(&[complete::Running]) -> Vec<complete::Closed>,
}

impl StoreEnv<'static> {
    fn windows() -> Self {
        StoreEnv {
            store: &WindowsPackageStore,
            local_appdata: scanner::env_dir("LOCALAPPDATA"),
            scan_by_name: |target| scanner::scan(target, false).items,
            running: &system::running_processes,
            has_window: &system::has_window,
            close: &close_with_grace,
        }
    }
}

fn close_with_grace(procs: &[complete::Running]) -> Vec<complete::Closed> {
    system::close_processes(procs, complete::CLOSE_GRACE)
}

/// Close what runs from a Store app's folder before Windows removes it, the
/// way a program is closed before its uninstaller: its windows are asked.
/// Without this Windows ends them all, so one that stays stops the removal.
fn close_app(env: &StoreEnv, app: &Package, g: &Global) -> Vec<complete::Closed> {
    let picked = complete::app_processes(&(env.running)(), app, std::process::id());
    if picked.is_empty() {
        return Vec::new();
    }
    if !g.json {
        let n = picked.len();
        println!(
            "Closing {n} running {}.",
            if n == 1 { "process" } else { "processes" }
        );
    }
    let closed = (env.close)(&picked);
    if !g.json {
        for c in &closed {
            match c.how {
                complete::CloseHow::Failed => term::warn(&format!(
                    "could not close {}: {}",
                    c.exe,
                    c.error.as_deref().unwrap_or("unknown error")
                )),
                complete::CloseHow::Running if c.windowless => println!(
                    "{}",
                    term::dim(&format!("{} has no window to be asked through", c.exe))
                ),
                _ => {}
            }
        }
    }
    closed
}

/// The Store apps `uninstall` resolves names against. When Windows cannot
/// list them the programs still resolve, and the warning says why no app
/// does.
fn installed_store_apps(store: &dyn PackageStore, g: &Global) -> Vec<Package> {
    store.list().unwrap_or_else(|e| {
        if !g.json {
            term::warn(&format!(
                "Store apps left out: {}",
                util::plain_error(e.as_ref())
            ));
        }
        Vec::new()
    })
}

/// The app's name in bold, then its version and publisher.
fn package_head(app: &Package) -> String {
    let mut extra = vec![app.version.clone()];
    if let Some(p) = &app.publisher {
        extra.push(p.clone());
    }
    extra.push("Store app".to_string());
    format!(
        "{}{}",
        term::bold(&app.display_name),
        term::dim(&format!("  {}", extra.join(", ")))
    )
}

/// What removing the app does, in the place a program shows its uninstaller.
pub(crate) fn package_command(app: &Package) -> String {
    format!("remove package {} for this user", app.full_name)
}

/// Remove one Store app, then scan and offer to remove its leftovers.
fn uninstall_package(
    env: &StoreEnv,
    app: &Package,
    keep: bool,
    levels: &LevelOpts,
    g: &Global,
) -> Result<()> {
    if !g.json {
        println!("{}", package_head(app));
        println!("  {}", term::dim(&package_command(app)));
        println!();
        if app.program_gone == Some(true) {
            println!("{}", packages::LEFT_BEHIND);
        }
        println!("{STORE_APP_WARNING}");
    }

    // No backup of the removal, so Enter means no.
    if !g.dry_run && !g.confirm("Remove the Store app?", false) {
        if g.json {
            let json_out = json!({ "kind": "store", "program": app, "command": package_command(app), "cancelled": true });
            println!("{}", serde_json::to_string_pretty(&json_out)?);
        } else {
            term::info("Cancelled.");
        }
        return Err(Failure::cancelled("Cancelled.", true).into());
    }

    let mut closed = Vec::new();
    let run = match run_package(env, app, false, keep, levels, g, &mut closed) {
        Ok(run) => run,
        Err(e) => {
            if g.json {
                let stopped = stopped_app(env, app, &e, &closed);
                println!("{}", serde_json::to_string_pretty(&stopped.json)?);
                return Err(exit::reported(e));
            }
            return Err(e);
        }
    };
    if g.json {
        println!("{}", serde_json::to_string_pretty(&run.json)?);
    }
    if !g.dry_run && !run.gone {
        let message = format!("{} is still registered", app.display_name);
        return Err(Failure::still_installed(message, g.json).into());
    }
    if run.failed(g.dry_run) {
        return Err(run.failure(g.json).into());
    }
    Ok(())
}

/// Remove a confirmed Store app, then scan for and offer to remove what it
/// left. An app that is `already_gone` goes straight to its leftovers.
fn run_package(
    env: &StoreEnv,
    app: &Package,
    already_gone: bool,
    keep: bool,
    levels: &LevelOpts,
    g: &Global,
    closed: &mut Vec<complete::Closed>,
) -> Result<ProgramRun> {
    let name = &app.display_name;
    let mut json_out = json!({ "kind": "store", "program": app, "command": package_command(app) });

    let mut gone = false;
    if g.dry_run {
        let would_close = complete::app_processes(&(env.running)(), app, std::process::id());
        // A helper without a window cannot be asked, so the run would stop on it.
        let would_stay: Vec<&complete::Running> = would_close
            .iter()
            .filter(|p| !(env.has_window)(p.pid))
            .collect();
        // What the removal would stop with because of the protected list, asked the same way.
        let local = env.local_appdata.as_deref();
        let stop = package_stop(app, local)
            .map(|stop| stop.0)
            .or_else(|| documents_stop(app, local, &[]).map(|stop| stop.0));
        let found = app_documents(app, local).unwrap_or_default();
        if !g.json {
            if !would_close.is_empty() {
                println!("{}", term::dim("would close"));
                for p in &would_close {
                    let stays = would_stay.iter().any(|e| e.pid == p.pid);
                    let note = if stays {
                        ", no window to be asked through: close it first"
                    } else {
                        ""
                    };
                    println!("  {}{note}", p.exe.display());
                }
            }
            println!(
                "{}",
                term::dim(
                    "dry run: the app was not removed; Windows deletes its data folder with it"
                )
            );
            print_documents(&found);
            if let Some(stop) = &stop {
                term::warn(stop);
            }
        }
        json_out["documents"] = documents_json(&found);
        json_out["would_stay"] = json!(would_stay);
        json_out["would_close"] = json!(would_close);
        // Why the real removal would stop, in a new field as for a program; that run looks again.
        json_out["would_stop"] = json!(stop);
    } else if already_gone {
        if !g.json {
            println!("{name} is no longer registered, so it was not removed again.");
        }
        gone = true;
        json_out["uninstaller"] = json!("not started, no longer registered");
        json_out["still_installed"] = json!(false);
    } else {
        let local = env.local_appdata.as_deref();
        let agreed = g.agreed_app_documents(app, local, |q| term::confirm(q, false));
        let removed = remove_package(env.store, app, local, &agreed, &mut || {
            *closed = close_app(env, app, g);
            match complete::still_running(closed) {
                Some(e) => bail!("{e}"),
                None => Ok(()),
            }
        });
        json_out["closed"] = json!(closed);
        gone = removed? == RemovalOutcome::Removed;
        json_out["uninstaller"] = json!("removed by Windows");
        json_out["still_installed"] = json!(!gone);
        if !g.json {
            if gone {
                println!("{name} is no longer registered.");
            } else {
                term::warn(&format!(
                    "{name} is still registered, although Windows reported it removed."
                ));
            }
        }
        if gone {
            let comes_back = may_come_back(env.store, app);
            json_out["may_come_back"] = json!(comes_back);
            if comes_back && !g.json {
                println!(
                    "{}",
                    term::dim(
                        "Windows may bring this app back for new accounts or after a feature update."
                    )
                );
            }
        }
    }

    // Still registered means its data folder is still in use.
    let installed = !gone && !g.dry_run;
    let report = if installed {
        if !g.json {
            println!();
            println!(
                "{}",
                term::dim("Leftovers are not looked for while the app is still registered.")
            );
        }
        ScanReport {
            machine_only: false,
            program_name: name.clone(),
            installed: true,
            items: Vec::new(),
        }
    } else {
        // A dry run leaves the data folder out: Windows deletes it with the
        // app, so it is a leftover only if it outlives the removal.
        let local = if g.dry_run {
            None
        } else {
            env.local_appdata.as_deref()
        };
        let report = store_app_leftovers(app, local, env.scan_by_name);
        if !g.json {
            render_report(&report);
        }
        report
    };
    json_out["report"] = json!(report);

    let mut removal = None;
    let mut error = None;
    if !installed && !report.is_empty() && !keep {
        // The app is gone either way; a failed leftover removal is its error.
        match remove_from_report(&report, name, levels, g) {
            Ok(r) => {
                removal = r;
                json_out["removal"] = removal_json(&removal);
            }
            Err(e) => {
                let (plain, chain) = error_parts(&e);
                json_out["error"] = json!(plain);
                set_error_chain(&mut json_out, chain);
                error = Some(plain);
            }
        }
    }
    Ok(ProgramRun {
        name: name.clone(),
        json: json_out,
        gone,
        found: report.total(),
        removal,
        error,
        left: 0,
        end: uninstall::End::Ran,
    })
}

/// What a removed Store app leaves: its data folder under `local_appdata`
/// when that is given, then what a scan by its names finds.
pub(crate) fn store_app_leftovers(
    app: &Package,
    local_appdata: Option<&std::path::Path>,
    scan_by_name: impl Fn(&ScanTarget) -> Vec<Leftover>,
) -> ScanReport {
    let target = packages::scan_target(app);
    ScanReport {
        machine_only: false,
        program_name: app.display_name.clone(),
        installed: false,
        items: packages::leftovers(app, local_appdata, scan_by_name(&target)),
    }
}

/// Remove a Store app after asking the guard once more against a fresh
/// listing: a refused app never reaches the removal, and `before` runs only
/// for one that may go.
pub(crate) fn remove_package(
    store: &dyn PackageStore,
    app: &Package,
    local_appdata: Option<&std::path::Path>,
    agreed: &[Document],
    before: &mut dyn FnMut() -> Result<()>,
) -> Result<RemovalOutcome> {
    let installed = store.list()?;
    // As it is now: its program may have come back since it was shown.
    let same = |p: &&Package| p.full_name.eq_ignore_ascii_case(&app.full_name);
    let now = installed.iter().find(same).unwrap_or(app);
    if let Err(reason) = package_guard(now, &installed) {
        bail!("{}", kept(app, &reason));
    }
    // Windows deletes the app's own data folder with it; the dry run reads the same stop.
    if let Some(stop) = package_stop(app, local_appdata) {
        return Err(stop.into());
    }
    if let Some(stop) = documents_stop(app, local_appdata, agreed) {
        return Err(stop.into());
    }
    let listed = clean::protect::existing_entries()
        .map_err(|e| uninstall::ProtectedStop(format!("The app was not removed: {e:#}")))?;
    // Only an app that may go is closed, and one that stays keeps it.
    before()?;
    // The app can have saved something while it closed.
    if let Some(stop) = documents_stop(app, local_appdata, agreed) {
        return Err(stop.into());
    }
    let outcome = store.remove(app);
    // A listed entry gone, or one that cannot be read now, wins over what the removal said.
    uninstall::check_after(&listed)?;
    outcome
}

/// Whether Windows may bring a removed app back: it is provisioned for new
/// accounts. Reading that can need administrator rights; when it cannot be
/// read, an app Microsoft publishes counts as one that may.
fn may_come_back(store: &dyn PackageStore, app: &Package) -> bool {
    store.is_provisioned(&app.family_name).unwrap_or_else(|_| {
        app.family_name
            .to_ascii_lowercase()
            .ends_with("_8wekyb3d8bbwe")
    })
}

/// A Store app stays, as documents of a person's that nobody said yes to would go with it. An error of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DocumentsStop(pub String);

impl std::fmt::Display for DocumentsStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DocumentsStop {}

/// The documents of a person's in the app's data folder, outside its cache and temp folders.
fn app_documents(app: &Package, local: Option<&std::path::Path>) -> Result<Vec<Document>> {
    let local = local.context("the folder of the apps' data is not known")?;
    let place = packages::data_place(local, &app.family_name)
        .context("the app's data folder could not be looked into")?;
    match place {
        Some(folder) => documents::in_app_data(&folder),
        None => Ok(Vec::new()),
    }
}

/// Why the app stays for the documents in its data folder, read now: Windows deletes them with it, and all but the `agreed` ones were not said yes to.
pub(crate) fn documents_stop(
    app: &Package,
    local_appdata: Option<&std::path::Path>,
    agreed: &[Document],
) -> Option<DocumentsStop> {
    let left: Vec<Document> = match app_documents(app, local_appdata) {
        Ok(found) => found.into_iter().filter(|d| !agreed.contains(d)).collect(),
        Err(e) => return Some(DocumentsStop(format!("The app was not removed: {e:#}"))),
    };
    let what = documents::count_text(&left)?;
    let first = left[0].path.display();
    let which = match left.len() {
        1 => format!("{first}"),
        n => format!("{first} and {} more", n - 1),
    };
    Some(DocumentsStop(format!(
        "The app was not removed: Windows would delete {what} with it: {which}. Without a yes to them alone, which only a terminal without -y asks for, the app stays"
    )))
}

/// Why the protected list keeps a Store app from being removed, read now: Windows deletes its data folder under `local_appdata` with it, and a list that cannot be used stops it too.
pub(crate) fn package_stop(
    app: &Package,
    local_appdata: Option<&std::path::Path>,
) -> Option<uninstall::ProtectedStop> {
    if let Some(why) = Reach::now().refuses_app(app) {
        return Some(uninstall::ProtectedStop(why));
    }
    let data =
        local_appdata.and_then(|local| packages::data_place(local, &app.family_name).ok()?);
    let folders: Vec<PathBuf> = data.into_iter().collect();
    uninstall::protected_stop(&folders).or_else(|| {
        clean::protect::existing_entries()
            .err()
            .map(|e| uninstall::ProtectedStop(format!("The app was not removed: {e:#}")))
    })
}

// trace
// -----

fn cmd_trace(args: &TraceArgs, g: &Global) -> Result<()> {
    let programs = registry::enumerate_installed_programs(true);
    let traced = hunter::trace(&args.query, &programs);
    let matches = &traced.matches;
    if let Some(why) = hunter::untraced(&args.query, &traced, || {
        WindowsPackageStore.list().unwrap_or_default()
    }) {
        bail!(why);
    }

    if g.json && !args.uninstall {
        println!("{}", serde_json::to_string_pretty(&trace_json(matches))?);
        return Ok(());
    }

    if matches.is_empty() {
        return Err(Failure::not_found(hunter::no_match(&args.query, &traced)).into());
    }

    let best = &matches[0];
    if !g.json {
        let mut extra = Vec::new();
        if let Some(p) = &best.program.publisher {
            extra.push(p.clone());
        }
        if let Some(v) = &best.program.display_version {
            extra.push(v.clone());
        }
        println!(
            "{} belongs to {}{}",
            args.query,
            term::bold(&best.program.display_name),
            if extra.is_empty() {
                String::new()
            } else {
                term::dim(&format!("  ({})", extra.join(", ")))
            }
        );
        println!("  {}", term::dim(&best.reason));
        if let Some(note) = hunter::read_note(&args.query, &traced) {
            println!("  {}", term::dim(&note));
        }
        if matches.len() > 1 {
            println!();
            println!("{}", term::dim("also possible"));
            for m in matches.iter().skip(1).take(4) {
                println!("  {}  {}", m.program.display_name, term::dim(&m.reason));
            }
        }
    }

    if args.uninstall {
        if matches.len() >= 2 && matches[1].score == best.score {
            return Err(Failure::ambiguous(
                "several programs match equally well; uninstall by name instead",
            )
            .into());
        }
        // A shared word in a folder name is not enough to uninstall something.
        if best.score < 80 {
            bail!(
                "\"{}\" only matches {} by name; uninstall it by name if that is what you mean",
                args.query,
                best.program.display_name
            );
        }
        if !g.json {
            println!();
        }
        let program = best.program.clone();
        let how = How {
            silent: args.silent || g.yes || g.json,
            keep: args.keep,
            use_uninstaller: false,
        };
        uninstall_program(&program, &how, &args.levels, g)?;
    } else if !g.json {
        println!();
        println!(
            "{}",
            term::dim(&format!(
                "Uninstall it: oxidize uninstall \"{}\"",
                best.program.display_name
            ))
        );
    }
    Ok(())
}

/// The programs `trace` found, best first, as `trace --json` prints them.
pub(crate) fn trace_json(matches: &[hunter::HunterMatch]) -> serde_json::Value {
    matches
        .iter()
        .map(|m| {
            json!({
                "id": m.program.id(),
                "name": m.program.display_name,
                "publisher": m.program.publisher,
                "version": m.program.display_version,
                "score": m.score,
                "reason": m.reason,
            })
        })
        .collect()
}

// orphans
// -------

fn cmd_orphans(args: &OrphansArgs, g: &Global) -> Result<()> {
    let programs = registry::enumerate_installed_programs(true);
    let report = orphans::sweep(&programs);

    if g.json && !args.remove {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if !g.json {
        say_part(report.machine_only);
        println!("{}", term::bold("Folders no installed program claims"));
        if report.folders.is_empty() {
            println!("  {}", term::dim("none"));
        }
        for f in &report.folders {
            println!(
                "  {:>9}  {}  {}",
                util::human_size(f.size_bytes),
                term::dim(f.modified.as_deref().unwrap_or("          ")),
                f.path.display()
            );
        }
        if !report.folders.is_empty() {
            let total: u64 = report.folders.iter().map(|f| f.size_bytes).sum();
            println!();
            println!(
                "{}",
                term::dim(&format!(
                    "{}, {}. Portable tools and caches show up here too. Check one: oxidize scan <name>",
                    plural(report.folders.len(), "folder", "folders"),
                    util::human_size(total)
                ))
            );
        }

        println!();
        println!("{}", term::bold("References to files that no longer exist"));
        if report.dangling.is_empty() {
            println!("  {}", term::dim("none"));
        } else {
            print_items(&report.dangling, false);
        }
    }

    if args.remove {
        if report.dangling.is_empty() {
            if g.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "report": report, "removal": null }))?
                );
            }
            return Ok(());
        }
        let removal = remove_items(&report.dangling, "orphans", g)?;
        if g.json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({ "report": report, "removal": removal_json(&Some(removal.clone())) })
                )?
            );
        }
        removal_verdict(report.dangling.len(), Some(&removal), g)?;
    } else if !report.dangling.is_empty() && !g.json {
        println!();
        println!("{}", term::dim("Remove them: oxidize orphans --remove"));
    }
    Ok(())
}

// backups / restore
// -----------------

fn cmd_backups(args: &BackupsArgs, g: &Global) -> Result<()> {
    let all = backup::list_backups()?;

    if args.clear {
        if all.is_empty() {
            return report_deleted(&[], g);
        }
        if !g.dry_run && !g.confirm(&clear_question(&all), false) {
            return report_cancelled(g);
        }
        return clear_backups(&all, g, backup::delete_backup);
    }

    if let Some(name) = &args.delete {
        let b = backup::find_backup(name)?;
        if !g.dry_run && !g.confirm(&delete_question(&b), false) {
            return report_cancelled(g);
        }
        if !g.dry_run {
            backup::delete_backup(&b)?;
        }
        return report_deleted(std::slice::from_ref(&b.name), g);
    }

    if g.json {
        println!("{}", serde_json::to_string_pretty(&all)?);
        return Ok(());
    }
    if all.is_empty() {
        term::info("No backups.");
        return Ok(());
    }
    let name_w = column_width(all.iter().map(|b| b.name.as_str()), 60);
    for b in &all {
        println!("{}", backup_line(b, name_w));
    }
    println!();
    let footer = backups_footer(all.len(), &backup::backups_base()?);
    println!("{}", term::dim(&footer));
    Ok(())
}

/// The line under `backups`, with the restore command quoted as a name with spaces needs.
fn backups_footer(count: usize, base: &Path) -> String {
    format!(
        "{count} in {}. Undo one: oxidize restore \"<name>\"",
        base.display()
    )
}

/// One line of `backups`. One that cannot be read says so and never counts 0 items.
fn backup_line(b: &backup::BackupInfo, name_w: usize) -> String {
    let items = match b.restored {
        _ if b.unreadable && b.items == 0 => "? items".to_string(),
        Some(_) if !b.unreadable => "restored ".to_string(),
        // "item " keeps the column as wide as "items".
        _ => plural(b.items, "item ", "items"),
    };
    let mut line = format!(
        "{}  {items:>9}  {:>9}",
        fit(&b.name, name_w),
        util::human_size(b.size_bytes)
    );
    if b.unreadable {
        line += &format!(
            "  {}",
            term::yellow(&format!("holds {}", backup::UNREADABLE))
        );
    }
    line
}

fn clear_question(all: &[backup::BackupInfo]) -> String {
    let total: u64 = all.iter().map(|b| b.size_bytes).sum();
    let unreadable = all.iter().filter(|b| b.unreadable).count();
    let note = match unreadable {
        0 => String::new(),
        1 => format!("1 of them holds {}. ", backup::UNREADABLE),
        n => format!("{n} of them hold {}. ", backup::UNREADABLE),
    };
    format!(
        "{note}Delete all {} ({})?",
        plural(all.len(), "backup", "backups"),
        util::human_size(total)
    )
}

/// `backups --clear` once confirmed: delete each backup with `delete`, or
/// only name it in a dry run. One that cannot go is warned about and kept,
/// and the rest still go; any such backup makes the run incomplete.
fn clear_backups(
    all: &[backup::BackupInfo],
    g: &Global,
    mut delete: impl FnMut(&backup::BackupInfo) -> Result<()>,
) -> Result<()> {
    let mut done = Vec::new();
    let mut failed = 0;
    for b in all {
        if !g.dry_run {
            if let Err(e) = delete(b) {
                term::warn(&util::plain_error(e.as_ref()));
                failed += 1;
                continue;
            }
        }
        done.push(b.name.clone());
    }
    // In text, an empty list would read "No backups." while all are still there.
    if g.json || !done.is_empty() {
        report_deleted(&done, g)?;
    }
    if failed > 0 {
        let message = format!("{failed} of {} backups could not be deleted", all.len());
        return Err(Failure::incomplete(message, g.json).into());
    }
    Ok(())
}

/// Say which backups went, as JSON or as one line each.
fn report_deleted(names: &[String], g: &Global) -> Result<()> {
    report_deleted_or_cancelled(names, false, g)
}

/// The same, for a run that asked and got no answer: a script has to be able
/// to tell "nothing to delete" from "nobody confirmed".
/// Exits with [`exit::CANCELLED`].
fn report_cancelled(g: &Global) -> Result<()> {
    if !g.json {
        term::info("Cancelled.");
    }
    report_deleted_or_cancelled(&[], true, g)?;
    Err(Failure::cancelled("Cancelled.", true).into())
}

fn report_deleted_or_cancelled(names: &[String], cancelled: bool, g: &Global) -> Result<()> {
    if g.json {
        let key = if g.dry_run { "would_delete" } else { "deleted" };
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ key: names, "cancelled": cancelled }))?
        );
        return Ok(());
    }
    if cancelled {
        return Ok(());
    }
    if names.is_empty() {
        term::info("No backups.");
        return Ok(());
    }
    for name in names {
        if g.dry_run {
            println!("would delete {name}");
        } else {
            println!("deleted {name}");
        }
    }
    Ok(())
}

/// " of" and the program a backup is from: a program may be called like a numbered backup of another.
fn of_program(info: &backup::BackupInfo) -> String {
    match info.program.as_str() {
        "" => String::new(),
        program => format!(" of {program}"),
    }
}

fn delete_question(info: &backup::BackupInfo) -> String {
    let note = if info.unreadable {
        format!("{} holds {}. ", info.name, backup::UNREADABLE)
    } else {
        String::new()
    };
    format!(
        "{note}Delete backup {}{} ({})?",
        info.name,
        of_program(info),
        util::human_size(info.size_bytes)
    )
}

/// The question `restore` asks, and its default answer. A backup restored
/// before is asked about plainly and defaults to no: restoring it again
/// writes its registry keys and values back over whatever changed since.
fn restore_question(info: &backup::BackupInfo) -> (String, bool) {
    let items = plural(info.items, "item", "items") + &of_program(info);
    match &info.restored {
        Some(stamp) => {
            // Older versions kept the time of the restore.
            let when = chrono::DateTime::parse_from_rfc3339(stamp)
                .map(|t| t.format(" (%Y-%m-%d %H:%M)").to_string())
                .unwrap_or_default();
            (
                format!(
                    "{} was already restored{when}. What was changed since stays as it is. Restore {items} again?",
                    info.name
                ),
                false,
            )
        }
        None => (format!("Restore {items} from {}?", info.name), true),
    }
}

/// Whether a restore goes ahead. A dry run never asks. Enter means yes,
/// since a restore puts things back. `--json` cannot ask, so it needs
/// `--yes`.
fn restore_goes_ahead(dry_run: bool, yes: bool, json: bool, ask: impl FnOnce() -> bool) -> bool {
    if dry_run || yes {
        return true;
    }
    if json {
        return false;
    }
    ask()
}

/// `restore --json`: each item, and the backup as it is now. After a real
/// run it is read again, so a whole restore shows as restored and what went
/// back no longer counts toward its size.
fn restore_json(
    info: &backup::BackupInfo,
    items: &[restore::RestoreItem],
    dry_run: bool,
) -> serde_json::Value {
    let now = (!dry_run)
        .then(|| backup::list_backups().ok())
        .flatten()
        .and_then(|all| all.into_iter().find(|b| b.path == info.path));
    let info = now.as_ref().unwrap_or(info);
    let arr: Vec<_> = items
        .iter()
        .map(|i| {
            json!({
                "path": i.path,
                "ok": i.result.is_ok(),
                "error": i.result.as_ref().err(),
                // Something else is there now, and it stayed.
                "differs": i.differs.is_some(),
            })
        })
        .collect();
    json!({ "backup": info, "items": arr })
}

fn cmd_restore(args: &RestoreArgs, g: &Global) -> Result<()> {
    let info = backup::find_backup(&args.name)?;
    // Before the question: a yes could not be kept.
    backup::check_readable(&info)?;
    let (question, default) = restore_question(&info);
    if !restore_goes_ahead(g.dry_run, g.yes, g.json, || {
        term::confirm(&question, default)
    }) {
        if g.json {
            return Err(Failure::cancelled(
                "nothing was restored; add --yes to restore with --json",
                false,
            )
            .into());
        }
        term::info("Cancelled.");
        return Err(Failure::cancelled("Cancelled.", true).into());
    }
    let mut replace = std::collections::BTreeSet::new();
    if !g.dry_run && !g.yes && !g.json {
        let found = restore::restore(&info, true)?;
        replace = replace_what_differs(&found, |q| term::confirm(q, false));
    }
    let items = restore::restore_replacing(&info, g.dry_run, &replace)?;
    let failed = items.iter().filter(|i| i.result.is_err()).count();
    let incomplete = || {
        Failure::incomplete(
            format!(
                "{failed} of {} could not be restored",
                plural(items.len(), "item", "items")
            ),
            g.json,
        )
    };

    if g.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&restore_json(&info, &items, g.dry_run))?
        );
        if failed > 0 && !g.dry_run {
            return Err(incomplete().into());
        }
        return Ok(());
    }

    println!("{}", term::bold(&format!("Restoring {}", info.name)));
    let mut ok = 0;
    for i in &items {
        match &i.result {
            Ok(()) if g.dry_run => println!("  {}  {}", term::dim("would restore"), i.path),
            Ok(()) => {
                ok += 1;
                println!("  {}  {}", term::green("restored"), i.path);
            }
            Err(e) if i.differs.is_some() => {
                println!("  {}  {}  {}", term::dim("kept    "), i.path, term::dim(e));
            }
            Err(e) => {
                println!("  {}  {}  {}", term::red("failed  "), i.path, term::dim(e));
            }
        }
    }
    println!();
    if g.dry_run {
        println!("{}", term::dim(&dry_restore_summary(&items)));
        return Ok(());
    } else {
        let mut parts = vec![format!("{ok} restored")];
        parts.extend(not_restored(&items));
        println!("{}", parts.join(", "));
        if failed == 0 {
            println!(
                "{}",
                term::dim(&format!(
                    "The backup folder is kept. Remove it: oxidize backups --delete \"{}\"",
                    info.name
                ))
            );
        }
        if failed > 0 {
            return Err(incomplete().into());
        }
    }
    Ok(())
}

/// The last line of `restore --dry-run` in text. An item whose check failed
/// would not go back, so it is counted as failed, as a real run does.
fn dry_restore_summary(items: &[restore::RestoreItem]) -> String {
    let failed = items.iter().filter(|i| i.result.is_err()).count();
    let mut line = format!(
        "{} would be restored",
        plural(items.len() - failed, "item", "items")
    );
    for part in not_restored(items) {
        line.push_str(&format!(", {part}"));
    }
    line
}

/// How many items did not go back: those that stay as they are now, and those that failed.
pub fn not_restored(items: &[restore::RestoreItem]) -> Vec<String> {
    let kept = items.iter().filter(|i| i.differs.is_some()).count();
    let failed = items.iter().filter(|i| i.result.is_err()).count() - kept;
    let mut parts = Vec::new();
    if kept > 0 {
        parts.push(format!("{kept} kept, different now"));
    }
    if failed > 0 {
        parts.push(format!("{failed} failed"));
    }
    parts
}

/// Ask for each entry that is different now whether the backup's goes over it. Every question names its entry, and `--yes` answers none of them.
fn replace_what_differs(
    items: &[restore::RestoreItem],
    mut ask: impl FnMut(&str) -> bool,
) -> std::collections::BTreeSet<usize> {
    items
        .iter()
        .filter_map(|i| Some((i, i.differs?, i.result.as_ref().err()?)))
        .filter(|(i, _, why)| ask(&format!("{}: {why}. Write the backup over it?", i.path)))
        .map(|(_, at, _)| at)
        .collect()
}

// clean
// -----

/// Said when a script still gives `--delete-dead`.
const DELETE_DEAD: &str = "--delete-dead deletes nothing by itself any more; --orphans with --medium takes the folders of removed programs.";

fn cmd_clean(args: &CleanArgs, g: &Global) -> Result<()> {
    if args.traces {
        return cmd_clean_traces(g);
    }
    let protected = clean::protect::load_for_clean()?;
    if args.delete_dead {
        term::warn(DELETE_DEAD);
    }
    if !g.json {
        term::info("Analysing...");
    }
    let asked = clean::Asked {
        build_output: args.build_output,
        dead: false,
    };
    let (places, mut analysis) = clean::analyse_this_pc(&protected, args.recycle_bin_days, asked);
    analysis.narrow_dumps(&args.dumps(), &args.skip_dumps_of);
    let named = args.named();
    let choice = if named.is_empty() {
        analysis.default_choice()
    } else {
        analysis.choice(&named, args.levels.threshold())
    };
    let run = g.yes && !g.dry_run;
    let waiting = analysis.orphans_waiting(&named, &choice);

    if g.json && !run {
        let mut plan = clean_plan_json(&analysis, &choice, g.backup);
        plan["orphans_waiting"] = json!(waiting);
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }
    if !g.json {
        say_part(analysis.machine_only);
        print_clean_analysis(&analysis, &choice, &named);
    }
    if !run {
        if !g.json {
            print_clean_hints(&analysis, &choice, g.dry_run, g.backup);
            if g.dry_run {
                print_waiting_line(waiting, args.levels.level.is_some());
            }
        }
        return Ok(());
    }

    let untried = analysis.not_tried(&named, &choice);
    let held = analysis.held(&named, &choice);
    if choice.categories.is_empty() && untried.is_empty() && held.is_empty() {
        if g.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "cleaned": [],
                    "freed": 0,
                    "summary": clean::Summary::default(),
                    "machine_only": analysis.machine_only,
                    "orphans_waiting": waiting,
                }))?
            );
        } else {
            println!();
            println!("Nothing chosen can be cleaned.");
            print_waiting_line(waiting, args.levels.level.is_some());
        }
        return Ok(());
    }
    let mut done = if choice.categories.is_empty() {
        if !g.json {
            println!();
            println!("Nothing chosen can be cleaned.");
        }
        Vec::new()
    } else {
        if !g.json {
            println!();
            term::info("Cleaning...");
        }
        clean::clean_this_pc(&places, &analysis, &choice, &protected, g.backup)
    };
    done.extend(held);
    let (done, failed) = with_untried(done, untried);
    let freed: u64 = done.iter().map(|c| c.freed).sum();
    if g.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "cleaned": done,
                "freed": freed,
                "summary": clean::cleaned_summary(&done),
                "machine_only": analysis.machine_only,
                "orphans_waiting": waiting,
            }))?
        );
    } else {
        print_cleaned(&done, freed);
        print_waiting_line(waiting, args.levels.level.is_some());
    }
    if failed > 0 {
        let message = format!(
            "{failed} of {} did not clean fully",
            plural(done.len(), "category", "categories")
        );
        return Err(Failure::incomplete(message, true).into());
    }
    Ok(())
}

/// What a clean did with the categories asked for by name that it could not
/// try, in the order of the categories, and how many did not clean fully.
fn with_untried(mut done: Vec<Cleaned>, untried: Vec<Cleaned>) -> (Vec<Cleaned>, usize) {
    let failed = done.iter().filter(|c| c.failed()).count() + untried.len();
    done.extend(untried);
    done.sort_by_key(|c| c.category);
    (done, failed)
}

/// `oxidize clean --traces`: show the usage traces, or clear them with
/// `--yes`.
fn cmd_clean_traces(g: &Global) -> Result<()> {
    let protected = clean::protect::load_for_clean()?;
    let reach = Reach::now();
    if reach.machine_only() {
        // These lists are all an account's own.
        if g.json {
            let none = json!({ "traces": [], "count": 0, "bytes": 0, "machine_only": true });
            println!("{}", serde_json::to_string_pretty(&none)?);
        } else {
            say_part(true);
        }
        return Ok(());
    }
    let places = traces::TracePlaces::this_pc();
    let shell = traces::shell_for(&places);
    let run = g.yes && !g.dry_run;
    if !run {
        let found = traces::analyse(&places, &protected, shell.as_ref());
        let (count, bytes) = traces::total(&found);
        if g.json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({ "traces": found, "count": count, "bytes": bytes })
                )?
            );
            return Ok(());
        }
        println!();
        for f in &found {
            print_trace(f);
        }
        println!();
        let line = if g.dry_run {
            format!(
                "dry run: {} would be cleared",
                plural(count, "item", "items")
            )
        } else if found.iter().any(TraceFinding::actionable) {
            format!("{}. Clear them: add --yes", plural(count, "item", "items"))
        } else {
            "Nothing to clear.".to_string()
        };
        println!("{}", term::dim(&line));
        println!(
            "{}",
            term::dim("The files they point to stay, and so do pinned items.")
        );
        return Ok(());
    }
    if !g.json {
        term::info("Clearing...");
    }
    let done = traces::clear(&places, &protected, shell.as_ref());
    let (count, bytes) = traces::total(&done);
    if g.json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({ "cleared": done, "count": count, "bytes": bytes })
            )?
        );
    } else {
        println!();
        for f in &done {
            print_trace(f);
        }
        println!();
        println!(
            "{} cleared, {} freed",
            plural(count, "item", "items"),
            util::human_size(bytes)
        );
    }
    let failed = done.iter().filter(|f| f.failed()).count();
    if failed > 0 {
        let message = format!("{failed} of {} lists did not clear fully", done.len());
        return Err(Failure::incomplete(message, true).into());
    }
    Ok(())
}

/// One trace: its size, title and count, then what stays and why.
fn print_trace(f: &TraceFinding) {
    let size = if f.bytes == 0 {
        "-".to_string()
    } else {
        util::human_size(f.bytes)
    };
    let detail = if f.actionable() {
        f.detail()
    } else if f.kept.is_empty() {
        "nothing found".to_string()
    } else {
        "kept".to_string()
    };
    if detail.is_empty() {
        println!("  {size:>9}  {}", f.trace.title());
    } else {
        println!("  {size:>9}  {}  {}", f.trace.title(), term::dim(&detail));
    }
    for note in &f.notes {
        println!("{INDENT}{}", term::dim(note));
    }
    if let Some(stays) = clean::stays_text(&f.kept) {
        println!("{INDENT}{}", term::dim(&stays));
    }
}

/// The analysis as `--json` prints it without `--yes`.
/// `backup` says whether the folders of removed programs would go into a
/// backup; without one they are deleted for good, as everything else is.
pub(crate) fn clean_plan_json(
    analysis: &Analysis,
    choice: &Choice,
    backup: bool,
) -> serde_json::Value {
    json!({
        "backup": backup,
        "analysis": analysis,
        "chosen": choice.categories,
        "chosen_folders": choice.folders,
        "chosen_outright": choice.outright,
        "chosen_bytes": analysis.chosen_bytes(choice),
        "summary": analysis.summary(),
    })
}

fn print_clean_analysis(analysis: &Analysis, choice: &Choice, named: &[Category]) {
    let (chosen, rest): (Vec<&Finding>, Vec<&Finding>) = analysis
        .findings
        .iter()
        .partition(|f| choice.categories.contains(&f.category));
    println!();
    println!("{}", term::bold("Chosen"));
    if chosen.is_empty() {
        println!("  {}", term::dim("nothing"));
    }
    for f in &chosen {
        print_finding(f, Some(choice));
    }
    println!();
    println!("{}", term::bold("Not chosen"));
    for f in &rest {
        print_finding(f, None);
        let why = f.not_chosen_line(named.contains(&f.category));
        println!("{INDENT}{}", term::dim(&why));
    }
}

/// Where the lines under a category start, below its title.
const INDENT: &str = "             ";

/// One category: what would go, then what stays and why.
fn print_finding(f: &Finding, choice: Option<&Choice>) {
    let bytes = match choice {
        Some(c) if f.category == Category::Orphans => f
            .folders
            .iter()
            .filter(|o| c.folders.contains(&o.path))
            .map(|o| o.bytes)
            .sum(),
        _ => f.bytes,
    };
    let size = if (!f.size_known || !f.actionable()) && bytes == 0 {
        "-".to_string()
    } else {
        util::human_size(bytes)
    };
    println!(
        "  {size:>9}  {}  {}",
        f.category.title(),
        term::dim(&finding_detail(f, choice))
    );
    for note in &f.notes {
        println!("{INDENT}{}", term::dim(note));
    }
    if let Some(stays) = clean::stays_text(&f.kept) {
        println!("{INDENT}{}", term::dim(&stays));
    }
    let Some(c) = choice else {
        return;
    };
    for o in f.folders.iter().filter(|o| c.folders.contains(&o.path)) {
        let how = if c.outright.contains(&o.path) {
            ", proven dead, deleted outright"
        } else {
            ""
        };
        println!(
            "{INDENT}{}  {}  {}",
            conf_tag(o.confidence),
            o.path.display(),
            term::dim(&format!("{}, {}{how}", util::human_size(o.bytes), o.reason))
        );
    }
    for d in &f.dumps {
        let mut about = util::human_size(d.bytes);
        if let Some(program) = &d.program {
            about.push_str(&format!(", {program}"));
        }
        println!("{INDENT}{}  {}", d.path.display(), term::dim(&about));
    }
    for b in &f.build_folders {
        println!(
            "{INDENT}{}  {}",
            b.path.display(),
            term::dim(&format!(
                "{}, unchanged for {} days",
                util::human_size(b.bytes),
                b.unchanged_days
            ))
        );
    }
}

fn finding_detail(f: &Finding, choice: Option<&Choice>) -> String {
    if f.skipped {
        return "not looked for".to_string();
    }
    if !f.actionable() && f.kept.is_empty() && f.notes.is_empty() {
        return "nothing found".to_string();
    }
    let n = f.count;
    match f.category {
        Category::Temp | Category::CrashDumps | Category::BrowserCache => {
            plural(n, "file", "files")
        }
        Category::DeliveryOptimization if f.actionable() => plural(n, "file", "files"),
        Category::RecycleBin => plural(n, "item", "items"),
        Category::Orphans => match choice {
            Some(c) => format!("{} of {}", c.folders.len(), plural(n, "folder", "folders")),
            None => plural(n, "folder", "folders"),
        },
        Category::WindowsOld if f.actionable() => "1 folder".to_string(),
        Category::BuildOutput => plural(n, "folder", "folders"),
        _ => String::new(),
    }
}

/// `n` and the noun that goes with it: "1 file", "20 files".
fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Said when chosen folders of removed programs would go for good.
fn orphans_backup_line(choice: &Choice, backup: bool) -> Option<&'static str> {
    (!backup && choice.categories.contains(&Category::Orphans) && !choice.folders.is_empty())
        .then_some(
            "The folders of removed programs are deleted permanently, with no backup. Add --backup to keep one.",
        )
}

/// The line that ends a clean of the folders of removed programs while some
/// wait at Medium, or none when nothing waits.
/// With `--level` given, `--medium` would clash with it, so the line names
/// `--level medium` there.
fn waiting_line(waiting: usize, level_given: bool) -> Option<String> {
    (waiting > 0).then(|| {
        format!(
            "{} of removed programs {} at medium confidence. Take them: {}",
            plural(waiting, "folder", "folders"),
            if waiting == 1 { "waits" } else { "wait" },
            if level_given {
                "use --level medium instead of --level high"
            } else {
                "add --medium"
            }
        )
    })
}

fn print_waiting_line(waiting: usize, level_given: bool) {
    if let Some(line) = waiting_line(waiting, level_given) {
        println!("{}", term::dim(&line));
    }
}

/// The hint for the folders proven dead, which skip the backup a clean makes.
fn dead_folders_line(dead: usize, backup: bool) -> String {
    let dead = plural(dead, "folder", "folders");
    if backup {
        format!("{dead} proven dead go without a backup; the other folders go into one.")
    } else {
        format!("{dead} proven dead go without a backup.")
    }
}

fn print_clean_hints(analysis: &Analysis, choice: &Choice, dry_run: bool, backup: bool) {
    println!();
    let bytes = util::human_size(analysis.chosen_bytes(choice));
    let n = choice.categories.len();
    let categories = if n == 1 { "category" } else { "categories" };
    if dry_run {
        println!(
            "{}",
            term::dim(&format!(
                "dry run: {bytes} in {n} {categories} would be cleaned"
            ))
        );
    } else if n > 0 {
        println!(
            "{}",
            term::dim(&format!(
                "{bytes} in {n} {categories}. Clean them: add --yes"
            ))
        );
    }
    if let Some(line) = orphans_backup_line(choice, backup) {
        println!("{}", term::dim(line));
    } else if !choice.outright.is_empty() {
        println!(
            "{}",
            term::dim(&dead_folders_line(choice.outright.len(), backup))
        );
    }
    if !analysis.elevated && analysis.findings.iter().any(|f| f.needs_admin) {
        println!(
            "{}",
            term::dim("Some of it needs administrator rights. Add --elevate to include it.")
        );
    }
    if let Ok(path) = clean::protect::file_path() {
        let line = if analysis.protected.is_empty() {
            format!("Folders listed in {} are never cleaned.", path.display())
        } else {
            format!(
                "{} protected folders in {} are never cleaned.",
                analysis.protected.len(),
                path.display()
            )
        };
        println!("{}", term::dim(&line));
    }
}

fn print_cleaned(done: &[Cleaned], freed: u64) {
    println!();
    for c in done {
        println!(
            "  {:>9}  {}  {}",
            util::human_size(c.freed),
            c.category.title(),
            term::dim(&format!("{} removed", c.removed))
        );
        for note in &c.notes {
            println!("{INDENT}{}", term::dim(note));
        }
        if let Some(stays) = clean::stays_text(&c.kept) {
            println!("{INDENT}{}", term::dim(&stays));
        }
        for k in &c.kept {
            if let clean::KeptReason::NoBackup(refused) = &k.reason {
                println!("{INDENT}{}", term::dim(&refused.to_string()));
            }
        }
    }
    println!();
    println!("{} freed", util::human_size(freed));
    for name in done.iter().filter_map(|c| c.backup.as_deref()) {
        println!(
            "{}",
            term::dim(&format!("Undo: oxidize restore \"{name}\""))
        );
    }
}

// protect
// -------

/// `oxidize protect`: the protected list, or with `--check` whether one
/// path is on it.
fn cmd_protect(args: &ProtectArgs, g: &Global) -> Result<()> {
    let file = clean::protect::file_path()?;
    // A note behind a path makes its line name another folder; said on stderr before the list is used, the line keeps its meaning.
    for listed in clean::protect::list_files().unwrap_or_else(|_| vec![file.clone()]) {
        for note in clean::protect::note_problems(&listed) {
            term::warn(&note);
        }
    }
    // A person checks here whether a folder is safe: a list that cannot be used says so, as every removal does.
    let list = clean::protect::load_for_removal()?;
    // Run as another account, the signed-in user's list holds too: name every file the entries come from.
    let files = clean::protect::list_files()?;
    let shown = files
        .iter()
        .map(|f| f.display().to_string())
        .collect::<Vec<_>>()
        .join(" and ");
    let Some(path) = &args.check else {
        if g.json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({ "file": file, "files": files, "entries": list.entries() })
                )?
            );
        } else if list.is_empty() {
            println!("Nothing is protected yet.");
            println!(
                "{}",
                term::dim(&format!("Folders listed in {shown} are never cleaned."))
            );
        } else {
            for e in list.entries() {
                println!("  {e}");
            }
            println!();
            println!(
                "{}",
                term::dim(&format!(
                    "{} protected, listed in {shown}",
                    list.entries().len()
                ))
            );
        }
        return Ok(());
    };
    if path.trim().is_empty() {
        return Err(Failure::usage("give a path to check").into());
    }
    let answer = protect_check(&list, path);
    if g.json {
        let mut answer = serde_json::to_value(&answer)?;
        answer["files"] = json!(files);
        println!("{}", serde_json::to_string_pretty(&answer)?);
        return Ok(());
    }
    match &answer.by {
        Some(by) => println!("protected: {path}  {}", term::dim(&format!("by {by}"))),
        None => println!("not protected: {path}"),
    }
    if !answer.holds.is_empty() {
        println!(
            "{}",
            term::dim("It holds these, so it is never removed as a whole:")
        );
        for e in &answer.holds {
            println!("  {e}");
        }
    }
    println!("{}", term::dim(&format!("Checked against {shown}.")));
    Ok(())
}

/// The answer of `protect --check`, as `--json` prints it.
#[derive(Debug, Serialize)]
struct ProtectCheck {
    /// The path as given.
    path: String,
    /// The full path as compared: variables expanded, real name, lower case.
    resolved: String,
    protected: bool,
    /// The entry, as written, that covers it.
    by: Option<String>,
    /// Entries inside it, which keep it from being removed as a whole.
    holds: Vec<String>,
}

/// Check `path` against `list`, with `%VAR%` expanded and a relative path
/// taken from the current folder.
fn protect_check(list: &clean::protect::Protected, path: &str) -> ProtectCheck {
    let expanded = PathBuf::from(util::expand_env_vars(path));
    let full = std::path::absolute(&expanded).unwrap_or(expanded);
    let by = list.covered_by(&full).map(str::to_string);
    ProtectCheck {
        path: path.to_string(),
        resolved: clean::protect::key_of(&full),
        protected: by.is_some(),
        by,
        holds: list.inside(&full).into_iter().map(str::to_string).collect(),
    }
}

// rendering
// ---------

fn conf_tag(conf: Confidence) -> String {
    match conf {
        Confidence::High => term::green("high"),
        Confidence::Medium => term::yellow("med "),
        Confidence::Low => term::dim("low "),
    }
}

/// Print leftovers, one per line: confidence, path, size, reason.
fn print_items(items: &[Leftover], show_conf: bool) {
    let path_w = items
        .iter()
        .map(|l| l.path.chars().count())
        .max()
        .unwrap_or(0)
        .min(72);
    for l in items {
        let mut line = String::from("  ");
        if show_conf {
            line.push_str(&conf_tag(l.confidence));
            line.push_str("  ");
        }
        let size = match l.size_bytes {
            Some(0) if l.is_empty_dir => "empty".to_string(),
            Some(b) if l.kind.group() == Group::Files => util::human_size(b),
            _ => String::new(),
        };
        let long = l.path.chars().count() > path_w;
        line.push_str(&l.path);
        if long {
            println!("{line}");
            let tail = if show_conf { "        " } else { "    " };
            print_trailer(tail, &size, &l.reason);
        } else {
            line.push_str(&" ".repeat(path_w - l.path.chars().count()));
            print_trailer(&line, &size, &l.reason);
        }
        if let Some(kept) = kept_line(l, show_conf) {
            println!("{kept}");
        }
    }
}

/// The line under an item the protected list keeps: why it stays when the rest goes.
fn kept_line(l: &Leftover, show_conf: bool) -> Option<String> {
    let tail = if show_conf { "        " } else { "    " };
    l.protected
        .as_ref()
        .map(|why| format!("{tail}{}", term::dim(why)))
}

fn print_trailer(prefix: &str, size: &str, reason: &str) {
    let mut s = prefix.to_string();
    if !size.is_empty() {
        s.push_str(&format!("  {size:>9}"));
    } else {
        s.push_str(&" ".repeat(11));
    }
    s.push_str("  ");
    s.push_str(&term::dim(reason));
    println!("{}", s.trim_end());
}

fn render_report(report: &ScanReport) {
    println!();
    say_part(report.machine_only);
    if report.installed {
        println!(
            "{}  {}",
            term::bold(&format!("Footprint of {}", report.program_name)),
            term::dim("still installed, so these are not leftovers")
        );
    } else {
        println!(
            "{}",
            term::bold(&format!("Leftovers of {}", report.program_name))
        );
    }

    if report.is_empty() {
        println!("  {}", term::dim("nothing found"));
        return;
    }

    for group in Group::ALL {
        let items: Vec<Leftover> = report.group(group).cloned().collect();
        if items.is_empty() {
            continue;
        }
        println!();
        println!("{}", term::dim(group.title()));
        print_items(&items, true);
    }

    println!();
    let reclaim = report.reclaimable_bytes();
    let mut summary = plural(report.total(), "item", "items");
    if reclaim > 0 {
        summary.push_str(&format!(", {} in files", util::human_size(reclaim)));
    }
    println!("{}", term::dim(&summary));
}

// removal
// -------

fn remove_from_report(
    report: &ScanReport,
    label: &str,
    levels: &LevelOpts,
    g: &Global,
) -> Result<Option<DeletionOutcome>> {
    let selected = selected_leftovers(report, levels);
    if selected.is_empty() {
        if !g.json {
            println!();
            println!("Nothing at {} to remove.", levels.describe());
        }
        return Ok(None);
    }
    remove_items(&selected, label, g).map(Some)
}

/// Say that a run under another account covers only a part of the PC.
fn say_part(machine_only: bool) {
    if machine_only {
        term::warn(MACHINE_ONLY);
    }
}

/// The leftovers a removal at `levels` acts on.
pub(crate) fn selected_leftovers(report: &ScanReport, levels: &LevelOpts) -> Vec<Leftover> {
    let threshold = levels.threshold();
    report
        .all()
        .filter(|l| l.confidence <= threshold && l.protected.is_none())
        .cloned()
        .collect()
}

/// The exit code of a removal of `selected` items that already printed its
/// result: 5 when the question was answered no, 4 when an item failed.
fn removal_verdict(selected: usize, removal: Option<&DeletionOutcome>, g: &Global) -> Result<()> {
    let Some(o) = removal else {
        return Ok(());
    };
    if declined(selected, o, g.dry_run) {
        return Err(Failure::cancelled("Cancelled.", true).into());
    }
    if o.failed > 0 {
        let message = format!(
            "{} of {} could not be removed",
            o.failed,
            plural(o.attempted, "item", "items")
        );
        return Err(Failure::incomplete(message, g.json).into());
    }
    Ok(())
}

/// The last line of a dry run that would remove `what`: whether a backup
/// would be kept, or the removal would be permanent.
fn would_remove_line(what: &str, backup: bool) -> String {
    if backup {
        format!("dry run: {what} would be removed, each one backed up first")
    } else {
        format!("dry run: {what} would be removed permanently, with no backup. Add --backup to keep one.")
    }
}

/// Items were selected and none was tried: the question was answered no.
fn declined(selected: usize, o: &DeletionOutcome, dry_run: bool) -> bool {
    !dry_run && selected > 0 && o.attempted == 0 && o.kept == 0 && o.documents.is_empty()
}

fn remove_items(selected: &[Leftover], label: &str, g: &Global) -> Result<DeletionOutcome> {
    let ctx = g.safety();

    if !g.json && safety::needs_elevation(selected) && !safety::is_elevated() {
        term::warn(
            "some items need administrator rights; run from an elevated terminal or add --elevate",
        );
    }

    if ctx.dry_run {
        let outcome = safety::remove_leftovers(selected, label, &ctx)?;
        if !g.json {
            println!();
            for item in &outcome.items {
                println!("{}", item_line(item));
            }
            print_documents(&outcome.documents);
            let emptied = print_emptied(&outcome.emptied_parents, &outcome.emptied_keys);
            println!();
            println!(
                "{}",
                term::dim(&would_remove_line(
                    &plural(outcome.attempted + emptied, "item", "items"),
                    g.backup
                ))
            );
        }
        return Ok(outcome);
    }

    // The folders and keys the removal empties go too, so the question names them.
    let (folders, keys) = safety::would_empty(selected, ctx.keep_emptied_parents);
    let mut emptied = 0;
    if !g.json {
        print_documents(&documents::in_items(selected));
        emptied = print_emptied(&folders, &keys);
        println!();
    }
    let question = if ctx.make_backups {
        format!(
            "Remove {}? Backups are kept for restore.",
            plural(selected.len() + emptied, "item", "items")
        )
    } else {
        format!(
            "Remove {} permanently?",
            plural(selected.len() + emptied, "item", "items")
        )
    };
    // Enter means yes while a backup is kept, and no when it is not.
    if !g.confirm(&question, ctx.make_backups) {
        if !g.json {
            term::info("Skipped.");
        }
        return Ok(DeletionOutcome::default());
    }

    remove_agreed(selected, label, g)
}

/// Remove what a question was answered yes for, then ask about the documents in it.
fn remove_agreed(selected: &[Leftover], label: &str, g: &Global) -> Result<DeletionOutcome> {
    let ctx = g.safety();
    let mut outcome = safety::remove_leftovers(selected, label, &ctx)?;
    if !g.json {
        print_outcome(&outcome);
    }
    let question = g.documents_question(&outcome.documents);
    if question.is_some_and(|q| term::confirm(&q, false)) {
        let later = safety::remove_documents(selected, label, &ctx, &outcome)?;
        print_outcome(&later);
        outcome.absorb_documents(later);
    }
    Ok(outcome)
}

/// Name the documents of a person's that a removal leaves, by themselves: how many, how big and which.
fn print_documents(found: &[Document]) {
    list_documents(found, "in a data folder stay");
}

fn list_documents(found: &[Document], what_of_them: &str) {
    let Some(what) = documents::count_text(found) else {
        return;
    };
    println!();
    println!("{}", term::bold(&format!("{what} {what_of_them}")));
    for d in found {
        println!(
            "  {}  {}",
            d.path.display(),
            term::dim(&util::human_size(d.bytes))
        );
    }
}

/// Name each folder and key that goes because the removal leaves it empty,
/// before anything goes. Says how many there are.
fn print_emptied(folders: &[PathBuf], keys: &[String]) -> usize {
    let verb = term::dim("would remove");
    for p in folders {
        println!("  {verb}  {}  {}", p.display(), term::dim("emptied folder"));
    }
    for k in keys {
        println!("  {verb}  {k}  {}", term::dim("emptied key"));
    }
    folders.len() + keys.len()
}

/// How many items stayed since they changed, for a line that counts what became of the rest.
fn kept_part(kept: usize) -> Option<String> {
    (kept > 0).then(|| format!("{kept} kept, {}", safety::CHANGED))
}

/// One item of a removal as a line of output.
fn item_line(item: &ItemOutcome) -> String {
    match &item.status {
        ItemStatus::Removed => format!("  {}  {}", term::green("removed"), item.path),
        ItemStatus::RemovedAfterRestart => format!(
            "  {}  {}  {}",
            term::green("marked "),
            item.path,
            term::dim("goes at the next restart")
        ),
        ItemStatus::AlreadyGone => format!("  {}  {}", term::dim("gone   "), item.path),
        ItemStatus::Failed(e) => format!(
            "  {}  {}  {}",
            term::red("failed "),
            item.path,
            term::dim(e)
        ),
        ItemStatus::WouldRemove => format!("  {}  {}", term::dim("would remove"), item.path),
        ItemStatus::Changed => format!(
            "  {}  {}  {}",
            term::dim("kept   "),
            item.path,
            term::dim(safety::CHANGED)
        ),
        ItemStatus::DocumentsKept(stay) => format!(
            "  {}  {}  {}",
            term::dim("kept   "),
            item.path,
            term::dim(&format!(
                "only {}",
                documents::count_text(stay).unwrap_or_default()
            ))
        ),
    }
}

fn print_outcome(outcome: &DeletionOutcome) {
    for item in &outcome.items {
        println!("{}", item_line(item));
    }
    // A dry run names the emptied folders and keys the real run removes.
    let verb = if outcome.dry_run {
        term::dim("would remove")
    } else {
        term::green("removed")
    };
    for p in &outcome.emptied_parents {
        println!(
            "  {}  {}  {}",
            verb,
            p.display(),
            term::dim("emptied folder")
        );
    }
    for k in &outcome.emptied_keys {
        println!("  {}  {}  {}", verb, k, term::dim("emptied key"));
    }
    println!();
    let emptied = outcome.emptied_parents.len() + outcome.emptied_keys.len();
    if outcome.dry_run {
        println!("{} would be removed", outcome.attempted + emptied);
        return;
    }
    let mut parts = vec![format!("{} removed", outcome.deleted + emptied)];
    if outcome.skipped > 0 {
        parts.push(format!("{} already gone", outcome.skipped));
    }
    if outcome.failed > 0 {
        parts.push(format!("{} failed", outcome.failed));
    }
    parts.extend(kept_part(outcome.kept));
    parts.extend(documents::count_text(&outcome.documents).map(|what| format!("{what} kept")));
    println!("{}", parts.join(", "));
    if outcome.failed > 0 && !safety::is_elevated() {
        println!(
            "{}",
            term::dim("Failures are usually missing administrator rights. Re-run with --elevate.")
        );
    }
    if let Some(name) = &outcome.backup_name {
        println!(
            "{}",
            term::dim(&format!("Undo: oxidize restore \"{name}\""))
        );
    }
}

fn documents_json(found: &[Document]) -> serde_json::Value {
    json!({
        "count": found.len(),
        "bytes": documents::bytes(found),
        "paths": found.iter().map(|d| d.path.display().to_string()).collect::<Vec<_>>(),
    })
}

pub(crate) fn removal_json(outcome: &Option<DeletionOutcome>) -> serde_json::Value {
    match outcome {
        None => json!(null),
        Some(o) => json!({
            "attempted": o.attempted,
            "removed": o.deleted,
            "already_gone": o.skipped,
            "failed": o.failed,
            "changed": o.kept,
            // They are never part of the yes to the rest.
            "documents": documents_json(&o.documents),
            "backup": o.backup_name,
            "permanent": o.permanent,
            "emptied_folders": o.emptied_parents.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "emptied_keys": o.emptied_keys,
            "items": o.items.iter().map(|i| json!({
                "path": i.path,
                "status": match &i.status {
                    ItemStatus::Removed => "removed",
                    ItemStatus::RemovedAfterRestart => "removed_after_restart",
                    ItemStatus::AlreadyGone => "gone",
                    ItemStatus::Failed(_) => "failed",
                    ItemStatus::WouldRemove => "would_remove",
                    ItemStatus::Changed => "changed",
                    ItemStatus::DocumentsKept(_) => "documents_kept",
                },
                "error": match &i.status { ItemStatus::Failed(e) => Some(e.as_str()), _ => None },
            })).collect::<Vec<_>>(),
        }),
    }
}

// program resolution
// ------------------

pub(crate) enum Resolve {
    NotFound,
    Ambiguous(String),
}

impl Resolve {
    /// The typed error for a name `uninstall` cannot act on.
    pub(crate) fn into_failure(self, target: &str) -> Failure {
        match self {
            Resolve::NotFound => Failure::not_found(not_found(target)),
            Resolve::Ambiguous(msg) => Failure::ambiguous(msg),
        }
    }
}

/// A name `uninstall` acts on: a program or a Store app.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Resolved<'a> {
    Program(&'a Program),
    Store(&'a Package),
}

/// Exact id, then exact name, then a unique substring of the name.
fn resolve_target<'a>(
    programs: &'a [Program],
    target: &str,
) -> std::result::Result<&'a Program, Resolve> {
    match resolve_any(programs, &[], target)? {
        Resolved::Program(p) => Ok(p),
        // Only reached with Store apps to choose from.
        Resolved::Store(_) => Err(Resolve::NotFound),
    }
}

/// Programs and Store apps side by side: an exact id (a program's registry
/// id; an app's family, full or identity name), then an exact name, then a
/// unique part of a name. A name both kinds answer to equally well is
/// ambiguous; neither wins. So is an id several entries have, in two hives or
/// both views: its hive and view before it pick one (see `qualified_id`).
/// Store apps signed as part of Windows and programs hidden from the list
/// answer only to their exact id or name.
pub(crate) fn resolve_any<'a>(
    programs: &'a [Program],
    packages: &'a [Package],
    target: &str,
) -> std::result::Result<Resolved<'a>, Resolve> {
    // Every name contains the empty one, so it would answer to everything.
    if target.trim().is_empty() {
        return Err(Resolve::Ambiguous(
            "give a name; an empty one would match everything".to_string(),
        ));
    }
    let program_ids: Vec<&Program> = programs
        .iter()
        .filter(|p| {
            p.id().eq_ignore_ascii_case(target) || qualified_id(p).eq_ignore_ascii_case(target)
        })
        .collect();
    let app_id = packages.iter().find(|a| {
        [&a.family_name, &a.full_name, &a.name]
            .iter()
            .any(|id| id.eq_ignore_ascii_case(target))
    });
    match (program_ids.as_slice(), app_id) {
        ([p], None) => return Ok(Resolved::Program(p)),
        ([], Some(a)) => return Ok(Resolved::Store(a)),
        ([], None) => {}
        (ps, a) => return Err(ambiguous(target, programs, ps, a.as_slice())),
    }

    let exact: Vec<&Program> = programs
        .iter()
        .filter(|p| p.display_name.eq_ignore_ascii_case(target))
        .collect();
    let exact_apps: Vec<&Package> = packages
        .iter()
        .filter(|a| a.display_name.eq_ignore_ascii_case(target))
        .collect();
    match (exact.as_slice(), exact_apps.as_slice()) {
        ([p], []) => return Ok(Resolved::Program(p)),
        ([], [a]) => return Ok(Resolved::Store(a)),
        ([], []) => {}
        // Two that answer to the exact name: a part of the name must not pick a third.
        (ps, apps) => return Err(ambiguous(target, programs, ps, apps)),
    }

    let needle = target.to_lowercase();
    let subs: Vec<&Program> = programs
        .iter()
        .filter(|p| !p.is_system_component && p.display_name.to_lowercase().contains(&needle))
        .collect();
    let sub_apps: Vec<&Package> = packages
        .iter()
        .filter(|a| {
            a.signature != SignatureKind::System
                && [&a.display_name, &a.name]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&needle))
        })
        .collect();
    match (subs.as_slice(), sub_apps.as_slice()) {
        ([], []) => Err(Resolve::NotFound),
        ([p], []) => Ok(Resolved::Program(p)),
        ([], [a]) => Ok(Resolved::Store(a)),
        _ => Err(ambiguous(target, programs, &subs, &sub_apps)),
    }
}

/// A program's id with its hive and view before it, the form that picks one
/// of several entries with the same id: `HKCU\Lumen_is1`, `HKLM\Lumen_is1`,
/// `HKLM\WOW6432Node\Lumen_is1` for the 32-bit view.
pub fn qualified_id(p: &Program) -> String {
    let view = match p.source.view {
        crate::model::RegistryView::Native64 => "",
        crate::model::RegistryView::Wow6432 => "WOW6432Node\\",
    };
    format!("{}\\{view}{}", p.source.hive.short_name(), p.id())
}

/// The id that picks exactly this program among `programs`: its registry id,
/// or `qualified_id` where another entry has the same one.
pub(crate) fn picking_id<'a>(
    p: &Program,
    programs: impl IntoIterator<Item = &'a Program>,
) -> String {
    let same = programs
        .into_iter()
        .filter(|o| o.id().eq_ignore_ascii_case(p.id()))
        .count();
    if same > 1 {
        qualified_id(p)
    } else {
        p.id().to_string()
    }
}

/// Every candidate for a name, each with the id that picks it among `all`.
fn ambiguous(target: &str, all: &[Program], programs: &[&Program], apps: &[&Package]) -> Resolve {
    let n = programs.len() + apps.len();
    let listing = programs
        .iter()
        .map(|p| {
            let id = picking_id(p, all);
            format!("  {}  {}", p.display_name, term::dim_err(&id))
        })
        .chain(apps.iter().map(|a| {
            format!(
                "  {} (Store app)  {}",
                a.display_name,
                term::dim_err(&a.family_name)
            )
        }))
        .take(12)
        .collect::<Vec<_>>()
        .join("\n");
    let more = if n > 12 {
        format!("\n  and {} more", n - 12)
    } else {
        String::new()
    };
    Resolve::Ambiguous(format!(
        "\"{target}\" matches {}:\n{listing}{more}\nUse a longer name or the id on the right.",
        kinds(programs.len(), apps.len())
    ))
}

/// Why `uninstall` cannot act on a name.
fn not_found(target: &str) -> String {
    format!("no installed program or Store app matches \"{target}\"")
}

/// `scan` looks for a program's leftovers; a Store app's are found when
/// `uninstall` removes it, so a name only an app answers to stops `scan`.
fn store_app_refusal(target: &str, app: &Package) -> String {
    format!(
        "\"{target}\" is the Store app {}. Its leftovers are found when it is removed: oxidize uninstall \"{}\"",
        app.display_name, app.family_name
    )
}

/// The Store app a name points to: its family, full or identity name, or a
/// part of the name Windows shows.
fn store_app_named<'a>(packages: &'a [Package], target: &str) -> Option<&'a Package> {
    let needle = target.to_lowercase();
    packages.iter().find(|p| {
        [&p.family_name, &p.full_name, &p.name]
            .iter()
            .any(|id| id.eq_ignore_ascii_case(target))
            || p.display_name.to_lowercase().contains(&needle)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_and_its_check_refuse_a_list_that_cannot_be_used() {
        let dir = crate::backup::TestDir::new("oxidize_protect_command_test");
        let file = dir.join(r"Oxidize\protected.txt");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        crate::clean::protect::use_test_list(&file);
        let g = Global::from_cli(&Cli::try_parse_from(["oxidize", "protect"]).unwrap());
        let check = ProtectArgs {
            check: Some(dir.join("Keep").display().to_string()),
        };
        let list = ProtectArgs { check: None };
        for (lines, why) in [
            (
                "C:\\Keep\nWork\\Keep\n",
                "is not a full path with a drive letter",
            ),
            (
                "%OXIDIZE_NEVER_SET%\\Keep\n",
                "names a variable that is not set",
            ),
            ("C:\\\n", "is a whole drive"),
        ] {
            std::fs::write(&file, lines).unwrap();
            for args in [&check, &list] {
                let e = cmd_protect(args, &g).unwrap_err().to_string();
                assert!(e.starts_with("Nothing is removed: line "), "{e}");
                assert!(e.contains(why), "{e}");
            }
        }
        // A list that cannot be read: a folder where the file should be.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir_all(&file).unwrap();
        for args in [&check, &list] {
            let e = cmd_protect(args, &g).unwrap_err().to_string();
            assert!(e.contains("cannot be read"), "{e}");
        }
        // A good list as before.
        std::fs::remove_dir_all(&file).unwrap();
        std::fs::write(&file, format!("{}\n", dir.join("Keep").display())).unwrap();
        assert!(cmd_protect(&check, &g).is_ok());
        assert!(cmd_protect(&list, &g).is_ok());
    }
    use crate::model::{Hive, LeftoverKind, RegistrySource, RegistryView};
    use crate::packages::fake::{package, FakePackageStore};
    use crate::safety::ItemOutcome;
    use clap::Parser;

    /// A target by name, not looked up among this machine's programs.
    fn named(name: &str, publisher: Option<&str>) -> ScanTarget {
        let none = scanner::Snapshot::with_programs(Vec::new());
        scanner::name_only_target_with(name, publisher, &none)
    }

    #[test]
    fn a_name_too_short_gives_nothing_to_search_by() {
        for name in ["R", "Go", "7z", "C++"] {
            let error = refuse_wordless(name, &named(name, None)).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("\"{name}\" has no word to search by, as it is too short; give the name Windows listed it under, or its publisher")
            );
        }
        for name in ["9-Zap", "Knot"] {
            assert!(refuse_wordless(name, &named(name, None)).is_ok());
        }
        let with_publisher = named("Go", Some("Example Studio"));
        assert!(refuse_wordless("Go", &with_publisher).is_ok());
    }

    #[test]
    fn a_name_of_only_common_words_still_scans_by_the_whole_name() {
        for name in ["Setup", "2024", "Media Player"] {
            assert!(refuse_wordless(name, &named(name, None)).is_ok());
        }
    }

    #[test]
    fn a_clean_of_removed_programs_folders_ends_with_what_waits() {
        assert_eq!(waiting_line(0, false), None);
        assert_eq!(waiting_line(0, true), None);
        let level = waiting_line(3, true).unwrap();
        assert!(level.contains("--level medium") && !level.contains("--medium"));
        let one = waiting_line(1, false).unwrap();
        assert!(one.starts_with("1 folder ") && one.contains("waits") && one.ends_with("--medium"));
        let two = waiting_line(2, false).unwrap();
        assert!(
            two.starts_with("2 folders ") && two.contains(" wait ") && two.ends_with("--medium")
        );
        assert!(!two.contains('\n'));
    }

    #[test]
    fn the_dead_folder_hint_promises_no_backup_when_backups_are_off() {
        assert_eq!(
            dead_folders_line(1, true),
            "1 folder proven dead go without a backup; the other folders go into one."
        );
        let off = dead_folders_line(1, false);
        assert!(!off.contains("go into one"), "{off}");
    }

    #[test]
    fn the_mcp_server_refuses_the_flags_of_a_single_run() {
        for flags in [
            &["--dry-run"][..],
            &["--yes"],
            &["--backup"],
            &["--dry-run", "--yes"],
        ] {
            let mut argv = vec!["oxidize"];
            argv.extend_from_slice(flags);
            argv.push("mcp");
            let cli = Cli::try_parse_from(&argv).unwrap();
            let g = Global::from_cli(&cli);
            let err = mcp_takes_no_run_flags(&g).unwrap_err();
            let out = exit::outcome(&err);
            assert_eq!((out.code, out.exit), ("usage", exit::USAGE), "{flags:?}");
            for flag in flags {
                assert!(err.to_string().contains(flag), "{err}");
            }
        }
        let plain = Global {
            dry_run: false,
            yes: false,
            json: true,
            backup: false,
        };
        assert!(mcp_takes_no_run_flags(&plain).is_ok());
        // --no-backup changes nothing, so the server has nothing to refuse.
        let cli = Cli::try_parse_from(["oxidize", "--no-backup", "mcp"]).unwrap();
        assert!(mcp_takes_no_run_flags(&Global::from_cli(&cli)).is_ok());
    }

    #[test]
    fn a_run_keeps_no_backup_unless_backup_is_given() {
        let run = |argv: &[&str]| Global::from_cli(&Cli::try_parse_from(argv).unwrap());
        for argv in [
            &["oxidize", "uninstall", "Example"][..],
            &["oxidize", "scan", "Example", "--remove", "--yes"],
            &["oxidize", "orphans", "--remove"],
            &["oxidize", "clean", "--yes"],
        ] {
            let g = run(argv);
            assert!(!g.backup, "{argv:?}");
            assert!(!g.safety().make_backups, "{argv:?}");
        }
        let kept = run(&["oxidize", "scan", "Example", "--remove", "--backup"]);
        assert!(kept.backup && kept.safety().make_backups);
        let before = run(&["oxidize", "--backup", "clean"]);
        assert!(before.safety().make_backups);

        // --no-backup is still accepted and is the default anyway.
        let old = run(&["oxidize", "scan", "Example", "--remove", "--no-backup"]);
        assert!(!old.safety().make_backups);
        assert!(Cli::try_parse_from(["oxidize", "--backup", "--no-backup", "clean"]).is_err());
    }

    #[test]
    fn a_dry_run_and_the_json_say_when_a_removal_is_permanent() {
        let off = would_remove_line("3 items", false);
        assert!(off.contains("permanently, with no backup"), "{off}");
        assert!(off.contains("--backup"), "{off}");
        let on = would_remove_line("3 items", true);
        assert!(
            on.contains("backed up first") && !on.contains("permanent"),
            "{on}"
        );

        let gone = DeletionOutcome {
            permanent: true,
            ..removed(3, 0, None)
        };
        let j = removal_json(&Some(gone));
        assert_eq!(
            (j["permanent"].clone(), j["backup"].clone()),
            (json!(true), json!(null))
        );
        let j = removal_json(&Some(removed(3, 0, Some("b"))));
        assert_eq!(j["permanent"], false);
    }

    #[test]
    fn a_protect_check_expands_variables_and_reads_relative_paths_from_here() {
        let base = crate::backup::TestDir::new("oxidize_protect_check_test");
        std::fs::create_dir_all(base.join(r"keep\inner")).unwrap();
        std::env::set_var("OXIDIZE_CHECK_TEST", &*base);
        let list = clean::protect::Protected::new([r"%OXIDIZE_CHECK_TEST%\keep".to_string()]);

        let inside = protect_check(&list, r"%OXIDIZE_CHECK_TEST%\keep\inner");
        assert!(inside.protected);
        assert_eq!(inside.by.as_deref(), Some(r"%OXIDIZE_CHECK_TEST%\keep"));
        assert_eq!(
            inside.resolved,
            clean::protect::key_of(&base.join(r"keep\inner"))
        );
        let beside = protect_check(&list, r"%OXIDIZE_CHECK_TEST%\keeper");
        assert!(!beside.protected && beside.by.is_none());
        let above = protect_check(&list, r"%OXIDIZE_CHECK_TEST%");
        assert!(!above.protected);
        assert_eq!(above.holds, [r"%OXIDIZE_CHECK_TEST%\keep"]);

        // Relative to the current folder, as a shell would mean it.
        let relative = std::env::current_dir()
            .unwrap()
            .join("keep")
            .display()
            .to_string();
        let here = clean::protect::Protected::new([relative]);
        assert!(protect_check(&here, r"keep\x").protected);
        assert!(!protect_check(&here, "x").protected);

        let v = serde_json::to_value(&inside).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["by", "holds", "path", "protected", "resolved"]);
    }

    fn program(name: &str, key: &str, uninstall: Option<&str>) -> Program {
        Program {
            registry_key: key.to_string(),
            source: RegistrySource::new(Hive::LocalMachine, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: None,
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: uninstall.map(str::to_string),
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    fn installed() -> Vec<Program> {
        vec![
            program(
                "Belko",
                "BelkoSoftware Belko-Browser",
                Some(r#""C:\Belko\setup.exe" --uninstall"#),
            ),
            program(
                "Orb media player",
                "Orb media player",
                Some(r"C:\Orb\uninstall.exe"),
            ),
            program(
                "9-Zap 24.08 (x64)",
                "9-Zap",
                Some(r"C:\9-Zap\Uninstall.exe"),
            ),
            program("Frobnic Editor", "FrobEdit", Some(r"C:\Frob\unins000.exe")),
            program("Frobnic Viewer", "FrobView", Some(r"C:\Frob\unins001.exe")),
            program("Driver Pack", "DriverPack", None),
        ]
    }

    fn names(targets: &[&str]) -> Vec<String> {
        targets.iter().map(|t| t.to_string()).collect()
    }

    fn planned_names(batch: &[Step]) -> Vec<&str> {
        batch.iter().map(Step::name).collect()
    }

    fn plan_of(step: &Step) -> &uninstall::UninstallPlan {
        match step {
            Step::Program(b) => &b.plan,
            Step::Store(app) => panic!("{} is a Store app", app.display_name),
        }
    }

    #[test]
    fn several_names_are_parsed_and_one_is_required() {
        let cli = Cli::try_parse_from(["oxidize", "uninstall", "belko", "orb", "9zap", "-y"])
            .expect("several names parse");
        assert!(cli.yes);
        match cli.command {
            Commands::Uninstall(args) => assert_eq!(args.targets, ["belko", "orb", "9zap"]),
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(Cli::try_parse_from(["oxidize", "uninstall"]).is_err());
    }

    #[test]
    fn a_batch_runs_in_the_order_of_the_names() {
        let programs = installed();
        let batch = plan_batch(&programs, &[], &names(&["9-zap", "belko", "orb"]), false).unwrap();
        assert_eq!(
            planned_names(&batch),
            ["9-Zap 24.08 (x64)", "Belko", "Orb media player"]
        );
        assert_eq!(
            plan_of(&batch[1]).argv,
            [r"C:\Belko\setup.exe", "--uninstall"]
        );
    }

    #[test]
    fn names_resolve_by_id_exact_name_or_unique_part() {
        let programs = installed();
        let batch = plan_batch(
            &programs,
            &[],
            &names(&["FrobView", "frobnic editor", "media"]),
            false,
        )
        .unwrap();
        assert_eq!(
            planned_names(&batch),
            ["Frobnic Viewer", "Frobnic Editor", "Orb media player"]
        );
    }

    #[test]
    fn a_name_that_matches_nothing_stops_the_whole_batch() {
        let programs = installed();
        let err = plan_batch(&programs, &[], &names(&["belko", "nosuchapp"]), false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.starts_with("nothing was uninstalled"), "{msg}");
        assert!(
            msg.contains("no installed program or Store app matches \"nosuchapp\""),
            "{msg}"
        );
        assert!(!msg.contains("Belko"), "{msg}");
    }

    #[test]
    fn an_ambiguous_name_lists_its_candidates_and_stops_the_batch() {
        let programs = installed();
        let err = plan_batch(&programs, &[], &names(&["orb", "frobnic"]), false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("\"frobnic\" matches 2 programs"), "{msg}");
        assert!(msg.contains("Frobnic Editor"), "{msg}");
        assert!(msg.contains("Frobnic Viewer"), "{msg}");
    }

    #[test]
    fn every_problem_is_listed_at_once_in_the_order_given() {
        let programs = installed();
        let err = plan_batch(
            &programs,
            &[],
            &names(&["nosuchapp", "orb", "frobnic", "driver"]),
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        let missing = msg.find("\"nosuchapp\"").expect("missing name listed");
        let ambiguous = msg
            .find("\"frobnic\" matches")
            .expect("ambiguous name listed");
        let no_command = msg
            .find("Driver Pack: no uninstall command")
            .expect("program without an uninstaller listed");
        assert!(missing < ambiguous && ambiguous < no_command, "{msg}");
    }

    #[test]
    fn a_program_named_twice_runs_once() {
        let programs = installed();
        let batch = plan_batch(
            &programs,
            &[],
            &names(&["belko", "orb", "Belko", "BelkoSoftware Belko-Browser"]),
            false,
        )
        .unwrap();
        assert_eq!(planned_names(&batch), ["Belko", "Orb media player"]);
    }

    #[test]
    fn the_same_id_in_another_hive_is_another_program() {
        let machine = program("Tool", "Tool", Some(r"C:\Tool\uninstall.exe"));
        let mut user = machine.clone();
        user.source = RegistrySource::new(Hive::CurrentUser, RegistryView::Native64);
        assert!(same_program(&machine, &machine.clone()));
        assert!(!same_program(&machine, &user));
    }

    #[test]
    fn silent_is_planned_per_program() {
        let mut programs = installed();
        programs[0].quiet_uninstall_string =
            Some(r#""C:\Belko\setup.exe" --uninstall --force-uninstall"#.to_string());
        let batch = plan_batch(&programs, &[], &names(&["belko", "orb"]), true).unwrap();
        assert_eq!(plan_of(&batch[0]).source, "QuietUninstallString");
        assert_eq!(
            plan_of(&batch[0]).argv.last().map(String::as_str),
            Some("--force-uninstall")
        );
        // No quiet variant: the normal command, and the plan says so.
        assert_eq!(
            plan_of(&batch[1]).source,
            "UninstallString, no quiet variant"
        );

        let loud = plan_batch(&programs, &[], &names(&["belko"]), false).unwrap();
        assert_eq!(plan_of(&loud[0]).source, "UninstallString");
    }

    fn run(name: &str, gone: bool, found: usize, removal: Option<DeletionOutcome>) -> ProgramRun {
        let p = program(name, name, Some(r"C:\x\uninstall.exe"));
        ProgramRun {
            name: name.to_string(),
            json: json!({ "program": p, "command": r"C:\x\uninstall.exe" }),
            gone,
            found,
            removal,
            error: None,
            left: 0,
            end: uninstall::End::Ran,
        }
    }

    fn removed(deleted: usize, failed: usize, backup: Option<&str>) -> DeletionOutcome {
        DeletionOutcome {
            attempted: deleted + failed,
            deleted,
            failed,
            backup_name: backup.map(str::to_string),
            items: (0..deleted + failed)
                .map(|i| ItemOutcome {
                    path: format!(r"C:\x\{i}"),
                    kind: LeftoverKind::File,
                    status: if i < deleted {
                        ItemStatus::Removed
                    } else {
                        ItemStatus::Failed("denied".to_string())
                    },
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_program_fails_when_it_stays_registered_stops_or_keeps_a_failed_leftover() {
        assert!(!run("A", true, 3, Some(removed(3, 0, Some("b")))).failed(false));
        assert!(run("A", false, 0, None).failed(false));
        assert!(run("A", true, 3, Some(removed(2, 1, Some("b")))).failed(false));
        let plan = uninstall::plan(&program("A", "A", Some("x.exe")), false).unwrap();
        let stopped =
            ProgramRun::stopped(&program("A", "A", None), &plan, &anyhow::anyhow!("boom"));
        assert!(stopped.failed(false));
        assert_eq!(stopped.state(false), "failed");
        assert_eq!(stopped.leftovers(false), "boom");
        assert_eq!(stopped.json["error"], "boom");
        assert!(stopped.json.get("error_chain").is_none());
        assert_eq!(stopped.json["kind"], "program");
        // A dry run never ran anything, so still registered is expected.
        assert!(!run("A", false, 3, None).failed(true));
    }

    #[test]
    fn the_summary_says_what_became_of_the_leftovers() {
        assert_eq!(
            run("A", true, 3, Some(removed(2, 1, None))).leftovers(false),
            "2 leftovers removed, 1 failed"
        );
        assert_eq!(run("A", true, 0, None).leftovers(false), "no leftovers");
        assert_eq!(
            run("A", false, 4, None).leftovers(false),
            "leftovers not removed"
        );
        // Offered and declined, or --keep.
        assert_eq!(
            run("A", true, 4, Some(DeletionOutcome::default())).leftovers(false),
            "4 leftovers kept"
        );
        assert_eq!(run("A", true, 4, None).leftovers(false), "4 leftovers kept");
        let preview = DeletionOutcome {
            attempted: 5,
            ..Default::default()
        };
        assert_eq!(
            run("A", false, 5, Some(preview)).leftovers(true),
            "5 leftovers would be removed"
        );
        assert_eq!(run("A", false, 0, None).state(false), "still registered");
        assert_eq!(run("A", true, 0, None).state(false), "uninstalled");
        assert_eq!(run("A", false, 0, None).state(true), "dry run");
    }

    #[test]
    fn one_leftover_is_counted_as_one() {
        let preview = DeletionOutcome {
            attempted: 1,
            ..Default::default()
        };
        assert_eq!(
            run("A", false, 1, Some(preview)).leftovers(true),
            "1 leftover would be removed"
        );
        assert_eq!(
            run("A", true, 1, Some(DeletionOutcome::default())).leftovers(false),
            "1 leftover kept"
        );
        assert_eq!(
            run("A", true, 2, Some(removed(1, 1, None))).leftovers(false),
            "1 leftover removed, 1 failed"
        );
        assert_eq!(run("A", true, 1, None).leftovers(false), "1 leftover kept");
    }

    #[test]
    fn a_batch_as_json_lists_each_program_in_order_with_counts() {
        let runs = [
            run(
                "Belko",
                true,
                3,
                Some(removed(3, 0, Some("2026-09-29 120000 Belko"))),
            ),
            run("Orb media player", false, 2, None),
            run("9-Zap", true, 0, None),
        ];
        let v = batch_json(&runs, &[], false);
        let programs = v["programs"].as_array().expect("programs is an array");
        let order: Vec<&str> = programs
            .iter()
            .map(|p| p["program"]["display_name"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["Belko", "Orb media player", "9-Zap"]);
        // Each entry is the single-program object, plus whether it failed.
        for p in programs {
            assert!(p["command"].is_string());
            assert!(p["failed"].is_boolean());
        }
        assert_eq!(programs[0]["failed"], false);
        assert_eq!(programs[1]["failed"], true);
        assert_eq!(v["uninstalled"], 2);
        assert_eq!(v["failed"], 1);
        assert_eq!(v["cancelled"], false);
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "cancelled",
                "failed",
                "programs",
                "uninstalled",
                "untouched"
            ]
        );
    }

    fn store_apps() -> Vec<Package> {
        vec![
            package("Microsoft.WindowsCalculator", "Windows Calculator"),
            package("Vendor.Belko", "Belko"),
        ]
    }

    fn resolved_app<'a>(programs: &'a [Program], apps: &'a [Package], target: &str) -> &'a str {
        match resolve_any(programs, apps, target) {
            Ok(Resolved::Store(app)) => &app.family_name,
            Ok(Resolved::Program(p)) => panic!("{target} resolved to the program {}", p.id()),
            Err(Resolve::NotFound) => panic!("{target} matched nothing"),
            Err(Resolve::Ambiguous(msg)) => panic!("{msg}"),
        }
    }

    #[test]
    fn an_id_in_two_places_is_ambiguous_until_its_hive_and_view_say_which() {
        let at = |hive, view| {
            let mut p = program("Lumen", "Lumen_is1", None);
            p.source = RegistrySource::new(hive, view);
            p
        };
        let programs = vec![
            at(Hive::LocalMachine, RegistryView::Native64),
            at(Hive::CurrentUser, RegistryView::Native64),
            at(Hive::LocalMachine, RegistryView::Wow6432),
        ];
        let Err(Resolve::Ambiguous(msg)) = resolve_any(&programs, &[], "Lumen_is1") else {
            panic!("an id in three places picked one");
        };
        for id in [
            r"HKLM\Lumen_is1",
            r"HKCU\Lumen_is1",
            r"HKLM\WOW6432Node\Lumen_is1",
        ] {
            assert!(msg.contains(id), "{msg}");
        }
        for (typed, hive, view) in [
            (r"hkcu\lumen_is1", Hive::CurrentUser, RegistryView::Native64),
            (
                r"HKLM\Lumen_is1",
                Hive::LocalMachine,
                RegistryView::Native64,
            ),
            (
                r"HKLM\WOW6432Node\Lumen_is1",
                Hive::LocalMachine,
                RegistryView::Wow6432,
            ),
        ] {
            match resolve_any(&programs, &[], typed) {
                Ok(Resolved::Program(p)) => {
                    assert_eq!(p.source, RegistrySource::new(hive, view), "{typed}")
                }
                _ => panic!("{typed} did not pick one"),
            }
        }
        // An id only one entry has still picks it, and its own id is enough to name it.
        let one = vec![at(Hive::CurrentUser, RegistryView::Native64)];
        assert!(matches!(
            resolve_any(&one, &[], "Lumen_is1"),
            Ok(Resolved::Program(_))
        ));
        assert_eq!(picking_id(&one[0], &one), "Lumen_is1");
        assert_eq!(picking_id(&programs[1], &programs), r"HKCU\Lumen_is1");
        // Two with the exact name do not let a part of it pick a third.
        let mut helpers = vec![
            program("Lumen Helper", "helper-a", None),
            program("Lumen Helper", "helper-b", None),
            program("Lumen Helper Tools", "helper-tools", None),
        ];
        for p in &mut helpers[..2] {
            p.is_system_component = true;
        }
        assert!(matches!(
            resolve_any(&helpers, &[], "Lumen Helper"),
            Err(Resolve::Ambiguous(_))
        ));
    }

    #[test]
    fn a_store_app_resolves_by_family_full_identity_or_shown_name() {
        let programs = installed();
        let apps = store_apps();
        let family = "Microsoft.WindowsCalculator_8wekyb3d8bbwe";
        for target in [
            "calculator",
            "Windows Calculator",
            family,
            "microsoft.windowscalculator_8wekyb3d8bbwe",
            "Microsoft.WindowsCalculator_1.2.3.0_x64__8wekyb3d8bbwe",
            "Microsoft.WindowsCalculator",
        ] {
            assert_eq!(resolved_app(&programs, &apps, target), family, "{target}");
        }
    }

    #[test]
    fn a_name_both_kinds_answer_to_lists_both_with_their_ids() {
        let programs = installed();
        let apps = store_apps();
        // A blank name never answers to anything, not even by name alone.
        for blank in ["", "  "] {
            let Err(Resolve::Ambiguous(msg)) = resolve_any(&programs, &apps, blank) else {
                panic!("{blank:?} must be refused");
            };
            assert!(msg.contains("empty one"), "{msg}");
        }
        let Err(Resolve::Ambiguous(msg)) = resolve_any(&programs, &apps, "belko") else {
            panic!("belko is both a program and a Store app");
        };
        assert!(
            msg.starts_with("\"belko\" matches 1 program and 1 Store app:"),
            "{msg}"
        );
        assert!(msg.contains("Belko  BelkoSoftware Belko-Browser"), "{msg}");
        assert!(
            msg.contains("Belko (Store app)  Vendor.Belko_8wekyb3d8bbwe"),
            "{msg}"
        );
        // Either id picks one.
        assert!(matches!(
            resolve_any(&programs, &apps, "BelkoSoftware Belko-Browser"),
            Ok(Resolved::Program(p)) if p.display_name == "Belko"
        ));
        assert_eq!(
            resolved_app(&programs, &apps, "Vendor.Belko_8wekyb3d8bbwe"),
            "Vendor.Belko_8wekyb3d8bbwe"
        );
        // In a batch the ambiguity stops everything.
        let err = plan_batch(&programs, &apps, &names(&["orb", "belko"]), false).unwrap_err();
        assert!(
            format!("{err:#}").contains("\"belko\" matches 1 program and 1 Store app"),
            "{err:#}"
        );
    }

    #[test]
    fn an_exact_name_beats_a_part_of_another_kinds_name() {
        let programs = installed();
        let apps = vec![package("Vendor.Player", "Orb media player Remote")];
        assert!(matches!(
            resolve_any(&programs, &apps, "orb media player"),
            Ok(Resolved::Program(p)) if p.display_name == "Orb media player"
        ));
        assert!(matches!(
            resolve_any(&programs, &apps, "orb"),
            Err(Resolve::Ambiguous(_))
        ));
    }

    #[test]
    fn a_windows_signed_app_answers_only_to_its_exact_name() {
        let mut shell = package("Vendor.Shell", "Shell Helper");
        shell.signature = SignatureKind::System;
        let apps = vec![shell];
        assert!(matches!(
            resolve_any(&[], &apps, "helper"),
            Err(Resolve::NotFound)
        ));
        assert!(matches!(
            resolve_any(&[], &apps, "shell helper"),
            Ok(Resolved::Store(_))
        ));
    }

    #[test]
    fn a_hidden_component_answers_only_to_its_exact_id_or_name() {
        let mut part = program("Example Suite Runtime", "{RUNTIME-ID}", Some("x.exe"));
        part.is_system_component = true;
        let mut programs = installed();
        programs.push(part);
        assert!(matches!(
            resolve_any(&programs, &[], "suite"),
            Err(Resolve::NotFound)
        ));
        // Next to a listed program it does not make the name ambiguous.
        programs.push(program("Example Suite", "example-suite", Some("y.exe")));
        assert!(matches!(
            resolve_any(&programs, &[], "suite"),
            Ok(Resolved::Program(p)) if p.display_name == "Example Suite"
        ));
        for exact in ["example suite runtime", "{RUNTIME-ID}"] {
            assert!(matches!(
                resolve_any(&programs, &[], exact),
                Ok(Resolved::Program(p)) if p.is_system_component
            ));
        }
    }

    #[test]
    fn a_batch_mixes_programs_and_store_apps_in_the_order_given() {
        let programs = installed();
        let apps = store_apps();
        let batch = plan_batch(
            &programs,
            &apps,
            &names(&["orb", "calculator", "9-zap", "Windows Calculator"]),
            false,
        )
        .unwrap();
        assert_eq!(
            planned_names(&batch),
            [
                "Orb media player",
                "Windows Calculator",
                "9-Zap 24.08 (x64)"
            ]
        );
        assert!(matches!(&batch[1], Step::Store(app) if app.name == "Microsoft.WindowsCalculator"));
        assert_eq!(plan_of(&batch[2]).argv, [r"C:\9-Zap\Uninstall.exe"]);
    }

    #[test]
    fn a_store_app_the_guard_keeps_stops_the_whole_batch() {
        let programs = installed();
        let engine = package("Vendor.Engine", "Engine");
        let mut studio = package("Vendor.Studio", "Studio");
        studio.dependencies = vec![engine.family_name.clone()];
        let apps = vec![
            engine,
            studio,
            package("Microsoft.WindowsStore", "Microsoft Store"),
        ];
        let err = plan_batch(
            &programs,
            &apps,
            &names(&["orb", "engine", "microsoft store", "nosuchapp"]),
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.starts_with("nothing was uninstalled"), "{msg}");
        assert!(msg.contains("Engine stays: Studio depends on it"), "{msg}");
        assert!(
            msg.contains("Microsoft Store stays: a Windows component Oxidize keeps"),
            "{msg}"
        );
        assert!(
            msg.contains("no installed program or Store app matches \"nosuchapp\""),
            "{msg}"
        );
        // The dependent itself may go.
        let batch = plan_batch(&programs, &apps, &names(&["studio"]), false).unwrap();
        assert_eq!(planned_names(&batch), ["Studio"]);
    }

    #[test]
    fn scanning_a_store_app_points_to_uninstall() {
        let apps = store_apps();
        let app =
            store_app_named(&apps, "calculator").expect("the app answers to part of its name");
        assert_eq!(
            store_app_refusal("calculator", app),
            "\"calculator\" is the Store app Windows Calculator. Its leftovers are found when it is removed: oxidize uninstall \"Microsoft.WindowsCalculator_8wekyb3d8bbwe\""
        );
    }

    #[test]
    fn what_was_on_no_list_is_named_with_the_way_to_remove_it() {
        let key = |c| Leftover::reg_key(Hive::CurrentUser, r"Software\Example", c, "x");
        assert_eq!(unseen_line("Example", &[]), None);
        assert_eq!(
            unseen_line("Example", &[key(Confidence::High)]).unwrap(),
            "1 item was not on the list before the removal and stays. Remove it: oxidize scan \"Example\" --remove"
        );
        let two = [key(Confidence::High), key(Confidence::Medium)];
        assert!(unseen_line("Example", &two)
            .unwrap()
            .ends_with("--remove --medium"));
    }

    #[test]
    fn the_remove_hint_keeps_the_publisher_the_scan_was_given() {
        let key = |c| Leftover::reg_key(Hive::CurrentUser, r"Software\Fernleaf\Quillmark", c, "x");
        assert_eq!(
            remove_hint("Quillmark", Some("Fernleaf Labs"), &[key(Confidence::High)]),
            "Remove the high-confidence items: oxidize scan \"Quillmark\" --publisher \"Fernleaf Labs\" --remove"
        );
        assert_eq!(
            remove_hint("Quillmark", None, &[key(Confidence::High)]),
            "Remove the high-confidence items: oxidize scan \"Quillmark\" --remove"
        );
    }

    #[test]
    fn the_remove_hint_names_the_flag_that_takes_what_was_found() {
        let key = |c| Leftover::reg_key(Hive::CurrentUser, r"Software\Quillmark", c, "x");
        let medium = remove_hint(
            "Quillmark",
            None,
            &[key(Confidence::Low), key(Confidence::Medium)],
        );
        assert!(
            medium.ends_with("--remove --medium removes the medium items too."),
            "{medium}"
        );
        let low = remove_hint("Quillmark", None, &[key(Confidence::Low)]);
        assert_eq!(
            low,
            "Nothing is high confidence. Review the list; oxidize scan \"Quillmark\" --remove --all removes the low items too."
        );
        let high = remove_hint(
            "Quillmark",
            None,
            &[key(Confidence::Low), key(Confidence::High)],
        );
        assert!(
            high.starts_with("Remove the high-confidence items:"),
            "{high}"
        );
    }

    #[test]
    fn a_listed_item_the_protected_list_keeps_says_so() {
        let item = |path: &str| {
            Leftover::fs(
                LeftoverKind::Directory,
                PathBuf::from(path),
                Confidence::High,
                "named after the program",
                None,
                false,
            )
        };
        let why = r"D:\Kept\Example Player is kept: it is on the protected list, inside an entry of it or holds one (D:\Kept).";
        let mut kept = item(r"D:\Kept\Example Player");
        kept.protected = Some(why.to_string());
        let items = [
            item(r"D:\Apps\Example Player"),
            item(r"D:\Data\Example Player"),
            kept,
        ];
        for show_conf in [true, false] {
            let lines: Vec<Option<String>> =
                items.iter().map(|l| kept_line(l, show_conf)).collect();
            assert!(lines[..2].iter().all(Option::is_none), "{lines:?}");
            assert!(
                lines[2].as_deref().is_some_and(|l| l.contains(why)),
                "{lines:?}"
            );
        }
        let report = ScanReport {
            machine_only: false,
            program_name: "Example Player".to_string(),
            installed: false,
            items: items.to_vec(),
        };
        let levels = LevelOpts::default();
        assert_eq!(selected_leftovers(&report, &levels).len(), 2);
    }

    #[test]
    fn the_restore_command_under_the_backups_takes_a_name_with_spaces_and_brackets() {
        let footer = backups_footer(2, Path::new(r"C:\Users\me\AppData\Local\Oxidize\Backups"));
        let (_, command) = footer.split_once("Undo one: ").unwrap();
        let command = command.replace("<name>", "Example Player [x64] (1)");
        // Split as a shell does: at spaces outside double quotes.
        let (mut argv, mut word, mut quoted) = (Vec::new(), String::new(), false);
        for c in command.chars() {
            match c {
                '"' => quoted = !quoted,
                ' ' if !quoted => argv.push(std::mem::take(&mut word)),
                c => word.push(c),
            }
        }
        argv.push(word);
        match Cli::try_parse_from(&argv).map(|cli| cli.command) {
            Ok(Commands::Restore(args)) => assert_eq!(args.name, "Example Player [x64] (1)"),
            other => panic!("{argv:?} gives {other:?}"),
        }
    }

    fn outcome(dry_run: bool) -> complete::Outcome {
        let folder = Leftover::fs(
            LeftoverKind::Directory,
            PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer"),
            Confidence::High,
            "named after the program",
            Some(10),
            false,
        );
        complete::Outcome {
            closed: if dry_run {
                Vec::new()
            } else {
                vec![complete::Closed {
                    pid: 100,
                    exe: r"C:\Users\me\AppData\Local\ExamplePlayer\player.exe".to_string(),
                    how: complete::CloseHow::Closed,
                    error: None,
                    windowless: false,
                }]
            },
            would_close: if dry_run {
                vec![complete::Running {
                    pid: 100,
                    exe: PathBuf::from(r"C:\Users\me\AppData\Local\ExamplePlayer\player.exe"),
                }]
            } else {
                Vec::new()
            },
            would_end: Vec::new(),
            would_stop: None,
            not_there: None,
            vendor: complete::VendorStep::Skip {
                reason: "installed for this user only".to_string(),
            },
            uninstaller: None,
            report: ScanReport {
                machine_only: false,
                program_name: "Example Player".to_string(),
                installed: false,
                items: vec![folder.clone()],
            },
            selected: vec![folder],
            removal: (!dry_run).then(|| removed(1, 0, Some("2026-10-10 150000 Example Player"))),
            unseen: Vec::new(),
            verdict: complete::Verdict {
                nothing_left: !dry_run,
                still_installed: dry_run,
                remaining: Vec::new(),
                below_level: 2,
                kept: Vec::new(),
            },
            error: None,
            error_chain: None,
            refused: None,
            end: uninstall::End::Ran,
            lead: None,
            seconds: 1.234,
        }
    }

    #[test]
    fn a_complete_removal_as_json_has_plain_words_and_the_whole_error_chain() {
        let p = program(
            "Example Player",
            "example-player",
            Some(r"C:\x\uninstall.exe"),
        );
        let plan = uninstall::plan(&p, true).unwrap();
        let mut out = outcome(false);
        out.error = Some(r"removing C:\Example: Access is denied".to_string());
        out.error_chain = Some(r"removing C:\Example: Access is denied. (os error 5)".to_string());
        let j = complete_json(&p, &plan, &out, Confidence::High, false);
        assert_eq!(j["error"], out.error.clone().unwrap());
        assert_eq!(j["error_chain"], out.error_chain.clone().unwrap());
        out.error_chain = None;
        let j = complete_json(&p, &plan, &out, Confidence::High, false);
        assert_eq!(j["error"], out.error.clone().unwrap());
        assert!(j.get("error_chain").is_none());
    }

    #[test]
    fn a_stopped_run_as_json_has_plain_words_and_the_whole_error_chain() {
        let denied = || {
            anyhow::Error::from(std::io::Error::from_raw_os_error(5))
                .context("opening the key")
                .context(r"removing C:\Example")
        };
        let chain = format!("{:#}", denied());
        assert!(chain.contains("os error 5"), "{chain}");
        let p = program("A", "A", Some("x.exe"));
        let plan = uninstall::plan(&p, false).unwrap();
        let program_run = ProgramRun::stopped(&p, &plan, &denied());
        let store_run =
            ProgramRun::stopped_package(&package("Vendor.Notes", "Notes"), &denied(), &[]);
        for run in [program_run, store_run] {
            let error = run.json["error"].as_str().unwrap();
            assert!(!error.contains("os error"), "{error}");
            assert!(error.starts_with(r"removing C:\Example"), "{error}");
            assert_eq!(run.json["error_chain"], chain.as_str());
            assert_eq!(run.error.as_deref(), Some(error));
        }
    }

    #[test]
    fn a_batch_that_ends_after_a_stopped_run_keeps_both_in_the_error_chain() {
        let denied = || {
            anyhow::Error::from(std::io::Error::from_raw_os_error(5))
                .context(r"removing C:\Example")
        };
        let p = program("A", "A", Some("x.exe"));
        let plan = uninstall::plan(&p, false).unwrap();
        let mut run = ProgramRun::stopped(&p, &plan, &denied());
        run.ended_with(&anyhow::anyhow!(r"C:\Keep is gone from the protected list"));
        let error = run.json["error"].as_str().unwrap();
        assert!(error.contains(r"C:\Keep"), "{error}");
        let chain = run.json["error_chain"].as_str().unwrap();
        assert!(
            chain.contains("os error 5") && chain.contains(r"C:\Keep"),
            "{chain}"
        );
        // Without a chain of its own the run's chain holds both as well.
        let mut run = ProgramRun::stopped(&p, &plan, &anyhow::anyhow!("the uninstaller failed"));
        run.ended_with(&denied());
        let chain = run.json["error_chain"].as_str().unwrap();
        assert!(
            chain.starts_with("the uninstaller failed ") && chain.contains("os error 5"),
            "{chain}"
        );
    }

    fn lead(program_gone: bool) -> complete::Lead {
        complete::Lead {
            why: uninstall::Failure::missing(uninstall::NO_COMMAND).unwrap(),
            report: outcome(false).report,
            program_gone,
            place_known: true,
            not_in: None,
        }
    }

    #[test]
    fn no_flag_answers_the_question_about_a_failed_uninstallers_list() {
        let run = |yes, json, dry_run| Global {
            dry_run,
            yes,
            json,
            backup: false,
        };
        assert!(lead_asks(&run(false, false, false)));
        for g in [
            run(true, false, false),
            run(false, true, false),
            run(true, true, false),
            run(false, false, true),
        ] {
            assert!(!lead_asks(&g));
        }
    }

    #[test]
    fn a_failed_uninstaller_is_told_with_how_the_program_stands() {
        let [why, stands] = lead_lines("Example Player", &lead(false));
        assert_eq!(why, "No uninstall command is recorded for this program.");
        assert!(stands.contains("is still installed"), "{stands}");
        let [_, stands] = lead_lines("Example Player", &lead(true));
        assert!(stands.contains("are gone"), "{stands}");
        let moved = complete::Lead {
            not_in: Some(PathBuf::from(r"D:\Games\Example")),
            ..lead(true)
        };
        let [_, stands] = lead_lines("Example", &moved);
        assert_eq!(
            stands,
            r"Example is not in the folder its entry records, D:\Games\Example. If you moved it, uninstall it from its launcher."
        );
        let nowhere = complete::Lead {
            place_known: false,
            ..lead(false)
        };
        let [_, stands] = lead_lines("Example Player", &nowhere);
        assert!(stands.contains("removes none of it"), "{stands}");

        let ask = |gone, backup| lead_question("Example Player", 2, &lead(gone), backup);
        assert_eq!(
            ask(false, false),
            "Remove 2 items of Example Player without its own uninstaller permanently?"
        );
        assert_eq!(ask(true, false), "Remove 2 items permanently?");
        assert!(!ask(false, true).contains("permanently"));
    }

    #[test]
    fn a_failed_uninstaller_as_json_names_which_it_is_and_the_list() {
        let p = program("A", "A", Some("x.exe"));
        let plan = uninstall::plan(&p, true).unwrap();
        let mut out = outcome(false);
        let j = complete_json(&p, &plan, &out, Confidence::High, false);
        assert!(j.get("uninstaller_failed").is_none());
        out.removal = None;
        out.lead = Some(lead(false));
        let j = complete_json(&p, &plan, &out, Confidence::High, false);
        let failed = &j["uninstaller_failed"];
        assert_eq!(failed["kind"], "missing");
        assert_eq!(failed["program_gone"], false);
        assert_eq!(failed["place_known"], true);
        assert_eq!(
            failed["items"][0]["path"],
            r"C:\Users\me\AppData\Local\ExamplePlayer"
        );
        assert!(j.get("removal").is_none());
    }

    #[test]
    fn a_complete_removal_as_json_says_nothing_is_left() {
        let p = program(
            "Example Player",
            "example-player",
            Some(r"C:\x\uninstall.exe"),
        );
        let plan = uninstall::plan(&p, true).unwrap();
        let j = complete_json(&p, &plan, &outcome(false), Confidence::High, false);
        assert_eq!(j["nothing_left"], true);
        assert_eq!(j["still_installed"], false);
        assert_eq!(j["remaining"], json!([]));
        assert_eq!(j["below_level"], 2);
        assert_eq!(j["closed"][0]["how"], "closed");
        assert_eq!(j["uninstaller_step"]["action"], "skip");
        assert_eq!(j["uninstaller"], "skipped, installed for this user only");
        assert_eq!(j["removal"]["backup"], "2026-10-10 150000 Example Player");
        assert_eq!(j["level"], "high");
        assert_eq!(j["seconds"], 1.2);
        assert!(j.get("would_remove").is_none());
    }

    #[test]
    fn a_dry_run_as_json_lists_every_item_it_would_remove() {
        let p = program(
            "Example Player",
            "example-player",
            Some(r"C:\x\uninstall.exe"),
        );
        let plan = uninstall::plan(&p, true).unwrap();
        let j = complete_json(&p, &plan, &outcome(true), Confidence::High, true);
        assert_eq!(
            j["would_remove"][0]["path"],
            r"C:\Users\me\AppData\Local\ExamplePlayer"
        );
        assert_eq!(j["would_remove"][0]["confidence"], "High");
        assert_eq!(j["would_close"][0]["pid"], 100);
        assert!(j.get("nothing_left").is_none());
        assert!(j.get("closed").is_none());
    }

    #[test]
    fn a_dry_run_as_json_names_the_folders_and_keys_it_would_empty() {
        let p = program(
            "Example Player",
            "example-player",
            Some(r"C:\x\uninstall.exe"),
        );
        let plan = uninstall::plan(&p, true).unwrap();
        let mut out = outcome(true);
        out.removal = Some(DeletionOutcome {
            dry_run: true,
            emptied_parents: vec![PathBuf::from(r"C:\Users\me\AppData\Local\Example")],
            emptied_keys: vec![r"HKCU\SOFTWARE\Example".to_string()],
            ..DeletionOutcome::default()
        });
        let j = complete_json(&p, &plan, &out, Confidence::High, true);
        assert_eq!(
            j["would_empty_folders"][0],
            r"C:\Users\me\AppData\Local\Example"
        );
        assert_eq!(j["would_empty_keys"][0], r"HKCU\SOFTWARE\Example");
        // The existing fields stay as they were.
        assert_eq!(
            j["would_remove"][0]["path"],
            r"C:\Users\me\AppData\Local\ExamplePlayer"
        );
    }

    #[test]
    fn a_process_to_be_ended_is_named_in_the_plan_the_dry_run_and_the_result() {
        let p = program(
            "Example Player",
            "example-player",
            Some(r"C:\x\uninstall.exe"),
        );
        let plan = uninstall::plan(&p, true).unwrap();
        let mut dry = outcome(true);
        dry.would_end = dry.would_close.clone();
        let j = complete_json(&p, &plan, &dry, Confidence::High, true);
        assert_eq!(j["would_end"][0]["pid"], 100);
        let mut ran = outcome(false);
        ran.closed[0].how = complete::CloseHow::Ended;
        ran.closed[0].windowless = true;
        let j = complete_json(&p, &plan, &ran, Confidence::High, false);
        assert_eq!(j["closed"][0]["how"], "ended");
        assert_eq!(j["closed"][0]["windowless"], true);
        assert!(j.get("would_end").is_none());

        let helper = complete::Running {
            pid: 100,
            exe: PathBuf::from(r"D:\Apps\Example Player\helper.exe"),
        };
        assert_eq!(
            ends_in_plan(std::slice::from_ref(&helper)),
            [r"ends D:\Apps\Example Player\helper.exe, which has no window to be asked through"]
        );
        assert!(ends_in_plan(&[]).is_empty());

        let mut target = named("Example Player", Some("Example Studio"));
        target.install_location = Some(PathBuf::from(r"D:\Apps\Example Player"));
        target.install_vouched = true;
        let running = [helper];
        let mut how = How {
            silent: false,
            keep: false,
            use_uninstaller: false,
        };
        assert_eq!(ends_for(&target, &running, &|_| false, &how), running);
        // Running only the uninstaller ends nothing and names nothing to end.
        how.keep = true;
        assert!(ends_for(&target, &running, &|_| false, &how).is_empty());
    }

    #[test]
    fn a_removal_answered_no_is_a_cancel_and_a_failed_item_is_incomplete() {
        let g = Global {
            dry_run: false,
            yes: false,
            json: true,
            backup: false,
        };
        let no = DeletionOutcome::default();
        assert!(declined(3, &no, false));
        assert!(!declined(0, &no, false), "nothing selected, nothing asked");
        assert!(!declined(3, &no, true), "a dry run asks nothing");
        let code = |r: Result<()>| r.err().map(|e| exit::outcome(&e).exit);
        assert_eq!(
            code(removal_verdict(3, Some(&no), &g)),
            Some(exit::CANCELLED)
        );
        let failed = removed(2, 1, Some("b"));
        assert_eq!(
            code(removal_verdict(3, Some(&failed), &g)),
            Some(exit::INCOMPLETE)
        );
        assert_eq!(
            code(removal_verdict(3, Some(&removed(3, 0, Some("b"))), &g)),
            None
        );
        assert_eq!(code(removal_verdict(0, None, &g)), None);
    }

    #[test]
    fn something_left_after_the_second_scan_fails_the_run() {
        let mut r = run("Example Player", true, 3, Some(removed(3, 0, Some("b"))));
        assert!(!r.failed(false));
        r.left = 1;
        assert!(r.failed(false));
        assert_eq!(r.why_failed(), "1 item of Example Player is still there");
        // A dry run removes nothing, so nothing left over counts against it.
        assert!(!r.failed(true));
    }

    #[test]
    fn a_failed_run_exits_with_what_went_wrong() {
        let still = run("Example Player", false, 0, None).failure(true);
        assert_eq!(
            (still.code, still.exit),
            ("still_installed", exit::STILL_INSTALLED)
        );
        assert!(still.reported);

        let partly = run("Example Player", true, 3, Some(removed(2, 1, Some("b")))).failure(false);
        assert_eq!((partly.code, partly.exit), ("incomplete", exit::INCOMPLETE));
        assert_eq!(
            partly.message,
            "1 item of Example Player could not be removed"
        );
        assert!(!partly.reported);

        let mut left = run("Example Player", true, 3, Some(removed(3, 0, Some("b"))));
        left.left = 2;
        assert_eq!(left.failure(true).exit, exit::INCOMPLETE);

        let mut declined = run("Example Player", true, 3, Some(DeletionOutcome::default()));
        declined.left = 3;
        declined.json["cancelled"] = json!(true);
        let f = declined.failure(false);
        assert_eq!((f.code, f.exit), ("cancelled", exit::CANCELLED));

        let mut stopped = run("Example Player", false, 0, None);
        stopped.error = Some("no uninstaller".into());
        let f = stopped.failure(true);
        assert_eq!(
            (f.code, f.exit, f.message.as_str()),
            ("error", exit::ERROR, "no uninstaller")
        );
    }

    /// Answers yes to everything and prints JSON, so nothing waits on a prompt.
    fn unattended(dry_run: bool, backup: bool) -> Global {
        Global {
            dry_run,
            yes: true,
            json: true,
            backup,
        }
    }

    /// A folder for the apps' data that is not there.
    const NO_DATA: &str = "no such folder";

    /// The fake store, a folder standing in for `%LOCALAPPDATA%` and a scan
    /// by name that finds one folder by the app's name.
    fn fake_env(store: &FakePackageStore, local_appdata: Option<PathBuf>) -> StoreEnv<'_> {
        StoreEnv {
            store,
            local_appdata: local_appdata.or_else(|| Some(PathBuf::from(NO_DATA))),
            scan_by_name: |target| {
                vec![Leftover::fs(
                    crate::model::LeftoverKind::Directory,
                    PathBuf::from(format!(
                        r"C:\Users\x\AppData\Roaming\{}",
                        target.display_name
                    )),
                    Confidence::High,
                    "name match",
                    Some(0),
                    true,
                )]
            },
            running: &nothing_runs,
            has_window: &|_| true,
            close: &nothing_closes,
        }
    }

    fn nothing_runs() -> Vec<complete::Running> {
        Vec::new()
    }

    fn nothing_closes(_: &[complete::Running]) -> Vec<complete::Closed> {
        Vec::new()
    }

    /// The app's own process, a helper of its own without a window, and a
    /// process of another program.
    fn notes_running() -> Vec<complete::Running> {
        [
            (100, r"C:\Program Files\WindowsApps\Vendor.Notes\Notes.exe"),
            (
                101,
                r"C:\Program Files\WindowsApps\Vendor.Notes\sync\NotesSync.exe",
            ),
            (200, r"C:\Program Files\Other\other.exe"),
        ]
        .into_iter()
        .map(|(pid, exe)| complete::Running {
            pid,
            exe: PathBuf::from(exe),
        })
        .collect()
    }

    #[test]
    fn a_store_app_is_closed_before_windows_removes_it() {
        let notes = package("Vendor.Notes", "Notes");
        let store = FakePackageStore::new(notes_and_paint());
        // The pids asked to close, and how many removals had run by then.
        let asked = std::cell::RefCell::new(Vec::new());
        let close = |procs: &[complete::Running]| {
            let pids: Vec<u32> = procs.iter().map(|p| p.pid).collect();
            asked
                .borrow_mut()
                .push((pids, store.removed.borrow().len()));
            procs
                .iter()
                .map(|p| complete::Closed {
                    pid: p.pid,
                    exe: p.exe.display().to_string(),
                    how: complete::CloseHow::Closed,
                    error: None,
                    windowless: p.pid == 101,
                })
                .collect()
        };
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            running: &notes_running,
            close: &close,
            ..fake_env(&store, None)
        };
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(false, false),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(*asked.borrow(), [(vec![100, 101], 0)]);
        assert_eq!(store.removed.borrow().len(), 1);
        let closed = &run.json["closed"];
        assert_eq!(closed[0]["pid"], 100);
        assert!(closed[0].get("windowless").is_none(), "{closed}");
        assert_eq!(closed[1]["windowless"], true, "{closed}");
    }

    #[test]
    fn a_failed_removal_still_says_what_was_closed() {
        let notes = package("Vendor.Notes", "Notes");
        let mut store = FakePackageStore::new(notes_and_paint());
        store.fail_with = Some("in use".to_string());
        let close = |procs: &[complete::Running]| {
            procs
                .iter()
                .map(|p| complete::Closed {
                    pid: p.pid,
                    exe: p.exe.display().to_string(),
                    how: complete::CloseHow::Closed,
                    error: None,
                    windowless: false,
                })
                .collect()
        };
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            running: &notes_running,
            close: &close,
            ..fake_env(&store, None)
        };
        let mut closed = Vec::new();
        let Err(err) = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(false, false),
            &mut closed,
        ) else {
            panic!("the removal was to fail");
        };
        let stopped = ProgramRun::stopped_package(&notes, &err, &closed);
        let pids: Vec<u64> = stopped.json["closed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["pid"].as_u64().unwrap())
            .collect();
        assert_eq!(pids, [100, 101]);
        assert!(stopped.json["error"].as_str().unwrap().contains("in use"));
        // Nothing closed, nothing to say.
        let quiet = ProgramRun::stopped_package(&notes, &anyhow::anyhow!("refused"), &[]);
        assert!(quiet.json.get("closed").is_none());
    }

    #[test]
    fn a_store_apps_dry_run_names_the_stop_its_removal_would_stop_with() {
        let local = local_appdata("dry_run_stop");
        let notes = package("Vendor.Notes", "Notes");
        let kept = local
            .0
            .join("Packages")
            .join(&notes.family_name)
            .join("LocalState");
        std::fs::create_dir_all(&kept).unwrap();
        let list = local.0.join(r"list\Oxidize\protected.txt");
        std::fs::create_dir_all(list.parent().unwrap()).unwrap();
        std::fs::write(&list, kept.display().to_string()).unwrap();
        crate::clean::protect::use_test_list(&list);
        let store = FakePackageStore::new(notes_and_paint());
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            ..fake_env(&store, Some(local.0.clone()))
        };
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(true, false),
            &mut Vec::new(),
        )
        .unwrap();
        let stop = run.json["would_stop"]
            .as_str()
            .expect("the dry run names the stop");
        assert!(
            stop.to_lowercase()
                .contains(&kept.display().to_string().to_lowercase()),
            "{stop}"
        );
        assert_eq!(
            Some(stop.to_string()),
            package_stop(&notes, Some(&local.0)).map(|s| s.0)
        );
        assert!(store.removed.borrow().is_empty());

        // Nothing listed in it: the field is there and empty.
        std::fs::write(&list, "").unwrap();
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(true, false),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(run.json.get("would_stop"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn a_dry_run_names_what_it_would_close_and_closes_nothing() {
        let notes = package("Vendor.Notes", "Notes");
        let store = FakePackageStore::new(notes_and_paint());
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            running: &notes_running,
            has_window: &|pid| pid == 100,
            close: &|_| panic!("a dry run closes nothing"),
            ..fake_env(&store, None)
        };
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(true, false),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(store.removed.borrow().is_empty());
        let pids = |key: &str| -> Vec<u64> {
            run.json[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["pid"].as_u64().unwrap())
                .collect()
        };
        assert_eq!(pids("would_close"), [100, 101]);
        // The helper has no window to be asked through.
        assert_eq!(pids("would_stay"), [101]);
    }

    #[test]
    fn a_store_app_whose_helper_stays_is_not_removed() {
        let notes = package("Vendor.Notes", "Notes");
        let store = FakePackageStore::new(notes_and_paint());
        let close = |procs: &[complete::Running]| {
            procs
                .iter()
                .map(|p| complete::Closed {
                    pid: p.pid,
                    exe: p.exe.display().to_string(),
                    how: if p.pid == 101 {
                        complete::CloseHow::Running
                    } else {
                        complete::CloseHow::Closed
                    },
                    error: None,
                    windowless: p.pid == 101,
                })
                .collect()
        };
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            running: &notes_running,
            close: &close,
            ..fake_env(&store, None)
        };
        let mut closed = Vec::new();
        let Err(err) = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(false, false),
            &mut closed,
        ) else {
            panic!("the removal was to stop");
        };
        assert!(store.removed.borrow().is_empty());
        assert_eq!(
            format!("{err:#}"),
            "NotesSync.exe is still running, so nothing was removed. Close it and try again."
        );
        assert_eq!(closed[1].how, complete::CloseHow::Running);
    }

    /// A stand-in LocalAppData, removed when the test ends, passed or failed.
    struct LocalAppData(PathBuf);

    impl Drop for LocalAppData {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn local_appdata(tag: &str) -> LocalAppData {
        let dir = std::env::temp_dir().join(format!(
            "oxidize_store_uninstall_{tag}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Packages")).unwrap();
        LocalAppData(dir)
    }

    fn notes_and_paint() -> Vec<Package> {
        vec![
            package("Vendor.Notes", "Notes"),
            package("Vendor.Paint", "Paint"),
        ]
    }

    #[test]
    fn a_dry_run_never_removes_a_store_app() {
        let store = FakePackageStore::new(notes_and_paint());
        let env = fake_env(&store, None);
        let batch: Vec<Step> = notes_and_paint().into_iter().map(Step::Store).collect();
        let levels = LevelOpts::default();
        uninstall_batch(
            &env,
            &batch,
            &How::default(),
            &levels,
            &unattended(true, true),
        )
        .unwrap();
        uninstall_package(
            &env,
            &notes_and_paint()[0],
            false,
            &levels,
            &unattended(true, true),
        )
        .unwrap();
        assert!(store.removed.borrow().is_empty());
        assert_eq!(store.list().unwrap().len(), 2);
    }

    #[test]
    fn a_refused_store_app_never_reaches_the_removal() {
        let engine = package("Vendor.Engine", "Engine");
        let mut studio = package("Vendor.Studio", "Studio");
        studio.dependencies = vec![engine.family_name.clone()];
        let windows_store = package("Microsoft.WindowsStore", "Microsoft Store");
        let store = FakePackageStore::new(vec![engine.clone(), studio, windows_store.clone()]);
        let env = fake_env(&store, None);

        for app in [&engine, &windows_store] {
            let err = remove_package(
                &store,
                app,
                Some(NO_DATA.as_ref()),
                &[],
                &mut || -> Result<()> { panic!("closed") },
            )
            .unwrap_err();
            assert!(format!("{err:#}").contains(" stays: "), "{err:#}");
        }
        // Even a batch that skipped planning stops at the removal.
        let batch = vec![Step::Store(engine), Step::Store(windows_store)];
        let err = uninstall_batch(
            &env,
            &batch,
            &How {
                keep: true,
                ..How::default()
            },
            &LevelOpts::default(),
            &unattended(false, true),
        )
        .unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "2 of 2 Store apps did not uninstall cleanly"
        );
        assert!(store.removed.borrow().is_empty());
    }

    #[test]
    fn a_store_app_in_the_middle_that_takes_a_listed_folder_stops_the_batch() {
        let dir = crate::backup::TestDir::new("oxidize_batch_listed_gone");
        let keep = dir.join("Keep");
        std::fs::create_dir_all(&keep).unwrap();
        let list = dir.join("protected.txt");
        std::fs::write(&list, format!("{}\n", keep.display())).unwrap();
        crate::clean::protect::use_test_list(&list);
        let apps = vec![
            package("Vendor.Notes", "Notes"),
            package("Vendor.Paint", "Paint"),
            package("Vendor.Zip", "Zip"),
        ];
        let mut store = FakePackageStore::new(apps.clone());
        store.takes = Some((apps[1].full_name.clone(), keep.clone()));
        let env = fake_env(&store, None);
        let batch: Vec<Step> = apps.iter().cloned().map(Step::Store).collect();
        let keep_leftovers = How {
            keep: true,
            ..How::default()
        };
        let err = uninstall_batch(
            &env,
            &batch,
            &keep_leftovers,
            &LevelOpts::default(),
            &unattended(false, true),
        )
        .unwrap_err();
        // Notes and Paint were removed; Zip, after the listed folder went, never started.
        assert_eq!(
            *store.removed.borrow(),
            [apps[0].full_name.clone(), apps[1].full_name.clone()]
        );
        assert_eq!(
            format!("{err:#}"),
            "1 of 3 Store apps did not uninstall cleanly, 1 not started"
        );
    }

    #[test]
    fn a_listed_folder_gone_wins_over_a_failed_removal_and_a_removed_app_counts_as_gone() {
        let dir = crate::backup::TestDir::new("oxidize_store_listed_gone_failed");
        let keep = dir.join("Keep");
        std::fs::create_dir_all(&keep).unwrap();
        let list = dir.join("protected.txt");
        std::fs::write(&list, format!("{}\n", keep.display())).unwrap();
        crate::clean::protect::use_test_list(&list);
        let notes = package("Vendor.Notes", "Notes");
        let mut store = FakePackageStore::new(vec![notes.clone()]);
        store.takes = Some((notes.full_name.clone(), keep.clone()));
        store.fail_with = Some("0x80073CFA, removal failed".to_string());
        let err = remove_package(&store, &notes, Some(NO_DATA.as_ref()), &[], &mut || Ok(()))
            .unwrap_err();
        assert!(err.is::<uninstall::ProtectedGone>(), "{err:#}");
        // Windows removed the app and the entry went with it: the app counts as gone, the run as failed.
        let removed = FakePackageStore::new(Vec::new());
        let env = fake_env(&removed, None);
        let run = stopped_app(&env, &notes, &err, &[]);
        assert!(run.gone);
        assert!(run.failed(false));
        assert_eq!(run.end, uninstall::End::ListedGone);
        assert_eq!(run.json["still_installed"], false);
        assert!(run
            .error
            .as_deref()
            .unwrap()
            .contains(&keep.display().to_string()));
    }

    #[test]
    fn a_batch_as_json_names_the_steps_a_stop_left_untouched() {
        let notes = package("Vendor.Notes", "Notes");
        let gone = anyhow::Error::new(uninstall::ProtectedGone(vec![r"C:\Keep".to_string()]));
        let stopped = ProgramRun::stopped_package(&notes, &gone, &[]);
        assert_eq!(stopped.end, uninstall::End::ListedGone);
        let zip = package("Vendor.Zip", "Zip");
        let p = program("Paint", "Paint", Some(r"C:\Paint\uninstall.exe"));
        let plan = uninstall::plan(&p, false).unwrap();
        let left = [
            Step::Program(Planned {
                program: p.clone(),
                plan: plan.clone(),
            }),
            Step::Store(zip.clone()),
        ];
        let v = batch_json(&[stopped], &left.iter().collect::<Vec<_>>(), false);
        assert_eq!(v["failed"], 1);
        assert_eq!(v["programs"].as_array().unwrap().len(), 1);
        assert!(v["programs"][0]["error"]
            .as_str()
            .unwrap()
            .contains(r"C:\Keep"));
        let untouched = v["untouched"].as_array().unwrap();
        assert_eq!(untouched.len(), 2);
        assert_eq!(untouched[0]["kind"], "program");
        assert_eq!(untouched[0]["program"]["display_name"], "Paint");
        assert_eq!(untouched[0]["command"], plan.display());
        assert_eq!(untouched[1]["kind"], "store");
        assert_eq!(untouched[1]["program"]["family_name"], zip.family_name);
        assert_eq!(untouched[1]["command"], package_command(&zip));
        // Every batch has the field, empty when nothing was left out.
        assert_eq!(batch_json(&[], &[], false)["untouched"], json!([]));
    }

    #[test]
    fn a_failed_removal_fails_the_run_and_the_batch() {
        let mut store = FakePackageStore::new(notes_and_paint());
        store.fail_with = Some("0x80073CFA, removal failed".to_string());
        let env = fake_env(&store, None);
        let g = unattended(false, true);
        let levels = LevelOpts::default();
        let notes = package("Vendor.Notes", "Notes");

        let Err(err) = run_package(&env, &notes, false, true, &levels, &g, &mut Vec::new()) else {
            panic!("the removal fails");
        };
        assert!(format!("{err:#}").contains("0x80073CFA"), "{err:#}");
        let stopped = ProgramRun::stopped_package(&notes, &err, &[]);
        assert!(stopped.failed(false));
        assert_eq!(stopped.json["kind"], "store");
        assert_eq!(stopped.json["program"]["family_name"], notes.family_name);

        let batch: Vec<Step> = notes_and_paint().into_iter().map(Step::Store).collect();
        let keep = How {
            keep: true,
            ..How::default()
        };
        let err = uninstall_batch(&env, &batch, &keep, &levels, &g).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "2 of 2 Store apps did not uninstall cleanly"
        );
        assert!(uninstall_package(&env, &notes, true, &levels, &g).is_err());
        // Each app was tried once per run and none is gone.
        assert_eq!(store.removed.borrow().len(), 4);
        assert_eq!(store.list().unwrap().len(), 2);
    }

    #[test]
    fn an_app_windows_keeps_registered_is_a_failed_run() {
        let mut store = FakePackageStore::new(notes_and_paint());
        store.keeps_registered = true;
        let env = fake_env(&store, None);
        let g = unattended(false, true);
        let notes = package("Vendor.Notes", "Notes");
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &g,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(!run.gone);
        assert!(run.failed(false));
        assert_eq!(run.json["still_installed"], true);
        // Its data is still in use, so nothing is looked for or removed.
        assert_eq!(run.found, 0);
        assert!(run.removal.is_none());
        let err = uninstall_package(&env, &notes, false, &LevelOpts::default(), &g).unwrap_err();
        assert_eq!(format!("{err:#}"), "Notes is still registered");
        assert_eq!(exit::outcome(&err).exit, exit::STILL_INSTALLED);
    }

    #[test]
    fn a_removed_app_leads_to_its_leftovers() {
        let local = local_appdata("leftovers");
        let notes = package("Vendor.Notes", "Notes");
        let folder = local.0.join("Packages").join(&notes.family_name);
        std::fs::create_dir_all(folder.join("LocalState")).unwrap();
        std::fs::write(folder.join("LocalState").join("notes.db"), b"data").unwrap();
        let mut store = FakePackageStore::new(notes_and_paint());
        store.provisioned = vec![notes.family_name.clone()];
        let env = fake_env(&store, Some(local.0.clone()));

        let run = run_package(
            &env,
            &notes,
            false,
            true,
            &LevelOpts::default(),
            &unattended(false, true),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(*store.removed.borrow(), [notes.full_name.as_str()]);
        assert!(run.gone && !run.failed(false));
        let items = run.json["report"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["path"], folder.display().to_string());
        assert_eq!(items[0]["confidence"], "High");
        assert_eq!(items[1]["path"], r"C:\Users\x\AppData\Roaming\Notes");
        assert_eq!(items[1]["confidence"], "Medium");
        assert_eq!(run.json["may_come_back"], true);
        assert_eq!(run.leftovers(false), "2 leftovers kept");
        assert!(folder.exists(), "--keep leaves the folder");
    }

    #[test]
    fn the_data_folder_goes_through_the_leftover_removal() {
        let local = local_appdata("removal");
        let notes = package("Vendor.Notes", "Notes");
        let folder = local.0.join("Packages").join(&notes.family_name);
        std::fs::create_dir_all(folder.join("LocalState")).unwrap();
        let store = FakePackageStore::new(notes_and_paint());
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            ..fake_env(&store, Some(local.0.clone()))
        };
        // High only, and no backup so the test leaves nothing behind.
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(false, false),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(!folder.exists());
        assert_eq!(run.json["removal"]["removed"], 1);
        assert_eq!(
            run.json["removal"]["items"][0]["path"],
            folder.display().to_string()
        );
        assert!(!run.failed(false));
    }

    #[test]
    fn a_refused_backup_still_counts_the_removed_app_as_gone() {
        let local = local_appdata("refused");
        let notes = package("Vendor.Notes", "Notes");
        let folder = local.0.join("Packages").join(&notes.family_name);
        std::fs::create_dir_all(folder.join("LocalState")).unwrap();
        // A file where this test's backups folder goes, so no backup can be made.
        let base = backup::backups_base().unwrap();
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        std::fs::write(&base, b"").unwrap();
        let _cleanup = backup::TestCleanup(vec![base.parent().unwrap().to_path_buf()]);
        let store = FakePackageStore::new(notes_and_paint());
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            ..fake_env(&store, Some(local.0.clone()))
        };
        let run = run_package(
            &env,
            &notes,
            false,
            false,
            &LevelOpts::default(),
            &unattended(false, true),
            &mut Vec::new(),
        )
        .expect("Windows removed the app; the refused backup is part of the run");
        assert!(folder.exists(), "nothing goes without its backup");
        assert!(run.gone && run.failed(false));
        assert_eq!(run.json["still_installed"], false);
        assert!(run.json["error"].is_string());
        assert_eq!(batch_json(&[run], &[], false)["uninstalled"], 1);
    }

    #[test]
    fn a_store_run_as_json_is_a_program_run_with_its_kind() {
        let store = FakePackageStore::new(notes_and_paint());
        let env = fake_env(&store, None);
        let notes = package("Vendor.Notes", "Notes");
        let run = run_package(
            &env,
            &notes,
            false,
            true,
            &LevelOpts::default(),
            &unattended(false, true),
            &mut Vec::new(),
        )
        .unwrap();
        let mut keys: Vec<&str> = run
            .json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "closed",
                "command",
                "kind",
                "may_come_back",
                "program",
                "report",
                "still_installed",
                "uninstaller"
            ]
        );
        assert_eq!(run.json["kind"], "store");
        assert_eq!(run.json["program"]["family_name"], notes.family_name);
        assert_eq!(
            run.json["command"],
            "remove package Vendor.Notes_1.2.3.0_x64__8wekyb3d8bbwe for this user"
        );

        // In a batch it sits next to the programs, with the same counts.
        let v = batch_json(
            &[run, self::run("Orb media player", true, 0, None)],
            &[],
            false,
        );
        let entries = v["programs"].as_array().unwrap();
        assert_eq!(entries[0]["kind"], "store");
        assert_eq!(entries[0]["failed"], false);
        assert_eq!(v["uninstalled"], 2);
        assert_eq!(v["failed"], 0);
    }

    #[test]
    fn an_app_already_gone_is_not_removed_again() {
        let store = FakePackageStore::new(Vec::new());
        let env = fake_env(&store, None);
        let notes = package("Vendor.Notes", "Notes");
        let run = run_package(
            &env,
            &notes,
            true,
            true,
            &LevelOpts::default(),
            &unattended(false, true),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(run.gone);
        assert!(store.removed.borrow().is_empty());
        assert_eq!(run.json["uninstaller"], "not started, no longer registered");
    }

    #[test]
    fn counts_name_both_kinds() {
        assert_eq!(kinds(1, 0), "1 program");
        assert_eq!(kinds(3, 0), "3 programs");
        assert_eq!(kinds(0, 1), "1 Store app");
        assert_eq!(kinds(2, 2), "2 programs and 2 Store apps");
    }

    #[test]
    fn a_dry_restore_of_one_item_says_item() {
        let root = std::env::temp_dir().join("oxidize_commands_one_item");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("settings.ini");
        std::fs::write(&file, "x=1").unwrap();
        let mut session = backup::BackupSession::new("Oxidize One Item Test").unwrap();
        let _cleanup = backup::TestCleanup(vec![root.clone(), session.root().to_path_buf()]);
        session.quarantine(LeftoverKind::File, &file).unwrap();
        let info = backup::list_backups()
            .unwrap()
            .into_iter()
            .find(|b| b.path == session.root())
            .unwrap();

        let items = restore::restore(&info, true).unwrap();
        assert_eq!(dry_restore_summary(&items), "1 item would be restored");
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            0,
            "a dry run puts nothing back"
        );
    }

    fn row_names(rows: &[Listed]) -> Vec<&str> {
        rows.iter().map(Listed::name).collect()
    }

    #[test]
    fn a_listed_program_keeps_its_json_and_gains_a_kind_in_front() {
        let p = program("Belko", "BelkoSoftware Belko-Browser", Some("x.exe"));
        let before = serde_json::to_string_pretty(&p).unwrap();
        let picked = qualified_id(&p);
        let listed = serde_json::to_string_pretty(&Listed::Program(p.into())).unwrap();
        assert!(
            listed.starts_with("{\n  \"kind\": \"program\",\n"),
            "{listed}"
        );
        let added = format!(
            ",\n  \"qualified_id\": {}",
            serde_json::to_string(&picked).unwrap()
        );
        let listed = listed.replacen("\n  \"kind\": \"program\",", "", 1);
        assert_eq!(listed.replacen(&added, "", 1), before);
    }

    #[test]
    fn two_copies_with_one_id_are_listed_with_the_id_that_picks_each() {
        let mut machine = program("Lumen", "Lumen_is1", Some("x.exe"));
        machine.source = RegistrySource::new(Hive::LocalMachine, RegistryView::Native64);
        let mut wow = machine.clone();
        wow.source = RegistrySource::new(Hive::LocalMachine, RegistryView::Wow6432);
        let mut user = machine.clone();
        user.source = RegistrySource::new(Hive::CurrentUser, RegistryView::Native64);
        let rows = list_rows(
            vec![machine, wow, user],
            Ok(Vec::new()),
            &ListArgs {
                filter: None,
                system: false,
                store: false,
                sort: crate::cli::SortKey::Name,
            },
        )
        .unwrap();
        let json: serde_json::Value = serde_json::to_value(&rows).unwrap();
        let mut ids: Vec<&str> = json
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qualified_id"].as_str().unwrap())
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            [
                r"HKCU\Lumen_is1",
                r"HKLM\Lumen_is1",
                r"HKLM\WOW6432Node\Lumen_is1"
            ]
        );
    }

    #[test]
    fn a_listed_store_app_says_what_it_is_and_why_it_stays() {
        let engine = package("Vendor.Engine", "Engine");
        let mut studio = package("Vendor.Studio", "Studio");
        studio.dependencies = vec![engine.family_name.clone()];
        let rows = store_rows(
            &FakePackageStore::new(vec![engine, studio]).list().unwrap(),
            false,
        );
        let v = serde_json::to_value(&rows).unwrap();
        assert_eq!(v[0]["kind"], "store");
        assert_eq!(v[0]["family_name"], "Vendor.Engine_8wekyb3d8bbwe");
        assert_eq!(v[0]["protected"], "Studio depends on it");
        assert_eq!(v[1]["signature"], "store");
        assert!(v[1]["protected"].is_null());
        let mut keys: Vec<&str> = v[1]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "dependencies",
                "display_name",
                "family_name",
                "full_name",
                "installed_date",
                "installed_path",
                "is_bundle",
                "is_framework",
                "is_resource",
                "is_sparse",
                "kind",
                "name",
                "protected",
                "publisher",
                "signature",
                "version",
            ]
        );
    }

    #[test]
    fn windows_own_packages_show_only_with_system_yet_always_count_for_the_guard() {
        let engine = package("Vendor.Engine", "Engine");
        let mut shell = package("Vendor.Shell", "Shell");
        shell.signature = SignatureKind::System;
        shell.dependencies = vec![engine.family_name.clone()];
        let store = FakePackageStore::new(vec![engine, shell]);

        let shown = store_rows(&store.list().unwrap(), false);
        assert_eq!(row_names(&shown), ["Engine"]);
        assert!(matches!(
            &shown[0],
            Listed::Store { protected: Some(Refusal::RequiredBy(by)), .. } if by == "Shell"
        ));

        let all = store_rows(&store.list().unwrap(), true);
        assert_eq!(row_names(&all), ["Engine", "Shell"]);
        assert!(matches!(
            &all[1],
            Listed::Store {
                protected: Some(Refusal::System),
                ..
            }
        ));
    }

    #[test]
    fn programs_and_store_apps_sort_filter_and_count_together() {
        let mut rows = vec![Listed::Program(program("Zinnia", "Zinnia", None).into())];
        rows.extend(store_rows(
            &FakePackageStore::new(vec![
                package("Vendor.Notes", "Notes"),
                package("Microsoft.WindowsStore", "Microsoft Store"),
            ])
            .list()
            .unwrap(),
            false,
        ));
        rows.push(Listed::Program(program("belko", "belko", None).into()));
        sort_rows(&mut rows, SortKey::Name);
        assert_eq!(
            row_names(&rows),
            ["belko", "Microsoft Store", "Notes", "Zinnia"]
        );
        assert_eq!(rows[2].source(), "store");
        assert_eq!(rows[3].source(), "");
        assert_eq!(list_footer(&rows), "2 programs, 2 Store apps (1 protected)");

        // A Store app also answers to its identity name.
        rows.retain(|r| r.matches("vendor.notes"));
        assert_eq!(row_names(&rows), ["Notes"]);
        assert_eq!(list_footer(&rows), "1 Store app");
    }

    #[test]
    fn a_dry_run_lists_every_item_it_would_remove() {
        let dir = crate::backup::TestDir::new("oxidize_dry_run_list_test");
        let selected = vec![
            Leftover::fs(
                LeftoverKind::Directory,
                dir.join("Example Player"),
                Confidence::High,
                "install folder",
                None,
                false,
            ),
            // A key of the test's own, not the user's Run key, in case the dry run ever removed.
            Leftover::reg_value(
                Hive::CurrentUser,
                format!(r"SOFTWARE\OxidizeDryRunTest{}\Run", std::process::id()),
                "Example Player",
                Confidence::Medium,
                "autostart",
            ),
        ];
        let ctx = SafetyContext {
            dry_run: true,
            keep_emptied_parents: false,
            make_backups: true,
        };
        let outcome = safety::remove_leftovers(&selected, "Example Player", &ctx).unwrap();
        assert_eq!(outcome.items.len(), selected.len());
        assert!(!outcome.permanent, "a backup was asked for");
        assert!(outcome.backup_name.is_none());
        for (item, leftover) in outcome.items.iter().zip(&selected) {
            assert_eq!(item.path, leftover.path);
            assert!(matches!(item.status, ItemStatus::WouldRemove));
            assert!(item_line(item).contains(&leftover.path));
            assert!(item_line(item).contains("would remove"));
        }
        let json = removal_json(&Some(outcome));
        let items = json["items"].as_array().unwrap();
        assert_eq!(items.len(), selected.len());
        for (item, leftover) in items.iter().zip(&selected) {
            assert_eq!(item["path"], leftover.path.as_str());
            assert_eq!(item["status"], "would_remove");
        }
        // Nothing was gone before: a dry run counts every item as attempted only.
        assert_eq!(json["attempted"], selected.len());
        assert_eq!(json["already_gone"], 0);
        assert_eq!(json["removed"], 0);
    }

    #[test]
    fn a_service_only_marked_for_deletion_goes_at_the_next_restart() {
        let item = ItemOutcome {
            path: "Vendor Update Service".to_string(),
            kind: LeftoverKind::Service,
            status: ItemStatus::RemovedAfterRestart,
        };
        assert!(item_line(&item).contains("Vendor Update Service"));
        assert!(item_line(&item).contains("goes at the next restart"));
        let outcome = DeletionOutcome {
            attempted: 1,
            deleted: 1,
            items: vec![item],
            ..Default::default()
        };
        let json = removal_json(&Some(outcome));
        assert_eq!(json["items"][0]["status"], "removed_after_restart");
        assert_eq!(json["removed"], 1);
    }

    #[test]
    fn the_removal_json_names_the_emptied_vendor_folder_and_key() {
        let outcome = DeletionOutcome {
            attempted: 1,
            deleted: 1,
            emptied_parents: vec![PathBuf::from(r"C:\Program Files\Vendor")],
            emptied_keys: vec![r"HKLM\SOFTWARE\Vendor".to_string()],
            ..Default::default()
        };
        let j = removal_json(&Some(outcome));
        assert_eq!(j["emptied_folders"][0], r"C:\Program Files\Vendor");
        assert_eq!(j["emptied_keys"][0], r"HKLM\SOFTWARE\Vendor");
        assert_eq!(j["removed"], 1);
    }

    #[test]
    fn a_backup_restored_before_is_asked_about_plainly_and_defaults_to_no() {
        let mut info = backup::BackupInfo {
            id: "b".into(),
            name: "2026-11-20 Example".into(),
            path: PathBuf::from("b"),
            program: "Example".into(),
            created: String::new(),
            seq: 0,
            items: 3,
            size_bytes: 0,
            restored: None,
            unreadable: false,
        };
        let (fresh, yes) = restore_question(&info);
        assert!(yes && fresh.starts_with("Restore 3 items"), "{fresh}");
        info.restored = Some("yes".into());
        let (again, yes) = restore_question(&info);
        assert!(!yes && again.contains("was already restored. "), "{again}");
        // The stamp as versions before 0.2.28 wrote it.
        info.restored = Some("2026-11-21T09:00:12.3456789+01:00".into());
        let (again, yes) = restore_question(&info);
        assert!(!yes, "a second restore must not be the default");
        assert!(
            again.contains("already restored (2026-11-21 09:00)") && again.contains("again"),
            "{again}"
        );
    }

    #[test]
    fn a_question_about_a_backup_names_its_program() {
        // Someone who types this name may mean a program called "Example (2)".
        let mut info = backup::BackupInfo {
            id: "Example (2)".into(),
            name: "Example (2)".into(),
            path: PathBuf::from("b"),
            program: "Example".into(),
            created: String::new(),
            seq: 2,
            items: 3,
            size_bytes: 0,
            restored: None,
            unreadable: false,
        };
        let asked = restore_question(&info).0;
        assert_eq!(asked, "Restore 3 items of Example from Example (2)?");
        let asked = delete_question(&info);
        assert!(
            asked.starts_with("Delete backup Example (2) of Example ("),
            "{asked}"
        );
        info.restored = Some("yes".into());
        let asked = restore_question(&info).0;
        assert!(
            asked.ends_with("Restore 3 items of Example again?"),
            "{asked}"
        );
        // A backup whose manifest cannot be read has no program to name.
        info.program.clear();
        assert!(!delete_question(&info).contains(" of "));
    }

    #[test]
    fn a_backup_that_cannot_be_read_says_so_in_the_list_and_before_it_is_deleted() {
        let mut info = backup::BackupInfo {
            id: "Example (1)".into(),
            name: "Example (1)".into(),
            path: PathBuf::from("b"),
            program: "Example".into(),
            created: String::new(),
            seq: 1,
            items: 3,
            size_bytes: 0,
            restored: None,
            unreadable: false,
        };
        let width = 12;
        let plain = backup_line(&info, width);
        assert!(plain.contains(" 3 items ") && !plain.contains("cannot"));
        assert!(clear_question(&[info.clone()]).starts_with("Delete all 1 backup ("));
        info.unreadable = true;
        let line = backup_line(&info, width);
        assert!(line.starts_with(&plain) && line.contains(backup::UNREADABLE));
        let asked = delete_question(&info);
        assert!(
            asked.starts_with("Example (1) holds something this version of Oxidize cannot read. Delete backup Example (1) of Example ("),
            "{asked}"
        );
        let asked = clear_question(&[info.clone(), info.clone()]);
        assert!(asked.starts_with("2 of them hold something"), "{asked}");
        // Nothing of the manifest could be read, or a later version restored it.
        info.items = 0;
        assert!(backup_line(&info, width).contains(" ? items "));
        info.restored = Some("yes".into());
        assert!(!backup_line(&info, width).contains("restored"));
        let why = backup::check_readable(&info).unwrap_err().to_string();
        assert!(why.contains("nothing was restored"), "{why}");
    }

    #[test]
    fn a_restore_asks_unless_told_not_to() {
        let never = || -> bool { panic!("asked") };
        // dry run, yes
        assert!(restore_goes_ahead(true, false, false, never));
        assert!(restore_goes_ahead(true, false, true, never));
        assert!(restore_goes_ahead(false, true, false, never));
        assert!(restore_goes_ahead(false, true, true, never));
        // --json cannot ask
        assert!(!restore_goes_ahead(false, false, true, never));
        // otherwise the answer decides
        assert!(restore_goes_ahead(false, false, false, || true));
        assert!(!restore_goes_ahead(false, false, false, || false));
    }

    #[test]
    fn a_whole_restore_as_json_lists_the_backup_as_restored_and_emptied() {
        let root = std::env::temp_dir().join("oxidize_restore_json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("settings.ini");
        std::fs::write(&file, vec![b'x'; 65536]).unwrap();
        let mut session = backup::BackupSession::new("Oxidize Restore Json Test").unwrap();
        session.quarantine(LeftoverKind::File, &file).unwrap();
        let info = backup::find_backup(&session.name()).unwrap();
        assert!(info.size_bytes > 65536);

        // A dry run puts nothing back, so the backup is listed as it was.
        let items = restore::restore(&info, true).unwrap();
        let j = restore_json(&info, &items, true);
        assert_eq!(j["backup"]["size_bytes"], info.size_bytes);
        assert!(j["backup"]["restored"].is_null());

        let items = restore::restore(&info, false).unwrap();
        let j = restore_json(&info, &items, false);
        assert_eq!(j["items"][0]["ok"], true);
        assert!(j["backup"]["restored"].is_string());
        // Only the manifest is left in it.
        let manifest = std::fs::metadata(session.root().join(backup::MANIFEST)).unwrap();
        assert_eq!(j["backup"]["size_bytes"], manifest.len());

        let _ = std::fs::remove_dir_all(&root);
        drop(backup::TestCleanup(vec![backup::backups_base().unwrap()]));
    }

    #[test]
    fn a_name_that_resolves_to_nothing_or_several_is_typed() {
        let f = Resolve::NotFound.into_failure("Example Player");
        assert_eq!((f.code, f.exit), ("not_found", exit::ERROR));
        assert_eq!(f.message, not_found("Example Player"));
        let f = Resolve::Ambiguous("two match".into()).into_failure("Example");
        assert_eq!((f.code, f.message.as_str()), ("ambiguous", "two match"));
    }

    #[test]
    fn a_batch_with_an_unknown_name_fails_as_not_found() {
        let programs = vec![program("Example Player", "ExamplePlayer", Some("u.exe"))];
        let targets = vec!["Example Player".to_string(), "Nothing Here".to_string()];
        let err = plan_batch(&programs, &[], &targets, false).unwrap_err();
        let o = exit::outcome(&err);
        assert_eq!((o.code, o.exit), ("not_found", exit::ERROR));
        assert!(o.message.starts_with("nothing was uninstalled"));
    }

    #[test]
    fn a_dry_restore_counts_only_the_items_that_would_go_back() {
        let item = |path: &str, result: Result<(), String>| restore::RestoreItem {
            path: path.to_string(),
            result,
            differs: None,
        };
        let mut items = vec![
            item(r"C:\Example\a.txt", Ok(())),
            item(r"C:\Example\b.txt", Err("already exists".to_string())),
            item(r"C:\Example\c.txt", Ok(())),
        ];
        assert_eq!(
            dry_restore_summary(&items),
            "2 items would be restored, 1 failed"
        );
        items[1].differs = Some(4);
        assert_eq!(
            dry_restore_summary(&items),
            "2 items would be restored, 1 kept, different now"
        );
        // Only a yes to the question that names it replaces it.
        let mut asked = Vec::new();
        let mut answer = |yes: bool| {
            replace_what_differs(&items, |q| {
                asked.push(q.to_string());
                yes
            })
        };
        assert!(answer(false).is_empty());
        assert_eq!(answer(true).into_iter().collect::<Vec<_>>(), [4]);
        assert_eq!(asked.len(), 2);
        assert!(asked[0].contains(r"C:\Example\b.txt"), "{asked:?}");
        items.remove(1);
        assert_eq!(dry_restore_summary(&items), "2 items would be restored");
    }

    #[test]
    fn clearing_goes_on_past_a_backup_it_cannot_delete() {
        let all: Vec<_> = ["one", "two", "three"]
            .iter()
            .map(|name| backup::BackupInfo {
                id: name.to_string(),
                name: name.to_string(),
                path: PathBuf::from(name),
                program: name.to_string(),
                created: String::new(),
                seq: 0,
                items: 1,
                size_bytes: 0,
                restored: None,
                unreadable: false,
            })
            .collect();
        let mut tried = Vec::new();
        let err = clear_backups(&all, &unattended(false, true), |b| {
            tried.push(b.name.clone());
            if b.name == "two" {
                bail!("in use");
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(tried, ["one", "two", "three"]);
        let o = exit::outcome(&err);
        assert_eq!(
            (o.code, o.exit, o.message.as_str(), o.reported),
            (
                "incomplete",
                exit::INCOMPLETE,
                "1 of 3 backups could not be deleted",
                true
            )
        );
    }

    #[test]
    fn a_store_app_with_documents_goes_only_after_their_own_yes() {
        let local = crate::backup::TestDir::new("oxidize_store_documents_test");
        let notes = notes_and_paint()[0].clone();
        let data = local.join("Packages").join(&notes.family_name);
        for name in ["LocalState", "TempState"] {
            std::fs::create_dir_all(data.join(name)).unwrap();
            std::fs::write(data.join(name).join("letter.docx"), "letter").unwrap();
        }
        let store = FakePackageStore::new(notes_and_paint());
        let env = StoreEnv {
            scan_by_name: |_| Vec::new(),
            ..fake_env(&store, Some(local.to_path_buf()))
        };
        let levels = LevelOpts::default();
        let run = |dry_run| {
            let g = unattended(dry_run, true);
            run_package(&env, &notes, false, false, &levels, &g, &mut Vec::new())
        };
        // The dry run counts them and says that they keep the app.
        let dry = run(true).unwrap().json;
        assert_eq!(dry["documents"]["count"], 1);
        assert!(dry["would_stop"].as_str().unwrap().contains("letter.docx"));
        // A yes to everything is not enough, and the app is not even closed.
        let err = run(false).err().unwrap();
        assert!(err.is::<DocumentsStop>(), "{err:#}");
        assert!(store.removed.borrow().is_empty());

        let mut g = unattended(false, true);
        let with = Some(&*local as &std::path::Path);
        assert!(g.agreed_app_documents(&notes, with, |_| true).is_empty());
        (g.yes, g.json) = (false, false);
        assert!(g.agreed_app_documents(&notes, with, |_| false).is_empty());
        let agreed = g.agreed_app_documents(&notes, with, |q| q.contains("1 document"));
        assert_eq!(agreed.len(), 1);
        // An app that stays keeps running.
        let closes = &mut || -> Result<()> { panic!("closed") };
        remove_package(&store, &notes, with, &[], closes).unwrap_err();
        // One that the app saves while it closes was not part of the yes.
        let late = data.join("LocalState").join("late.odt");
        let err = remove_package(&store, &notes, with, &agreed, &mut || {
            std::fs::write(&late, "new")?;
            Ok(())
        })
        .unwrap_err();
        assert!(err.is::<DocumentsStop>(), "{err:#}");
        assert!(store.removed.borrow().is_empty());
        std::fs::remove_file(&late).unwrap();
        // An app moved to another drive: its whole data folder is a link.
        let paint = &notes_and_paint()[1];
        let made = std::process::Command::new(system::system32("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(local.join("Packages").join(&paint.family_name))
            .arg(&data)
            .output()
            .unwrap();
        assert!(made.status.success());
        assert!(documents_stop(paint, with, &[]).is_some());
        // Without knowing where the apps' data lies nobody can say that there is none.
        remove_package(&store, &notes, None, &agreed, &mut || Ok(())).unwrap_err();
        remove_package(&store, &notes, with, &agreed, &mut || Ok(())).unwrap();
        assert_eq!(store.removed.borrow().len(), 1);
    }

    #[test]
    fn a_yes_to_everything_is_no_yes_to_documents() {
        let found = [Document {
            path: PathBuf::from("letter.odt"),
            bytes: 6,
            modified: None,
        }];
        let ask = |yes, json| {
            let mut g = unattended(false, false);
            (g.yes, g.json) = (yes, json);
            g.documents_question(&found)
        };
        for (yes, json) in [(true, false), (false, true), (true, true)] {
            assert_eq!(ask(yes, json), None);
        }
        let asked = ask(false, false).unwrap();
        assert!(asked.contains("1 document of your own"), "{asked}");
    }

    #[test]
    fn a_category_that_could_not_be_tried_fails_the_clean() {
        let cleaned = |category, reason| Cleaned {
            category,
            freed: 0,
            removed: 0,
            kept: vec![clean::Kept {
                reason,
                count: 1,
                bytes: 9000,
            }],
            backup: None,
            notes: Vec::new(),
        };
        let admin = clean::KeptReason::NeedsAdmin;
        let temp = cleaned(Category::Temp, admin.clone());
        let old = cleaned(Category::WindowsOld, admin.clone());
        // Windows' own temp folder needing rights does not fail a temp clean that ran.
        let (done, failed) = with_untried(vec![temp.clone()], Vec::new());
        assert_eq!((done.len(), failed), (1, 0));

        let (done, failed) = with_untried(vec![temp], vec![old.clone()]);
        assert_eq!(failed, 1);
        let order: Vec<Category> = done.iter().map(|c| c.category).collect();
        assert_eq!(order, [Category::Temp, Category::WindowsOld]);

        // Nothing chosen ran: the ones asked for still fail, also a count that failed.
        let count = clean::KeptReason::Failed("the cache could not be read".into());
        let store = cleaned(Category::ComponentStore, admin);
        let dopt = cleaned(Category::DeliveryOptimization, count);
        let (done, failed) = with_untried(Vec::new(), vec![old, dopt, store]);
        assert_eq!(failed, 3);
        let order: Vec<Category> = done.iter().map(|c| c.category).collect();
        assert_eq!(
            order,
            [
                Category::ComponentStore,
                Category::DeliveryOptimization,
                Category::WindowsOld
            ]
        );
    }
}
