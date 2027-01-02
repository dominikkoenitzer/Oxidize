//! `oxidize mcp`: a local MCP server on stdin and stdout, so an AI assistant
//! can look at installed programs and their leftovers and remove one the
//! user agreed to.
//!
//! Every tool only reads, except `apply_removal_plan`. `plan_removal` keeps
//! each plan it returns under an id while the server runs, and
//! `apply_removal_plan` carries out one such plan, exactly as shown, once.
//! A plan keeps a backup of every item it removes only when it was planned
//! with `backup`; otherwise its removal is permanent. The client asks the
//! user before each tool call.
//!
//! The machine is reached through two traits: [`Inspect`] reads, [`Remove`]
//! changes, and only `apply_removal_plan` holds the second.

mod machine;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::backup::BackupInfo;
use crate::cli::{LevelOpts, ListArgs, SortKey};
use crate::commands::{self, Planned, Resolved, Step};
use crate::complete::{self, Closed, Running, VendorStep};
use crate::hunter::HunterMatch;
use crate::model::{Confidence, Group, Leftover, Package, Program, ScanReport, ScanTarget};
use crate::orphans::OrphanReport;
use crate::safety::{self, DeletionOutcome, ItemStatus};
use crate::uninstall::{Done, Ran, Started, UninstallPlan};

pub use machine::{Remover, ThisPc};

/// Everything the server reads. Nothing here changes the machine.
pub trait Inspect: Send + Sync {
    /// Programs from the Uninstall keys; `system` adds hidden components.
    fn programs(&self, system: bool) -> Vec<Program>;
    fn store_apps(&self) -> Result<Vec<Package>>;
    /// What a scan for an installed program looks for.
    fn target(&self, program: &Program) -> ScanTarget;
    /// What a scan by name looks for.
    fn target_by_name(&self, name: &str, publisher: Option<&str>) -> ScanTarget;
    fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport;
    fn orphans(&self, programs: &[Program]) -> OrphanReport;
    /// The programs behind a path or process, best first; an error where none can be named that may be installed.
    fn trace(&self, query: &str, programs: &[Program]) -> Result<Vec<HunterMatch>>;
    fn backups(&self) -> Result<Vec<BackupInfo>>;
    fn backups_folder(&self) -> Option<PathBuf>;
    fn local_appdata(&self) -> Option<PathBuf>;
    fn is_elevated(&self) -> bool;
    /// Every running process with a known image.
    fn running(&self) -> Vec<Running>;
    /// The machine-wide folders, which need administrator rights.
    fn machine_dirs(&self) -> Vec<PathBuf>;
    /// Why the protected list would keep the uninstaller of `plan` from starting, read now as the run reads it; `starts` is false where the run would not start it.
    fn uninstaller_stop(&self, plan: &UninstallPlan, starts: bool) -> Option<String>;
    /// Why the uninstaller cannot start, if it cannot, its launcher for a game that is not in its folder included.
    fn uninstaller_missing(&self, plan: &UninstallPlan) -> Option<String>;
    /// Is the folder on a drive that is not there now?
    fn away(&self, dir: &Path) -> bool;
    /// Is the folder there? One that cannot be read or reached counts as there.
    fn there(&self, dir: &Path) -> bool;
    /// Why the protected list or a person's documents would keep the Store app from being removed, read now as its removal reads it.
    fn package_stop(&self, app: &Package) -> Option<String>;
}

/// The one way the server changes anything: carrying out an approved plan.
/// Whether a removal keeps a backup is the plan's, never this side's.
pub trait Remove: Send + Sync {
    /// Run a program's uninstaller and wait for it; says how it went.
    fn uninstall(&self, plan: &UninstallPlan) -> Result<Ran>;
    /// Wait until the uninstaller is done: its entry gone and nothing that looks like it running. `Ran::gone` takes the answer and looks again.
    fn wait_until_gone(&self, program: &Program, plan: &UninstallPlan, started: &Started) -> Done;
    /// Remove a Store app; true once Windows no longer lists it. `before`
    /// runs once the app is cleared to go, right before Windows removes it;
    /// an error from it stops the removal.
    fn remove_app(&self, app: &Package, before: &mut dyn FnMut() -> Result<()>) -> Result<bool>;
    /// Ask these processes to close through their windows; none is ended.
    fn close(&self, procs: &[Running]) -> Vec<Closed>;
    /// Remove leftovers, each one backed up first when `backup` is true and
    /// for good when it is not.
    fn remove_items(
        &self,
        items: &[Leftover],
        label: &str,
        backup: bool,
    ) -> Result<DeletionOutcome>;
}

/// Said to the assistant when it connects.
const INSTRUCTIONS: &str = "Oxidize finds the Windows programs and Store apps installed on this PC \
and what they leave behind. Every tool only reads, except apply_removal_plan. To remove a program, \
call plan_removal, show the user the plan, and call apply_removal_plan with its plan_id only once the \
user agrees. A plan is carried out exactly as shown and only once. A plan keeps no backup unless \
plan_removal is called with backup set to true; without one, the removal is permanent, so say so \
when you show the plan. With a backup, the result names it and the command that restores it.";

// Tool arguments
// --------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListParams {
    /// Only programs and Store apps whose name or publisher contains this text.
    #[serde(default)]
    pub filter: Option<String>,
    /// Include hidden system components and the Store apps that are part of Windows.
    #[serde(default)]
    pub system: bool,
    /// Only Store apps.
    #[serde(default)]
    pub store: bool,
    /// Sort order. Size and date sort largest and newest first.
    #[serde(default)]
    pub sort: Sort,
}

#[derive(Debug, Default, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Sort {
    #[default]
    Name,
    Size,
    Date,
    Publisher,
}

impl From<Sort> for SortKey {
    fn from(sort: Sort) -> Self {
        match sort {
            Sort::Name => SortKey::Name,
            Sort::Size => SortKey::Size,
            Sort::Date => SortKey::Date,
            Sort::Publisher => SortKey::Publisher,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanParams {
    /// Program name, a unique part of it, or its registry id. A program that
    /// is no longer installed is scanned by name. An id two entries share
    /// takes its hive first: HKCU\ID, HKLM\ID or HKLM\WOW6432Node\ID.
    pub program: String,
    /// Publisher, to tell vendor folders apart when scanning by name.
    #[serde(default)]
    pub publisher: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TraceParams {
    /// Path to an .exe or a folder, or the name of a running process.
    pub query: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlanParams {
    /// Programs or Store apps to remove: a name, a unique part of it, or an
    /// id, in the order they should go. A name nothing installed answers to
    /// plans the removal of its leftovers. An id two entries share takes its
    /// hive first: HKCU\ID, HKLM\ID or HKLM\WOW6432Node\ID.
    pub programs: Vec<String>,
    /// Use each program's unattended uninstall switches where it has them.
    #[serde(default)]
    pub silent: bool,
    /// Which leftovers to remove: high (the default), medium (high and
    /// medium) or all.
    #[serde(default)]
    pub level: Level,
    /// Keep a backup of every leftover the plan removes, so it can be put
    /// back. Off by default, and then the removal is permanent.
    #[serde(default)]
    pub backup: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    High,
    Medium,
    All,
}

impl Level {
    fn opts(self) -> LevelOpts {
        LevelOpts {
            medium: self == Level::Medium,
            all: self == Level::All,
            level: None,
        }
    }

    /// The lowest confidence this level removes.
    fn confidence(self) -> Confidence {
        match self {
            Level::High => Confidence::High,
            Level::Medium => Confidence::Medium,
            Level::All => Confidence::Low,
        }
    }

    /// The command-line flag that picks this level.
    fn flag(self) -> &'static str {
        match self {
            Level::High => "",
            Level::Medium => " --medium",
            Level::All => " --all",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ApplyParams {
    /// The plan_id plan_removal returned in this session.
    pub plan_id: String,
}

// Reading
// -------

fn list_programs(m: &dyn Inspect, p: ListParams) -> Result<Value> {
    let args = ListArgs {
        filter: p.filter,
        system: p.system,
        store: p.store,
        sort: p.sort.into(),
    };
    let programs = if args.store {
        Vec::new()
    } else {
        m.programs(args.system)
    };
    let rows = commands::list_rows(programs, m.store_apps(), &args)?;
    Ok(json!({ "programs": rows }))
}

fn scan_leftovers(m: &dyn Inspect, p: ScanParams) -> Result<Value> {
    let programs = m.programs(true);
    let installed =
        commands::scan_subject(&programs, || m.store_apps().unwrap_or_default(), &p.program)?;
    let report = match installed {
        Some(program) => m.scan(&m.target(program), true),
        None => {
            let target = m.target_by_name(&p.program, p.publisher.as_deref());
            commands::refuse_wordless(&p.program, &target)?;
            m.scan(&target, false)
        }
    };
    Ok(serde_json::to_value(report)?)
}

fn find_orphans(m: &dyn Inspect) -> Result<Value> {
    let programs = m.programs(true);
    Ok(serde_json::to_value(m.orphans(&programs))?)
}

fn trace(m: &dyn Inspect, p: TraceParams) -> Result<Value> {
    if p.query.trim().is_empty() {
        anyhow::bail!("give a path or a process name; an empty one would match everything");
    }
    let programs = m.programs(true);
    let matches = m.trace(&p.query, &programs)?;
    Ok(json!({ "matches": commands::trace_json(&matches) }))
}

fn list_backups(m: &dyn Inspect) -> Result<Value> {
    Ok(json!({
        "folder": m.backups_folder(),
        "backups": m.backups()?,
        "restore_command": "oxidize restore \"<name>\"",
    }))
}

// Plans
// -----

/// One entry of a removal plan, with what carrying it out needs.
#[derive(Debug, Clone)]
enum PlanStep {
    /// Close what runs from the program's folders, run its uninstaller
    /// unless `vendor` skips it, then remove the leftovers listed.
    Program {
        program: Box<Program>,
        uninstaller: UninstallPlan,
        vendor: VendorStep,
        target: ScanTarget,
        leftovers: Vec<Leftover>,
        /// The program's own folder, when it is not there.
        not_there: Option<PathBuf>,
        /// Why the protected list would keep the uninstaller from starting, or why nothing goes without it, read when planned; applying looks again.
        would_stop: Option<String>,
    },
    /// Remove the Store app, then the leftovers listed.
    Store {
        app: Package,
        leftovers: Vec<Leftover>,
        /// Why the protected list would keep it from being removed, read when planned; applying looks again.
        would_stop: Option<String>,
    },
    /// Nothing installed answers to the name: remove the leftovers listed.
    Leftovers {
        name: String,
        target: ScanTarget,
        leftovers: Vec<Leftover>,
    },
}

impl PlanStep {
    fn name(&self) -> &str {
        match self {
            PlanStep::Program { program, .. } => &program.display_name,
            PlanStep::Store { app, .. } => &app.display_name,
            PlanStep::Leftovers { name, .. } => name,
        }
    }

    fn leftovers(&self) -> &[Leftover] {
        match self {
            PlanStep::Program { leftovers, .. }
            | PlanStep::Store { leftovers, .. }
            | PlanStep::Leftovers { leftovers, .. } => leftovers,
        }
    }
}

#[derive(Debug, Clone)]
struct RemovalPlan {
    steps: Vec<PlanStep>,
    level: Level,
    /// Each step's leftovers go into a backup; otherwise they go for good.
    backup: bool,
    /// The commands that do the same from a terminal.
    commands: Vec<String>,
}

/// Resolve every name and list what removing it takes, the way
/// `oxidize uninstall` plans a batch: any name that matches several, any
/// program without an uninstaller and any Store app Windows needs stops the
/// whole plan. Leftovers are what a scan finds now, at the level asked for.
fn make_plan(m: &dyn Inspect, p: &PlanParams) -> Result<RemovalPlan> {
    if p.programs.is_empty() {
        bail!("name at least one program");
    }
    let programs = m.programs(true);
    let packages = m.store_apps().unwrap_or_default();
    let levels = p.level.opts();
    // A name nothing installed answers to plans its leftovers, like
    // `oxidize scan --remove`; every other name goes through the batch plan.
    let (gone, installed): (Vec<String>, Vec<String>) =
        p.programs.iter().cloned().partition(|name| {
            matches!(
                commands::resolve_any(&programs, &packages, name),
                Err(commands::Resolve::NotFound)
            ) && matches!(
                commands::scan_subject(&programs, || packages.clone(), name),
                Ok(None)
            )
        });

    let mut steps = Vec::new();
    if !installed.is_empty() {
        for step in commands::plan_batch(&programs, &packages, &installed, p.silent)? {
            steps.push(match step {
                Step::Program(Planned { program, plan }) => {
                    let target = m.target(&program);
                    // Scanned as if gone, so its own uninstall entry is listed.
                    let report = m.scan(&target, false);
                    let leftovers = commands::selected_leftovers(&report, &levels);
                    let vendor =
                        vendor_step(m, &program, &plan, &target, &report.items, &leftovers);
                    let away = !vendor.runs() && on_absent_drive(m, &program, &target, &plan);
                    // Nothing goes then, so nothing is listed to go.
                    let (leftovers, would_stop) = if away {
                        (Vec::new(), Some(complete::DRIVE_AWAY.to_string()))
                    } else if let Some(why) = vendor
                        .runs()
                        .then(|| m.uninstaller_missing(&plan))
                        .flatten()
                    {
                        (Vec::new(), Some(why))
                    } else {
                        (leftovers, m.uninstaller_stop(&plan, vendor.runs()))
                    };
                    let not_there =
                        complete::not_there(&program, &target, &plan, &|dir| m.there(dir));
                    PlanStep::Program {
                        leftovers,
                        not_there,
                        program: Box::new(program),
                        uninstaller: plan,
                        vendor,
                        target,
                        would_stop,
                    }
                }
                Step::Store(app) => {
                    // Windows deletes the data folder with the app.
                    let report =
                        commands::store_app_leftovers(&app, None, |t| m.scan(t, false).items);
                    let would_stop = m.package_stop(&app);
                    PlanStep::Store {
                        leftovers: commands::selected_leftovers(&report, &levels),
                        app,
                        would_stop,
                    }
                }
            });
        }
    }
    for name in gone {
        let target = m.target_by_name(&name, None);
        commands::refuse_wordless(&name, &target)?;
        let report = m.scan(&target, false);
        if report.is_empty() {
            bail!("no installed program or Store app matches \"{name}\", and nothing by that name was found");
        }
        steps.push(PlanStep::Leftovers {
            leftovers: commands::selected_leftovers(&report, &levels),
            name,
            target,
        });
    }
    let commands = user_commands(&steps, &programs, &packages, p.silent, p.level, p.backup);
    Ok(RemovalPlan {
        steps,
        level: p.level,
        backup: p.backup,
        commands,
    })
}

/// The program's own uninstall entry, as a leftover.
fn own_entry(program: &Program) -> Leftover {
    Leftover::reg_key(
        program.source.hive,
        format!(
            "{}\\{}",
            program.source.view.uninstall_base(),
            program.registry_key
        ),
        Confidence::High,
        "orphaned uninstall entry",
    )
}

/// Whether the program's uninstaller runs. Skipping it needs the program's
/// own uninstall entry among the leftovers, or it would stay registered.
fn vendor_step(
    m: &dyn Inspect,
    program: &Program,
    plan: &UninstallPlan,
    target: &ScanTarget,
    footprint: &[Leftover],
    leftovers: &[Leftover],
) -> VendorStep {
    let there = |dir: &Path| m.there(dir);
    let step = complete::vendor_step(program, plan, target, footprint, &m.machine_dirs(), &there);
    let entry = own_entry(program).path;
    if step.runs()
        || leftovers
            .iter()
            .any(|l| l.path.eq_ignore_ascii_case(&entry))
    {
        return step;
    }
    VendorStep::Run {
        silent: complete::runs_silently(program, plan),
        reason: "its uninstall entry was not found".to_string(),
    }
}

/// Is the program's own folder on a drive that is not there?
fn on_absent_drive(
    m: &dyn Inspect,
    program: &Program,
    target: &ScanTarget,
    plan: &UninstallPlan,
) -> bool {
    complete::on_absent_drive(program, target, plan, &|dir| m.away(dir))
}

/// Whether the program is still in the Uninstall list.
fn registered(m: &dyn Inspect, program: &Program) -> bool {
    m.programs(true)
        .iter()
        .any(|p| commands::same_program(p, program))
}

/// Close the processes that run from a step's folders. Returns what was
/// closed; nothing when no folder of its own is known.
fn close_running(
    m: &dyn Inspect,
    r: &dyn Remove,
    target: &ScanTarget,
    planned: &[Leftover],
) -> Vec<Closed> {
    let dirs = complete::owned_dirs(target, planned);
    if dirs.is_empty() {
        return Vec::new();
    }
    let picked = complete::processes_in(&m.running(), &dirs, std::process::id());
    if picked.is_empty() {
        return Vec::new();
    }
    r.close(&picked)
}

/// The commands a user would run for the same plan.
fn user_commands(
    steps: &[PlanStep],
    programs: &[Program],
    packages: &[Package],
    silent: bool,
    level: Level,
    backup: bool,
) -> Vec<String> {
    let keep = if backup { " --backup" } else { "" };
    let flags = format!(
        "{}{}{keep}",
        if silent { " --silent" } else { "" },
        level.flag()
    );
    let names: Vec<String> = steps
        .iter()
        .filter(|s| !matches!(s, PlanStep::Leftovers { .. }))
        .map(|s| cli_name(s, programs, packages))
        .collect();
    let mut out = Vec::new();
    if !names.is_empty() {
        out.push(format!("oxidize uninstall {}{flags}", names.join(" ")));
    }
    for step in steps {
        if let PlanStep::Leftovers { name, .. } = step {
            out.push(format!("{}{keep}", scan_remove_command(name, level)));
        }
    }
    out
}

/// The step's name as a command argument, or its id when the name would
/// pick something else.
fn cli_name(step: &PlanStep, programs: &[Program], packages: &[Package]) -> String {
    let name = step.name();
    let same = match (commands::resolve_any(programs, packages, name), step) {
        (Ok(Resolved::Program(p)), PlanStep::Program { program, .. }) => {
            commands::same_program(p, program)
        }
        (Ok(Resolved::Store(a)), PlanStep::Store { app, .. }) => a.family_name == app.family_name,
        _ => false,
    };
    let arg = match step {
        _ if same => name.to_string(),
        PlanStep::Program { program, .. } => commands::picking_id(program, programs),
        PlanStep::Store { app, .. } => app.family_name.clone(),
        PlanStep::Leftovers { name, .. } => name.to_string(),
    };
    format!("\"{arg}\"")
}

fn scan_remove_command(name: &str, level: Level) -> String {
    format!("oxidize scan \"{name}\" --remove{}", level.flag())
}

/// Bytes in the files and folders among `items`.
fn file_bytes(items: &[Leftover]) -> u64 {
    items
        .iter()
        .filter(|l| l.kind.group() == Group::Files)
        .filter_map(|l| l.size_bytes)
        .sum()
}

/// How a plan is carried out, as `plan_removal` tells the user.
pub(crate) const HOW_IT_RUNS: &str = "Running copies of each program are closed first. A program \
    installed for this user only, with nothing machine-wide, is removed by Oxidize alone, its \
    uninstall entry included; any other uninstaller runs in turn, and Oxidize waits for it to \
    finish, up to 30 minutes, then up to two minutes for its entry to go. An uninstaller still \
    running after that keeps its leftovers. Then the leftovers listed are removed: each one \
    backed up first when the plan keeps a backup, and permanently when it does not. One that is no \
    longer what the list showed stays, with the status changed. Nothing else is touched, except a \
    vendor folder or key the removal leaves empty.";

/// What is said of a program's folder in the plan, or None.
fn folder_note(
    not_there: Option<&Path>,
    vendor: &VendorStep,
    target: &ScanTarget,
    uninstaller: &UninstallPlan,
) -> Option<String> {
    let own_files = || complete::own_files_line(target, uninstaller);
    let lines = [
        not_there.map(complete::not_there_line),
        vendor.runs().then(own_files).flatten(),
    ];
    let lines: Vec<String> = lines.into_iter().flatten().collect();
    (!lines.is_empty()).then(|| lines.join(" "))
}

fn plan_json(id: &str, plan: &RemovalPlan, m: &dyn Inspect) -> Value {
    let reach = crate::reach::Reach::now();
    let steps: Vec<Value> = plan
        .steps
        .iter()
        .map(|step| {
            let leftovers = step.leftovers();
            let mut out = match step {
                PlanStep::Program {
                    program,
                    uninstaller,
                    vendor,
                    would_stop,
                    not_there,
                    target,
                    ..
                } => json!({
                    "kind": "program",
                    "name": program.display_name,
                    "id": program.id(),
                    "uninstaller": uninstaller.display(),
                    "uninstaller_source": uninstaller.source,
                    "uninstaller_step": vendor,
                    // Why the uninstaller would not start, as the command line's dry run says it.
                    "would_stop": would_stop,
                    // It may have been moved by hand, or its uninstaller may take a person's files; said before anything goes.
                    "note": folder_note(not_there.as_deref(), vendor, target, uninstaller),
                }),
                PlanStep::Store {
                    app, would_stop, ..
                } => json!({
                    "kind": "store",
                    "name": app.display_name,
                    "id": app.family_name,
                    "uninstaller": commands::package_command(app),
                    "warning": commands::STORE_APP_WARNING,
                    "would_stop": would_stop,
                    // Its program is gone, so it goes as a leftover.
                    "note": (app.program_gone == Some(true)).then_some(crate::packages::LEFT_BEHIND),
                }),
                PlanStep::Leftovers { name, .. } => json!({
                    "kind": "leftovers",
                    "name": name,
                    "uninstaller": null,
                }),
            };
            out["leftovers"] = json!(leftovers);
            out["bytes"] = json!(file_bytes(leftovers));
            out["needs_admin"] = json!(safety::needs_elevation(leftovers));
            // What the removal also takes once these are gone, as the dry run names it.
            let (emptied, keys) = safety::would_empty(leftovers, false);
            let folders: Vec<String> = emptied.iter().map(|p| p.display().to_string()).collect();
            out["emptied_folders"] = json!(folders);
            out["emptied_keys"] = json!(keys);
            out
        })
        .collect();
    let all: Vec<Leftover> = plan
        .steps
        .iter()
        .flat_map(|s| s.leftovers().iter().cloned())
        .collect();
    json!({
        "plan_id": id,
        "steps": steps,
        "leftovers": all.len(),
        "bytes": file_bytes(&all),
        "needs_admin": safety::needs_elevation(&all),
        "elevated": m.is_elevated(),
        "machine_only": reach.machine_only(),
        "note": reach.note(),
        "backup": plan.backup,
        "permanent": !plan.backup,
        "backup_folder": if plan.backup { m.backups_folder() } else { None },
        "how": HOW_IT_RUNS,
        "apply": "apply_removal_plan with this plan_id, once the user agrees",
        "commands": plan.commands,
    })
}

/// Plans made in this session, each until it is applied.
#[derive(Default)]
struct Plans {
    made: u64,
    open: HashMap<String, RemovalPlan>,
}

impl Plans {
    fn keep(&mut self, plan: RemovalPlan) -> String {
        self.made += 1;
        let salt = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let id = format!("plan-{}-{salt:08x}", self.made);
        self.open.insert(id.clone(), plan);
        id
    }

    fn take(&mut self, id: &str) -> Option<RemovalPlan> {
        self.open.remove(id)
    }
}

// Applying
// --------

/// Carry out a plan, step after step. One step failing does not stop the
/// next, unless a listed entry went or a wait ran out: then no later step starts, and those are `untouched`.
/// Only the leftovers the plan listed are removed; what a scan finds
/// afterwards is reported, not touched.
fn apply(
    m: &dyn Inspect,
    r: &dyn Remove,
    id: &str,
    plan: &RemovalPlan,
    noted: Vec<(String, crate::clean::protect::FileId)>,
) -> Value {
    let elevated = m.is_elevated();
    // `noted` is one note for the whole plan: an entry gone or unreadable since its start stops it before the next step.
    let mut between: Option<anyhow::Error> = None;
    let look = || match crate::uninstall::check_after(&noted) {
        Ok(()) => crate::uninstall::End::Ran,
        Err(e) => {
            let end = crate::uninstall::end_of(&e);
            between = Some(e);
            end
        }
    };
    let mut steps: Vec<Value> = Vec::new();
    let untouched = crate::uninstall::run_until_stopped(plan.steps.len(), look, |i| {
        let (out, end) = apply_step(m, r, &plan.steps[i], plan, elevated);
        steps.push(out);
        end
    });
    // What was found gone between two steps is told with the step it followed.
    if let (Some(e), Some(last)) = (between, steps.last_mut()) {
        let said = format!("{e:#}");
        last["error"] = match last["error"].as_str() {
            Some(own) => json!(format!("{own} {said}")),
            None => json!(said),
        };
        last["failed"] = json!(true);
    }
    let untouched: Vec<Value> = untouched
        .into_iter()
        .map(|i| untouched_json(&plan.steps[i]))
        .collect();
    let backups: Vec<&Value> = steps
        .iter()
        .filter_map(|s| s.get("backup"))
        .filter(|b| !b.is_null())
        .collect();
    let failed = steps.iter().filter(|s| s["failed"] == json!(true)).count();
    json!({
        "plan_id": id,
        "steps": steps,
        "failed": failed,
        "backups": backups,
        "untouched": untouched,
    })
}

/// A step a stop left untouched, as the command line names one.
fn untouched_json(step: &PlanStep) -> Value {
    match step {
        PlanStep::Program {
            program,
            uninstaller,
            ..
        } => json!({ "kind": "program", "program": program, "command": uninstaller.display() }),
        PlanStep::Store { app, .. } => {
            json!({ "kind": "store", "program": app, "command": commands::package_command(app) })
        }
        PlanStep::Leftovers { name, .. } => json!({ "kind": "leftovers", "name": name }),
    }
}

/// One step of a plan, and how it ended for the steps after it.
fn apply_step(
    m: &dyn Inspect,
    r: &dyn Remove,
    step: &PlanStep,
    plan: &RemovalPlan,
    elevated: bool,
) -> (Value, crate::uninstall::End) {
    let level = plan.level;
    let name = step.name().to_string();
    let mut out = json!({ "name": name });
    let gone = match step {
        PlanStep::Program {
            program,
            uninstaller,
            vendor,
            target,
            leftovers,
            would_stop,
            ..
        } => {
            out["kind"] = json!("program");
            // Without its uninstaller nobody else would notice that its drive is not there, then or now, or that it is in no known place any more.
            let skipped = !vendor.runs() && registered(m, program);
            let away = skipped
                && (would_stop.is_some() || on_absent_drive(m, program, target, uninstaller));
            let there = |dir: &Path| m.there(dir);
            let why = if away {
                Some(complete::DRIVE_AWAY.to_string())
            } else if skipped && complete::unplaced(program, target, uninstaller, &there).is_some()
            {
                Some(complete::PLACE_CHANGED.to_string())
            } else if vendor.runs() && registered(m, program) {
                // Nothing is closed for an uninstaller that cannot start.
                m.uninstaller_missing(uninstaller)
            } else {
                None
            };
            let closed = if why.is_some() {
                Vec::new()
            } else {
                close_running(m, r, target, leftovers)
            };
            out["closed"] = json!(closed);
            if let Some(why) = why {
                out["still_installed"] = json!(true);
                Err(anyhow!(why))
            } else if let Some(e) = complete::still_running(&closed) {
                Err(anyhow!(e))
            } else if !registered(m, program) {
                out["uninstaller"] = json!("not started, no longer registered");
                Ok(true)
            } else if let VendorStep::Skip { reason } = vendor {
                // The uninstall entry goes with the leftovers.
                out["uninstaller"] = json!(format!("not started, {reason}"));
                Ok(true)
            } else {
                match r.uninstall(uninstaller) {
                    Ok(ran) => {
                        out["uninstaller"] = json!(ran.said);
                        // A listed entry it took, or a wait that ran out, ends the step here.
                        let gone =
                            ran.gone(|| r.wait_until_gone(program, uninstaller, ran.started()));
                        if gone.is_err() {
                            out["still_installed"] = json!(registered(m, program));
                        }
                        gone
                    }
                    Err(e) => Err(e),
                }
            }
        }
        PlanStep::Store { app, .. } => {
            out["kind"] = json!("store");
            let registered = m
                .store_apps()
                .map(|apps| apps.iter().any(|a| a.family_name == app.family_name))
                // Unknown counts as registered: the removal says what is wrong.
                .unwrap_or(true);
            if !registered {
                out["uninstaller"] = json!("not started, no longer registered");
                Ok(true)
            } else {
                // Its windows are asked first, as a program's are.
                let mut closed = Vec::new();
                let removed = r.remove_app(app, &mut || {
                    let running = m.running();
                    let picked = complete::app_processes(&running, app, std::process::id());
                    if !picked.is_empty() {
                        closed = r.close(&picked);
                    }
                    match complete::still_running(&closed) {
                        Some(e) => Err(anyhow!(e)),
                        None => Ok(()),
                    }
                });
                out["closed"] = json!(closed);
                // A listed entry gone after Windows removed the app still leaves the app gone.
                let gone_now = || {
                    m.store_apps()
                        .is_ok_and(|apps| apps.iter().all(|a| a.family_name != app.family_name))
                };
                if removed.is_ok() || gone_now() {
                    out["uninstaller"] = json!("removed by Windows");
                }
                removed
            }
        }
        PlanStep::Leftovers {
            target, leftovers, ..
        } => {
            out["kind"] = json!("leftovers");
            let programs = m.programs(true);
            match commands::scan_subject(&programs, Vec::new, &name) {
                Ok(None) => {
                    let closed = close_running(m, r, target, leftovers);
                    out["closed"] = json!(closed);
                    match complete::still_running(&closed) {
                        Some(e) => Err(anyhow!(e)),
                        None => Ok(true),
                    }
                }
                Ok(Some(_)) => Err(anyhow!("{name} is installed now. Plan its removal again.")),
                Err(e) => Err(e.context(format!(
                    "{name} now answers to an installed program, so nothing was removed. Plan again"
                ))),
            }
        }
    };
    let gone = match gone {
        Ok(gone) => gone,
        Err(e) => {
            out["error"] = json!(format!("{e:#}"));
            out["failed"] = json!(true);
            return (out, crate::uninstall::end_of(&e));
        }
    };
    if !gone {
        out["still_installed"] = json!(true);
        out["error"] = json!(format!(
            "{name} is still registered. The uninstaller may have been cancelled or is still running, so its leftovers were not removed."
        ));
        out["failed"] = json!(true);
        return (out, crate::uninstall::End::Ran);
    }

    let planned = step.leftovers();
    let mut kept = 0;
    let mut failed = match r.remove_items(planned, &name, plan.backup) {
        Ok(outcome) => {
            kept = outcome.kept + outcome.documents.len();
            let failed = outcome.failed > 0;
            let failed_items: Vec<Leftover> = planned
                .iter()
                .filter(|l| {
                    outcome
                        .items
                        .iter()
                        .any(|i| i.path == l.path && matches!(i.status, ItemStatus::Failed(_)))
                })
                .cloned()
                .collect();
            if !elevated && safety::needs_elevation(&failed_items) {
                out["needs_admin"] = json!(true);
                let keep = if plan.backup { " --backup" } else { "" };
                out["admin_command"] = json!(format!(
                    "{}{keep} --elevate",
                    scan_remove_command(&name, level)
                ));
            }
            if let Some(backup) = &outcome.backup_name {
                out["backup"] = json!(backup);
                out["restore_command"] = json!(format!("oxidize restore \"{backup}\""));
            }
            out["removal"] = commands::removal_json(&Some(outcome));
            failed
        }
        Err(e) => {
            out["error"] = json!(format!("{e:#}"));
            true
        }
    };

    // A skipped uninstaller left the entry to the removal; see that it went.
    let installed = match step {
        PlanStep::Program { program, .. } => registered(m, program),
        _ => false,
    };
    out["still_installed"] = json!(installed);
    if installed {
        if out["error"].is_null() {
            out["error"] = json!(format!("{name} is still registered."));
        }
        failed = true;
    }

    // What a fresh scan still finds: anything the plan did not list, and
    // anything that could not go.
    let after = match step {
        PlanStep::Program { target, .. } | PlanStep::Leftovers { target, .. } => {
            m.scan(target, installed)
        }
        PlanStep::Store { app, .. } => {
            commands::store_app_leftovers(app, m.local_appdata().as_deref(), |t| {
                m.scan(t, false).items
            })
        }
    };
    let verdict = complete::verdict(installed, &after, level.confidence());
    out["remaining"] = json!(after.items);
    out["machine_only"] = json!(after.machine_only);
    out["note"] = json!(after.machine_only.then_some(crate::reach::MACHINE_ONLY));
    // What changed since the plan was shown stays, as do documents of a person's, and the second scan may not list it any more.
    out["nothing_left"] = json!(verdict.nothing_left && kept == 0);
    out["failed"] = json!(failed);
    (out, crate::uninstall::End::Ran)
}

// The server
// ----------

#[derive(Clone)]
pub struct Server {
    inspect: Arc<dyn Inspect>,
    remove: Arc<dyn Remove>,
    plans: Arc<Mutex<Plans>>,
    /// Held while a plan is carried out, so two never run at once.
    applying: Arc<Mutex<()>>,
    tool_router: ToolRouter<Self>,
}

/// An assistant gets one file and how many more, in the reason: a folder can hold thousands.
fn leave_out_lists(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("own_files_list");
            map.values_mut().for_each(leave_out_lists);
        }
        Value::Array(all) => all.iter_mut().for_each(leave_out_lists),
        _ => {}
    }
}

/// Run a tool off the protocol's thread: scans can take seconds and an
/// uninstaller minutes. An error becomes a tool error the assistant reads.
async fn blocking<F>(work: F) -> CallToolResult
where
    F: FnOnce() -> Result<Value> + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(mut value)) => {
            leave_out_lists(&mut value);
            CallToolResult::structured(value)
        }
        Ok(Err(e)) => CallToolResult::error(vec![ContentBlock::text(format!("{e:#}"))]),
        Err(e) => CallToolResult::error(vec![ContentBlock::text(format!("the tool stopped: {e}"))]),
    }
}

#[tool_router(router = tool_router)]
impl Server {
    pub fn new(inspect: Arc<dyn Inspect>, remove: Arc<dyn Remove>) -> Self {
        Server {
            inspect,
            remove,
            plans: Arc::default(),
            applying: Arc::default(),
            tool_router: Self::tool_router(),
        }
    }

    /// List installed programs and Store apps: name, version, publisher,
    /// size, install date and registry id. Store apps say whether Windows
    /// needs them. Reads only.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_programs(&self, Parameters(p): Parameters<ListParams>) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        blocking(move || list_programs(&*m, p)).await
    }

    /// Find what a program leaves behind: folders, files, registry keys and
    /// values, services, scheduled tasks, firewall rules and PATH entries,
    /// each with a confidence (High, Medium, Low) and the reason it was
    /// matched. For an installed program this is its current footprint;
    /// for one already gone, its leftovers. Reads only.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn scan_leftovers(&self, Parameters(p): Parameters<ScanParams>) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        blocking(move || scan_leftovers(&*m, p)).await
    }

    /// Find folders no installed program claims, and PATH entries,
    /// autostart values, native messaging hosts of browsers, services and
    /// tasks that point to files that no longer exist, and the empty uninstall
    /// entries of removed Steam games. Reads only.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn find_orphans(&self) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        blocking(move || find_orphans(&*m)).await
    }

    /// Find the installed program behind a path or a running process, best
    /// match first, with a score and the reason. Reads only.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn trace(&self, Parameters(p): Parameters<TraceParams>) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        blocking(move || trace(&*m, p)).await
    }

    /// List the backups earlier removals made, newest first, with the
    /// command that restores one. Reads only.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_backups(&self) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        blocking(move || list_backups(&*m)).await
    }

    /// Plan the removal of programs or Store apps: the uninstaller each one
    /// runs, then exactly which leftovers go (kind, path, size, confidence,
    /// reason), whether administrator rights are needed, and whether a backup
    /// is kept. No backup is kept unless backup is true; without one, the
    /// removal is permanent. Changes nothing. Returns a plan_id; show the
    /// plan to the user, and once they agree, apply_removal_plan carries it
    /// out.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn plan_removal(&self, Parameters(p): Parameters<PlanParams>) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        let plans = Arc::clone(&self.plans);
        blocking(move || {
            let plan = make_plan(&*m, &p)?;
            let id = plans
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keep(plan.clone());
            Ok(plan_json(&id, &plan, &*m))
        })
        .await
    }

    /// Carry out a plan from plan_removal in this session, exactly as it
    /// was shown and only once: close what runs from each program's
    /// folders, run each uninstaller the plan keeps, then remove the
    /// leftovers it listed, each one backed up first when the plan keeps a
    /// backup and permanently when it does not. Returns what was closed and
    /// removed, what was not and why, what a fresh scan still finds and
    /// whether nothing at the plan's level is left, and any backup with the
    /// command that restores it. Call it only after the user agreed to that
    /// plan.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false,
        open_world_hint = false
    ))]
    async fn apply_removal_plan(&self, Parameters(p): Parameters<ApplyParams>) -> CallToolResult {
        let m = Arc::clone(&self.inspect);
        let r = Arc::clone(&self.remove);
        let plans = Arc::clone(&self.plans);
        let applying = Arc::clone(&self.applying);
        blocking(move || {
            let _one_at_a_time = applying.lock().unwrap_or_else(|e| e.into_inner());
            // A list that cannot be read stops every removal: no step starts, and the plan stays open.
            let noted = crate::clean::protect::existing_entries().map_err(|e| {
                crate::uninstall::ProtectedStop(format!("Nothing was applied: {e:#}"))
            })?;
            let plan = plans
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(&p.plan_id)
                .ok_or_else(|| {
                    anyhow!(
                        "no open plan \"{}\" in this session. Make one with plan_removal; a plan is applied only once.",
                        p.plan_id
                    )
                })?;
            Ok(apply(&*m, &*r, &p.plan_id, &plan, noted))
        })
        .await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("oxidize", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }
}

/// `oxidize mcp`: serve this PC on stdin and stdout until the client leaves.
/// Stdout carries only the protocol; anything else goes to stderr.
pub fn serve() -> Result<()> {
    crate::term::init(true);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let server = Server::new(Arc::new(ThisPc), Arc::new(Remover));
        let running = server
            .serve(rmcp::transport::stdio())
            .await
            .map_err(|e| anyhow!("the MCP client did not connect: {e}"))?;
        running.waiting().await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use clap::Parser;
    use tokio::io::{
        AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
    };

    use crate::cli::Cli;
    use crate::model::{Confidence, Hive, LeftoverKind, RegistrySource, RegistryView};
    use crate::orphans::OrphanFolder;
    use crate::packages::fake::package;
    use crate::safety::ItemOutcome;
    use crate::scanner;

    fn program(name: &str, key: &str) -> Program {
        Program {
            registry_key: key.to_string(),
            source: RegistrySource::new(Hive::CurrentUser, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: Some("1.0".to_string()),
            publisher: None,
            install_date: None,
            install_location: None,
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: Some(format!(r"C:\Apps\{key}\uninstall.exe")),
            quiet_uninstall_string: Some(format!(r"C:\Apps\{key}\uninstall.exe /S")),
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    fn folder(path: &str, confidence: Confidence, bytes: u64) -> Leftover {
        Leftover::fs(
            LeftoverKind::Directory,
            PathBuf::from(path),
            confidence,
            "named after the program",
            Some(bytes),
            false,
        )
    }

    /// A PC in memory. What it lists and finds is fixed, less what the
    /// recorder it watches removed; nothing reaches Windows.
    struct FakePc {
        programs: Vec<Program>,
        apps: Vec<Package>,
        found: HashMap<String, Vec<Leftover>>,
        seen: Option<Arc<Recorder>>,
        /// What the protected list says about every uninstaller that would start.
        stop: Option<String>,
        /// The drive that is not there.
        away: Option<PathBuf>,
        /// The folder that is gone.
        gone: Option<PathBuf>,
        /// Why the uninstaller cannot start.
        missing: Option<String>,
    }

    impl FakePc {
        fn done(&self, call: &str) -> bool {
            self.seen
                .as_ref()
                .is_some_and(|r| r.calls().iter().any(|c| c == call))
        }

        /// Removed, unless it is machine-wide and the recorder refused it.
        fn removed(&self, item: &Leftover) -> bool {
            item.hive != Some(Hive::LocalMachine) && self.done(&format!("remove {}", item.path))
        }
    }

    fn pc() -> FakePc {
        let mut found = HashMap::new();
        found.insert(
            "Example Player".to_string(),
            vec![
                folder(
                    r"C:\Users\me\AppData\Local\ExamplePlayer",
                    Confidence::High,
                    900,
                ),
                Leftover::reg_key(
                    Hive::CurrentUser,
                    r"Software\Example Studio",
                    Confidence::High,
                    "the vendor's key",
                ),
                folder(
                    r"C:\Users\me\AppData\Local\Temp\ExamplePlayer",
                    Confidence::Medium,
                    50,
                ),
            ],
        );
        found.insert(
            "OldGame".to_string(),
            vec![folder(r"C:\Games\OldGame", Confidence::High, 70)],
        );
        found.insert(
            "Game Service".to_string(),
            vec![
                Leftover::reg_key(
                    Hive::LocalMachine,
                    r"SOFTWARE\Game Service",
                    Confidence::High,
                    "the program's own key",
                ),
                folder(r"C:\Program Files\Game Service", Confidence::High, 30),
            ],
        );
        FakePc {
            programs: vec![
                program("Example Player", "example-player"),
                program("Paper Browser", "PaperSoft Paper-Browser"),
                program("Game Service", "game-service"),
            ],
            apps: vec![package("Vendor.Notes", "Notes")],
            found,
            seen: None,
            stop: None,
            away: None,
            gone: None,
            missing: None,
        }
    }

    impl Inspect for FakePc {
        fn programs(&self, _system: bool) -> Vec<Program> {
            self.programs
                .iter()
                .filter(|p| !self.done(&format!("wait {}", p.display_name)))
                .filter(|p| !self.removed(&own_entry(p)))
                .cloned()
                .collect()
        }
        fn store_apps(&self) -> Result<Vec<Package>> {
            Ok(self.apps.clone())
        }
        fn target(&self, program: &Program) -> ScanTarget {
            let mut t = scanner::name_target(&program.display_name, program.publisher.as_deref());
            t.registry = Some((program.registry_key.clone(), program.source));
            t.install_location = scanner::recorded_install_folder(program);
            t
        }
        fn target_by_name(&self, name: &str, publisher: Option<&str>) -> ScanTarget {
            scanner::name_target(name, publisher)
        }
        fn scan(&self, target: &ScanTarget, installed: bool) -> ScanReport {
            let mut items: Vec<Leftover> = self
                .found
                .get(&target.display_name)
                .into_iter()
                .flatten()
                .filter(|l| !self.removed(l))
                .cloned()
                .collect();
            // Like the engine: a scan as if gone lists the program's own entry.
            if let (false, Some((key, _))) = (installed, &target.registry) {
                if let Some(p) = self.programs(true).iter().find(|p| &p.registry_key == key) {
                    items.push(own_entry(p));
                }
            }
            ScanReport {
                machine_only: false,
                program_name: target.display_name.clone(),
                installed,
                items,
            }
        }
        fn orphans(&self, _programs: &[Program]) -> OrphanReport {
            OrphanReport {
                folders: vec![OrphanFolder {
                    path: PathBuf::from(r"C:\Users\me\AppData\Roaming\OldTool"),
                    size_bytes: 2048,
                    modified: Some("2026-01-02".to_string()),
                }],
                dangling: Vec::new(),
                machine_only: false,
            }
        }
        fn trace(&self, query: &str, programs: &[Program]) -> Result<Vec<HunterMatch>> {
            Ok(programs
                .iter()
                .filter(|p| query.contains(p.id()))
                .map(|p| HunterMatch {
                    program: p.clone(),
                    score: 90,
                    reason: "runs from its install folder".to_string(),
                })
                .collect())
        }
        fn backups(&self) -> Result<Vec<BackupInfo>> {
            Ok(Vec::new())
        }
        fn backups_folder(&self) -> Option<PathBuf> {
            Some(PathBuf::from(r"C:\Users\me\AppData\Local\Oxidize\backups"))
        }
        fn local_appdata(&self) -> Option<PathBuf> {
            None
        }
        fn is_elevated(&self) -> bool {
            false
        }
        fn running(&self) -> Vec<Running> {
            [
                (100, r"C:\Users\me\AppData\Local\ExamplePlayer\player.exe"),
                (200, r"C:\Users\me\AppData\Local\Other\player.exe"),
                (300, r"C:\Games\OldGame\game.exe"),
                (400, r"C:\Program Files\Game Service\service.exe"),
                (500, r"C:\Program Files\WindowsApps\Vendor.Notes\Notes.exe"),
            ]
            .into_iter()
            .map(|(pid, exe)| Running {
                pid,
                exe: PathBuf::from(exe),
            })
            .collect()
        }
        fn machine_dirs(&self) -> Vec<PathBuf> {
            vec![
                PathBuf::from(r"C:\Program Files"),
                PathBuf::from(r"C:\ProgramData"),
            ]
        }
        fn uninstaller_stop(&self, _plan: &UninstallPlan, starts: bool) -> Option<String> {
            starts.then(|| self.stop.clone()).flatten()
        }
        fn uninstaller_missing(&self, _plan: &UninstallPlan) -> Option<String> {
            self.missing.clone()
        }
        fn away(&self, dir: &Path) -> bool {
            self.away
                .as_ref()
                .is_some_and(|drive| dir.starts_with(drive))
        }
        fn there(&self, dir: &Path) -> bool {
            self.gone.as_deref() != Some(dir)
        }
        fn package_stop(&self, _app: &Package) -> Option<String> {
            self.stop.clone()
        }
    }

    /// Writes down what it is asked to do and does none of it. A machine-wide
    /// item fails as it would without administrator rights.
    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
        /// The uninstaller is still running when the wait ends.
        never_ends: bool,
        /// The uninstaller's file is not there.
        missing: bool,
        /// Processes that stay when they are asked to close.
        stays: Vec<u32>,
        /// What is installed when a removal starts. Set, the removal is the real one.
        now: Option<crate::scanner::again::Installed>,
    }

    impl Recorder {
        fn log(&self, call: String) {
            self.calls.lock().unwrap().push(call);
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Remove for Recorder {
        fn uninstall(&self, plan: &UninstallPlan) -> Result<Ran> {
            if self.missing {
                bail!("{}: setup.exe", crate::uninstall::UNINSTALLER_MISSING);
            }
            self.log(format!("uninstall {}", plan.display()));
            if self.never_ends {
                return Ok(Ran::noted(
                    "is still running after 30 minutes",
                    false,
                    Vec::new(),
                ));
            }
            Ok(Ran::noted("exited with code 0", true, Vec::new()))
        }
        fn wait_until_gone(
            &self,
            program: &Program,
            _plan: &UninstallPlan,
            _started: &Started,
        ) -> Done {
            self.log(format!("wait {}", program.display_name));
            Done::Gone
        }
        fn remove_app(
            &self,
            app: &Package,
            before: &mut dyn FnMut() -> Result<()>,
        ) -> Result<bool> {
            before()?;
            self.log(format!("remove app {}", app.family_name));
            Ok(true)
        }
        fn close(&self, procs: &[Running]) -> Vec<Closed> {
            let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
            self.log(format!("close {}", pids.join(",")));
            procs
                .iter()
                .map(|p| Closed {
                    pid: p.pid,
                    exe: p.exe.display().to_string(),
                    how: if self.stays.contains(&p.pid) {
                        complete::CloseHow::Running
                    } else {
                        complete::CloseHow::Closed
                    },
                    error: None,
                    windowless: self.stays.contains(&p.pid),
                })
                .collect()
        }
        fn remove_items(
            &self,
            items: &[Leftover],
            label: &str,
            backup: bool,
        ) -> Result<DeletionOutcome> {
            for l in items {
                self.log(format!("remove {}", l.path));
            }
            if let Some(now) = &self.now {
                let ctx = crate::safety::SafetyContext {
                    dry_run: false,
                    make_backups: backup,
                    keep_emptied_parents: true,
                };
                return crate::safety::remove_as_shown(items, label, &ctx, None, &|| {
                    Ok(now.clone())
                });
            }
            let denied = |l: &Leftover| l.hive == Some(Hive::LocalMachine);
            let failed = items.iter().filter(|l| denied(l)).count();
            Ok(DeletionOutcome {
                attempted: items.len(),
                deleted: items.len() - failed,
                failed,
                backup_name: backup.then(|| format!("2026-10-10_150000_{label}")),
                permanent: !backup,
                items: items
                    .iter()
                    .map(|l| ItemOutcome {
                        path: l.path.clone(),
                        kind: l.kind,
                        status: if denied(l) {
                            ItemStatus::Failed("access denied".to_string())
                        } else {
                            ItemStatus::Removed
                        },
                    })
                    .collect(),
                ..DeletionOutcome::default()
            })
        }
    }

    /// A client on the other end of an in-memory stdio pipe.
    struct Session {
        write: WriteHalf<DuplexStream>,
        lines: Lines<BufReader<ReadHalf<DuplexStream>>>,
        server: tokio::task::JoinHandle<()>,
        next_id: u64,
    }

    impl Session {
        async fn open(server: Server) -> (Session, Value) {
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            let server = tokio::spawn(async move {
                if let Ok(running) = server.serve(theirs).await {
                    let _ = running.waiting().await;
                }
            });
            let (read, write) = tokio::io::split(ours);
            let mut session = Session {
                write,
                lines: BufReader::new(read).lines(),
                server,
                next_id: 0,
            };
            let init = session
                .request(
                    "initialize",
                    json!({
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "1" },
                    }),
                )
                .await;
            session
                .send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                .await;
            (session, init)
        }

        async fn send(&mut self, message: Value) {
            let line = format!("{message}\n");
            self.write.write_all(line.as_bytes()).await.unwrap();
        }

        /// Send a request and return the whole answer to it.
        async fn request(&mut self, method: &str, params: Value) -> Value {
            self.next_id += 1;
            let id = self.next_id;
            self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
                .await;
            loop {
                let line = tokio::time::timeout(Duration::from_secs(20), self.lines.next_line())
                    .await
                    .expect("an answer in time")
                    .unwrap()
                    .expect("the server is still there");
                let answer: Value = serde_json::from_str(&line).expect("one JSON message a line");
                if answer["id"] == json!(id) {
                    return answer;
                }
            }
        }

        /// Call a tool and return its result.
        async fn call(&mut self, tool: &str, arguments: Value) -> Value {
            let answer = self
                .request(
                    "tools/call",
                    json!({ "name": tool, "arguments": arguments }),
                )
                .await;
            assert!(answer.get("error").is_none(), "{answer}");
            answer["result"].clone()
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    fn server_on(pc: FakePc) -> (Server, Arc<Recorder>) {
        server_with(pc, Recorder::default())
    }

    fn server_with(mut pc: FakePc, recorder: Recorder) -> (Server, Arc<Recorder>) {
        let recorder = Arc::new(recorder);
        pc.seen = Some(Arc::clone(&recorder));
        let remove: Arc<dyn Remove> = recorder.clone();
        (Server::new(Arc::new(pc), remove), recorder)
    }

    fn plan_id(plan: &Value) -> Value {
        let id = plan["structuredContent"]["plan_id"].clone();
        assert!(id.is_string(), "{plan}");
        id
    }

    #[tokio::test]
    async fn the_handshake_names_the_server_and_offers_tools() {
        let (server, _) = server_on(pc());
        let (_session, init) = Session::open(server).await;
        let result = &init["result"];
        assert_eq!(result["protocolVersion"], "2025-11-25", "{init}");
        assert_eq!(result["serverInfo"]["name"], "oxidize");
        assert_eq!(result["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        assert!(result["capabilities"]["tools"].is_object(), "{init}");
        assert!(result["instructions"]
            .as_str()
            .unwrap()
            .contains("apply_removal_plan"));
    }

    #[tokio::test]
    async fn tools_are_listed_with_their_arguments_and_hints() {
        let (server, _) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let answer = session.request("tools/list", json!({})).await;
        let tools = answer["result"]["tools"]
            .as_array()
            .expect("a list")
            .clone();
        let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "apply_removal_plan",
                "find_orphans",
                "list_backups",
                "list_programs",
                "plan_removal",
                "scan_leftovers",
                "trace",
            ]
        );
        for tool in &tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
            assert!(!tool["description"].as_str().unwrap().is_empty());
            let read_only = tool["annotations"]["readOnlyHint"] == json!(true);
            assert_eq!(read_only, tool["name"] != "apply_removal_plan", "{tool}");
        }
        let plan = tools.iter().find(|t| t["name"] == "plan_removal").unwrap();
        assert_eq!(plan["inputSchema"]["required"], json!(["programs"]));
        let apply = tools
            .iter()
            .find(|t| t["name"] == "apply_removal_plan")
            .unwrap();
        assert_eq!(apply["annotations"]["destructiveHint"], true);
        assert_eq!(apply["inputSchema"]["required"], json!(["plan_id"]));
    }

    #[test]
    fn plan_removal_says_a_plan_without_a_backup_is_permanent() {
        let plan = Server::tool_router()
            .list_all()
            .into_iter()
            .find(|t| t.name == "plan_removal")
            .unwrap();
        // The macro joins the doc lines with newlines.
        let d = plan
            .description
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!d.contains("and then the removal is permanent"), "{d}");
        assert!(d.contains("without one, the removal is permanent"), "{d}");
    }

    #[tokio::test]
    async fn reading_tools_answer_with_the_command_lines_json_and_change_nothing() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;

        let list = session
            .call("list_programs", json!({ "filter": "player" }))
            .await;
        let rows = list["structuredContent"]["programs"].as_array().unwrap();
        let names: Vec<&str> = rows
            .iter()
            .map(|r| r["display_name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["Example Player"]);
        assert_eq!(rows[0]["kind"], "program");
        // The text is the same JSON, for clients that read only text.
        let text: Value =
            serde_json::from_str(list["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text, list["structuredContent"]);

        let apps = session
            .call("list_programs", json!({ "store": true }))
            .await;
        assert_eq!(apps["structuredContent"]["programs"][0]["kind"], "store");

        let scan = session
            .call("scan_leftovers", json!({ "program": "Example" }))
            .await;
        let report = &scan["structuredContent"];
        assert_eq!(report["program_name"], "Example Player");
        assert_eq!(report["installed"], true);
        assert_eq!(report["items"][0]["confidence"], "High");
        assert_eq!(report["items"][0]["reason"], "named after the program");
        assert_eq!(report["items"][2]["confidence"], "Medium");

        let gone = session
            .call("scan_leftovers", json!({ "program": "OldGame" }))
            .await;
        assert_eq!(gone["structuredContent"]["installed"], false);

        let orphans = session.call("find_orphans", json!({})).await;
        assert_eq!(
            orphans["structuredContent"]["folders"][0]["size_bytes"],
            2048
        );

        let traced = session
            .call(
                "trace",
                json!({ "query": r"C:\Apps\example-player\player.exe" }),
            )
            .await;
        assert_eq!(
            traced["structuredContent"]["matches"][0]["name"],
            "Example Player"
        );

        let backups = session.call("list_backups", json!({})).await;
        assert_eq!(backups["structuredContent"]["backups"], json!([]));

        let plan = session
            .call("plan_removal", json!({ "programs": ["Example"] }))
            .await;
        plan_id(&plan);

        assert!(recorder.calls().is_empty(), "{:?}", recorder.calls());
    }

    #[tokio::test]
    async fn an_unclear_name_is_a_tool_error_the_assistant_can_read() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let result = session
            .call("plan_removal", json!({ "programs": ["r"] }))
            .await;
        assert_eq!(result["isError"], true, "{result}");
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("Example Player") && text.contains("Paper Browser"),
            "{text}"
        );
        assert!(recorder.calls().is_empty());
    }

    #[tokio::test]
    async fn a_plan_lists_exactly_what_goes_and_the_command_that_does_the_same() {
        let (server, _) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let result = session
            .call(
                "plan_removal",
                json!({ "programs": ["Example", "OldGame"], "silent": true }),
            )
            .await;
        let plan = &result["structuredContent"];
        let steps = plan["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 2, "{plan}");
        assert_eq!(steps[0]["kind"], "program");
        assert_eq!(
            steps[0]["uninstaller"],
            r"C:\Apps\example-player\uninstall.exe /S"
        );
        // Installed for this user only with nothing machine-wide: Oxidize
        // removes it alone, its uninstall entry included.
        assert_eq!(
            steps[0]["uninstaller_step"],
            json!({
                "action": "skip",
                "reason": "installed for this user only; Oxidize removes all of it"
            })
        );
        // High only by default: the Medium temp folder stays.
        let paths: Vec<&str> = steps[0]["leftovers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            paths,
            [
                r"C:\Users\me\AppData\Local\ExamplePlayer",
                r"HKCU\Software\Example Studio",
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\example-player",
            ]
        );
        assert_eq!(steps[0]["bytes"], 900);
        assert_eq!(steps[1]["kind"], "leftovers");
        assert_eq!(
            plan["commands"],
            json!([
                "oxidize uninstall \"Example Player\" --silent",
                "oxidize scan \"OldGame\" --remove"
            ])
        );
        assert_eq!(plan["leftovers"], 4);
        assert_eq!(plan["bytes"], 970);
        assert!(plan["how"].as_str().unwrap().starts_with("Running copies"));
        assert_eq!(plan["needs_admin"], false);
        // No backup unless the plan asks for one, and the plan says so.
        assert_eq!(plan["backup"], false);
        assert_eq!(plan["permanent"], true);
        assert_eq!(plan["backup_folder"], Value::Null);
        assert!(plan["how"].as_str().unwrap().contains("permanently"));

        let kept = session
            .call(
                "plan_removal",
                json!({ "programs": ["Example", "OldGame"], "silent": true, "backup": true }),
            )
            .await;
        let kept = &kept["structuredContent"];
        assert_eq!(kept["backup"], true);
        assert_eq!(kept["permanent"], false);
        assert_eq!(
            kept["backup_folder"],
            r"C:\Users\me\AppData\Local\Oxidize\backups"
        );
        assert_eq!(
            kept["commands"],
            json!([
                "oxidize uninstall \"Example Player\" --silent --backup",
                "oxidize scan \"OldGame\" --remove --backup"
            ])
        );

        let medium = session
            .call(
                "plan_removal",
                json!({ "programs": ["Example"], "level": "medium" }),
            )
            .await;
        assert_eq!(medium["structuredContent"]["leftovers"], 4);
        assert_eq!(
            medium["structuredContent"]["commands"],
            json!(["oxidize uninstall \"Example Player\" --medium"])
        );
    }

    #[tokio::test]
    async fn applying_a_plan_does_exactly_what_it_showed_once() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call("plan_removal", json!({ "programs": ["Example"] }))
            .await;
        let id = plan_id(&plan);
        assert!(recorder.calls().is_empty());

        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        assert_ne!(done["isError"], true, "{done}");
        // What runs from its folder closes first; its uninstaller is skipped
        // and the entry goes with the leftovers.
        assert_eq!(
            recorder.calls(),
            [
                "close 100",
                r"remove C:\Users\me\AppData\Local\ExamplePlayer",
                r"remove HKCU\Software\Example Studio",
                r"remove HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\example-player",
            ]
        );
        let step = &done["structuredContent"]["steps"][0];
        assert_eq!(step["still_installed"], false, "{step}");
        assert_eq!(step["failed"], false, "{step}");
        assert!(step["uninstaller"]
            .as_str()
            .unwrap()
            .starts_with("not started, installed for this user only"));
        assert_eq!(
            step["closed"],
            json!([{ "pid": 100, "exe": r"C:\Users\me\AppData\Local\ExamplePlayer\player.exe", "how": "closed" }])
        );
        assert_eq!(step["removal"]["removed"], 3);
        // Planned without a backup: nothing to restore, and it says so.
        assert_eq!(step["removal"]["permanent"], true, "{step}");
        assert!(step.get("backup").is_none(), "{step}");
        assert!(step.get("restore_command").is_none(), "{step}");
        assert_eq!(done["structuredContent"]["backups"], json!([]));
        // The rescan finds only the Medium folder, below the plan's level.
        let left: Vec<&str> = step["remaining"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["path"].as_str().unwrap())
            .collect();
        assert_eq!(left, [r"C:\Users\me\AppData\Local\Temp\ExamplePlayer"]);
        assert_eq!(step["nothing_left"], true, "{step}");

        let again = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        assert_eq!(again["isError"], true, "{again}");
        assert_eq!(recorder.calls().len(), 4, "a plan runs once");
    }

    #[tokio::test]
    async fn a_plan_made_with_a_backup_keeps_one_and_names_its_restore() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call(
                "plan_removal",
                json!({ "programs": ["Example"], "backup": true }),
            )
            .await;
        let id = plan_id(&plan);
        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        assert_ne!(done["isError"], true, "{done}");
        assert_eq!(recorder.calls().len(), 4, "{:?}", recorder.calls());
        let step = &done["structuredContent"]["steps"][0];
        assert_eq!(step["removal"]["permanent"], false, "{step}");
        assert_eq!(step["backup"], "2026-10-10_150000_Example Player");
        assert_eq!(
            step["restore_command"],
            "oxidize restore \"2026-10-10_150000_Example Player\""
        );
        assert_eq!(
            done["structuredContent"]["backups"],
            json!(["2026-10-10_150000_Example Player"])
        );
    }

    #[tokio::test]
    async fn a_plan_names_why_the_protected_list_would_stop_an_uninstaller() {
        let stop = r"The uninstaller was not started: C:\Apps\game-service holds or lies in C:\Apps\game-service\Saves, which is on the protected list";
        let mut machine = pc();
        machine.stop = Some(stop.to_string());
        let (server, recorder) = server_on(machine);
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call(
                "plan_removal",
                json!({ "programs": ["Game Service", "Example", "OldGame", "Notes"] }),
            )
            .await;
        let steps = &plan["structuredContent"]["steps"];
        // A Store app is asked as its removal asks.
        assert_eq!(steps[2]["kind"], "store", "{plan}");
        assert_eq!(steps[2]["would_stop"], stop, "{plan}");
        let steps = json!([&steps[0], &steps[1], &steps[3]]);
        // Its uninstaller would run, so the plan says what the run would stop with.
        assert_eq!(steps[0]["uninstaller_step"]["action"], "run", "{plan}");
        assert_eq!(steps[0]["would_stop"], stop, "{plan}");
        // One Oxidize removes alone starts no uninstaller, so nothing stops it.
        assert_eq!(steps[1]["uninstaller_step"]["action"], "skip", "{plan}");
        assert_eq!(steps[1].get("would_stop"), Some(&Value::Null), "{plan}");
        // Leftovers by name have no uninstaller at all.
        assert!(steps[2].get("would_stop").is_none(), "{plan}");
        assert!(recorder.calls().is_empty());

        // Nothing on the list: the field is there and empty.
        let (server, _) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call(
                "plan_removal",
                json!({ "programs": ["Game Service", "Notes"] }),
            )
            .await;
        for step in plan["structuredContent"]["steps"].as_array().unwrap() {
            assert_eq!(step.get("would_stop"), Some(&Value::Null), "{plan}");
        }
    }

    #[tokio::test]
    async fn an_item_that_needs_administrator_rights_comes_back_with_the_command_for_it() {
        let (server, _) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call("plan_removal", json!({ "programs": ["Game Service"] }))
            .await;
        assert_eq!(plan["structuredContent"]["needs_admin"], true, "{plan}");
        let id = plan_id(&plan);

        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        let result = &done["structuredContent"];
        assert_eq!(result["failed"], 1, "{done}");
        let step = &result["steps"][0];
        assert_eq!(step["failed"], true);
        assert_eq!(step["removal"]["items"][0]["status"], "failed");
        assert_eq!(step["removal"]["items"][0]["error"], "access denied");
        assert_eq!(step["needs_admin"], true);
        assert_eq!(
            step["admin_command"],
            "oxidize scan \"Game Service\" --remove --elevate"
        );
    }

    #[tokio::test]
    async fn only_a_plan_made_in_this_session_can_be_applied() {
        let (first, _) = server_on(pc());
        let (mut planning, _) = Session::open(first).await;
        let plan = planning
            .call("plan_removal", json!({ "programs": ["Paper Browser"] }))
            .await;
        let id = plan_id(&plan);

        let (second, recorder) = server_on(pc());
        let (mut other, _) = Session::open(second).await;
        for plan_id in [id, json!("plan-1"), json!("")] {
            let result = other
                .call("apply_removal_plan", json!({ "plan_id": plan_id }))
                .await;
            assert_eq!(result["isError"], true, "{result}");
        }
        assert!(recorder.calls().is_empty());
    }

    #[tokio::test]
    async fn a_store_app_and_leftovers_by_name_take_the_same_path() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call("plan_removal", json!({ "programs": ["Notes", "OldGame"] }))
            .await;
        assert_eq!(plan["structuredContent"]["steps"][0]["kind"], "store");
        assert_eq!(
            plan["structuredContent"]["commands"],
            json!([
                "oxidize uninstall \"Notes\"",
                "oxidize scan \"OldGame\" --remove"
            ])
        );
        let id = plan_id(&plan);
        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        // The app's windows are asked to close before Windows removes it.
        assert_eq!(
            recorder.calls(),
            [
                "close 500",
                "remove app Vendor.Notes_8wekyb3d8bbwe",
                "close 300",
                r"remove C:\Games\OldGame",
            ]
        );
        assert_eq!(
            done["structuredContent"]["steps"][0]["closed"][0]["pid"], 500,
            "{done}"
        );
    }

    #[test]
    fn a_program_installed_between_plan_and_removal_keeps_the_vendors_folder() {
        use crate::scanner::again::{Installed, Seen};
        let base = crate::backup::TestDir::new("oxidize_mcp_changed");
        let vendor = base.join("Corvane");
        std::fs::create_dir_all(vendor.join("Glide")).unwrap();
        let then = Installed {
            programs: Vec::new(),
            apps: Some(Vec::new()),
        };
        let target = scanner::name_target("Corvane Glide", Some("Corvane"));
        let mut item = folder(&vendor.to_string_lossy(), Confidence::High, 10);
        item.seen = Some(Arc::new(Seen::of_scan(&target, then.clone())));
        for (moved_in, stays) in [(true, true), (false, false)] {
            let mut machine = pc();
            machine
                .found
                .insert("Corvane Glide".to_string(), vec![item.clone()]);
            let mut quill = program("Quill", "quill");
            quill.install_location = Some(vendor.join("Quill").to_string_lossy().into_owned());
            let mut now = then.clone();
            now.programs.extend(moved_in.then_some(quill));
            let recorder = Arc::new(Recorder {
                now: Some(now),
                ..Recorder::default()
            });
            machine.seen = Some(Arc::clone(&recorder));
            let asked = json!({ "programs": ["Corvane Glide"] });
            let plan = make_plan(&machine, &serde_json::from_value(asked).unwrap()).unwrap();
            let done = apply(&machine, &*recorder, "plan-1", &plan, Vec::new());
            let step = &done["steps"][0];
            assert_eq!(vendor.is_dir(), stays, "{done}");
            let status = if stays { "changed" } else { "removed" };
            assert_eq!(step["removal"]["items"][0]["status"], status, "{step}");
            assert_eq!(step["failed"], false, "{step}");
            assert_eq!(step["nothing_left"], !stays, "{step}");
        }
    }

    #[tokio::test]
    async fn a_machine_wide_program_runs_its_uninstaller_once_its_processes_closed() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call("plan_removal", json!({ "programs": ["Game Service"] }))
            .await;
        let planned = &plan["structuredContent"]["steps"][0];
        assert_eq!(
            planned["uninstaller_step"],
            // Planned without `silent`, so the recorded quiet command is not used.
            json!({ "action": "run", "silent": false, "reason": "owns something machine-wide" }),
            "{planned}"
        );
        let id = plan_id(&plan);
        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        assert_eq!(
            recorder.calls(),
            [
                "close 400",
                r"uninstall C:\Apps\game-service\uninstall.exe",
                "wait Game Service",
                r"remove HKLM\SOFTWARE\Game Service",
                r"remove C:\Program Files\Game Service",
                r"remove HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\game-service",
            ]
        );
        let step = &done["structuredContent"]["steps"][0];
        assert_eq!(step["still_installed"], false, "{step}");
        // The machine key needed administrator rights and stayed.
        assert_eq!(step["nothing_left"], false, "{step}");
        assert_eq!(step["remaining"][0]["path"], r"HKLM\SOFTWARE\Game Service");
    }

    #[tokio::test]
    async fn an_uninstaller_still_running_keeps_its_leftovers() {
        let recorder = Recorder {
            never_ends: true,
            ..Recorder::default()
        };
        let (server, recorder) = server_with(pc(), recorder);
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call("plan_removal", json!({ "programs": ["Game Service"] }))
            .await;
        let id = plan_id(&plan);
        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        assert_eq!(
            recorder.calls(),
            ["close 400", r"uninstall C:\Apps\game-service\uninstall.exe"]
        );
        let step = &done["structuredContent"]["steps"][0];
        assert_eq!(step["uninstaller"], "is still running after 30 minutes");
        assert_eq!(step["still_installed"], true, "{step}");
        assert_eq!(step["failed"], true, "{step}");
        assert!(step.get("backup").is_none(), "{step}");
    }

    #[tokio::test]
    async fn a_wait_that_ran_out_leaves_the_later_steps_untouched() {
        let recorder = Recorder {
            never_ends: true,
            ..Recorder::default()
        };
        let (server, recorder) = server_with(pc(), recorder);
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call(
                "plan_removal",
                json!({ "programs": ["Game Service", "Notes"] }),
            )
            .await;
        let id = plan_id(&plan);
        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        // Nothing of Notes was asked for after the wait for the first uninstaller ran out.
        assert_eq!(
            recorder.calls(),
            ["close 400", r"uninstall C:\Apps\game-service\uninstall.exe"]
        );
        let result = &done["structuredContent"];
        assert_eq!(result["steps"].as_array().unwrap().len(), 1, "{result}");
        assert_eq!(result["steps"][0]["failed"], true, "{result}");
        let untouched = result["untouched"].as_array().unwrap();
        assert_eq!(untouched.len(), 1, "{result}");
        assert_eq!(untouched[0]["program"]["display_name"], "Notes", "{result}");
    }

    #[tokio::test]
    async fn a_program_on_a_drive_that_is_not_there_loses_nothing() {
        // The drive is not there when planned, or goes before the plan is carried out.
        for (planned_away, applied_away) in [(true, true), (false, true), (false, false)] {
            let on_drive = |away: bool| {
                let mut pc = pc();
                pc.programs[0].install_location = Some(r"E:\Apps\Example Player".to_string());
                pc.away = away.then(|| PathBuf::from(r"E:\"));
                pc
            };
            let asked = serde_json::from_value(json!({ "programs": ["Example Player"] })).unwrap();
            let plan = make_plan(&on_drive(planned_away), &asked).unwrap();
            let shown = plan_json("1", &plan, &on_drive(planned_away));
            let step = &shown["steps"][0];
            assert_eq!(step["uninstaller_step"]["action"], "skip", "{step}");
            if planned_away {
                assert_eq!(step["would_stop"], complete::DRIVE_AWAY);
                assert_eq!(step["leftovers"], json!([]));
            }

            let recorder = Arc::new(Recorder::default());
            let mut machine = on_drive(applied_away);
            machine.seen = Some(recorder.clone());
            let done = apply(&machine, recorder.as_ref(), "1", &plan, Vec::new());
            let step = &done["steps"][0];
            if applied_away {
                assert!(recorder.calls().is_empty(), "{:?}", recorder.calls());
                assert_eq!(step["error"], complete::DRIVE_AWAY);
                assert_eq!(step["failed"], true);
                assert_eq!(step["still_installed"], true);
            } else {
                assert_eq!(step["still_installed"], false, "{step}");
            }
        }
    }

    #[test]
    fn a_program_nobody_can_place_goes_only_by_its_uninstaller() {
        const GAME: &str = r"D:\Games\Example Player";
        let bundle = r#""C:\Users\me\AppData\Local\Package Cache\{1}\setup.exe" /uninstall"#;
        let link = r"C:\Launcher\launcher.exe launcher://uninstall/1";
        for (command, folder) in [(bundle, None), (link, None), (link, Some(GAME))] {
            let machine = |gone: bool| {
                let mut pc = pc();
                let p = &mut pc.programs[0];
                p.uninstall_string = Some(command.to_string());
                p.quiet_uninstall_string = None;
                p.install_location = folder.map(str::to_string);
                pc.gone = gone.then(|| PathBuf::from(GAME));
                pc
            };
            let asked = serde_json::from_value(json!({ "programs": ["Example Player"] })).unwrap();
            let plan = make_plan(&machine(true), &asked).unwrap();
            let shown = plan_json("1", &plan, &machine(true));
            let step = &shown["steps"][0]["uninstaller_step"];
            assert_eq!(step["action"], "run", "{command} {folder:?}: {step}");

            // Its uninstaller is missing, so nothing goes.
            let recorder = Arc::new(Recorder {
                missing: true,
                ..Recorder::default()
            });
            let mut now = machine(true);
            now.seen = Some(recorder.clone());
            let done = apply(&now, recorder.as_ref(), "1", &plan, Vec::new());
            let went = |c: &String| c.starts_with("remove");
            assert!(!recorder.calls().iter().any(went), "{done}");
            assert_eq!(done["steps"][0]["failed"], true, "{done}");
        }
    }

    #[test]
    fn a_plan_whose_uninstaller_cannot_start_lists_nothing_to_go() {
        let asked = serde_json::from_value(json!({ "programs": ["Example Player"] })).unwrap();
        let step = |missing: Option<&str>| {
            let mut pc = pc();
            let p = &mut pc.programs[0];
            p.uninstall_string = Some(r"C:\Launcher\launcher.exe launcher://uninstall/1".into());
            p.quiet_uninstall_string = None;
            p.install_location = None;
            pc.missing = missing.map(str::to_string);
            let plan = make_plan(&pc, &asked).unwrap();
            plan_json("1", &plan, &pc)["steps"][0].clone()
        };
        let why = "The folder of the game is not there";
        let stopped = step(Some(why));
        assert_eq!(stopped["uninstaller_step"]["action"], "run", "{stopped}");
        assert_eq!(stopped["would_stop"], why);
        assert_eq!(stopped["leftovers"], json!([]));
        let runs = step(None);
        assert_eq!(runs["would_stop"], Value::Null);
        assert_ne!(runs["leftovers"], json!([]));
    }

    #[test]
    fn a_program_whose_uninstaller_cannot_start_is_not_closed() {
        let asked = serde_json::from_value(json!({ "programs": ["Game Service"] })).unwrap();
        let plan = make_plan(&pc(), &asked).unwrap();
        let recorder = Recorder::default();
        let mut now = pc();
        now.missing = Some("its file is gone".to_string());
        let done = apply(&now, &recorder, "1", &plan, Vec::new());
        assert!(recorder.calls().is_empty(), "{:?}", recorder.calls());
        assert_eq!(done["steps"][0]["error"], "its file is gone");
        assert_eq!(done["steps"][0]["still_installed"], true);
    }

    #[test]
    fn a_plan_says_that_the_folder_of_a_program_is_not_there() {
        const HOME: &str = r"D:\Apps\Example Player";
        let asked = serde_json::from_value(json!({ "programs": ["Example Player"] })).unwrap();
        let note = |gone: bool| {
            let mut pc = pc();
            let p = &mut pc.programs[0];
            p.uninstall_string = Some(format!(r#""{HOME}\uninstall.exe" /S"#));
            p.quiet_uninstall_string = None;
            p.install_location = Some(HOME.to_string());
            pc.gone = gone.then(|| PathBuf::from(HOME));
            let plan = make_plan(&pc, &asked).unwrap();
            plan_json("1", &plan, &pc)["steps"][0]["note"].clone()
        };
        let said = note(true);
        assert!(said.as_str().is_some_and(|s| s.contains(HOME)), "{said}");
        assert_eq!(note(false), Value::Null);
    }

    #[test]
    fn an_assistant_gets_no_list_of_files() {
        let mut out = json!({ "items": [{ "path": "x", "own_files_list": ["a", "b"] }] });
        leave_out_lists(&mut out);
        assert_eq!(out, json!({ "items": [{ "path": "x" }] }));
    }

    #[test]
    fn a_plan_says_that_the_uninstaller_may_delete_a_persons_files() {
        let base = crate::backup::TestDir::new("oxidize_plan_own_files");
        let home = base.join("Example Player");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("player.exe"), "x").unwrap();
        let asked = serde_json::from_value(json!({ "programs": ["Example Player"] })).unwrap();
        let note = || {
            let mut pc = pc();
            let p = &mut pc.programs[0];
            p.source.hive = Hive::LocalMachine;
            p.uninstall_string = Some(format!(r#""{}\uninstall.exe" /S"#, home.display()));
            p.quiet_uninstall_string = None;
            p.install_location = Some(home.display().to_string());
            let plan = make_plan(&pc, &asked).unwrap();
            plan_json("1", &plan, &pc)["steps"][0]["note"].clone()
        };
        assert_eq!(note(), Value::Null);
        std::fs::write(home.join("plan.odt"), "x").unwrap();
        let said = note();
        let said = said.as_str().unwrap_or_default();
        assert!(said.contains("such as plan.odt"), "{said}");
        assert!(said.contains(&home.display().to_string()), "{said}");
    }

    #[test]
    fn a_game_that_left_its_folder_after_the_plan_loses_nothing() {
        const GAME: &str = r"D:\Games\Example Player";
        let machine = |gone: bool| {
            let mut pc = pc();
            let p = &mut pc.programs[0];
            p.uninstall_string = Some(r"C:\Launcher\launcher.exe launcher://uninstall/1".into());
            p.quiet_uninstall_string = None;
            p.install_location = Some(GAME.to_string());
            pc.gone = gone.then(|| PathBuf::from(GAME));
            pc
        };
        let asked = serde_json::from_value(json!({ "programs": ["Example Player"] })).unwrap();
        let plan = make_plan(&machine(false), &asked).unwrap();
        let shown = plan_json("1", &plan, &machine(false));
        assert_eq!(shown["steps"][0]["uninstaller_step"]["action"], "skip");
        let recorder = Arc::new(Recorder::default());
        let mut now = machine(true);
        now.seen = Some(recorder.clone());
        let done = apply(&now, recorder.as_ref(), "1", &plan, Vec::new());
        assert!(recorder.calls().is_empty(), "{:?}", recorder.calls());
        assert_eq!(done["steps"][0]["error"], complete::PLACE_CHANGED);
        assert_eq!(done["steps"][0]["still_installed"], true);
    }

    #[tokio::test]
    async fn a_process_that_stays_stops_its_step_before_anything_is_removed() {
        let recorder = Recorder {
            stays: vec![400, 500, 300],
            ..Recorder::default()
        };
        let (server, recorder) = server_with(pc(), recorder);
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call(
                "plan_removal",
                json!({ "programs": ["Game Service", "Notes", "OldGame"] }),
            )
            .await;
        let id = plan_id(&plan);
        let done = session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        // Asked, never ended, and nothing after the asking ran.
        assert_eq!(recorder.calls(), ["close 400", "close 500", "close 300"]);
        let steps = &done["structuredContent"]["steps"];
        for (i, exe) in ["service.exe", "Notes.exe", "game.exe"].iter().enumerate() {
            let step = &steps[i];
            assert_eq!(step["failed"], true, "{step}");
            assert_eq!(step["closed"][0]["how"], "running", "{step}");
            assert_eq!(
                step["error"],
                format!("{exe} is still running, so nothing was removed. Close it and try again."),
                "{step}"
            );
            assert!(step.get("backup").is_none(), "{step}");
            assert!(step.get("uninstaller").is_none(), "{step}");
        }
    }

    #[tokio::test]
    async fn a_process_outside_the_programs_folders_is_never_closed() {
        let (server, recorder) = server_on(pc());
        let (mut session, _) = Session::open(server).await;
        let plan = session
            .call(
                "plan_removal",
                json!({ "programs": ["Example", "Paper Browser", "OldGame"], "level": "all" }),
            )
            .await;
        let id = plan_id(&plan);
        session
            .call("apply_removal_plan", json!({ "plan_id": id }))
            .await;
        let closed: Vec<String> = recorder
            .calls()
            .into_iter()
            .filter(|c| c.starts_with("close"))
            .collect();
        assert_eq!(closed, ["close 100", "close 300"]);
    }

    #[test]
    fn a_name_with_no_word_to_search_by_is_refused() {
        for name in ["Go", "7z", "Qz"] {
            let params = ScanParams {
                program: name.to_string(),
                publisher: None,
            };
            let error = scan_leftovers(&pc(), params).unwrap_err().to_string();
            assert!(error.contains("no word to search by"), "{name}: {error}");
        }
        let plan = PlanParams {
            programs: vec!["Go".to_string()],
            silent: false,
            level: Level::High,
            backup: false,
        };
        let error = make_plan(&pc(), &plan).unwrap_err().to_string();
        assert!(error.contains("no word to search by"), "{error}");
    }

    #[test]
    fn a_name_with_a_word_or_a_publisher_is_still_scanned() {
        let named = ScanParams {
            program: "Go".to_string(),
            publisher: Some("Example Studio".to_string()),
        };
        assert_eq!(scan_leftovers(&pc(), named).unwrap()["installed"], false);
        let gone = ScanParams {
            program: "OldGame".to_string(),
            publisher: None,
        };
        assert_eq!(scan_leftovers(&pc(), gone).unwrap()["installed"], false);
        let whole = ScanParams {
            program: "Setup".to_string(),
            publisher: None,
        };
        assert_eq!(scan_leftovers(&pc(), whole).unwrap()["installed"], false);
        let installed = ScanParams {
            program: "Example".to_string(),
            publisher: None,
        };
        let report = scan_leftovers(&pc(), installed).unwrap();
        assert_eq!(report["program_name"], "Example Player");
        assert_eq!(report["installed"], true);
    }

    /// The command line each tool does the work of.
    const MIRRORS: &[(&str, &str)] = &[
        ("list_programs", "list --json"),
        ("scan_leftovers", "scan Thing --json"),
        ("find_orphans", "orphans --json"),
        ("trace", "trace thing.exe --json"),
        ("list_backups", "backups --json"),
        ("plan_removal", "uninstall Thing --dry-run --json"),
        ("apply_removal_plan", "uninstall Thing --yes --json"),
    ];

    #[test]
    fn how_a_plan_runs_names_the_emptied_vendor_folder_and_key() {
        // The removal also takes a parent folder or vendor key it leaves empty.
        assert!(
            !HOW_IT_RUNS.ends_with("Nothing else is touched."),
            "{HOW_IT_RUNS}"
        );
        assert!(HOW_IT_RUNS.contains("vendor folder or key the removal leaves empty"));
    }

    #[test]
    fn every_tool_but_one_mirrors_a_command_line_that_changes_nothing() {
        let mut tools: Vec<String> = Server::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        tools.sort_unstable();
        let mut mirrored: Vec<String> = MIRRORS.iter().map(|(t, _)| t.to_string()).collect();
        mirrored.sort_unstable();
        assert_eq!(tools, mirrored, "every tool says what it mirrors");

        let changing: Vec<&str> = MIRRORS
            .iter()
            .filter(|(_, args)| {
                let cli = Cli::try_parse_from(std::iter::once("oxidize").chain(args.split(' ')))
                    .unwrap_or_else(|e| panic!("{args}: {e}"));
                if !cli.changes_nothing() {
                    assert!(!cli.backup && !cli.elevate, "{args}");
                }
                !cli.changes_nothing()
            })
            .map(|(tool, _)| *tool)
            .collect();
        assert_eq!(changing, ["apply_removal_plan"]);
    }

    /// Engine calls that change the machine.
    const ENGINE_CHANGES: &[&str] = &[
        "remove_leftovers",
        "close_processes",
        "TerminateProcess",
        "uninstall::run(",
        "uninstall::start(",
        "remove_package",
        "restore::",
        "delete_backup",
        "relaunch_elevated",
        "delete_service",
        "delete_task",
        "remove_path_entry",
        "delete_key_tree",
        "delete_value",
        "import_registry_file",
        "Command::new",
        "fs::remove",
        "fs::write",
    ];

    #[test]
    fn only_the_remover_reaches_the_engines_removal_and_backs_up_as_the_plan_says() {
        let source = include_str!("mcp.rs");
        let server = &source[..source.find("#[cfg(test)]").unwrap()];
        for call in ENGINE_CHANGES {
            assert!(!server.contains(call), "the server calls {call}");
        }
        assert_eq!(
            server.matches("self.remove").count(),
            1,
            "only apply_removal_plan holds the remover"
        );

        let machine = include_str!("mcp/machine.rs");
        let (reads, removes) = machine.split_once("impl Remove for Remover").unwrap();
        for call in ENGINE_CHANGES {
            assert!(!reads.contains(call), "the reading side calls {call}");
        }
        assert!(removes.contains("make_backups: backup"));
        assert!(!machine.contains("make_backups: true"));
        assert!(!machine.contains("make_backups: false"));
    }

    #[test]
    fn the_assistant_has_no_way_to_change_the_protected_list() {
        for (file, source) in [
            ("mcp.rs", include_str!("mcp.rs")),
            ("mcp/machine.rs", include_str!("mcp/machine.rs")),
        ] {
            let body = source.split("#[cfg(test)]").next().unwrap();
            for call in [
                concat!("protect::", "save"),
                concat!("save", "_to("),
                concat!("try", "_add("),
                concat!("protected", ".remove("),
                concat!("protected", ".add("),
                concat!("protect", "::file_path"),
            ] {
                assert!(!body.contains(call), "{file} can change the list: {call}");
            }
        }
        // The stop names the entry and leaves it to the user; it asks no one to change the list.
        let root = crate::backup::TestDir::new("oxidize_mcp_protect_stop_test");
        let keep = root.join(r"Lumen\Projects");
        std::fs::create_dir_all(&keep).unwrap();
        let list = root.join(r"list\Oxidize\protected.txt");
        std::fs::create_dir_all(list.parent().unwrap()).unwrap();
        std::fs::write(&list, keep.display().to_string()).unwrap();
        crate::clean::protect::use_test_list(&list);
        let stop = crate::uninstall::protected_stop(&[root.join("Lumen")]).expect("a stop");
        let text = stop.0.to_lowercase();
        assert!(
            text.contains(&keep.display().to_string().to_lowercase()),
            "{text}"
        );
        for words in [
            "protected.txt",
            "remove it",
            "take it off",
            "edit",
            "delete the entry",
            "unprotect",
        ] {
            assert!(!text.contains(words), "{words} in {text}");
        }
    }
}
