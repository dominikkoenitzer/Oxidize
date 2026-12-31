//! The "Clean up" tab: analyse, tick, clean, and the protected folders.

use std::path::PathBuf;

use eframe::egui::{self, RichText};

use oxidize::clean::{self, protect, Analysis, Category, Choice, Cleaned, Finding, Places};
use oxidize::model::Confidence;
use oxidize::util;

use super::slate::{self, Slate};
use super::{cell_text, count, fact, primary_button, size_cell, tab_label, Action, Tint};

/// What the tab holds between frames.
pub struct Cleanup {
    /// The last analysis and where it looked.
    pub analysis: Option<(Places, Analysis)>,
    /// The ticked categories.
    pub ticked: Vec<Category>,
    /// The ticked folders of removed programs.
    pub folders: Vec<PathBuf>,
    /// How the last cleaning went.
    pub results: Option<Vec<Cleaned>>,
    pub protected: protect::Protected,
    /// The file the protected list is kept in, or why there is none.
    pub list_file: Result<PathBuf, String>,
    /// This account's own list when the panel shows the signed-in user's instead; its entries hold as well.
    pub own_file: Option<PathBuf>,
    /// The entries of `own_file`, named beside the list without a control.
    pub also_kept: Vec<String>,
    /// Why the protected list could not be read. Until it can, nothing is
    /// analysed, cleaned or written over it: the empty list in its place
    /// protects nothing.
    pub unreadable: Option<String>,
    /// The sentence naming a line of the list that names no folder. The panel still opens; clearing and cleaning refuse until it is mended.
    pub broken: Option<String>,
    /// A sentence for each line whose note behind " #" makes it name another folder; they stop nothing.
    pub note: Vec<String>,
    /// The folder being typed into the protected list.
    pub new_protected: String,
    /// A problem reading or saving the protected list.
    pub protect_error: Option<String>,
    /// The text the protected list refused, and why.
    pub refused: Option<(String, &'static str)>,
    /// The usage traces, cleared apart from the categories.
    pub slate: Slate,
    /// Which of the two shows: the files or the traces.
    pub view: View,
    /// The protected folders in the panel beside the list.
    pub show_protected: bool,
    /// The category the panel beside the list shows.
    pub focus: Option<Category>,
    /// Opens the folder list once, however long, after its row chose folders.
    pub open_folders: bool,
    /// Something runs. The protected list stays as it is until it is done:
    /// a cleaning already under way works from the list it started with.
    pub busy: bool,
    /// The ticked categories are being cleaned; the analysis went with
    /// the work.
    pub cleaning: bool,
    /// Analysis parts still running: the file count and the trace search.
    pub analysis_jobs: u8,
}

/// The two views of the tab, each with its own one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    Files,
    Slate,
}

impl Cleanup {
    /// Anything to show beyond the first explanation: an analysis, traces,
    /// a cleaning under way or the result of one.
    fn has_something(&self) -> bool {
        self.analysis.is_some() || !self.slate.is_empty() || self.results.is_some() || self.cleaning
    }

    /// What stands where the analysis was, while there is none.
    fn without_analysis(&self, busy: bool) -> (String, String) {
        if self.cleaning {
            ("Cleaning...".into(), "Removing what was ticked.".into())
        } else if let Some(results) = &self.results {
            let freed: u64 = results.iter().map(|c| c.freed).sum();
            (
                format!("{} freed", util::human_size(freed)),
                "Analyse again to see what is left.".into(),
            )
        } else {
            self.first_view(busy)
        }
    }

    /// The two lines before anything is analysed, or while it is.
    fn first_view(&self, busy: bool) -> (String, String) {
        if let Some(why) = self.refusal(&Action::Analyse) {
            ("Clean up this PC".into(), why)
        } else if busy {
            (
                "Analysing...".into(),
                "Counting what each category holds.".into(),
            )
        } else {
            (
                "Clean up this PC".into(),
                "Counts what temporary files, caches and Windows' own stores hold. \
                 Nothing is deleted until you choose."
                    .into(),
            )
        }
    }

    /// The tab with the list of the user signed in, and this account's own beside it when that is another file.
    pub fn new() -> Self {
        match protect::panel_list() {
            Ok(lists) => {
                let mut tab = Self::from_file(Ok(lists.shown));
                tab.own_file = lists.own;
                tab.read_own();
                tab
            }
            Err(e) => Self::from_file(Err(e)),
        }
    }

    /// Read the entries of this account's own list again, when the panel shows another one.
    fn read_own(&mut self) {
        self.also_kept = self
            .own_file
            .as_deref()
            .and_then(|f| protect::load_from(f).ok())
            .map(|p| p.entries().to_vec())
            .unwrap_or_default();
    }

    /// The tab with the protected list read from `file`.
    pub fn from_file(file: anyhow::Result<PathBuf>) -> Self {
        let list_file = file.map_err(|e| util::plain_error(e.as_ref()));
        let read = match &list_file {
            Ok(f) => protect::load_from(f).map_err(|e| util::plain_error(e.as_ref())),
            Err(e) => Err(e.clone()),
        };
        let (protected, unreadable) = match read {
            Ok(p) => (p, None),
            Err(e) => (protect::Protected::default(), Some(e)),
        };
        let broken = list_file.as_deref().ok().and_then(broken_line);
        let note = list_file
            .as_deref()
            .map(protect::note_problems)
            .unwrap_or_default();
        Cleanup {
            analysis: None,
            ticked: Vec::new(),
            folders: Vec::new(),
            results: None,
            protected,
            protect_error: unreadable.clone(),
            list_file,
            own_file: None,
            also_kept: Vec::new(),
            unreadable,
            broken,
            note,
            new_protected: String::new(),
            refused: None,
            slate: Slate::default(),
            view: View::Files,
            show_protected: false,
            focus: None,
            open_folders: false,
            busy: false,
            cleaning: false,
            analysis_jobs: 0,
        }
    }

    /// An analysis runs, and not only some other work.
    fn analysing(&self) -> bool {
        self.analysis_jobs > 0
    }

    /// Why `action` cannot run: it needs the protected list, and the list
    /// could not be read.
    pub fn refusal(&self, action: &Action) -> Option<String> {
        let needs_list = matches!(
            action,
            Action::Analyse | Action::FindBuildOutput | Action::Clean(_) | Action::ClearTraces
        );
        let why = self.unreadable.as_ref().filter(|_| needs_list)?;
        Some(format!("Cannot clean up: {why}"))
    }

    /// The protected list can be changed: nothing runs, and what is on
    /// screen is what the file holds.
    fn can_change_list(&self) -> bool {
        !self.busy && self.unreadable.is_none()
    }

    /// Take in a new analysis with the safe set ticked.
    pub fn take_analysis(&mut self, places: Places, analysis: Analysis) {
        let choice = analysis.default_choice();
        self.ticked = choice.categories;
        self.folders = choice.folders;
        self.results = None;
        // The panel opens on the first category that holds something.
        self.focus = analysis
            .findings
            .iter()
            .find(|f| f.bytes > 0 || !f.folders.is_empty())
            .or(analysis.findings.first())
            .map(|f| f.category);
        self.analysis = Some((places, analysis));
    }

    /// Take in the build output looked for after the analysis. With none
    /// to clean, its tick goes.
    pub fn take_build_output(&mut self, found: Finding) {
        let Some((_, analysis)) = &mut self.analysis else {
            return;
        };
        if !found.actionable() {
            self.ticked.retain(|c| *c != found.category);
        }
        match analysis
            .findings
            .iter_mut()
            .find(|f| f.category == found.category)
        {
            Some(f) => *f = found,
            None => analysis.findings.push(found),
        }
    }

    /// A look for build output that was refused or stopped: the tick goes
    /// while the row is still waiting to be looked at.
    pub fn drop_look_tick(&mut self) {
        let waiting = self
            .analysis
            .as_ref()
            .and_then(|(_, analysis)| analysis.finding(Category::BuildOutput))
            .is_some_and(|f| f.skipped);
        if waiting {
            self.ticked.retain(|c| *c != Category::BuildOutput);
        }
    }

    /// What the ticks amount to: only categories that can be cleaned, and
    /// the folders only while their category is ticked.
    pub fn choice(&self) -> Choice {
        match &self.analysis {
            Some((_, a)) => self.choice_in(a),
            None => Choice::default(),
        }
    }

    fn choice_in(&self, a: &Analysis) -> Choice {
        let categories: Vec<Category> = Category::ALL
            .into_iter()
            .filter(|c| self.ticked.contains(c))
            .filter(|c| a.finding(*c).is_some_and(Finding::actionable))
            // The folders of removed programs with every folder unticked
            // would clean nothing under a button that offers to.
            .filter(|c| *c != Category::Orphans || !self.folders.is_empty())
            .collect();
        let folders = if categories.contains(&Category::Orphans) {
            self.folders.clone()
        } else {
            Vec::new()
        };
        Choice {
            categories,
            folders,
            outright: Vec::new(),
        }
    }

    /// Tick or untick the category of `f`. Ticking the folders of removed
    /// programs shows their list, and with none of them ticked takes those
    /// named for one. When there are none the tick stays off, since it would
    /// choose nothing.
    pub fn set(&mut self, f: &Finding, on: bool) {
        let c = f.category;
        self.ticked.retain(|t| *t != c);
        if !on {
            return;
        }
        if c == Category::Orphans {
            self.focus = Some(c);
            self.show_protected = false;
            self.open_folders = true;
            if self.folders.is_empty() {
                self.folders = named_folders(f);
            }
            if self.folders.is_empty() {
                return;
            }
        }
        self.ticked.push(c);
    }

    pub fn set_folder(&mut self, path: &PathBuf, on: bool) {
        self.folders.retain(|p| p != path);
        if on {
            self.folders.push(path.clone());
        }
    }

    /// Everything in the backup `name` is back. A cleaning result that
    /// moved its folders there no longer freed anything, and its Undo has
    /// nothing left to do.
    pub fn restored(&mut self, name: &str) {
        for c in self.results.iter_mut().flatten() {
            if c.backup.as_deref() == Some(name) {
                c.freed = 0;
                c.removed = 0;
                c.backup = None;
                c.notes.push("put back from the backup".to_string());
            }
        }
    }

    pub(crate) fn add_protected(&mut self) {
        let entry = self.new_protected.trim().to_string();
        if entry.is_empty() || !self.can_change_list() {
            return;
        }
        if let Some(why) = protect::panel_refusal(self.own_file.is_none(), &entry) {
            self.refused = Some((self.new_protected.clone(), why));
            return;
        }
        if !self.read_again() {
            return;
        }
        // A refused folder stays in the field, so it can be put right.
        let why = match self.protected.try_add(&entry) {
            Ok(()) => {
                self.save_protected();
                self.new_protected.clear();
                return;
            }
            Err(protect::NotAdded::Empty) => return,
            Err(protect::NotAdded::Listed) => "Already protected.",
            Err(protect::NotAdded::DriveRoot) => "A whole drive cannot be protected.",
            Err(protect::NotAdded::NotFullPath) => "Not a full path, so it would protect nothing.",
        };
        self.refused = Some((self.new_protected.clone(), why));
    }

    fn remove_protected(&mut self, entry: &str) {
        if self.can_change_list() && self.read_again() && self.protected.remove(entry) {
            self.save_protected();
        }
    }

    /// Read the file again right before a change is saved over it, so a line written there since the window read it is kept. False when it cannot be read.
    fn read_again(&mut self) -> bool {
        let Ok(file) = &self.list_file else {
            return false;
        };
        match protect::load_from(file) {
            Ok(list) => {
                self.protected = list;
                self.read_own();
                true
            }
            Err(e) => {
                let why = util::plain_error(e.as_ref());
                self.protect_error = Some(why.clone());
                self.unreadable = Some(why);
                false
            }
        }
    }

    fn save_protected(&mut self) {
        self.protect_error = match &self.list_file {
            Ok(f) => protect::save_to(&self.protected, f)
                .err()
                .map(|e| util::plain_error(e.as_ref())),
            Err(e) => Some(e.clone()),
        };
        // A refusal such as "Already protected." may no longer hold.
        self.refused = None;
        self.broken = self.list_file.as_deref().ok().and_then(broken_line);
        self.note = self
            .list_file
            .as_deref()
            .map(protect::note_problems)
            .unwrap_or_default();
        // An analysis made before the list changed may hold what is now
        // protected; the cleaning checks the list again, but the numbers on
        // screen would be wrong.
        if self.analysis.is_some() {
            self.analysis = None;
            self.results = None;
        }
        self.slate.found = None;
    }

    /// The lines in red under the field: a failed read or save of the list,
    /// then why the list refused the text, while the field still holds it.
    fn protect_lines(&self) -> Vec<&str> {
        let refused = self
            .refused
            .as_ref()
            .filter(|(typed, _)| *typed == self.new_protected)
            .map(|(_, why)| *why);
        self.protect_error
            .as_deref()
            .into_iter()
            .chain(
                self.broken
                    .as_deref()
                    .filter(|b| self.protect_error.as_deref() != Some(*b)),
            )
            .chain(self.note.iter().map(String::as_str))
            .chain(refused)
            .collect()
    }
}

/// The sentence of the first line of the list in `file` that names no folder; a file that cannot be read is told apart, as `unreadable`.
fn broken_line(file: &std::path::Path) -> Option<String> {
    protect::line_problem(file)
}

/// The question before a cleaning.
pub fn confirm_text(analysis: &Analysis, choice: &Choice, make_backups: bool) -> String {
    let bytes = util::human_size(analysis.chosen_bytes(choice));
    let n = choice.categories.len();
    let what = if n == 1 {
        "1 category".to_string()
    } else {
        format!("{n} categories")
    };
    let mut text = format!("Clean {what}, {bytes}? Deleted files do not go to the Recycle Bin.");
    if choice.categories.contains(&Category::Orphans) && !choice.folders.is_empty() {
        text.push_str(if make_backups {
            " The folders of removed programs go into a backup and can be put back."
        } else {
            " Backups are off, so the folders of removed programs are deleted for good."
        });
    }
    if choice.categories.contains(&Category::BuildOutput) {
        text.push_str(" Build output is deleted for good, without a backup.");
    }
    if choice.categories.contains(&Category::WindowsOld) {
        text.push_str(
            " The previous Windows installation is removed too; after that there is no going back to it.",
        );
        text.push_str(&format!(" {}.", sentence(clean::old_windows::MAY_HOLD)));
    }
    if choice.categories.contains(&Category::ComponentStore) {
        text.push_str(" DISM can take several minutes.");
    }
    text
}

/// The head of the tab: what the open view would clean, its one action,
/// and below it the switch between the files and the traces.
pub fn strip(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &mut Cleanup,
    busy: bool,
    dry_run: bool,
    action: &mut Option<Action>,
) {
    head(ui, t, state, busy, dry_run, action);
}

fn head(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &mut Cleanup,
    busy: bool,
    dry_run: bool,
    action: &mut Option<Action>,
) {
    let analysed = state.has_something();
    let (big, small) = headline(state, state.analysing());
    // The buttons' width on one line, as the last pass laid them out.
    let id = ui.scope_id().with("head_buttons");
    let wanted = ui.data(|d| d.get_temp::<f32>(id)).unwrap_or(0.0);
    let mut room = f32::INFINITY;
    let mut width = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(big).size(24.0).color(t.text));
        room = ui.available_width();
        if wanted <= room {
            let row = egui::Layout::right_to_left(egui::Align::Center);
            width = Some(
                ui.with_layout(row, |ui| {
                    buttons(ui, t, state, busy, dry_run, analysed, action)
                })
                .inner,
            );
        }
    });
    // Too wide beside the headline: the buttons take their own lines under it.
    let width = width.unwrap_or_else(|| {
        let lines = egui::Layout::right_to_left(egui::Align::Center).with_main_wrap(true);
        // One row high to start with, so the first row does not centre on the whole panel.
        let row = egui::vec2(ui.available_width(), 34.0);
        ui.allocate_ui_with_layout(row, lines, |ui| {
            buttons(ui, t, state, busy, dry_run, analysed, action)
        })
        .inner
    });
    if width != wanted {
        ui.data_mut(|d| d.insert_temp(id, width));
        if (width <= room) != (wanted <= room) {
            ui.ctx().request_discard("the head buttons moved");
        }
    }
    ui.add(egui::Label::new(RichText::new(small).color(t.weak)).wrap());
    if analysed {
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            for (view, label) in [(View::Files, "Files"), (View::Slate, "Clean slate")] {
                if tab_label(ui, t, state.view == view, label).clicked() {
                    state.view = view;
                }
                ui.add_space(8.0);
            }
        });
    } else {
        ui.add_space(16.0);
    }
    ui.add_space(4.0);
    ui.separator();
}

/// The head's buttons, right to left, and how wide they are on one line.
fn buttons(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &mut Cleanup,
    busy: bool,
    dry_run: bool,
    analysed: bool,
    action: &mut Option<Action>,
) -> f32 {
    let tall = egui::vec2(0.0, 34.0);
    let mut widths = Vec::new();
    if !analysed {
        let analyse = ui
            .add_enabled(!busy, primary_button(t, "Analyse this PC").min_size(tall))
            .on_hover_text("Count what each category holds. Changes nothing.");
        if analyse.clicked() {
            *action = Some(Action::Analyse);
        }
        widths.push(analyse.rect.width());
    } else {
        let main = match state.view {
            View::Files => files_button(ui, t, state, busy, dry_run, action),
            View::Slate => slate::button(ui, t, &state.slate, busy, dry_run, action),
        };
        widths.extend(main.map(|r| r.rect.width()));
        let again = ui
            .add_enabled(!busy, egui::Button::new("Analyse again").min_size(tall))
            .on_hover_text("Count again. Changes nothing.");
        if again.clicked() {
            *action = Some(Action::Analyse);
        }
        widths.push(again.rect.width());
    }
    let protected = state.protected.entries().len();
    let label = format!("Protected folders  {protected}");
    let toggle = ui
        .add(
            egui::Button::new(RichText::new(label).color(t.weak))
                .frame(false)
                .selected(state.show_protected),
        )
        .on_hover_text("Folders and files that are never cleaned or removed, and that keep a program in or around them from being uninstalled");
    if toggle.clicked() {
        state.show_protected = !state.show_protected;
    }
    widths.push(toggle.rect.width());
    let gaps = widths.len().saturating_sub(1) as f32 * ui.spacing().item_spacing.x;
    widths.iter().sum::<f32>() + gaps
}

/// The two lines at the top left: a figure, and what it is.
fn headline(state: &Cleanup, analysing: bool) -> (String, String) {
    match (state.view, &state.analysis) {
        _ if !state.has_something() => state.first_view(analysing),
        // The traces went with a change to the protected list or a failed read.
        (View::Slate, _) if state.slate.is_empty() && !analysing => state.first_view(false),
        (View::Slate, _) => slate::headline(&state.slate),
        (View::Files, None) => state.without_analysis(analysing),
        (View::Files, Some((_, a))) => {
            let choice = state.choice_in(a);
            let n = choice.categories.len();
            if n == 0 {
                (
                    "Nothing selected".into(),
                    "Tick a category to clean it.".into(),
                )
            } else {
                (
                    util::human_size(a.chosen_bytes(&choice)),
                    format!(
                        "selected in {} of {}",
                        n,
                        count(a.findings.len(), "category", "categories")
                    ),
                )
            }
        }
    }
}

/// The folders named for a program that was removed. A low one only has no
/// program that claims it, so the user ticks it by hand.
fn named_folders(f: &Finding) -> Vec<PathBuf> {
    f.folders
        .iter()
        .filter(|o| o.confidence <= Confidence::Medium)
        .map(|o| o.path.clone())
        .collect()
}

/// The action of the files view: clean what is ticked.
fn files_button(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &Cleanup,
    busy: bool,
    dry_run: bool,
    action: &mut Option<Action>,
) -> Option<egui::Response> {
    let (_, analysis) = state.analysis.as_ref()?;
    let choice = state.choice_in(analysis);
    let bytes = util::human_size(analysis.chosen_bytes(&choice));
    let n = choice.categories.len();
    let label = match (n, dry_run) {
        (0, _) => "Clean".to_string(),
        (_, true) => format!("Preview cleaning {bytes}"),
        (_, false) => format!("Clean {bytes}"),
    };
    let response = ui.add_enabled(
        !busy && n > 0,
        primary_button(t, &label).min_size(egui::vec2(150.0, 34.0)),
    );
    if response.clicked() {
        *action = Some(Action::Clean(choice));
    }
    Some(response)
}

/// The tab's main area: the open view.
pub fn view(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &mut Cleanup,
    busy: bool,
    action: &mut Option<Action>,
) {
    egui::ScrollArea::vertical()
        .id_salt("cleanup_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if !state.has_something() {
                if !state.analysing() {
                    what_it_counts(ui, t);
                }
                return;
            }
            if state.view == View::Slate {
                slate::body(ui, t, &state.slate);
                return;
            }
            if let Some(results) = &state.results {
                show_results(ui, t, results, busy, action);
                ui.add_space(12.0);
                ui.separator();
            }
            // Taken for the frame and put back, so the analysis is not copied.
            let Some((places, analysis)) = state.analysis.take() else {
                return;
            };
            ui.add_space(4.0);
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for f in &analysis.findings {
                    category_row(ui, t, state, f, busy, action);
                }
            });
            ui.add_space(16.0);
            state.analysis = Some((places, analysis));
        });
}

/// The panel beside the list: the category in focus, what Clean slate
/// clears, or the protected folders when asked for or before an analysis.
/// `make_backups` is the window's backup setting.
pub fn side(ui: &mut egui::Ui, t: &Tint, state: &mut Cleanup, make_backups: bool) {
    let analysed = state.has_something();
    if state.show_protected || !analysed {
        protected_panel(ui, t, state);
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt("cleanup_side")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if state.view == View::Slate {
                slate::about(ui, t);
                return;
            }
            let Some((places, analysis)) = state.analysis.take() else {
                let (_, line) = state.without_analysis(state.analysing());
                ui.label(RichText::new(line).color(t.weak));
                return;
            };
            let found = state
                .focus
                .and_then(|c| analysis.findings.iter().find(|f| f.category == c));
            match found {
                Some(f) => category_detail(ui, t, state, f, analysis.elevated, make_backups),
                None => {
                    ui.label(RichText::new("Pick a category to see what it holds.").color(t.weak));
                }
            }
            state.analysis = Some((places, analysis));
        });
}

/// Before the first analysis: what will be counted, in the order the rows
/// will show.
fn what_it_counts(ui: &mut egui::Ui, t: &Tint) {
    ui.add_space(8.0);
    ui.label(RichText::new("What it looks at").color(t.text));
    ui.add_space(4.0);
    let slate = (
        "Clean slate",
        "recent files, jump lists and histories Windows keeps; the files stay",
    );
    egui::Grid::new("what_it_counts")
        .num_columns(2)
        .min_col_width(240.0)
        .spacing(egui::vec2(24.0, 8.0))
        .show(ui, |ui| {
            let rows = Category::ALL
                .iter()
                .map(|c| (c.title(), c.about()))
                .chain(std::iter::once(slate));
            for (title, about) in rows {
                ui.label(RichText::new(title).color(t.text));
                ui.add(egui::Label::new(RichText::new(about).color(t.weak)).wrap());
                ui.end_row();
            }
        });
    ui.add_space(10.0);
    ui.label(RichText::new("Protected folders are left alone.").color(t.weak));
}

/// The size a category row shows: what cleaning it would free. For the
/// folders of removed programs that is the ticked ones, not every folder
/// no program claims.
fn shown_bytes(state: &Cleanup, f: &Finding) -> u64 {
    match f.category {
        Category::Orphans => f
            .folders
            .iter()
            .filter(|o| state.folders.contains(&o.path))
            .map(|o| o.bytes)
            .sum(),
        _ => f.bytes,
    }
}

/// The notes of a category as one line. The one that says the size comes
/// afterwards is left to the size column, which says it already.
fn notes_line(f: &Finding) -> Option<String> {
    let notes: Vec<&str> = f
        .notes
        .iter()
        .map(String::as_str)
        .filter(|n| f.size_known || !n.contains("measured"))
        .collect();
    (!notes.is_empty()).then(|| notes.join("  \u{b7}  "))
}

/// `text` with a capital first letter, for a line that stands alone.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The height of a category's row.
const ROW_HEIGHT: f32 = 34.0;

/// One category on one line, like a program in the table: its tick, its
/// title and its size. A click shows it in the panel beside the list.
/// Ticking a category the analysis did not look into looks into it.
fn category_row(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &mut Cleanup,
    f: &Finding,
    busy: bool,
    action: &mut Option<Action>,
) {
    let focused = state.focus == Some(f.category);
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), ROW_HEIGHT),
        egui::Sense::click(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, true, focused, f.category.title())
    });
    if response.clicked() {
        state.focus = Some(f.category);
    }
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter_at(rect);
    if focused {
        painter.rect_filled(rect, 4.0, t.selected);
        let mark = egui::Rect::from_min_size(rect.left_top(), egui::vec2(3.0, rect.height()))
            .shrink2(egui::vec2(0.0, 7.0));
        painter.rect_filled(mark, 1.5, t.copper);
    } else if response.hovered() {
        painter.rect_filled(rect, 4.0, t.hover);
    }
    let tick = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 22.0, rect.center().y),
        egui::vec2(20.0, 20.0),
    );
    let mut on = state.ticked.contains(&f.category) && (f.actionable() || f.skipped);
    let mut cell = ui.new_child(egui::UiBuilder::new().max_rect(tick));
    if !(f.actionable() || (f.skipped && !busy)) {
        cell.disable();
    }
    // The title is painted, so the box carries it for a screen reader.
    if cell
        .add(egui::Checkbox::without_text(&mut on))
        .accessible_name(f.category.title())
        .changed()
    {
        state.set(f, on);
        if on && f.skipped {
            *action = Some(Action::FindBuildOutput);
        }
    }
    let font = egui::TextStyle::Body.resolve(ui.style());
    let color = if f.actionable() { t.text } else { t.weak };
    let size = egui::Rect::from_min_max(
        egui::pos2(rect.right() - 160.0, rect.top()),
        egui::pos2(rect.right() - 12.0, rect.bottom()),
    );
    let title = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 44.0, rect.top()),
        egui::pos2(size.left() - 16.0, rect.bottom()),
    );
    cell_text(
        &painter,
        title,
        f.category.title(),
        font.clone(),
        color,
        egui::Align::Min,
    );
    let bytes = shown_bytes(state, f);
    if f.skipped {
        cell_text(
            &painter,
            size,
            "tick to look",
            font,
            t.weak,
            egui::Align::Max,
        );
    } else if !f.size_known && bytes == 0 && f.actionable() {
        cell_text(
            &painter,
            size,
            "measured afterwards",
            font,
            t.weak,
            egui::Align::Max,
        );
    } else if !f.actionable() && bytes == 0 {
        cell_text(
            &painter,
            size,
            f.held_word().unwrap_or("nothing found"),
            font,
            t.weak,
            egui::Align::Max,
        );
    } else {
        size_cell(&painter, t, size, Some(bytes), &font);
    }
}

/// What choosing a category would free, as its row says it.
fn would_free(f: &Finding, bytes: u64) -> String {
    if f.skipped {
        "not looked for yet".to_string()
    } else if bytes > 0 {
        util::human_size(bytes)
    } else if !f.actionable() {
        f.held_word().unwrap_or("nothing found").to_string()
    } else if !f.size_known {
        "measured afterwards".to_string()
    } else {
        util::human_size(bytes)
    }
}

/// The panel for one category: what it is, what it would free, what stays
/// and why, and for the folders of removed programs each folder.
fn category_detail(
    ui: &mut egui::Ui,
    t: &Tint,
    state: &mut Cleanup,
    f: &Finding,
    elevated: bool,
    make_backups: bool,
) {
    ui.spacing_mut().item_spacing.y = 6.0;
    ui.label(RichText::new(f.category.title()).size(18.0).color(t.text));
    ui.add(egui::Label::new(RichText::new(f.category.about()).color(t.weak)).wrap());
    ui.add_space(10.0);
    let bytes = shown_bytes(state, f);
    fact(ui, t, "Would free", &would_free(f, bytes));
    if f.category == Category::Orphans && !f.folders.is_empty() {
        let all: u64 = f.folders.iter().map(|o| o.bytes).sum();
        fact(
            ui,
            t,
            "Found",
            &format!(
                "{}, {} in all",
                count(f.folders.len(), "folder", "folders"),
                util::human_size(all)
            ),
        );
    }
    let cleaned_by = match f.category {
        Category::ComponentStore | Category::DeliveryOptimization | Category::WindowsOld => {
            "Windows' own tools"
        }
        Category::Orphans if make_backups => "Oxidize, into a backup first",
        Category::Orphans => "Oxidize, each folder checked again right before it goes",
        Category::BuildOutput => "Oxidize, each folder checked again right before it goes",
        _ => "Oxidize, each file checked again right before it goes",
    };
    fact(ui, t, "Cleaned by", cleaned_by);
    let undo = if f.category.backed_up(make_backups) {
        "Yes, from the backup"
    } else {
        "No, it is deleted for good"
    };
    fact(ui, t, "Can be undone", undo);
    ui.add_space(10.0);
    let line = |ui: &mut egui::Ui, text: &str, color| {
        ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
    };
    if let Some(notes) = notes_line(f) {
        let color = if f.category == Category::WindowsOld {
            t.amber
        } else {
            t.weak
        };
        line(ui, &notes, color);
    }
    if let Some(stays) = clean::stays_text(&f.kept) {
        line(
            ui,
            &sentence(&stays),
            if f.needs_admin { t.amber } else { t.weak },
        );
    }
    if f.needs_admin && !elevated {
        line(
            ui,
            "Needs administrator rights: Restart as administrator, then analyse again.",
            t.amber,
        );
    }
    if f.category == Category::Orphans && !f.folders.is_empty() {
        ui.add_space(6.0);
        folder_list(ui, t, state, f);
    }
}

/// The folders of removed programs, each with its own tick.
fn folder_list(ui: &mut egui::Ui, t: &Tint, state: &mut Cleanup, f: &Finding) {
    let ticked = f
        .folders
        .iter()
        .filter(|o| state.folders.contains(&o.path))
        .count();
    let folders = count(f.folders.len(), "folder", "folders");
    egui::CollapsingHeader::new(format!("{folders}, {ticked} ticked"))
        .id_salt("cleanup_folders")
        .default_open(f.folders.len() <= 20)
        .open(std::mem::take(&mut state.open_folders).then_some(true))
        .show(ui, |ui| {
            for o in &f.folders {
                ui.horizontal_top(|ui| {
                    let mut on = state.folders.contains(&o.path);
                    if ui
                        .add(egui::Checkbox::without_text(&mut on))
                        .accessible_name(o.path.display().to_string())
                        .changed()
                    {
                        state.set_folder(&o.path, on);
                        if on && !state.ticked.contains(&Category::Orphans) {
                            state.ticked.push(Category::Orphans);
                        }
                    }
                    let (tag, response) =
                        ui.allocate_exact_size(egui::vec2(46.0, 18.0), egui::Sense::hover());
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Label, true, o.confidence.label())
                    });
                    ui.painter().text(
                        tag.left_center(),
                        egui::Align2::LEFT_CENTER,
                        o.confidence.label(),
                        egui::FontId::proportional(11.5),
                        t.confidence(o.confidence),
                    );
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(o.path.display().to_string()).color(t.text),
                            )
                            .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{}, {}",
                                    util::human_size(o.bytes),
                                    o.reason
                                ))
                                .small()
                                .color(t.weak),
                            )
                            .wrap(),
                        );
                    });
                });
            }
        });
}

/// How the last cleaning went, category by category.
fn show_results(
    ui: &mut egui::Ui,
    t: &Tint,
    results: &[Cleaned],
    busy: bool,
    action: &mut Option<Action>,
) {
    let freed: u64 = results.iter().map(|c| c.freed).sum();
    ui.label(
        RichText::new(format!("{} freed", util::human_size(freed)))
            .size(18.0)
            .color(t.verdigris),
    );
    for c in results {
        ui.label(
            RichText::new(format!(
                "{}: {}, {} removed",
                c.category.title(),
                util::human_size(c.freed),
                c.removed
            ))
            .color(t.text),
        );
        for note in &c.notes {
            ui.label(RichText::new(note).small().color(t.weak));
        }
        if let Some(stays) = clean::stays_text(&c.kept) {
            let color = if c.failed() { t.red } else { t.weak };
            ui.add(egui::Label::new(RichText::new(stays).small().color(color)).wrap());
        }
        for k in &c.kept {
            if let clean::KeptReason::NoBackup(refused) = &k.reason {
                let words = RichText::new(refused.window_text()).small().color(t.weak);
                ui.add(egui::Label::new(words).wrap());
            }
        }
        if let Some(name) = &c.backup {
            if ui
                .add_enabled(!busy, egui::Button::new("Undo"))
                .on_hover_text(format!("Put the folders back from {name}"))
                .clicked()
            {
                *action = Some(Action::Undo(name.clone()));
            }
        }
    }
}

/// The panel beside the tab: the folders that are never cleaned.
pub fn protected_panel(ui: &mut egui::Ui, t: &Tint, state: &mut Cleanup) {
    ui.label(RichText::new("Protected folders").size(16.0).color(t.text));
    ui.add(
        egui::Label::new(
            RichText::new(
                "Never cleaned or removed, with everything inside. A program whose folders hold one is not uninstalled. A path such as %TEMP%\\tools works too.",
            )
            .small()
            .color(t.weak),
        )
        .wrap(),
    );
    if let Ok(path) = &state.list_file {
        ui.add(
            egui::Label::new(
                RichText::new(format!("Kept in {}", path.display()))
                    .small()
                    .color(t.weak),
            )
            .wrap(),
        );
    }
    if let (Some(own), false) = (&state.own_file, state.also_kept.is_empty()) {
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "This account's own list {} keeps these as well: {}",
                    own.display(),
                    state.also_kept.join("; ")
                ))
                .small()
                .color(t.weak),
            )
            .wrap(),
        );
    }
    ui.add_space(8.0);
    let field_row = ui.horizontal(|ui| {
        let field = ui
            .add(
                egui::TextEdit::singleline(&mut state.new_protected)
                    .hint_text("Folder or file")
                    .desired_width((ui.available_width() - 60.0).max(80.0)),
            )
            .accessible_name("Folder or file");
        let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let add = ui.add_enabled(state.can_change_list(), egui::Button::new("Add"));
        if add.clicked() || (enter && state.can_change_list()) {
            state.add_protected();
        }
        // Enter takes the focus out of the field; it stays for the next entry or a correction.
        if enter {
            field.request_focus();
        }
        field.id
    });
    for e in state.protect_lines() {
        ui.add(egui::Label::new(RichText::new(e).small().color(t.red)).wrap());
    }
    ui.add_space(6.0);
    if state.protected.is_empty() {
        ui.label(RichText::new("None yet.").color(t.weak));
        return;
    }
    let mut remove = None;
    egui::ScrollArea::vertical()
        .id_salt("protected_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for entry in state.protected.entries() {
                // Remove shows on the row under the pointer or with the focus
                // only, so a long list reads as a list.
                let row = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 22.0),
                );
                let focused = ui
                    .ctx()
                    .memory(|m| m.focused())
                    .and_then(|id| ui.ctx().read_response(id))
                    .is_some_and(|r| row.intersect(ui.clip_rect()).contains(r.rect.center()));
                let hovered = ui.rect_contains_pointer(row) || focused;
                ui.horizontal(|ui| {
                    ui.set_min_height(22.0);
                    let room = ui.available_width() - if hovered { 70.0 } else { 0.0 };
                    ui.allocate_ui_with_layout(
                        egui::vec2(room.max(40.0), 22.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            // A focus stop, so the keys reach the row and its Remove.
                            let label = egui::Label::new(RichText::new(entry).color(t.text))
                                .truncate()
                                .sense(egui::Sense::focusable_noninteractive());
                            ui.add(label)
                        },
                    );
                    if hovered {
                        let button = ui.add_enabled(
                            state.can_change_list(),
                            egui::Button::new("Remove").small(),
                        );
                        if button.clicked() {
                            remove = Some((entry.clone(), button.has_focus()));
                        }
                    }
                });
            }
        });
    if let Some((entry, by_key)) = remove {
        state.remove_protected(&entry);
        // The row goes and its focus with it, so the keys go on in the field.
        if by_key {
            ui.memory_mut(|m| m.request_focus(field_row.inner));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use oxidize::clean::windows::{StoreReport, Tools};
    use oxidize::clean::{analyse, Options, OrphanItem};

    #[test]
    fn the_panel_says_what_keeps_a_category_and_not_that_it_is_measured_later() {
        let mut store = Finding::new(Category::ComponentStore);
        store.size_known = false;
        store.kept.push(clean::Kept {
            reason: clean::KeptReason::NeedsAdmin,
            count: 0,
            bytes: 0,
        });
        assert_eq!(would_free(&store, 0), "needs administrator");
        assert_eq!(
            would_free(&Finding::new(Category::Temp), 0),
            "nothing found"
        );
        assert_eq!(would_free(&store, 2048), "2.0 KB");
    }

    struct NoTools;

    impl Tools for NoTools {
        fn component_store(&self) -> anyhow::Result<StoreReport> {
            Ok(StoreReport::default())
        }
        fn component_cleanup(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn delivery_cache(&self) -> anyhow::Result<(usize, u64)> {
            Ok((2, 500))
        }
        fn delete_delivery_cache(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn delivery_moved(&self) -> clean::delivery::Moved {
            clean::delivery::Moved::No
        }
        fn remove_windows_old(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn free_bytes(&self, _path: &std::path::Path) -> Option<u64> {
            None
        }
        fn running_exes(&self) -> Vec<PathBuf> {
            Vec::new()
        }
        fn uncommitted(&self, _dir: &std::path::Path) -> Option<bool> {
            None
        }
        fn ignored(&self, _dir: &std::path::Path) -> Option<bool> {
            None
        }
    }

    fn folder(name: &str, confidence: Confidence) -> OrphanItem {
        OrphanItem {
            path: PathBuf::from(format!(r"C:\Users\Example\AppData\Local\{name}")),
            bytes: 100,
            modified: None,
            confidence,
            reason: "test".into(),
            needs_admin: false,
            proven_dead: false,
            seen: None,
            held: None,
        }
    }

    /// An analysis of an empty PC with three unclaimed folders.
    pub(crate) fn analysis() -> Analysis {
        analysis_with(&[
            folder("Quillmark", Confidence::High),
            folder("Quill Tools", Confidence::Medium),
            folder("Portable", Confidence::Low),
        ])
    }

    /// An analysis of an empty PC with these unclaimed folders, elevated so
    /// the Windows tools count.
    fn analysis_with(folders: &[OrphanItem]) -> Analysis {
        let orphans = || folders.to_vec();
        analyse(
            &Places::default(),
            &Options {
                protected: &protect::Protected::default(),
                elevated: true,
                now: std::time::SystemTime::now(),
                running: &[],
                recycle_bin_days: clean::RECYCLE_DAYS,
                tools: &NoTools,
                orphans: &orphans,
                asked: clean::Asked::default(),
            },
        )
    }

    fn tab() -> Cleanup {
        Cleanup {
            analysis: None,
            ticked: Vec::new(),
            folders: Vec::new(),
            results: None,
            protected: protect::Protected::default(),
            list_file: Ok(crate::tests::stand_in_list()),
            own_file: None,
            also_kept: Vec::new(),
            unreadable: None,
            broken: None,
            note: Vec::new(),
            new_protected: String::new(),
            protect_error: None,
            refused: None,
            slate: Slate::default(),
            view: View::Files,
            show_protected: false,
            focus: None,
            open_folders: false,
            busy: false,
            cleaning: false,
            analysis_jobs: 0,
        }
    }

    #[test]
    fn a_save_from_the_panel_keeps_what_was_written_to_the_file_since() {
        let dir = std::env::temp_dir().join(format!("oxidize-gui-reread-{}", std::process::id()));
        let file = dir.join(r"Oxidize\protected.txt");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "C:\\Example Keep\n").unwrap();
        let mut state = Cleanup::from_file(Ok(file.clone()));
        // Written in another editor after the window read the list.
        std::fs::write(&file, "C:\\Example Keep\nC:\\Example Thesis\nWork\\Odd\n").unwrap();
        state.new_protected = r"C:\Example Also".to_string();
        state.add_protected();
        let saved = std::fs::read_to_string(&file).unwrap();
        for line in [
            r"C:\Example Keep",
            r"C:\Example Thesis",
            r"Work\Odd",
            r"C:\Example Also",
        ] {
            assert!(saved.lines().any(|l| l == line), "{saved}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_protected_list_stays_as_it_is_while_work_runs() {
        let mut state = tab();
        state.busy = true;
        state.new_protected = r"C:\Example Keep".to_string();
        // Refused before anything is written to the user's list.
        state.add_protected();
        assert!(state.protected.is_empty());
        state.protected = protect::Protected::new([r"C:\Example Keep".to_string()]);
        state.remove_protected(r"C:\Example Keep");
        assert_eq!(state.protected.entries(), [r"C:\Example Keep"]);
    }

    #[test]
    fn a_protected_list_that_cannot_be_read_is_never_written_over() {
        // Not UTF-8, so it cannot be read.
        let bad = [0xff, 0xfe, b'C', b':'];
        let dir = std::env::temp_dir().join(format!(
            "oxidize-gui-test-unreadable-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("protected.txt");
        std::fs::write(&file, bad).unwrap();
        let mut state = Cleanup::from_file(Ok(file.clone()));
        state.new_protected = r"C:\Example Keep".to_string();
        state.add_protected();
        let added = state.protected.entries().to_vec();
        state.protected = protect::Protected::new([r"C:\Example Keep".to_string()]);
        state.remove_protected(r"C:\Example Keep");
        let after = std::fs::read(&file);
        let files = std::fs::read_dir(&dir).map(|d| d.count());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(after.unwrap(), bad);
        assert_eq!(files.unwrap(), 1);
        assert!(added.is_empty(), "{added:?}");
        assert_eq!(state.protected.entries(), [r"C:\Example Keep"]);
        let why = state.unreadable.clone().unwrap();
        assert!(
            why.starts_with(&format!("reading {}: ", file.display())),
            "{why}"
        );
        assert_eq!(state.protect_error, Some(why));
    }

    #[test]
    fn build_output_is_cleaned_only_once_it_was_looked_for() {
        let mut state = tab();
        let a = analysis();
        let skipped = a.finding(Category::BuildOutput).unwrap().clone();
        assert!(skipped.skipped);
        assert!(!skipped.actionable());
        state.take_analysis(Places::default(), a);
        assert!(!state.ticked.contains(&Category::BuildOutput));

        state.set(&skipped, true);
        assert!(!state.choice().categories.contains(&Category::BuildOutput));

        let mut found = skipped.clone();
        found.skipped = false;
        found.count = 2;
        found.bytes = 300;
        state.take_build_output(found.clone());
        assert!(state.choice().categories.contains(&Category::BuildOutput));
        let (_, now) = state.analysis.as_ref().unwrap();
        assert!(!now.finding(Category::BuildOutput).unwrap().skipped);

        // Looked for again and nothing found: the tick goes.
        found.count = 0;
        found.bytes = 0;
        state.take_build_output(found);
        assert!(!state.ticked.contains(&Category::BuildOutput));
    }

    #[test]
    fn nothing_that_needs_the_protected_list_runs_while_it_cannot_be_read() {
        let mut state = tab();
        let needs_list = || {
            [
                Action::Analyse,
                Action::FindBuildOutput,
                Action::Clean(Choice::default()),
                Action::ClearTraces,
            ]
        };
        for action in needs_list() {
            assert_eq!(state.refusal(&action), None);
        }
        state.unreadable =
            Some(r"reading C:\Example\protected.txt: stream did not contain valid UTF-8".into());
        let why = r"Cannot clean up: reading C:\Example\protected.txt: stream did not contain valid UTF-8";
        for action in needs_list() {
            assert_eq!(state.refusal(&action).as_deref(), Some(why));
        }
        assert_eq!(state.refusal(&Action::Refresh), None);
        // Said where a cleaning starts, before anything is clicked.
        assert_eq!(headline(&state, false).1, why);
    }

    #[test]
    fn a_variable_is_refused_on_the_list_of_the_user_signed_in() {
        let mut state = tab();
        state.own_file = Some(PathBuf::from(
            r"C:\Users\Admin\AppData\Local\Oxidize\protected.txt",
        ));
        state.new_protected = r"%TEMP%\Keep".to_string();
        state.add_protected();
        let why = state.refused.as_ref().map(|(_, why)| *why);
        assert_eq!(
            why,
            protect::panel_refusal(false, r"%TEMP%\Keep"),
            "{why:?}"
        );
        assert!(why.is_some());
        assert_eq!(state.new_protected, r"%TEMP%\Keep");
        assert!(state.protected.is_empty());
    }

    #[test]
    fn a_folder_the_list_refuses_stays_in_the_field_with_the_reason() {
        let mut state = tab();
        let list = protect::Protected::new([r"C:\Example Keep".to_string()]);
        // The file is read again before a change, so the entry has to be in it.
        protect::save_to(&list, state.list_file.as_ref().unwrap()).unwrap();
        state.protected = list;
        for (typed, why) in [
            (
                r"Example\Keep",
                "Not a full path, so it would protect nothing.",
            ),
            (r"C:\", "A whole drive cannot be protected."),
            (r"c:\example keep\", "Already protected."),
        ] {
            // Refused by the list itself, so nothing is saved to the
            // user's file.
            assert!(!state.protected.clone().add(typed), "{typed}");
            state.new_protected = typed.to_string();
            state.add_protected();
            assert_eq!(state.new_protected, typed);
            assert_eq!(state.protect_lines(), [why]);
        }
        assert_eq!(state.protected.entries(), [r"C:\Example Keep"]);
    }

    #[test]
    fn a_refusal_goes_once_the_field_changes() {
        let mut state = tab();
        state.protected = protect::Protected::new([r"C:\Example Keep".to_string()]);
        for next in ["", r"C:\Example", r"C:\Example Keep\Docs"] {
            // Refused by the list itself, so nothing is saved.
            assert!(!state.protected.clone().add(r"C:\"));
            state.new_protected = r"C:\".to_string();
            state.add_protected();
            assert_eq!(
                state.protect_lines(),
                ["A whole drive cannot be protected."]
            );
            state.new_protected = next.to_string();
            assert!(state.protect_lines().is_empty(), "{next:?}");
        }
    }

    #[test]
    fn a_save_error_still_shows_after_a_later_refusal() {
        let mut state = tab();
        let list = protect::Protected::new([r"C:\Example Keep".to_string()]);
        // The file is read again before a change, so the entry has to be in it.
        protect::save_to(&list, state.list_file.as_ref().unwrap()).unwrap();
        state.protected = list;
        // The last save of the list failed.
        state.protect_error = Some("Access is denied.".to_string());
        assert!(!state.protected.clone().add(r"C:\Example Keep"));
        state.new_protected = r"C:\Example Keep".to_string();
        state.add_protected();
        assert_eq!(
            state.protect_lines(),
            ["Access is denied.", "Already protected."]
        );
        state.new_protected.clear();
        assert_eq!(state.protect_lines(), ["Access is denied."]);
    }

    #[test]
    fn a_cleaning_that_was_undone_frees_nothing_and_offers_no_undo() {
        let mut state = tab();
        let cleaned = |category, backup: Option<&str>| Cleaned {
            category,
            freed: 4096,
            removed: 2,
            kept: Vec::new(),
            backup: backup.map(str::to_string),
            notes: Vec::new(),
        };
        state.results = Some(vec![
            cleaned(Category::Temp, None),
            cleaned(Category::Orphans, Some("2026-10-18 Oxidize clean")),
        ]);
        state.restored("2026-10-18 Oxidize clean");
        let results = state.results.as_ref().unwrap();
        assert_eq!((results[0].freed, results[0].removed), (4096, 2));
        assert_eq!((results[1].freed, results[1].removed), (0, 0));
        assert!(results[1].backup.is_none());
        assert_eq!(results[1].notes, ["put back from the backup"]);
    }

    #[test]
    fn a_line_that_stands_alone_starts_with_a_capital() {
        assert_eq!(sentence("stays: 2 changed"), "Stays: 2 changed");
        assert_eq!(sentence(""), "");
    }

    #[test]
    fn the_head_says_what_the_open_view_would_clean() {
        let mut c = tab();
        assert_eq!(headline(&c, false).0, "Clean up this PC");
        assert_eq!(headline(&c, true).0, "Analysing...");
        c.take_analysis(Places::default(), analysis());
        let (_, small) = headline(&c, false);
        assert!(small.starts_with("selected in 1 of "), "{small}");
        c.ticked.clear();
        c.folders.clear();
        assert_eq!(headline(&c, false).0, "Nothing selected");
        // The traces are still being read.
        c.view = View::Slate;
        assert_eq!(headline(&c, true).0, "Analysing...");
    }

    /// Every text the head and the main area of the tab draw in one frame.
    fn tab_text(state: &mut Cleanup, busy: bool) -> String {
        let ctx = egui::Context::default();
        let t = Tint::of(false);
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            strip(ui, &t, state, busy, false, &mut None);
            view(ui, &t, state, busy, &mut None);
        });
        out.textures_delta.clear();
        let mut shapes: Vec<egui::Shape> = out.shapes.into_iter().map(|c| c.shape).collect();
        let mut text = String::new();
        while let Some(shape) = shapes.pop() {
            match shape {
                egui::Shape::Vec(inner) => shapes.extend(inner),
                egui::Shape::Text(t) => {
                    text.push_str(t.galley.text());
                    text.push('\n');
                }
                _ => {}
            }
        }
        text
    }

    #[test]
    fn other_work_does_not_make_the_tab_say_it_analyses() {
        // The program list loading at launch, or a removal from the programs.
        let mut c = tab();
        c.busy = true;
        let text = tab_text(&mut c, true);
        assert!(!text.contains("Analysing..."), "{text}");
        assert!(text.contains("Clean up this PC"), "{text}");
        assert!(
            text.contains("Nothing is deleted until you choose."),
            "{text}"
        );
        assert!(text.contains("What it looks at"), "{text}");
    }

    #[test]
    fn the_first_view_promises_no_age_rule_the_categories_do_not_keep() {
        // Browser caches and folders of removed programs go however new.
        let text = tab_text(&mut tab(), false);
        assert!(text.contains("What it looks at"), "{text}");
        assert!(!text.contains("changed in the last 7 days"), "{text}");
    }

    #[test]
    fn an_analysis_under_way_says_so() {
        let mut c = tab();
        c.busy = true;
        c.analysis_jobs = 2;
        let text = tab_text(&mut c, true);
        assert!(text.contains("Analysing..."), "{text}");
        assert!(
            text.contains("Counting what each category holds."),
            "{text}"
        );
        assert!(!text.contains("What it looks at"), "{text}");
    }

    #[test]
    fn the_head_says_cleaning_while_it_cleans_and_what_it_freed_after() {
        let mut c = tab();
        c.take_analysis(Places::default(), analysis());
        // The analysis goes with the work.
        c.analysis = None;
        c.cleaning = true;
        assert_eq!(headline(&c, true).0, "Cleaning...");
        c.cleaning = false;
        c.results = Some(vec![Cleaned {
            category: Category::Temp,
            freed: 2048,
            removed: 3,
            kept: Vec::new(),
            backup: None,
            notes: Vec::new(),
        }]);
        let (big, small) = headline(&c, false);
        assert_eq!(big, format!("{} freed", util::human_size(2048)));
        assert_eq!(small, "Analyse again to see what is left.");
    }

    #[test]
    fn the_panel_names_a_note_behind_a_path_and_stops_nothing() {
        let dir =
            std::env::temp_dir().join(format!("oxidize-gui-test-listnote-{}", std::process::id()));
        let saves = dir.join("Saves");
        std::fs::create_dir_all(&saves).unwrap();
        let file = dir.join("protected.txt");
        let line = format!("{} # my saves", saves.display());
        std::fs::write(&file, format!("{line}\n")).unwrap();
        let c = Cleanup::from_file(Ok(file.clone()));
        let lines: Vec<String> = c.protect_lines().iter().map(|l| l.to_string()).collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            c.broken.is_none(),
            "the line names a folder, nothing is refused"
        );
        assert_eq!(c.protected.entries(), [line.as_str()]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&line), "{lines:?}");
    }

    #[test]
    fn a_saved_change_of_the_list_drops_an_analysis_and_keeps_what_was_freed() {
        let dir =
            std::env::temp_dir().join(format!("oxidize-gui-test-listsave-{}", std::process::id()));
        let file = dir.join("protected.txt");
        let mut c = tab();
        c.list_file = Ok(file.clone());
        let freed = vec![Cleaned {
            category: Category::Temp,
            freed: 2048,
            removed: 3,
            kept: Vec::new(),
            backup: None,
            notes: Vec::new(),
        }];
        c.results = Some(freed.clone());
        c.new_protected = r"C:\Example Keep".to_string();
        c.add_protected();
        let added = protect::load_from(&file).map(|p| p.entries().to_vec());
        let head = headline(&c, false).0;

        c.take_analysis(Places::default(), analysis());
        c.results = Some(freed);
        c.remove_protected(r"C:\Example Keep");
        let removed = protect::load_from(&file).map(|p| p.entries().to_vec());
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(added.unwrap(), [r"C:\Example Keep"]);
        // A cleaning's results stay in view.
        assert_eq!(head, format!("{} freed", util::human_size(2048)));
        assert!(removed.unwrap().is_empty());
        assert_eq!(c.protect_error, None);
        assert!(c.analysis.is_none(), "it may hold what the list now covers");
        assert!(c.results.is_none());
    }

    #[test]
    fn an_entry_on_the_protected_list_can_be_removed_with_the_keys() {
        let dir =
            std::env::temp_dir().join(format!("oxidize-gui-test-listkeys-{}", std::process::id()));
        let file = dir.join("protected.txt");
        let mut c = tab();
        c.list_file = Ok(file.clone());
        c.new_protected = r"C:\Example Keep".to_string();
        c.add_protected();
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let t = Tint::of(false);
        let key = |key: egui::Key, pressed: bool| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        // One frame with a key pressed and let go; the name of what has the focus after it.
        let frame = |c: &mut Cleanup, k: Option<egui::Key>| {
            let input = egui::RawInput {
                events: k.map_or(Vec::new(), |k| vec![key(k, true), key(k, false)]),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| protected_panel(ui, &t, c));
            out.textures_delta.clear();
            let update = out
                .platform_output
                .accesskit_update
                .expect("AccessKit is on");
            update
                .nodes
                .iter()
                .find(|(id, _)| *id == update.focus)
                .and_then(|(_, node)| node.label().or(node.value()))
                .unwrap_or_default()
                .to_string()
        };
        frame(&mut c, None);
        let mut focused: Vec<String> = Vec::new();
        while focused.len() < 8 && focused.last().is_none_or(|f| f != "Remove") {
            focused.push(frame(&mut c, Some(egui::Key::Tab)));
        }
        frame(&mut c, Some(egui::Key::Enter));
        let then = frame(&mut c, None);
        let left = protect::load_from(&file).map(|p| p.entries().to_vec());
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(
            focused.iter().any(|f| f == r"C:\Example Keep"),
            "{focused:?}"
        );
        assert_eq!(
            focused.last().map(String::as_str),
            Some("Remove"),
            "{focused:?}"
        );
        assert!(
            left.unwrap().is_empty(),
            "Enter on Remove takes the entry off"
        );
        assert_eq!(then, "Folder or file", "the keys go on in the field");
    }

    #[test]
    fn enter_in_the_protected_field_adds_and_keeps_the_focus_there() {
        let dir =
            std::env::temp_dir().join(format!("oxidize-gui-test-listenter-{}", std::process::id()));
        let file = dir.join("protected.txt");
        let mut c = tab();
        c.list_file = Ok(file.clone());
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let t = Tint::of(false);
        let key = |key: egui::Key, pressed: bool| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        // One frame with these events; the name of what has the focus after it.
        let frame = |c: &mut Cleanup, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| protected_panel(ui, &t, c));
            out.textures_delta.clear();
            let update = out
                .platform_output
                .accesskit_update
                .expect("AccessKit is on");
            update
                .nodes
                .iter()
                .find(|(id, _)| *id == update.focus)
                .and_then(|(_, node)| node.label())
                .unwrap_or_default()
                .to_string()
        };
        frame(&mut c, Vec::new());
        assert_eq!(
            frame(&mut c, vec![key(egui::Key::Tab, true)]),
            "Folder or file"
        );
        frame(&mut c, vec![egui::Event::Text(r"C:\Example Keep".into())]);
        frame(
            &mut c,
            vec![key(egui::Key::Enter, true), key(egui::Key::Enter, false)],
        );
        let after: Vec<String> = (0..2).map(|_| frame(&mut c, Vec::new())).collect();
        let saved = protect::load_from(&file).map(|p| p.entries().to_vec());
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(saved.unwrap(), [r"C:\Example Keep"]);
        assert_eq!(after, ["Folder or file", "Folder or file"]);
    }

    /// Every text the side panel draws for `state` in one frame.
    fn side_text(state: &mut Cleanup) -> String {
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let t = Tint::for_ui(ui);
            side(ui, &t, state, false);
        });
        out.textures_delta.clear();
        let mut text = String::new();
        let mut shapes: Vec<egui::Shape> = out.shapes.into_iter().map(|c| c.shape).collect();
        while let Some(shape) = shapes.pop() {
            match shape {
                egui::Shape::Vec(inner) => shapes.extend(inner),
                egui::Shape::Text(t) => {
                    text.push_str(t.galley.text());
                    text.push('\n');
                }
                _ => {}
            }
        }
        text
    }

    #[test]
    fn the_head_claims_an_analysis_only_while_one_runs() {
        let first = headline(&tab(), false);
        // Traces cleared, then the protected list changed: the analysis went.
        let mut cleared = tab();
        cleared.slate.results = Some(Vec::new());
        // A cleaning that stopped on an error, with the traces found.
        let mut stopped = tab();
        stopped.slate.found = Some(Vec::new());
        for c in [&mut cleared, &mut stopped] {
            assert!(c.has_something());
            assert_eq!(headline(c, false), first);
            assert!(!side_text(c).contains("Counting"));
            assert_eq!(headline(c, true).0, "Analysing...");
            c.busy = true;
            assert!(!side_text(c).contains("Counting"));
            c.analysis_jobs = 1;
            assert!(side_text(c).contains("Counting what each category holds."));
        }
        // Files cleaned, then the protected list changed: the traces went.
        let mut cleaned = tab();
        cleaned.results = Some(Vec::new());
        cleaned.view = View::Slate;
        assert_eq!(headline(&cleaned, false), first);
        assert_eq!(headline(&cleaned, true).0, "Analysing...");
    }

    #[test]
    fn a_new_analysis_ticks_the_safe_set_and_only_high_folders() {
        let mut c = tab();
        c.take_analysis(Places::default(), analysis());
        let choice = c.choice();
        // Nothing else holds anything on an empty PC.
        assert_eq!(choice.categories, [Category::Orphans]);
        assert_eq!(choice.folders.len(), 1);
        assert!(choice.folders[0].ends_with("Quillmark"));
        // Delivery Optimization can be cleaned but is not ticked by itself.
        assert!(!c.ticked.contains(&Category::DeliveryOptimization));
    }

    #[test]
    fn ticks_follow_the_user_and_skip_what_cannot_be_cleaned() {
        let mut c = tab();
        let a = analysis();
        let orphans = a.finding(Category::Orphans).unwrap().clone();
        let temp = a.finding(Category::Temp).unwrap().clone();
        let dopt = a.finding(Category::DeliveryOptimization).unwrap().clone();
        c.take_analysis(Places::default(), a);
        c.set(&orphans, false);
        assert!(c.choice().categories.is_empty());
        assert!(
            c.choice().folders.is_empty(),
            "folders go with their category"
        );
        c.set(&temp, true);
        assert!(
            c.choice().categories.is_empty(),
            "an empty category is never chosen"
        );
        c.set(&dopt, true);
        assert_eq!(c.choice().categories, [Category::DeliveryOptimization]);

        // Ticking the folders again with none ticked takes the named ones.
        c.folders.clear();
        c.set(&orphans, true);
        assert_eq!(c.choice().folders.len(), 2);
        let low = orphans.folders[2].path.clone();
        c.set_folder(&low, true);
        assert_eq!(c.choice().folders.len(), 3);
        c.set_folder(&low, false);
        assert_eq!(c.choice().folders.len(), 2);
    }

    #[test]
    fn ticking_the_row_of_removed_programs_chooses_their_folders_and_shows_them() {
        // What a real PC has: a name alone is Medium at most.
        let a = analysis_with(&[
            folder("Quill Tools", Confidence::Medium),
            folder("Portable", Confidence::Low),
        ]);
        let orphans = a.finding(Category::Orphans).unwrap().clone();
        let mut c = tab();
        c.take_analysis(Places::default(), a);
        assert!(c.choice().categories.is_empty(), "nothing starts ticked");
        c.focus = Some(Category::Temp);
        c.show_protected = true;

        c.set(&orphans, true);
        assert_eq!(c.choice().categories, [Category::Orphans]);
        assert_eq!(c.choice().folders, [orphans.folders[0].path.clone()]);
        assert_eq!(c.focus, Some(Category::Orphans), "the list is shown");
        assert!(!c.show_protected, "the protected folders do not cover it");

        // What the user ticked by hand is kept as it is.
        let low = orphans.folders[1].path.clone();
        c.set(&orphans, false);
        c.folders = vec![low.clone()];
        c.set(&orphans, true);
        assert_eq!(c.choice().folders, [low]);
    }

    #[test]
    fn ticking_the_row_opens_a_list_too_long_to_open_by_itself() {
        let many: Vec<OrphanItem> = (0..30)
            .map(|n| folder(&format!("Quill {n:02}"), Confidence::Medium))
            .collect();
        let a = analysis_with(&many);
        let orphans = a.finding(Category::Orphans).unwrap().clone();
        let mut c = tab();
        c.take_analysis(Places::default(), a);
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let boxes = |c: &mut Cleanup| {
            let mut nodes = Vec::new();
            // The list opens over some frames.
            for _ in 0..60 {
                let mut full = ctx.run_ui(egui::RawInput::default(), |ui| {
                    let t = Tint::for_ui(ui);
                    folder_list(ui, &t, c, &orphans);
                });
                full.textures_delta.clear();
                nodes = full.platform_output.accesskit_update.expect("a tree").nodes;
            }
            nodes
                .iter()
                .filter(|(_, node)| node.role() == egui::accesskit::Role::CheckBox)
                .count()
        };
        assert_eq!(boxes(&mut c), 0, "a long list starts closed");
        c.set(&orphans, true);
        assert!(boxes(&mut c) > 0, "the user sees what is ticked");
        assert!(!c.open_folders, "only once, so it can be closed again");
    }

    #[test]
    fn the_row_takes_no_tick_when_no_folder_is_named_for_a_removed_program() {
        let a = analysis_with(&[folder("Portable", Confidence::Low)]);
        let orphans = a.finding(Category::Orphans).unwrap().clone();
        let mut c = tab();
        c.take_analysis(Places::default(), a);
        c.focus = None;
        c.set(&orphans, true);
        assert!(!c.ticked.contains(&Category::Orphans));
        assert!(c.choice().folders.is_empty());
        assert_eq!(c.focus, Some(Category::Orphans), "its list says why");
    }

    #[test]
    fn folders_of_removed_programs_with_none_ticked_are_not_chosen() {
        let mut c = tab();
        c.take_analysis(Places::default(), analysis());
        assert_eq!(c.choice().categories, [Category::Orphans]);
        let ticked = c.folders.clone();
        for path in &ticked {
            c.set_folder(path, false);
        }
        // Nothing to clean, so no "Clean 0 B" and no question about it.
        assert!(c.choice().categories.is_empty());
        assert!(
            c.ticked.contains(&Category::Orphans),
            "the tick itself stays"
        );
    }

    #[test]
    fn the_question_says_what_cannot_be_undone() {
        let a = analysis();
        let mut choice = a.choice(&[Category::Orphans], Confidence::High);
        assert!(confirm_text(&a, &choice, true).contains("can be put back"));
        assert!(confirm_text(&a, &choice, false).contains("deleted for good"));
        choice.categories.push(Category::WindowsOld);
        assert!(confirm_text(&a, &choice, true).contains("no going back"));
        assert!(confirm_text(&a, &choice, true).contains("only copy of a person's documents"));
        let build = "Build output is deleted for good, without a backup.";
        assert!(!confirm_text(&a, &choice, true).contains(build));
        choice.categories.push(Category::BuildOutput);
        assert!(confirm_text(&a, &choice, true).contains(build));
    }
}
