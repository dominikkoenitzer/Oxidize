// What the assistant skill on the download page tells an assistant to run, held against its own safety rules.
use clap::{CommandFactory, Parser};
use oxidize::cli::Cli;

const SKILL: &str = include_str!("../site/skill/oxidize/SKILL.md");
const REFERENCES: [&str; 3] = [
    include_str!("../site/skill/oxidize/references/commands.md"),
    include_str!("../site/skill/oxidize/references/json-output.md"),
    include_str!("../site/skill/oxidize/references/window-app.md"),
];

/// The full command lines in `text`, in order.
fn commands(text: &str) -> Vec<&str> {
    let spans = text.lines().flat_map(|l| l.split('`').skip(1).step_by(2));
    spans.filter(|s| s.starts_with("oxidize ")).collect()
}

fn has(command: &str, flags: &[&str]) -> bool {
    command.split(' ').any(|word| flags.contains(&word))
}

/// The command's name when it is one that changes the PC, as far as its flags say.
fn changing(command: &str) -> Option<&str> {
    let name = command.split(' ').nth(1)?;
    let changes = match name {
        "uninstall" | "restore" | "clean" => true,
        "scan" | "orphans" => has(command, &["--remove"]),
        "backups" => has(command, &["--delete", "--clear"]),
        _ => false,
    };
    changes.then_some(name)
}

/// Runs the tasks tell to do with every question answered yes, and no preview of the same command before them.
fn without_preview(skill: &str) -> Vec<&str> {
    let tasks = skill.split("\n## Tasks").nth(1).unwrap();
    let tasks = tasks.split("\n## ").next().unwrap();
    let mut missing = Vec::new();
    let mut confirmed = 0;
    for task in tasks.split("\n### ") {
        let mut shown = Vec::new();
        for command in commands(task) {
            let Some(name) = changing(command) else {
                continue;
            };
            if has(command, &["-y", "--yes"]) {
                confirmed += 1;
                if !shown.contains(&name) {
                    missing.push(command);
                }
            } else if has(command, &["--dry-run"]) || command == "oxidize clean --json" {
                shown.push(name);
            }
        }
    }
    assert!(confirmed >= 7, "only {confirmed} confirmed runs were read");
    missing
}

/// Elevated runs whose questions or output would stay in a window of their own.
fn elevated_alone(text: &str) -> Vec<&str> {
    let elevated = commands(text)
        .into_iter()
        .filter(|c| has(c, &["--elevate"]));
    elevated
        .filter(|c| !has(c, &["-y", "--yes"]) || !has(c, &["--json"]))
        .collect()
}

/// The safety rule with this number.
fn rule(skill: &str, number: usize) -> &str {
    let rules = skill.split("\n## Safety rules").nth(1).unwrap();
    let rules = rules.split("\n## ").next().unwrap();
    let start = format!("{number}. ");
    rules
        .lines()
        .find(|l| l.starts_with(&start))
        .unwrap_or_default()
}

fn warns_of_store_apps(skill: &str) -> bool {
    let warning = rule(skill, 6);
    let mut tasks = skill.lines().filter(|l| l.starts_with("Store apps: "));
    warning.contains("deletes the app's data and cannot be backed up")
        && warning.contains("get a separate yes")
        && tasks.any(|l| l.contains("following rule 6"))
}

fn says_when_a_removal_is_permanent(skill: &str) -> bool {
    rule(skill, 5).contains("keeps no backup unless you pass `--backup`")
        && rule(skill, 9).contains("`removal.permanent` is true there is no backup")
}

/// The step with this number of the task with this title.
fn step<'a>(skill: &'a str, task: &str, number: usize) -> &'a str {
    let task = skill.split(&format!("\n### {task}\n")).nth(1).unwrap();
    let task = task.split("\n#").next().unwrap();
    let start = format!("{number}. ");
    task.lines()
        .find(|l| l.starts_with(&start))
        .unwrap_or_default()
}

/// The dry run of `restore` fails an item with `already exists` as the real run does, and the pages say so.
fn says_the_dry_restore_finds_what_is_in_the_way(skill: &str, commands: &str) -> bool {
    let restore = commands.split("\n## restore\n").nth(1).unwrap_or_default();
    let restore = restore.split("\n## ").next().unwrap_or_default();
    let dry = restore
        .lines()
        .find(|l| l.starts_with("- With `--dry-run`"))
        .unwrap_or_default();
    step(skill, "Undo a removal", 2).contains("`already exists`")
        && dry.contains("`already exists`")
        && !skill.contains("dry run does not catch")
}

#[test]
fn every_task_shows_what_would_go_before_it_goes() {
    assert_eq!(without_preview(SKILL), Vec::<&str>::new());
    assert!(rule(SKILL, 1).contains("run the same command with `--dry-run` first"));

    let preview = "`oxidize orphans --remove --dry-run --json`";
    assert!(SKILL.contains(preview));
    let altered = SKILL.replace(preview, "the preview");
    let missing = without_preview(&altered);
    assert_eq!(missing, ["oxidize orphans --remove -y --json"]);
}

#[test]
fn an_elevated_run_is_only_told_with_its_answers_and_its_output() {
    assert!(SKILL.contains("Never pass `--elevate` without `-y` and `--json`"));
    let told = "`oxidize uninstall \"<name>\" --elevate -y --json`";
    assert!(SKILL.contains(told));
    for text in REFERENCES.into_iter().chain([SKILL]) {
        assert_eq!(elevated_alone(text), Vec::<&str>::new());
    }
    for flag in [" -y", " --json"] {
        let altered = SKILL.replace(told, &told.replace(flag, ""));
        assert_eq!(elevated_alone(&altered).len(), 1, "{flag}");
    }
}

#[test]
fn removing_a_store_app_is_told_with_its_warning() {
    assert!(warns_of_store_apps(SKILL));
    for part in ["and cannot be backed up", ", following rule 6"] {
        assert!(SKILL.contains(part));
        assert!(!warns_of_store_apps(&SKILL.replace(part, "")), "{part}");
    }
}

#[test]
fn the_program_keeps_a_backup_only_when_asked_as_the_skill_says() {
    assert!(says_when_a_removal_is_permanent(SKILL));
    let part = " unless you pass `--backup`";
    assert!(!says_when_a_removal_is_permanent(&SKILL.replace(part, "")));

    let asked = |flags: &[&str]| {
        let line = ["oxidize", "scan", "Example", "--remove"];
        let line = line.iter().chain(flags);
        Cli::try_parse_from(line).unwrap().backup
    };
    assert!(!asked(&["-y", "--json"]));
    assert!(asked(&["-y", "--json", "--backup"]));
}

const CLI_DOC: &str = include_str!("../docs/cli.md");

/// The line of `text` that starts with `start`.
fn line_of<'a>(text: &'a str, start: &str) -> &'a str {
    let found = text.lines().find(|l| l.starts_with(start));
    found.unwrap_or_else(|| panic!("no line starts with {start}"))
}

#[test]
fn yes_is_told_with_the_questions_it_leaves_unanswered() {
    let yes = Cli::command();
    let yes = yes.get_arguments().find(|a| a.get_id() == "yes").unwrap();
    let help = yes.get_help().unwrap().to_string();
    let told = [
        ("--help", help.as_str()),
        ("commands.md", line_of(REFERENCES[0], "| `-y`, `--yes` |")),
        ("docs/cli.md", line_of(CLI_DOC, "| `-y`, `--yes` |")),
        ("SKILL.md", line_of(SKILL, "- `-y` answers yes")),
    ];
    // Neither a failed uninstaller's list nor a restore over what differs is answered by -y.
    for (place, text) in told {
        for word in ["documents", "failed uninstaller", "restore"] {
            assert!(text.contains(word), "{place} leaves out {word}: {text}");
        }
    }
}

/// The sentence of `text` that starts with `start`, joined across lines.
fn sentence_of(text: &str, start: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let at = text.find(start).unwrap_or_else(|| panic!("no {start}"));
    let rest = &text[at..];
    rest[..rest.find(". ").unwrap_or(rest.len())].to_string()
}

#[test]
fn orphans_alone_is_told_to_take_no_folder() {
    let cli = Cli::command();
    let clean = cli.find_subcommand("clean").unwrap();
    let orphans = clean
        .get_arguments()
        .find(|a| a.get_id() == "orphans")
        .unwrap();
    let help = orphans.get_help().unwrap().to_string();
    // The flag's own help: a removed program's folder is Medium at most.
    assert!(help.contains("Medium at most"), "{help}");
    let places = [
        ("docs/cli.md", CLI_DOC),
        ("SKILL.md", SKILL),
        ("commands.md", REFERENCES[0]),
    ];
    for (place, text) in places {
        // --level medium takes them as well, so only the flag alone takes none.
        assert!(!text.contains("`--orphans` takes"), "{place}");
        let told = sentence_of(text, "`--orphans` alone takes no folder");
        assert!(!told.contains("high-confidence"), "{place}: {told}");
    }
}

#[test]
fn every_flag_of_every_command_is_in_the_command_reference() {
    let commands = REFERENCES[0];
    let cli = Cli::command();
    let mut missing = Vec::new();
    for sub in cli.get_subcommands() {
        for arg in sub.get_arguments().filter(|a| !a.is_hide_set()) {
            let Some(long) = arg.get_long() else {
                continue;
            };
            // The whole flag, so --recycle-bin-days does not stand in for --recycle-bin.
            let forms = ["`--{long}`", "`--{long} ", "[--{long}]", "[--{long} "];
            let forms = forms.map(|f| f.replace("{long}", long));
            if !forms.iter().any(|f| commands.contains(f.as_str())) {
                missing.push(format!("{} --{long}", sub.get_name()));
            }
        }
    }
    assert_eq!(missing, Vec::<String>::new());
}

/// The part of json-output.md under the heading `## name`.
fn json_section(name: &str) -> String {
    let heading = format!("## {name}");
    let mut lines = REFERENCES[1]
        .lines()
        .skip_while(|l| l.trim_end() != heading);
    assert!(lines.next().is_some(), "no {heading}");
    let section: Vec<_> = lines.take_while(|l| !l.starts_with("## ")).collect();
    section.join("\n")
}

#[test]
fn every_field_clean_prints_is_in_the_json_reference() {
    let clean = json_section("clean");
    // As cmd_clean, clean_plan_json, Analysis and cmd_clean_traces print them.
    let plan = [
        "backup",
        "analysis",
        "chosen",
        "chosen_folders",
        "chosen_outright",
    ];
    let plan_more = ["chosen_bytes", "summary", "orphans_waiting", "machine_only"];
    let cleaned = [
        "cleaned",
        "freed",
        "summary",
        "machine_only",
        "orphans_waiting",
    ];
    let summary = ["bytes", "count", "protected", "categories"];
    let traces = ["traces", "cleared", "count", "bytes", "machine_only"];
    let trace = ["trace", "count", "bytes", "count_known", "kept", "notes"];
    let all = [&plan[..], &plan_more, &cleaned, &summary, &traces, &trace];
    for field in all.concat() {
        let named =
            clean.contains(&format!("\"{field}\"")) || clean.contains(&format!("`{field}`"));
        assert!(named, "{field}");
    }
    assert!(clean.contains("--traces"));
}

#[test]
fn clearing_no_backups_is_not_told_as_cancelled() {
    // cmd_backups answers --clear with no backup before any question: cancelled false, exit 0.
    let backups = json_section("backups");
    let told = sentence_of(&backups, "With `--json` and without `-y`");
    assert!(told.contains("no backup"), "{told}");
    assert!(told.contains("`\"cancelled\": false`"), "{told}");
}

#[test]
fn the_dry_restore_is_told_to_find_what_is_in_the_way() {
    let commands = REFERENCES[0];
    assert!(says_the_dry_restore_finds_what_is_in_the_way(
        SKILL, commands
    ));
    let caught = "the dry run reports that too";
    assert!(SKILL.contains(caught));
    let skill = SKILL.replace(caught, "the dry run does not catch that");
    assert!(!says_the_dry_restore_finds_what_is_in_the_way(
        &skill, commands
    ));
}

/// The JSON status of each `ItemStatus` a dry run of a removal gives, read from the code that serves it.
fn dry_run_statuses() -> Vec<String> {
    let safety = include_str!("../src/safety.rs");
    let branch = &safety[safety.find("if ctx.dry_run {").unwrap()..];
    let branch = &branch[..branch.find(".collect();").unwrap()];
    let commands = include_str!("../src/commands.rs");
    let mut out = Vec::new();
    for part in branch.split("ItemStatus::").skip(1) {
        let variant: String = part.chars().take_while(|c| c.is_alphanumeric()).collect();
        let arm = format!("ItemStatus::{variant}");
        let line = commands
            .lines()
            .find(|l| l.trim_start().starts_with(&arm) && l.contains("=> \""))
            .unwrap();
        let status = line.split('"').nth(1).unwrap().to_string();
        if !out.contains(&status) {
            out.push(status);
        }
    }
    out
}

#[test]
fn the_dry_run_of_a_removal_is_told_with_every_status_it_gives() {
    let statuses = dry_run_statuses();
    assert!(statuses.len() >= 4, "{statuses:?}");
    let told = SKILL
        .lines()
        .find(|l| l.starts_with("- A dry run asks nothing and lists every item."))
        .unwrap();
    for status in &statuses {
        assert!(told.contains(&format!("\"{status}\"")), "{status}: {told}");
    }
}

#[test]
fn the_json_page_names_each_command_whose_dry_run_has_another_shape() {
    let commands = include_str!("../src/commands.rs");
    let commands = commands.split("#[cfg(test)]").next().unwrap();
    let intro = REFERENCES[1]
        .lines()
        .find(|l| l.starts_with("Optional fields are"))
        .unwrap();
    // A key of its own in a dry run.
    let keys: Vec<&str> = commands
        .split("if g.dry_run { \"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .collect();
    assert_eq!(keys, ["would_delete"]);
    for key in keys {
        assert!(intro.contains(&format!("`{key}`")), "{key}: {intro}");
    }
    // A command that prints its plan in a dry run, even with `--yes`.
    let plans: Vec<&str> = commands
        .split("\nfn cmd_")
        .skip(1)
        .filter(|f| f.contains("let run = g.yes && !g.dry_run;"))
        .map(|f| f.split('(').next().unwrap())
        .collect();
    assert_eq!(plans, ["clean", "clean_traces"]);
    assert!(intro.contains("`clean`"), "{intro}");
}
