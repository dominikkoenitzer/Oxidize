// What the assistant skill on the download page tells an assistant to run, held against its own safety rules.
use std::fs;
use std::process::Command;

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

    let home = std::env::temp_dir().join(format!("oxidize_skill_{}", std::process::id()));
    let (roaming, local) = (home.join("Roaming"), home.join("Local"));
    let left = roaming.join("Quillmarkfixture");
    fs::create_dir_all(&left).unwrap();
    fs::create_dir_all(&local).unwrap();
    fs::write(left.join("settings.ini"), "theme=dark").unwrap();
    let run = |flags: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_oxidize"))
            .args(["scan", "Quillmarkfixture", "--remove", "--medium", "--json"])
            .args(flags)
            .env("USERPROFILE", &home)
            .env("APPDATA", &roaming)
            .env("LOCALAPPDATA", &local)
            .output()
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        json["removal"].clone()
    };
    let previews = [run(&["--dry-run"]), run(&["--dry-run", "--backup"])];
    let still_there = left.join("settings.ini").exists();
    let kept = run(&["-y", "--backup"]);
    let _ = fs::remove_dir_all(&home);
    assert_eq!(previews[0]["permanent"], true, "{}", previews[0]);
    assert_eq!(previews[1]["permanent"], false, "{}", previews[1]);
    assert!(still_there);
    assert_eq!(kept["permanent"], false, "{kept}");
    assert_eq!(kept["backup"], "Quillmarkfixture", "{kept}");
}
