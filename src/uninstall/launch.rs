//! Whether the program of an uninstall line is started. Pure: what is on the
//! disk is passed in.

/// What is at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disk {
    File,
    Folder,
    /// Really not there.
    Gone,
    /// Cannot be looked at, access denied among others.
    Unknown,
}

/// What comes of an uninstall line's program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Launch {
    /// Started: a file of a kind that runs, or one Windows has to judge.
    Start,
    /// The file is really not there.
    Missing,
    /// The file is there, but it is no program Oxidize starts.
    OtherKind,
    /// Where the program ends in the line cannot be told.
    Unreadable,
}

/// The kinds of file Oxidize starts as an uninstaller.
const STARTED: &[&str] = &["exe", "com", "bat", "cmd"];

/// `exe` is the program as the line was split. A quoted one is named without
/// doubt, whatever its name looks like; an unquoted one only when `read_whole`
/// says the split ends exactly at it.
pub(crate) fn launch(
    exe: &str,
    quoted: bool,
    read_whole: bool,
    disk: impl Fn(&str) -> Disk,
) -> Launch {
    if !quoted && !read_whole {
        return Launch::Unreadable;
    }
    let here = disk(exe);
    // Windows adds .exe to a program path that has no extension.
    let (path, at) = match (here, extension(exe)) {
        (Disk::File, _) | (_, Some(_)) => (exe.to_string(), here),
        (_, None) => {
            let with = format!("{exe}.exe");
            match disk(&with) {
                Disk::Gone => (exe.to_string(), here),
                found => (with, found),
            }
        }
    };
    match at {
        Disk::File
            if extension(&path)
                .is_some_and(|e| STARTED.contains(&e.to_ascii_lowercase().as_str())) =>
        {
            Launch::Start
        }
        Disk::File | Disk::Folder => Launch::OtherKind,
        Disk::Gone => Launch::Missing,
        Disk::Unknown => Launch::Start,
    }
}

/// The file `exe` starts. A name without a folder, as `RunDll32`, is only the one `locate` finds where Windows looks, since `Command::new` looks beside Oxidize first.
pub(crate) fn program_file(
    exe: &str,
    locate: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    if exe.contains(['\\', '/', ':']) {
        Some(exe.to_string())
    } else {
        locate(exe)
    }
}

/// How long an uninstaller is waited for: as long as it takes only when someone clicks through it, else up to `wait`.
pub fn wait_limit(
    unattended: bool,
    yes: bool,
    json: bool,
    wait: std::time::Duration,
) -> Option<std::time::Duration> {
    let attended = !unattended && !yes && !json;
    (!attended).then_some(wait)
}

/// How long a program gets to leave the list once its uninstaller is done: up to `wait` by the rule above, else two minutes.
pub fn leave_wait(
    unattended: bool,
    yes: bool,
    json: bool,
    wait: std::time::Duration,
) -> std::time::Duration {
    wait_limit(unattended, yes, json, wait).unwrap_or(std::time::Duration::from_secs(120))
}

/// The protected list's stop a dry run names: only for an uninstaller the run would start, and only when its file starts, since the run says that first.
pub(crate) fn dry_run_stop<S>(
    starts: bool,
    not_started: impl FnOnce() -> bool,
    stop: impl FnOnce() -> Option<S>,
) -> Option<S> {
    if !starts || not_started() {
        return None;
    }
    stop()
}

/// What the dry run of an uninstaller that would start names as stopping it, in the run's order: a file that does not start, then the protected list's stop.
pub(crate) fn dry_run_refusal<S>(
    not_started: Option<S>,
    stop: impl FnOnce() -> Option<S>,
) -> Option<S> {
    match not_started {
        Some(why) => Some(why),
        None => stop(),
    }
}

/// The command line of `exe` as it is shown: the program, in quotes where it holds a blank, then `raw` as written, or each argument quoted as the standard library quotes it to start the program.
pub(crate) fn command_line(exe: &str, args: &[String], raw: Option<&str>) -> String {
    let mut line = if exe.contains([' ', '\t']) {
        format!("\"{exe}\"")
    } else {
        exe.to_string()
    };
    if let Some(raw) = raw {
        if !raw.is_empty() {
            line.push(' ');
            line.push_str(raw);
        }
        return line;
    }
    for arg in args {
        line.push(' ');
        let quote = arg.is_empty() || arg.contains([' ', '\t']);
        if quote {
            line.push('"');
        }
        let mut backslashes = 0;
        for c in arg.chars() {
            if c == '\\' {
                backslashes += 1;
            } else {
                // A quote in the argument takes a backslash, and so does each backslash before it.
                if c == '"' {
                    line.extend(std::iter::repeat_n('\\', backslashes + 1));
                }
                backslashes = 0;
            }
            line.push(c);
        }
        if quote {
            line.extend(std::iter::repeat_n('\\', backslashes));
            line.push('"');
        }
    }
    line
}

/// Is `exe` a script, which Windows runs through its command interpreter? It drops a dot or blank at the end of a name.
pub(crate) fn is_script(exe: &str) -> bool {
    extension(exe.trim_end_matches(['.', ' ']))
        .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
}

/// The extension of the last part of a path, without the dot.
fn extension(path: &str) -> Option<&str> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| !e.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk<'a>(files: &'a [&'a str], dirs: &'a [&'a str]) -> impl Fn(&str) -> Disk + 'a {
        move |p: &str| {
            if files.iter().any(|f| f.eq_ignore_ascii_case(p)) {
                Disk::File
            } else if dirs.iter().any(|d| d.eq_ignore_ascii_case(p)) {
                Disk::Folder
            } else {
                Disk::Gone
            }
        }
    }

    #[test]
    fn a_quoted_program_that_is_there_is_started_whatever_its_name() {
        let odd = r"C:\Program Files\Lumen\uninst -x64 \S.exe";
        assert_eq!(launch(odd, true, false, disk(&[odd], &[])), Launch::Start);
        for kind in ["com", "bat", "CMD"] {
            let p = format!(r"C:\Lumen\remove.{kind}");
            assert_eq!(
                launch(&p, true, false, disk(&[p.as_str()], &[])),
                Launch::Start
            );
        }
        // Windows adds .exe to a path without an extension.
        let bare = r"C:\Lumen\uninst";
        assert_eq!(
            launch(bare, true, false, disk(&[r"C:\Lumen\uninst.exe"], &[])),
            Launch::Start
        );
    }

    #[test]
    fn a_quoted_file_of_another_kind_is_not_started() {
        let txt = r"C:\Lumen\readme.txt";
        assert_eq!(
            launch(txt, true, false, disk(&[txt], &[])),
            Launch::OtherKind
        );
        let py = r"C:\Lumen\scripts\uninstall.py";
        assert_eq!(launch(py, true, true, disk(&[py], &[])), Launch::OtherKind);
        let dir = r"C:\Lumen\uninst";
        assert_eq!(
            launch(dir, true, false, disk(&[], &[dir])),
            Launch::OtherKind
        );
    }

    #[test]
    fn a_line_that_cannot_be_told_is_unreadable_and_only_a_gone_file_missing() {
        let line = r"C:\Python\python.exe scripts\uninstall.py";
        assert_eq!(
            launch(line, false, false, disk(&[r"C:\Python\python.exe"], &[])),
            Launch::Unreadable
        );
        assert_eq!(
            launch(r"C:\Gone\uninst.exe", true, false, disk(&[], &[])),
            Launch::Missing
        );
        assert_eq!(
            launch(r"C:\Gone\uninst.exe", false, true, disk(&[], &[])),
            Launch::Missing
        );
        assert_eq!(
            launch(r"C:\Gone\uninst", true, false, disk(&[], &[])),
            Launch::Missing
        );
        // A file that cannot be looked at is not missing: Windows judges it.
        assert_eq!(
            launch(r"C:\Locked\uninst.exe", true, false, |_: &str| {
                Disk::Unknown
            }),
            Launch::Start
        );
    }

    #[test]
    fn the_arguments_are_started_and_shown_as_the_line_wrote_them() {
        for line in [
            r#""C:\Program Files\Lumen\uninst.exe" PROP="a b" /qn"#,
            r#""C:\Lumen Apps\setup.exe" /f1"C:\Program Files\Lumen\uninst.iss" -s"#,
            r#""C:\Lumen Apps\uninst.exe" "" /S"#,
            r#""C:\Lumen Apps\uninst.exe" /LOG="C:\Lumen logs\" /S"#,
            r#""C:\Lumen Apps\uninst.exe" /S    _?=C:\Lumen"#,
            r#""C:\Lumen Apps\uninst.exe""#,
            r#"C:\Lumen\uninst.exe PROP="a b" /S"#,
        ] {
            let (exe, raw) = crate::util::uninstall_program(line);
            let argv = crate::util::split_uninstall_command(line);
            assert_eq!(argv[0], exe);
            // What the person sees is what starts: the line itself, its blanks and quotes included.
            assert_eq!(command_line(&exe, &argv[1..], Some(raw)), line);
            // The plan still reads the arguments by the rules of Windows.
            assert_eq!(crate::util::split_command_line(raw), argv[1..]);
        }
    }

    #[test]
    fn arguments_without_their_line_are_shown_as_windows_gets_them() {
        let args: Vec<String> = ["", "a b", "a\"b", r"C:\a b\", "tab\tthere", r"C:\x\y"]
            .into_iter()
            .map(String::from)
            .collect();
        let line = command_line(r"C:\Lumen\uninst.exe", &args, None);
        assert_eq!(
            line,
            format!(
                r#"C:\Lumen\uninst.exe "" "a b" a\"b "C:\a b\\" "tab{}there" C:\x\y"#,
                '\t'
            )
        );
        // Read back by the rules of Windows, they are the arguments again.
        let mut back = crate::util::split_command_line(&line);
        back.remove(0);
        assert_eq!(back, args);
        assert_eq!(
            command_line(r"C:\Lumen\uninst.exe", &[], None),
            r"C:\Lumen\uninst.exe"
        );
        assert_eq!(
            command_line(r"C:\Lumen Apps\uninst.exe", &[], Some("")),
            r#""C:\Lumen Apps\uninst.exe""#
        );
    }

    #[test]
    fn a_script_is_told_by_its_extension() {
        assert!(is_script(r"C:\Lumen\remove.bat") && is_script(r"C:\Lumen\REMOVE.CMD"));
        assert!(is_script(r"C:\Lumen\remove.cmd.") && is_script(r"C:\Lumen\remove.cmd "));
        assert!(!is_script(r"C:\Lumen\uninst.exe") && !is_script(r"C:\Lumen.bat\uninst"));
    }

    #[test]
    fn a_bare_program_name_starts_only_the_file_windows_finds() {
        let windows = |name: &str| {
            name.eq_ignore_ascii_case("RunDll32")
                .then(|| r"C:\Windows\System32\rundll32.exe".to_string())
        };
        assert_eq!(
            program_file("RunDll32", windows).as_deref(),
            Some(r"C:\Windows\System32\rundll32.exe")
        );
        // A name Windows finds nowhere starts nothing, so no file beside Oxidize stands in.
        assert_eq!(program_file("MsiExec.exe", |_| None), None);
        // A program named with a folder is started as named.
        fn unasked(_: &str) -> Option<String> {
            panic!("nothing is looked up")
        }
        for named in [r"C:\Lumen\uninst.exe", r"Lumen\uninst.exe", "C:uninst.exe"] {
            assert_eq!(program_file(named, unasked).as_deref(), Some(named));
        }
        // The shown command names the found file, the launch starts it, and a name found nowhere is missing.
        let uninstall = include_str!("../uninstall.rs");
        let uninstall = uninstall.split("#[cfg(test)]").next().unwrap();
        let part = |from: &str, to: &str| {
            let start = uninstall.find(from).unwrap();
            &uninstall[start..start + uninstall[start..].find(to).unwrap()]
        };
        let shown = part("pub fn display(", "fn looks_like_guid(");
        assert!(shown.contains("program_file(exe)"), "{shown}");
        // The plan keeps the name as written, so a folder found on the PATH is never taken for the program's.
        let plan = part("pub fn plan(", "pub fn plan_or_none(");
        assert!(!plan.contains("program_file("), "{plan}");
        let start = part("pub fn start(", "pub struct Started");
        assert!(start.contains("Command::new(file)") && !start.contains("Command::new(exe)"));
        let missing = part("pub fn missing_program(", "pub fn dry_run_stop(");
        assert!(missing.contains("program_file(exe)"), "{missing}");
    }

    #[test]
    fn only_an_uninstaller_someone_clicks_through_is_waited_for_without_end() {
        let wait = std::time::Duration::from_secs(60);
        assert_eq!(wait_limit(false, false, false, wait), None);
        for (unattended, yes, json) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(wait_limit(unattended, yes, json, wait), Some(wait));
        }
        // The command line's run, its --keep run and the window's Uninstall all wait by this rule.
        let body = |source: &'static str| source.split("#[cfg(test)]").next().unwrap();
        let commands = body(include_str!("../commands.rs"));
        assert_eq!(commands.matches("uninstall::wait_limit(").count(), 2);
        let keep = &commands[commands.find("fn run_uninstall_keep(").unwrap()..];
        let keep = &keep[..keep.find("uninstall::start(").unwrap()];
        assert!(keep.contains("uninstall::wait_limit(plan.unattended, g.yes, g.json"));
        let window = body(include_str!("../bin/oxidize-gui.rs"));
        let start = &window[window.find("fn start_uninstall(").unwrap()..];
        let start = &start[..start.find("uninstall::start(").unwrap()];
        assert!(start.contains("uninstall::wait_limit(plan.unattended, false, false"));
    }

    #[test]
    fn a_program_gets_as_long_to_leave_the_list_with_keep_as_without() {
        let wait = std::time::Duration::from_secs(60);
        let two_minutes = std::time::Duration::from_secs(120);
        assert_eq!(leave_wait(false, false, false, wait), two_minutes);
        for (unattended, yes, json) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(leave_wait(unattended, yes, json, wait), wait);
        }
        // The command line's run and its --keep run both wait by this rule.
        let commands = include_str!("../commands.rs");
        let commands = commands.split("#[cfg(test)]").next().unwrap();
        let rule = "uninstall::leave_wait(plan.unattended, g.yes, g.json, complete::VENDOR_WAIT)";
        assert_eq!(commands.matches(rule).count(), 2);
        let keep = &commands[commands.find("fn run_uninstall_keep(").unwrap()..];
        let keep = &keep[..keep.find("\nfn ").unwrap()];
        let waited = keep
            .split("uninstall::wait_for_completion(")
            .nth(1)
            .unwrap();
        assert!(waited.starts_with("program, plan, wait,"), "{waited}");
        assert!(!keep.contains("Duration::from_secs("), "{keep}");
    }

    #[test]
    fn a_dry_run_names_the_stop_where_the_run_would_read_the_list() {
        let stop = "The uninstaller was not started: D:\\Games holds or lies in D:\\Games\\Saves";
        assert_eq!(dry_run_stop(true, || false, || Some(stop)), Some(stop));
        assert_eq!(dry_run_stop(true, || false, || None::<&str>), None);
        // The run says first that the file does not start, and never reads the list.
        let unread = || -> Option<&str> { panic!("the list is not read") };
        assert_eq!(dry_run_stop(true, || true, unread), None);
        // An uninstaller the run skips or that is gone already reads nothing.
        let unchecked = || -> bool { panic!("the file is not looked at") };
        assert_eq!(dry_run_stop(false, unchecked, unread), None);
    }

    #[test]
    fn a_dry_run_says_first_that_the_file_does_not_start_as_the_run_does() {
        let missing = r"the uninstaller file is missing: D:\Gone\uninst.exe";
        let unread = || -> Option<&str> { panic!("the list is not read") };
        assert_eq!(dry_run_refusal(Some(missing), unread), Some(missing));
        let stop = "The uninstaller was not started: D:\\Games holds or lies in D:\\Games\\Saves";
        assert_eq!(dry_run_refusal(None, || Some(stop)), Some(stop));
        assert_eq!(dry_run_refusal(None::<&str>, || None), None);
    }

    #[test]
    fn a_store_apps_dry_run_reads_the_stop_its_removal_reads() {
        let body = |source: &'static str| source.split("#[cfg(test)]").next().unwrap();
        let commands = body(include_str!("../commands.rs"));
        let (start, end) = (
            commands.find("fn run_package(").unwrap(),
            commands.find("pub(crate) fn store_app_leftovers(").unwrap(),
        );
        // The command line's dry run of a Store app asks the check its removal asks.
        let dry_run = &commands[start..end];
        assert!(dry_run.contains("package_stop(app,"), "{dry_run}");
        assert!(dry_run.contains("json_out[\"would_stop\"]"));
        // The removal itself asks the same check, so the two cannot drift.
        let (start, end) = (
            commands.find("pub(crate) fn remove_package(").unwrap(),
            commands.find("fn may_come_back(").unwrap(),
        );
        assert!(commands[start..end].contains("package_stop(app,"));
        // The tool server's plan names it for Store steps, read on this PC the same way.
        let server = body(include_str!("../mcp.rs"));
        assert!(server.contains(".package_stop(&app)"));
        let machine = body(include_str!("../mcp/machine.rs"));
        assert_eq!(machine.matches("commands::package_stop(").count(), 1);
    }

    #[test]
    fn the_window_and_the_tool_server_name_the_stop_in_a_dry_run() {
        let body = |source: &'static str| source.split("#[cfg(test)]").next().unwrap();
        // The window's dry run of an uninstaller reads it on its worker thread.
        let window = body(include_str!("../bin/oxidize-gui.rs"));
        assert_eq!(window.matches("uninstall::dry_run_refusal").count(), 1);
        assert!(!window.contains("uninstall::dry_run_stop("));
        // The tool server's plan names it per program, as the command line's dry run does.
        let machine = body(include_str!("../mcp/machine.rs"));
        assert_eq!(machine.matches("uninstall::dry_run_stop(").count(), 1);
        let server = body(include_str!("../mcp.rs"));
        assert!(server.contains(".uninstaller_stop(") && server.contains("\"would_stop\""));
    }
}
