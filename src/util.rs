//! Small, pure helpers shared across modules: command-line splitting (Windows
//! `CommandLineToArgvW` rules), environment-variable expansion, name
//! tokenisation for the matcher, and human-friendly formatting.
//!
//! Everything here is dependency-free and unit-tested, because the leftover
//! matcher's correctness (and therefore its safety) hinges on these functions.

/// Company suffixes, packaging words and version noise: filler that says
/// nothing about which product this is. A name made of the product word plus
/// these is still a one-word name.
const NOISE_WORDS: &[&str] = &[
    "the",
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "company",
    "limited",
    "software",
    "technologies",
    "technology",
    "systems",
    "solutions",
    "group",
    "version",
    "edition",
    "x64",
    "x86",
    "win32",
    "win64",
    "bit",
    "win",
    "windows",
    "setup",
    "installer",
    "install",
    "app",
    "apps",
    "application",
    "free",
    "pro",
    "professional",
    "plus",
    "premium",
    "update",
    "build",
    "release",
    "gmbh",
    "srl",
    "sas",
    "incorporated",
    "and",
    "for",
    "com",
    "net",
    "org",
    "program",
    "programs",
    "common",
    "files",
    "data",
    "tools",
];

/// Words that do name something, but are far too common to identify a product
/// on their own: a single coincidental hit on one of these must not flag an
/// unrelated program's files. A name that carries one of these is more than
/// its product word.
const GENERIC_WORDS: &[&str] = &[
    "media",
    "player",
    "viewer",
    "editor",
    "manager",
    "helper",
    "updater",
    "launcher",
    "driver",
    "drivers",
    "runtime",
    "redistributable",
    "redist",
    "framework",
    "toolkit",
    "utility",
    "utilities",
    "assistant",
    "agent",
    "host",
    "service",
    "services",
    "core",
    "bin",
    "lib",
    "resources",
    "client",
];

/// True if `token` is a non-identifying stopword of either kind.
pub fn is_stopword(token: &str) -> bool {
    NOISE_WORDS.contains(&token) || GENERIC_WORDS.contains(&token)
}

/// True if `token` is only packaging noise: a version, an edition or an
/// architecture, never part of what the product is called.
pub fn is_noise_word(token: &str) -> bool {
    NOISE_WORDS.contains(&token)
}

/// Collapse a string to lower-case alphanumerics only, for substring
/// containment checks (`"Google Chrome" -> "googlechrome"`).
pub fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Split a string into significant lower-cased tokens suitable for matching:
/// at least 3 chars, not a stopword, not purely numeric (drops version noise).
pub fn significant_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in s.split(|c: char| !c.is_alphanumeric()) {
        let t = raw.to_lowercase();
        // count the characters as written, since a non-ASCII letter takes more than one byte
        if raw.chars().count() >= 3
            && !is_stopword(&t)
            && !t.chars().all(|c| c.is_ascii_digit())
            && !out.contains(&t)
        {
            out.push(t);
        }
    }
    out
}

/// The words of the signed-in account: its user name and its profile folder.
/// Per-user installers write the account into the display name ("Example
/// Player for jdoe"), where it says whose copy this is, never which product,
/// and would otherwise match the user's own folders.
pub fn account_tokens() -> &'static [String] {
    static TOKENS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    TOKENS.get_or_init(|| {
        let profile = std::env::var("USERPROFILE").ok().and_then(|p| {
            std::path::Path::new(&p)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        });
        let mut out: Vec<String> = Vec::new();
        for name in std::env::var("USERNAME").ok().into_iter().chain(profile) {
            for t in significant_tokens(&name) {
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
        out
    })
}

/// Expand `%VAR%` references using the current process environment. Unknown
/// variables are left untouched (percent signs preserved), matching the OS's
/// pass-through behaviour closely enough for uninstall/registry strings.
pub fn expand_env_vars(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            // Find the closing '%'.
            if let Some(rel) = chars[i + 1..].iter().position(|&c| c == '%') {
                let name: String = chars[i + 1..i + 1 + rel].iter().collect();
                if name.is_empty() {
                    // "%%" -> literal "%".
                    out.push('%');
                    i += 2;
                    continue;
                }
                match std::env::var(&name) {
                    Ok(val) => out.push_str(&val),
                    // Leave unresolved references verbatim, percents included.
                    Err(_) => {
                        out.push('%');
                        out.push_str(&name);
                        out.push('%');
                    }
                }
                i += 1 + rel + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// The program a task's `<Command>` names, expanded. Windows adds `.exe` to one without an extension, as `command_exe` does for a service.
pub fn task_program(
    command: &str,
    exists: impl Fn(&std::path::Path) -> bool,
    is_file: impl Fn(&std::path::Path) -> bool,
) -> Option<std::path::PathBuf> {
    let s = expand_env_vars(command.trim().trim_matches('"'));
    if s.is_empty() {
        return None;
    }
    let path = std::path::PathBuf::from(&s);
    if path.extension().is_none() && !exists(&path) {
        let with_exe = std::path::PathBuf::from(format!("{s}.exe"));
        if is_file(&with_exe) {
            return Some(with_exe);
        }
    }
    Some(path)
}

/// Does a task's XML hold more than one action? Then the first program being gone says nothing of the others.
pub fn has_more_actions(xml: &str) -> bool {
    // With the sign behind the name, since `<ExecutionTimeLimit>` starts like `<Exec>`.
    const ACTIONS: [&str; 4] = ["<Exec", "<ComHandler", "<SendEmail", "<ShowMessage"];
    let count = |name: &str| {
        xml.match_indices(name)
            .filter(|(at, _)| {
                xml[at + name.len()..]
                    .starts_with(|c: char| c == '>' || c == '/' || c.is_whitespace())
            })
            .count()
    };
    ACTIONS.iter().map(|name| count(name)).sum::<usize>() > 1
}

/// Split a registry uninstall command into argv.
///
/// `CommandLineToArgvW` splits an unquoted program path on its spaces, but
/// that is not how Windows resolves one: it tries ever longer prefixes, so
/// `C:\Program Files\Foo\uninst.exe /S` runs `uninst.exe`, not `C:\Program`.
/// Splitting it the other way both fails to run the uninstaller and, because
/// `Command` appends `.exe` to an extensionless program, can launch a planted
/// `C:\Program.exe` instead, while the confirmation prompt still renders the
/// original command. A quoted program ends at its closing quote, and its
/// arguments follow the ordinary rules.
pub fn split_uninstall_command(cmd: &str) -> Vec<String> {
    let (exe, rest) = uninstall_program(cmd);
    let mut argv = vec![exe];
    argv.extend(split_command_line(rest));
    argv
}

/// The program of an uninstall line, and the arguments after it as the line wrote them.
pub fn uninstall_program(cmd: &str) -> (String, &str) {
    let trimmed = cmd.trim();
    if let Some(quoted) = trimmed.strip_prefix('"') {
        // Windows ends a quoted program at the next quote, and its arguments start right after it.
        let (mut exe, mut rest) = quoted.split_once('"').unwrap_or((quoted, ""));
        // Some entries double the quotes. Empty quotes with a space after them still name no program.
        if exe.is_empty() && !rest.starts_with(char::is_whitespace) {
            if let Some((program, after)) = rest.trim_start_matches('"').split_once('"') {
                exe = program;
                rest = after.strip_prefix('"').unwrap_or(after);
            }
        }
        return (exe.to_string(), rest.trim_start_matches([' ', '\t']));
    }
    if let Some(i) = program_prefix_end(trimmed) {
        let (exe, rest) = trimmed.split_at(i);
        return (exe.to_string(), rest.trim_start_matches([' ', '\t']));
    }
    // Where the program ends is unknown: the line stays whole, names no file and is reported missing.
    (trimmed.to_string(), "")
}

/// Where the program ends in an unquoted command line, `None` when unknown; every caller splits through here.
pub fn program_prefix_end(s: &str) -> Option<usize> {
    let is_program = |p: &str| {
        !p.is_empty()
            && (std::path::Path::new(p).is_file()
                || std::path::Path::new(&format!("{p}.exe")).is_file())
    };
    let is_dir = |p: &str| std::path::Path::new(p).is_dir();
    program_end(s, is_program, is_dir)
}

/// `program_prefix_end` with the file system handed in: a prefix is the program only when arguments follow it.
pub fn program_end(
    s: &str,
    is_program: impl Fn(&str) -> bool,
    is_dir: impl Fn(&str) -> bool,
) -> Option<usize> {
    // A run with an argument inside it is no program, even where Windows would resolve `x.exe /S` as `x.exe\S`.
    let argument_at = first_argument(s);
    let is_program = |p: &str| p.len() <= argument_at && is_program(p);
    let mut candidate = None;
    let mut refused = false;
    for (i, c) in s.char_indices() {
        if (c == ' ' || c == '\t') && is_program(&s[..i]) {
            // `R:\Vendor` before `App\uninst.exe` is not the program, whether `R:\Vendor App` exists or not.
            if goes_into_folder(s, i, &is_dir) {
                continue;
            }
            if continues_as_path(&s[i..]) {
                refused = true;
            } else {
                candidate = Some(i);
            }
        }
    }
    if is_program(s) {
        candidate = Some(s.len());
    }
    if candidate.is_some() {
        return candidate;
    }
    // A file that the line goes on past into no folder is planted or unreadable: unknown, never started.
    if refused {
        return None;
    }
    exe_token_end(s).or_else(|| first_token_end(s))
}

/// Where the first argument after a blank in `s` starts, past the end when there is none: `holds_no_argument` of every prefix at once.
fn first_argument(s: &str) -> usize {
    let mut at = 0;
    for token in s.split([' ', '\t']) {
        if at > 0 && !token.is_empty() && matches!(token_kind(token), Token::Argument) {
            return at;
        }
        at += token.len() + 1;
    }
    usize::MAX
}

/// Does no blank in `p` start an argument?
fn holds_no_argument(p: &str) -> bool {
    !p.char_indices().any(|(i, c)| {
        (c == ' ' || c == '\t')
            && p[i..]
                .split([' ', '\t'])
                .find(|t| !t.is_empty())
                .is_some_and(|t| matches!(token_kind(t), Token::Argument))
    })
}

/// Does the path after the blank at `i` go on into a folder that exists, as `My Game\x.exe` after `My`?
fn goes_into_folder(s: &str, i: usize, is_dir: impl Fn(&str) -> bool) -> bool {
    let j = s[i..].find(['\\', '/']).map(|k| i + k);
    j.is_some_and(|j| !s[i..j].trim().is_empty() && is_dir(&s[..j]))
}

/// Does the text after a candidate program go on as its path (`App\x.exe`, `App.exe`) rather than as arguments?
pub fn continues_as_path(rest: &str) -> bool {
    for token in rest.split([' ', '\t']).filter(|t| !t.is_empty()) {
        match token_kind(token) {
            Token::Argument => return false,
            Token::Path => return true,
            Token::Word => {}
        }
    }
    false
}

enum Token {
    /// Ends the program: what follows is its arguments.
    Argument,
    /// The program's path goes on in this token.
    Path,
    /// A word that could be either; the next token decides.
    Word,
}

fn token_kind(t: &str) -> Token {
    let b = t.as_bytes();
    // No folder name holds a `/`, a quote or a colon, so these never continue a path.
    if t.starts_with(['"', '/']) || t.starts_with("\\\\") || t.contains("://") {
        return Token::Argument;
    }
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Token::Argument;
    }
    match t.find(['\\', '/']) {
        // A word, `-x64` too: folder names have those (`Foo -x64 Edition`), so the next token decides.
        None if !names_a_program(t) => Token::Word,
        None => Token::Path,
        // A path of its own in the token: `INSTALLDIR=C:\x`, `-log="x y"`, `_?=C:\App`, `-p=\\srv\x`.
        Some(k)
            if t[..k].contains([':', '"'])
                || (t[..k].ends_with('=') && t[k..].starts_with("\\\\")) =>
        {
            Token::Argument
        }
        Some(_) => Token::Path,
    }
}

/// Does the word end in an extension Windows starts as a program?
fn names_a_program(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    [".exe", ".com", ".bat", ".cmd"]
        .iter()
        .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
}

/// With nothing on disk: after the first `.exe` that ends a token, when arguments follow; `Foo.exeBackup` is no end.
fn exe_token_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let i = bytes
        .windows(4)
        .enumerate()
        .filter(|(_, w)| w.eq_ignore_ascii_case(b".exe"))
        .map(|(i, _)| i + 4)
        .find(|&i| {
            matches!(bytes.get(i), None | Some(b' ') | Some(b'\t')) && s.is_char_boundary(i)
        })?;
    (!continues_as_path(&s[i..]) && holds_no_argument(&s[..i])).then_some(i)
}

/// One token, or a first token with an extension or no folder (`C:\Gone\tool.cmd /x`, `msiexec /x`) before arguments.
fn first_token_end(s: &str) -> Option<usize> {
    let Some(i) = s.find([' ', '\t']) else {
        return (!s.is_empty()).then_some(s.len());
    };
    let first = &s[..i];
    let file_name = first.rsplit(['\\', '/']).next().unwrap_or(first);
    let has_extension = file_name
        .rfind('.')
        .is_some_and(|d| d > 0 && d + 1 < file_name.len());
    let names_a_folder = first.contains(['\\', '/']);
    ((has_extension || !names_a_folder) && !continues_as_path(&s[i..])).then_some(i)
}

/// Split a Windows command line into arguments following the
/// `CommandLineToArgvW` / MSVCRT rules (so a quoted path containing spaces is
/// one argument). `argv[0]` is the executable, the rest are its arguments.
///
/// Rules implemented:
///  * a run of `2n` backslashes before a `"` => `n` backslashes and the quote
///    toggles quoting;
///  * a run of `2n+1` backslashes before a `"` => `n` backslashes and a literal
///    `"`;
///  * backslashes not before a quote are literal;
///  * `""` while inside quotes => a literal `"`;
///  * outside quotes, runs of spaces/tabs separate arguments.
///
/// Note: the real API treats `argv[0]` slightly specially, but program paths in
/// uninstall strings are either quoted or contain no embedded quotes, so the
/// general rules produce the correct result for our inputs.
pub fn split_command_line(cmd: &str) -> Vec<String> {
    let chars: Vec<char> = cmd.chars().collect();
    let n = chars.len();
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut arg_started = false;
    let mut i = 0;

    while i < n {
        match chars[i] {
            '\\' => {
                // Count the run of backslashes.
                let mut slashes = 0;
                while i < n && chars[i] == '\\' {
                    slashes += 1;
                    i += 1;
                }
                if i < n && chars[i] == '"' {
                    // Half of them are literal backslashes...
                    for _ in 0..slashes / 2 {
                        cur.push('\\');
                    }
                    if slashes % 2 == 1 {
                        // ...and an odd one escapes the quote.
                        cur.push('"');
                        i += 1; // consume the quote
                    }
                    // (Even count: leave the quote for the '"' arm next loop.)
                    arg_started = true;
                } else {
                    for _ in 0..slashes {
                        cur.push('\\');
                    }
                    arg_started = true;
                }
            }
            '"' => {
                if in_quotes && i + 1 < n && chars[i + 1] == '"' {
                    // "" inside quotes -> one literal quote.
                    cur.push('"');
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    arg_started = true;
                    i += 1;
                }
            }
            ' ' | '\t' if !in_quotes => {
                if arg_started {
                    args.push(std::mem::take(&mut cur));
                    arg_started = false;
                }
                i += 1;
            }
            c => {
                cur.push(c);
                arg_started = true;
                i += 1;
            }
        }
    }
    if arg_started {
        args.push(cur);
    }
    args
}

/// Format a byte count as a short human-readable string.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    // 1023.95 and not 1024: a byte count that rounds up to 1024.0 in the
    // format below belongs in the next unit, not printed as "1024.0 KB".
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Why an operation failed, in the words of the first system error in its chain, for a user to read.
pub fn plain_reason(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cause = e;
    while !cause.is::<std::io::Error>() {
        match cause.source() {
            Some(next) => cause = next,
            None => break,
        }
    }
    let text = cause.to_string();
    let mut plain = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find(" (") {
        plain.push_str(&rest[..at]);
        let tail = &rest[at + 2..];
        match error_code_len(tail) {
            Some(len) => rest = &tail[len..],
            None => {
                plain.push_str(" (");
                rest = tail;
            }
        }
    }
    plain.push_str(rest);
    let plain = plain.trim();
    plain
        .strip_suffix('.')
        .unwrap_or(plain)
        .trim_end()
        .to_string()
}

/// What failed and why, for a user to read: the outermost message, then the
/// plain words of the first system error under it. An error with no system
/// error in it reads as its whole chain, as `{e:#}` shows it.
pub fn plain_error(e: &(dyn std::error::Error + 'static)) -> String {
    let causes = || std::iter::successors(Some(e), |c| c.source());
    if !causes().any(|c| c.is::<std::io::Error>()) {
        return causes()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(": ");
    }
    let reason = plain_reason(e);
    if e.is::<std::io::Error>() {
        return reason;
    }
    format!("{e}: {reason}")
}

/// The length of "os error 5)" or "0x80070005)" at the start of `s`, the codes Rust and Windows append.
fn error_code_len(s: &str) -> Option<usize> {
    let (body, hex) = match (s.strip_prefix("os error "), s.strip_prefix("0x")) {
        (Some(body), _) => (body, false),
        (_, Some(body)) => (body, true),
        _ => return None,
    };
    let len = body
        .bytes()
        .take_while(|b| {
            if hex {
                b.is_ascii_hexdigit()
            } else {
                b.is_ascii_digit()
            }
        })
        .count();
    let fits = if hex { len == 8 } else { len > 0 };
    (fits && body[len..].starts_with(')')).then(|| s.len() - body.len() + len + 1)
}

/// Parse a raw `InstallDate` value into `YYYY-MM-DD`. Installers write the
/// documented `YYYYMMDD`, but also ISO dates, `MM/DD/YYYY` and free text.
/// Anything that is not a plausible date yields `None`.
pub fn parse_install_date(raw: &str) -> Option<String> {
    let t = raw.trim();
    let digits: Vec<&str> = t
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .collect();
    let (y, m, d) = match digits.as_slice() {
        [ymd] if ymd.len() == 8 => (&ymd[0..4], &ymd[4..6], &ymd[6..8]),
        [y, m, d] if y.len() == 4 => (*y, *m, *d),
        // `MM/DD/YYYY` is the common one, but a day past 12 in the first
        // group can only be a European `DD.MM.YYYY`.
        [a, b, y] if y.len() == 4 => {
            let first = a.parse::<u32>().unwrap_or(0);
            if first > 12 {
                (*y, *b, *a)
            } else {
                (*y, *a, *b)
            }
        }
        _ => return None,
    };
    let (yy, mm, dd) = (
        y.parse::<u32>().ok()?,
        m.parse::<u32>().ok()?,
        d.parse::<u32>().ok()?,
    );
    let leap = yy.is_multiple_of(4) && (!yy.is_multiple_of(100) || yy.is_multiple_of(400));
    let days = match mm {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1990..=2100).contains(&yy) || !(1..=12).contains(&mm) || !(1..=days).contains(&dd) {
        return None;
    }
    Some(format!("{yy:04}-{mm:02}-{dd:02}"))
}

/// Lower-cased file name (no directory) of a path-like string. Handles both
/// `\` and `/` separators and trims surrounding quotes/whitespace.
pub fn file_basename_lower(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_matches('"');
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or("").trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_program_without_an_extension_is_the_exe_windows_starts() {
        use std::path::{Path, PathBuf};
        let disk = [r"C:\Tools\Sync\agent.exe", r"C:\Tools\Sync\run.cmd"];
        let there = |p: &Path| disk.iter().any(|f| Path::new(f) == p);
        let program = |command: &str| task_program(command, there, there);
        assert_eq!(
            program(r"C:\Tools\Sync\agent"),
            Some(PathBuf::from(r"C:\Tools\Sync\agent.exe"))
        );
        assert_eq!(
            program(r#""C:\Tools\Sync\agent""#),
            Some(PathBuf::from(r"C:\Tools\Sync\agent.exe"))
        );
        // A file with an extension, or one that is nowhere, stays as named, so a gone program is still gone.
        assert_eq!(
            program(r"C:\Tools\Sync\run.cmd"),
            Some(PathBuf::from(r"C:\Tools\Sync\run.cmd"))
        );
        assert_eq!(
            program(r"C:\Tools\Gone\agent"),
            Some(PathBuf::from(r"C:\Tools\Gone\agent"))
        );
        assert_eq!(program(r#"  "" "#), None);
        // The task list reads every task's program this way.
        let system = include_str!("system.rs");
        let start = system.find("pub fn scheduled_tasks(").unwrap();
        let end = start + system[start..].find("fn read_task_command(").unwrap();
        assert!(system[start..end].contains("util::task_program("));
    }

    #[test]
    fn a_task_with_a_second_action_is_told_from_one_with_a_single_program() {
        let task = |actions: &str| {
            format!(
                "<Task><Settings><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>\
                 <Actions Context=\"Author\">{actions}</Actions></Task>"
            )
        };
        let gone = r"<Exec><Command>C:\Tools\Gone\agent.exe</Command></Exec>";
        assert!(!has_more_actions(&task(gone)));
        for other in [
            r"<Exec><Command>C:\Tools\Sync\agent.exe</Command></Exec>",
            "<Exec id=\"b\"><Command>agent.exe</Command></Exec>",
            "<ComHandler><ClassId>{1}</ClassId></ComHandler>",
        ] {
            assert!(
                has_more_actions(&task(&format!("{gone}{other}"))),
                "{other}"
            );
        }
        // The list of what is gone asks this before a task is on it.
        let orphans = include_str!("orphans.rs");
        let start = orphans.find("fn dangling_references(").unwrap();
        let end = start + orphans[start..].find("fn while_gone(").unwrap();
        assert!(orphans[start..end].contains("!system::task_has_more_actions(&task.file)"));
    }

    #[test]
    fn a_failure_reads_as_the_words_of_the_system_error_in_it() {
        let missing = std::io::Error::from_raw_os_error(2);
        let words = missing.to_string();
        let words = words.split(" (os error").next().unwrap();
        let words = words.strip_suffix('.').unwrap_or(words);
        assert_eq!(plain_reason(&missing), words);
        let chained = anyhow::Error::from(std::io::Error::from_raw_os_error(2))
            .context("starting dism.exe")
            .context("reading the component store");
        assert_eq!(plain_reason(chained.as_ref()), words);
        // A message that quotes system errors keeps their words and loses each number.
        let quoted = std::io::Error::other(
            "part is gone: Not here. (os error 145); stopped: Busy. (os error 32)",
        );
        assert_eq!(
            plain_reason(&quoted),
            "part is gone: Not here.; stopped: Busy"
        );
        let coded = std::io::Error::other("Catastrophic failure (0x8000FFFF)");
        assert_eq!(plain_reason(&coded), "Catastrophic failure");
        // Without an io error the root cause speaks, and other parentheses stay.
        let root =
            anyhow::anyhow!("dism.exe ended with exit code 5 (os error x)").context("cleaning");
        assert_eq!(
            plain_reason(root.as_ref()),
            "dism.exe ended with exit code 5 (os error x)"
        );
    }

    #[test]
    fn an_access_denied_error_reads_as_what_failed_and_why() {
        let denied = || std::io::Error::from_raw_os_error(5);
        let words = plain_reason(&denied());
        let err = anyhow::Error::from(denied())
            .context("opening the key")
            .context(r"removing C:\Example");
        // The whole chain, number and all, is what users used to see.
        let chain = format!("{err:#}");
        assert!(chain.contains("opening the key"), "{chain}");
        assert!(chain.contains("(os error 5)"), "{chain}");
        assert_eq!(
            plain_error(err.as_ref()),
            format!(r"removing C:\Example: {words}")
        );
        assert!(!plain_error(err.as_ref()).contains("os error"));
        assert_eq!(plain_error(&denied()), words);
        let kind = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            .context("reading protected.txt");
        let kind_words = plain_reason(kind.as_ref());
        assert_eq!(
            plain_error(kind.as_ref()),
            format!("reading protected.txt: {kind_words}")
        );
    }

    #[test]
    fn an_error_with_no_system_error_keeps_its_whole_chain() {
        let err = anyhow::anyhow!("no backup").context("restoring");
        assert_eq!(plain_error(err.as_ref()), format!("{err:#}"));
        assert_eq!(plain_error(err.as_ref()), "restoring: no backup");
    }

    #[test]
    fn splits_quoted_exe_with_args() {
        let v = split_command_line(r#""C:\Program Files\App\unins000.exe" /SILENT /NORESTART"#);
        assert_eq!(
            v,
            vec![
                r"C:\Program Files\App\unins000.exe".to_string(),
                "/SILENT".to_string(),
                "/NORESTART".to_string(),
            ]
        );
    }

    #[test]
    fn splits_msiexec_unquoted() {
        let v = split_command_line("MsiExec.exe /X{2D7E0D49-0001-0000-0000-000000000000}");
        assert_eq!(
            v,
            vec![
                "MsiExec.exe".to_string(),
                "/X{2D7E0D49-0001-0000-0000-000000000000}".to_string(),
            ]
        );
    }

    #[test]
    fn keeps_spaces_inside_quotes() {
        let v = split_command_line(r#""a b" c"#);
        assert_eq!(v, vec!["a b".to_string(), "c".to_string()]);
    }

    #[test]
    fn handles_escaped_quote() {
        // \" is a literal quote, not a delimiter.
        let v = split_command_line(r#"x \"y\" z"#);
        assert_eq!(
            v,
            vec!["x".to_string(), "\"y\"".to_string(), "z".to_string()]
        );
    }

    #[test]
    fn empty_command_line_is_empty() {
        assert!(split_command_line("   ").is_empty());
        assert!(split_command_line("").is_empty());
    }

    #[test]
    fn expands_known_and_leaves_unknown() {
        std::env::set_var("OXIDIZE_TEST_VAR", "C:\\Demo");
        let out = expand_env_vars(r"%OXIDIZE_TEST_VAR%\app.exe %NOPE_OXIDIZE%");
        assert_eq!(out, r"C:\Demo\app.exe %NOPE_OXIDIZE%");
        std::env::remove_var("OXIDIZE_TEST_VAR");
    }

    #[test]
    fn double_percent_is_literal() {
        assert_eq!(expand_env_vars("100%% done"), "100% done");
    }

    #[test]
    fn tokenises_significantly() {
        let toks = significant_tokens("Corvane Glide 124.0.1 (x64)");
        assert!(toks.contains(&"corvane".to_string()));
        assert!(toks.contains(&"glide".to_string()));
        // Version numbers and "x64" are dropped.
        assert!(!toks.iter().any(|t| t == "x64"));
        assert!(!toks.iter().any(|t| t.chars().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn token_floor_counts_characters_not_bytes() {
        assert_eq!(significant_tokens("Ré Player"), Vec::<String>::new());
        assert_eq!(significant_tokens("Ré Studio"), vec!["studio".to_string()]);
        assert_eq!(
            significant_tokens("音乐 Studio"),
            vec!["studio".to_string()]
        );
        assert_eq!(significant_tokens("Ñu"), Vec::<String>::new());
        // "İş" lowercases to three characters, but two were written
        assert_eq!(significant_tokens("İş Studio"), vec!["studio".to_string()]);
        assert_eq!(
            significant_tokens("Été Мир 音乐盒"),
            vec!["été".to_string(), "мир".to_string(), "音乐盒".to_string()]
        );
    }

    #[test]
    fn normalises_to_alnum_lower() {
        assert_eq!(normalize("Corvane Glide!"), "corvaneglide");
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1024), "1.0 KB");
        assert_eq!(human_size(1024 * 1024 * 3), "3.0 MB");
    }

    #[test]
    fn formats_install_date() {
        assert_eq!(
            parse_install_date("20240115").as_deref(),
            Some("2024-01-15")
        );
        assert_eq!(
            parse_install_date("2026-09-11").as_deref(),
            Some("2026-09-11")
        );
        assert_eq!(
            parse_install_date("9/11/2026").as_deref(),
            Some("2026-09-11")
        );
        assert_eq!(parse_install_date("20265714"), None);
        assert_eq!(parse_install_date("Wed Jan 21 2026"), None);
        assert_eq!(parse_install_date("notadate"), None);
    }

    #[test]
    fn a_first_number_up_to_twelve_is_the_month() {
        assert_eq!(
            parse_install_date("12/5/2026").as_deref(),
            Some("2026-12-05")
        );
        assert_eq!(
            parse_install_date("13/5/2026").as_deref(),
            Some("2026-05-13")
        );
    }

    #[test]
    fn a_day_the_month_does_not_have_is_no_install_date() {
        assert_eq!(parse_install_date("31/04/2024"), None);
        assert_eq!(parse_install_date("20230229"), None);
        assert_eq!(parse_install_date("2026-02-30"), None);
        assert_eq!(
            parse_install_date("20240229").as_deref(),
            Some("2024-02-29")
        );
        assert_eq!(
            parse_install_date("31/12/2024").as_deref(),
            Some("2024-12-31")
        );
    }

    #[test]
    fn basename_lower_handles_separators() {
        assert_eq!(
            file_basename_lower(r#""C:\Program Files\App\App.EXE""#),
            Some("app.exe".to_string())
        );
        assert_eq!(
            file_basename_lower("App.exe,0"),
            Some("app.exe,0".to_string())
        );
    }

    /// `program_end` over a made-up disk: `files` are files, `dirs` folders.
    fn end_on(line: &str, files: &[&str], dirs: &[&str]) -> Option<String> {
        let is_program =
            |p: &str| files.contains(&p) || files.contains(&format!("{p}.exe").as_str());
        let is_dir = |p: &str| dirs.contains(&p);
        program_end(line, is_program, is_dir).map(|i| line[..i].to_string())
    }

    #[test]
    fn a_line_of_eight_thousand_signs_is_read_at_once() {
        let exe = r"C:\Program Files\App\uninst.exe";
        let long = format!("{exe} {}", "a ".repeat(4000));
        let folders = format!(r"C:\{}", "Folder Name ".repeat(700));
        let start = std::time::Instant::now();
        assert_eq!(program_end(&long, |_| false, |_| false), Some(exe.len()));
        assert_eq!(program_end(&folders, |_| false, |_| false), None);
        // A file past the arguments is still no program, and one where the path goes on still refuses the line.
        let past = format!("{exe} /S {}", "b ".repeat(4000));
        assert_eq!(
            program_end(&past, |p| p.ends_with(" b"), |_| false),
            Some(exe.len())
        );
        assert_eq!(program_end(&past, |p| p == r"C:\Program", |_| false), None);
        // Each blank used to read the whole line before it again, minutes for a few such lines.
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn the_first_argument_tells_what_each_prefix_holds() {
        let words = [
            "",
            "x",
            "/S",
            "-x64",
            "App",
            "uninst.exe",
            "\"a b\"",
            r"C:\x",
            r"\\srv\s",
            "Foo\\Bar",
            "a=C:\\b",
            "http://x",
            "\t",
            "_?=C:\\App",
            "Edition",
            "setup.cmd",
        ];
        let mut seed = 7u32;
        for _ in 0..3000 {
            let mut line = String::new();
            for _ in 0..(seed % 9) {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                line.push_str(words[(seed >> 16) as usize % words.len()]);
                line.push(if seed.is_multiple_of(5) { '\t' } else { ' ' });
            }
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let at = first_argument(&line);
            for (i, c) in line.char_indices().chain([(line.len(), ' ')]) {
                if c == ' ' || c == '\t' {
                    assert_eq!(holds_no_argument(&line[..i]), i <= at, "{line:?} at {i}");
                }
            }
        }
    }

    #[test]
    fn a_planted_file_before_a_doubled_separator_is_never_the_program() {
        let line = r"R:\Vendor App\\uninst.exe /S";
        assert_eq!(end_on(line, &[r"R:\Vendor.exe"], &[]), None);
    }

    #[test]
    fn a_file_where_the_path_goes_on_is_never_the_program() {
        let line = r"R:\Vendor App\uninst.exe /S";
        let full = Some(r"R:\Vendor App\uninst.exe".to_string());
        let plant = r"R:\Vendor.exe";
        let real = r"R:\Vendor App\uninst.exe";
        let folder = r"R:\Vendor App";
        // Folder gone, no file planted: the named program, which is missing.
        assert_eq!(end_on(line, &[], &[]), full);
        // Folder gone, file planted: unknown, so nothing is started.
        assert_eq!(end_on(line, &[plant], &[]), None);
        // The planted file without an extension is found as Windows finds it, and refused the same.
        assert_eq!(end_on(line, &[r"R:\Vendor"], &[]), None);
        // Folder there, with and without the program, with and without the planted file.
        assert_eq!(end_on(line, &[plant, real], &[folder]), full);
        assert_eq!(end_on(line, &[plant], &[folder]), full);
        assert_eq!(end_on(line, &[real], &[folder]), full);
        assert_eq!(end_on(line, &[], &[folder]), full);
    }

    #[test]
    fn a_file_at_any_blank_of_a_long_path_is_never_the_program() {
        let line = r"R:\My Vendor App\Sub Dir\uninst.exe /S";
        let full = Some(r"R:\My Vendor App\Sub Dir\uninst.exe".to_string());
        let real = r"R:\My Vendor App\Sub Dir\uninst.exe";
        let folders = [r"R:\My Vendor App", r"R:\My Vendor App\Sub Dir"];
        for plant in [
            r"R:\My.exe",
            r"R:\My Vendor.exe",
            r"R:\My Vendor App\Sub.exe",
        ] {
            assert_eq!(end_on(line, &[plant], &[]), None, "{plant}, folders gone");
            assert_eq!(
                end_on(line, &[plant], &folders),
                full,
                "{plant}, folders there"
            );
            assert_eq!(
                end_on(line, &[plant, real], &folders),
                full,
                "{plant}, program there"
            );
            // Only the outer folder there, the inner one gone.
            if plant.ends_with("Sub.exe") {
                assert_eq!(
                    end_on(line, &[plant], &folders[..1]),
                    None,
                    "{plant}, inner gone"
                );
            }
        }
        assert_eq!(end_on(line, &[], &[]), full);
        assert_eq!(end_on(line, &[real], &folders), full);
    }

    #[test]
    fn a_script_or_com_uninstaller_is_not_lost_to_a_planted_file() {
        for ext in ["exe", "com", "bat", "cmd"] {
            let line = format!(r"R:\Vendor App\uninst.{ext} /S");
            let real = format!(r"R:\Vendor App\uninst.{ext}");
            let plant = r"R:\Vendor.exe";
            let folder = r"R:\Vendor App";
            assert_eq!(
                end_on(&line, &[plant, &real], &[folder]),
                Some(real.clone()),
                "{ext}"
            );
            assert_eq!(
                end_on(&line, &[&real], &[folder]),
                Some(real.clone()),
                "{ext}"
            );
            assert_eq!(end_on(&line, &[plant], &[]), None, "{ext}");
        }
        // A planted file named like a script is refused the same when the path goes on past it.
        for plant in [r"R:\Vendor.com", r"R:\Vendor.bat", r"R:\Vendor.cmd"] {
            let line = format!(r"{plant} App\uninst.exe /S");
            assert_eq!(end_on(&line, &[plant], &[]), None, "{plant}");
        }
    }

    #[test]
    fn what_follows_a_real_program_as_an_argument_stays_an_argument() {
        let tool = r"R:\App\tool.exe";
        let cases = [
            // Switches, a switch with a path in it, a quoted part.
            r"R:\App\tool.exe /S",
            r"R:\App\tool.exe -uninstall",
            r"R:\App\tool.exe /D=R:\Some Dir\x /S",
            r"R:\App\tool.exe /LOG=R:\Logs\un.log",
            r"R:\App\tool.exe -p=\\srv\share\x",
            r#"R:\App\tool.exe /LOG="R:\My Logs\un.log""#,
            r#"R:\App\tool.exe "R:\Other Dir\file.txt""#,
            // A path of its own.
            r"R:\App\tool.exe R:\Other Dir\file.txt",
            r"R:\App\tool.exe \\srv\share\file.txt",
            // Words without a backslash that name no program, then anything argument-shaped.
            r"R:\App\tool.exe uninstall Example",
            r"R:\App\tool.exe remove R:\Other\x.ini",
            r"R:\App\tool.exe {2D7E0D49-0001-0000-0000-000000000000}",
        ];
        for line in cases {
            assert_eq!(end_on(line, &[tool], &[]).as_deref(), Some(tool), "{line}");
            // With nothing on disk the `.exe` still ends it.
            assert_eq!(end_on(line, &[], &[]).as_deref(), Some(tool), "{line}");
        }
    }

    #[test]
    fn a_folder_word_with_a_dash_is_part_of_the_path() {
        let line = r"R:\Foo -x64 Edition\uninst.exe /S";
        let full = Some(r"R:\Foo -x64 Edition\uninst.exe".to_string());
        let plant = r"R:\Foo.exe";
        let real = r"R:\Foo -x64 Edition\uninst.exe";
        let folder = r"R:\Foo -x64 Edition";
        assert_eq!(end_on(line, &[plant, real], &[folder]), full);
        assert_eq!(end_on(line, &[plant], &[folder]), full);
        assert_eq!(end_on(line, &[plant], &[]), None);
        assert_eq!(end_on(line, &[real], &[folder]), full);
        // A program in such a folder after a dotted name is still the program.
        let run = r"C:\Apps\Foo.Net -x64 Edition\app.exe /tray";
        let app = r"C:\Apps\Foo.Net -x64 Edition\app.exe";
        let there = [r"C:\Apps\Foo.Net -x64 Edition"];
        assert_eq!(end_on(run, &[app], &there).as_deref(), Some(app));
        assert_eq!(end_on(run, &[], &[]).as_deref(), Some(app));
    }

    #[test]
    fn switches_and_urls_with_slashes_stay_arguments() {
        for (line, program) in [
            (
                r"C:\Windows\System32\wscript.exe //B //Nologo C:\App\un.vbs",
                r"C:\Windows\System32\wscript.exe",
            ),
            (r"cscript //nologo C:\App\un.vbs", "cscript"),
            (
                r"C:\Tomcat\bin\tomcat9.exe //DS//Tomcat9",
                r"C:\Tomcat\bin\tomcat9.exe",
            ),
            (r"C:\App\uninst.exe /S/v", r"C:\App\uninst.exe"),
            (
                "rundll32.exe url.dll,FileProtocolHandler https://example.invalid/un",
                "rundll32.exe",
            ),
            (
                r"C:\App\setup.exe REMOVE=ALL INSTALLDIR=C:\App",
                r"C:\App\setup.exe",
            ),
            (r"C:\App\uninst.exe _?=C:\App", r"C:\App\uninst.exe"),
        ] {
            assert_eq!(
                end_on(line, &[program], &[]).as_deref(),
                Some(program),
                "{line}"
            );
            assert_eq!(end_on(line, &[], &[]).as_deref(), Some(program), "{line}");
        }
    }

    #[test]
    fn rundll32_and_msiexec_lines_end_where_they_did() {
        let cases = [
            (
                r"rundll32.exe shell32.dll,Control_RunDLL appwiz.cpl",
                "rundll32.exe",
            ),
            (
                r"RunDll32 advpack.dll,LaunchINFSection x.inf,DefaultUninstall",
                "RunDll32",
            ),
            (
                r#"C:\Windows\System32\rundll32.exe "C:\Program Files\X\x.dll",Uninstall"#,
                r"C:\Windows\System32\rundll32.exe",
            ),
            (
                r"C:\Windows\System32\rundll32.exe C:\PROGRA~1\X\x.dll,Uninstall",
                r"C:\Windows\System32\rundll32.exe",
            ),
            (
                "MsiExec.exe /X{2D7E0D49-0001-0000-0000-000000000000}",
                "MsiExec.exe",
            ),
            (
                "msiexec /x {2D7E0D49-0001-0000-0000-000000000000} /qn",
                "msiexec",
            ),
            (
                r"C:\Windows\System32\msiexec.exe /x {2D7E0D49-0001-0000-0000-000000000000}",
                r"C:\Windows\System32\msiexec.exe",
            ),
        ];
        for (line, program) in cases {
            assert_eq!(end_on(line, &[], &[]).as_deref(), Some(program), "{line}");
        }
        // Windows' own rundll32 there and a planted `C:\Windows\System32\rundll32` changes nothing.
        let line = r"C:\Windows\System32\rundll32.exe C:\PROGRA~1\X\x.dll,Uninstall";
        assert_eq!(
            end_on(line, &[r"C:\Windows\System32\rundll32.exe"], &[]).as_deref(),
            Some(r"C:\Windows\System32\rundll32.exe")
        );
    }

    #[test]
    fn a_folder_name_that_looks_like_an_argument_still_goes_on_as_the_path() {
        let plant = r"R:\Foo.exe";
        for line in [
            r"R:\Foo - Bar\uninst.exe /S",
            r"R:\Foo -- Bar\uninst.exe /S",
            r"R:\Foo -beta\uninst.exe /S",
            r"R:\Foo App.exe /S",
            r"R:\Foo Two Words\uninst /S",
        ] {
            assert_eq!(end_on(line, &[plant], &[]), None, "{line}");
        }
    }

    #[test]
    fn the_rule_tells_a_path_going_on_from_arguments() {
        for rest in [
            r" App\uninst.exe /S",
            r" App Two\x.exe",
            r" App.exe",
            " - Bar\\x.exe",
            r" -beta\x.exe",
            r" -x64 Edition\uninst.exe /S",
            r" sub/x",
        ] {
            assert!(continues_as_path(rest), "{rest:?}");
        }
        for rest in [
            "",
            " ",
            " /S",
            " -x",
            r" /D=C:\x y",
            r" C:\x",
            r" \\srv\x",
            r#" "C:\x y""#,
            " word",
            " a b",
            r" a C:\x",
            r" //B //Nologo C:\App\uninst.vbs",
            r" //RS//Tomcat9",
            " /S/v",
            " url.dll,FileProtocolHandler https://example.invalid/x",
            r" REMOVE=ALL INSTALLDIR=C:\App",
            r" _?=C:\App",
            r" -p=\\srv\x",
            r" /config=conf\app.ini",
        ] {
            assert!(!continues_as_path(rest), "{rest:?}");
        }
    }

    #[test]
    fn a_planted_file_beside_a_gone_folder_is_never_launched() {
        let root = crate::backup::TestDir::new("oxidize_split_gone_folder_test");
        std::fs::create_dir_all(&*root).unwrap();
        let plant = root.join("Vendor.exe");
        std::fs::write(&plant, b"").unwrap();
        let program = root.join("Vendor App").join("uninst.exe");
        let program = program.to_str().unwrap();
        let line = format!("{program} /S");
        // Unknown: the line stays whole, so the planted file is never argv[0].
        assert_eq!(split_uninstall_command(&line), [line.as_str()]);
        // With the folder and the program back, the program is found again.
        std::fs::create_dir_all(root.join("Vendor App")).unwrap();
        std::fs::write(program, b"").unwrap();
        assert_eq!(split_uninstall_command(&line), [program, "/S"]);
    }

    #[test]
    fn an_unquoted_program_path_with_spaces_is_not_split_on_them() {
        // The whole point: Windows runs `uninst.exe`, not `C:\Program`.
        let v = split_uninstall_command(r"C:\Program Files\Foo\uninst.exe /S");
        assert_eq!(v[0], r"C:\Program Files\Foo\uninst.exe");
        assert_eq!(&v[1..], ["/S"]);
    }

    #[test]
    fn an_unquoted_path_without_an_extension_stays_whole_until_it_names_a_file() {
        let root = crate::backup::TestDir::new("oxidize_split_noext_test");
        let folder = root.join("Vendor App");
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join("Uninstaller");
        let program = program.to_str().unwrap();
        let cmd = format!("{program} /S");
        assert_eq!(split_uninstall_command(&cmd), [cmd.as_str()]);
        std::fs::write(program, b"").unwrap();
        assert_eq!(split_uninstall_command(&cmd), [program, "/S"]);
    }

    #[test]
    fn a_file_beside_a_folder_with_a_space_does_not_stand_in_for_a_missing_uninstaller() {
        let root = crate::backup::TestDir::new("oxidize_split_planted_test");
        std::fs::create_dir_all(root.join("Vendor App")).unwrap();
        std::fs::write(root.join("Vendor.exe"), b"").unwrap();
        let program = root.join("Vendor App").join("uninst.exe");
        let program = program.to_str().unwrap();
        let v = split_uninstall_command(&format!("{program} /S"));
        assert_eq!(v, [program, "/S"]);
    }

    #[test]
    fn a_real_program_before_an_exe_argument_is_the_program() {
        let root = crate::backup::TestDir::new("oxidize_split_bat_test");
        let folder = root.join("My Tools");
        std::fs::create_dir_all(&folder).unwrap();
        let bat = folder.join("start.bat");
        std::fs::write(&bat, b"@echo off\r\n").unwrap();
        let bat = bat.to_str().unwrap();
        let v = split_uninstall_command(&format!(r"{bat} C:\App\app.exe"));
        assert_eq!(v, [bat, r"C:\App\app.exe"]);
    }

    #[test]
    fn the_extension_has_to_end_the_program_path() {
        let v = split_uninstall_command(r"C:\Tools\Foo.exeBackup\uninst.exe /S");
        assert_eq!(v[0], r"C:\Tools\Foo.exeBackup\uninst.exe");
        assert_eq!(&v[1..], ["/S"]);
    }

    #[test]
    fn a_quoted_program_path_still_follows_the_ordinary_rules() {
        let v = split_uninstall_command(r#""C:\Program Files\App\unins000.exe" /SILENT"#);
        assert_eq!(v[0], r"C:\Program Files\App\unins000.exe");
        assert_eq!(&v[1..], ["/SILENT"]);
    }

    #[test]
    fn a_quoted_program_ends_at_its_closing_quote() {
        let v = split_uninstall_command(r#""C:\Program Files\App\uninst.exe"/S"#);
        assert_eq!(v, [r"C:\Program Files\App\uninst.exe", "/S"]);
    }

    #[test]
    fn doubled_quotes_around_the_program_count_once() {
        for line in [r#"""C:\App\uninst.exe"" /S"#, r#"""C:\App\uninst.exe" /S""#] {
            assert_eq!(
                split_uninstall_command(line),
                [r"C:\App\uninst.exe", "/S"],
                "{line}"
            );
        }
        let v = split_uninstall_command(r#"""C:\Program Files\App\uninst.exe"" /S"#);
        assert_eq!(v, [r"C:\Program Files\App\uninst.exe", "/S"]);
        for line in [
            r#""" C:\App\uninst.exe"#,
            r#""" "C:\App\uninst.exe""#,
            r#"""/S"#,
        ] {
            assert_eq!(split_uninstall_command(line)[0], "", "{line}");
        }
    }

    #[test]
    fn a_bare_msiexec_command_is_unchanged() {
        let v = split_uninstall_command("MsiExec.exe /X{2D7E0D49-0001-0000-0000-000000000000}");
        assert_eq!(
            v,
            ["MsiExec.exe", "/X{2D7E0D49-0001-0000-0000-000000000000}"]
        );
    }

    #[test]
    fn an_empty_uninstall_command_yields_nothing_usable() {
        assert_eq!(split_uninstall_command("setup.msi /x"), ["setup.msi", "/x"]);
        assert!(split_uninstall_command(r#""""#)
            .iter()
            .all(|a| a.trim().is_empty()));
    }
}
