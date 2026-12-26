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

/// Split a registry uninstall command into argv.
///
/// `CommandLineToArgvW` splits an unquoted program path on its spaces, but
/// that is not how Windows resolves one: it tries ever longer prefixes, so
/// `C:\Program Files\Foo\uninst.exe /S` runs `uninst.exe`, not `C:\Program`.
/// Splitting it the other way both fails to run the uninstaller and, because
/// `Command` appends `.exe` to an extensionless program, can launch a planted
/// `C:\Program.exe` instead, while the confirmation prompt still renders the
/// original command. Quoted commands follow the ordinary rules.
pub fn split_uninstall_command(cmd: &str) -> Vec<String> {
    let trimmed = cmd.trim();
    if trimmed.starts_with('"') {
        return split_command_line(trimmed);
    }
    // Windows resolves an unquoted program by trying ever longer prefixes and
    // taking the first that names a real file, so try that first.
    let end = program_prefix_end(trimmed).or_else(|| exe_token_end(trimmed));
    if let Some(i) = end {
        let (exe, rest) = trimmed.split_at(i);
        let mut argv = vec![exe.to_string()];
        argv.extend(split_command_line(rest));
        return argv;
    }
    // Nothing on disk and no extension to go by. Splitting a path on its
    // spaces here is what hands `C:\\Program Files\\Vendor\\Uninstaller /S` to
    // `Command` as `C:\\Program`, which Windows resolves as `C:\\Program.exe`,
    // so a path stays in one piece and only a bare name is split.
    if trimmed.starts_with("\\\\")
        || trimmed
            .split([' ', '\t'])
            .next()
            .unwrap_or("")
            .contains(['\\', '/'])
    {
        vec![trimmed.to_string()]
    } else {
        split_command_line(trimmed)
    }
}

/// Where the program path ends in an unquoted command line: after the first
/// `.exe` that a space or the end of the string follows. A folder called
/// `Foo.exeBackup` must not cut the path short.
pub fn exe_token_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    bytes
        .windows(4)
        .enumerate()
        .filter(|(_, w)| w.eq_ignore_ascii_case(b".exe"))
        .map(|(i, _)| i + 4)
        .find(|&i| matches!(bytes.get(i), None | Some(b' ') | Some(b'\t')) && s.is_char_boundary(i))
}

/// The end of the longest leading run that names a file on disk, the way
/// `CreateProcess` resolves an unquoted program.
pub fn program_prefix_end(s: &str) -> Option<usize> {
    let is_program = |p: &str| {
        !p.is_empty()
            && (std::path::Path::new(p).is_file()
                || std::path::Path::new(&format!("{p}.exe")).is_file())
    };
    // A run that goes on into a real folder is not the program: `My Game\x.exe` is not `My`.
    let goes_on = |i: usize| {
        let j = s[i..].find(['\\', '/']).map(|k| i + k);
        j.is_some_and(|j| !s[i..j].trim().is_empty() && std::path::Path::new(&s[..j]).is_dir())
    };
    let mut candidate = None;
    for (i, c) in s.char_indices() {
        if (c == ' ' || c == '\t') && is_program(&s[..i]) && !goes_on(i) {
            candidate = Some(i);
        }
    }
    if is_program(s) {
        candidate = Some(s.len());
    }
    candidate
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
    if !(1990..=2100).contains(&yy) || !(1..=12).contains(&mm) || !(1..=31).contains(&dd) {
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
