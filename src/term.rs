//! Terminal output: colour with a global switch, VT enabling on older
//! consoles, and a yes/no prompt.
//!
//! stdout and stderr each have colour only while they are a terminal
//! themselves, and neither has it when `NO_COLOR` is set or with
//! `--no-color`, so piped or redirected output is plain text.

use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};

static COLOR_ENABLED: AtomicBool = AtomicBool::new(false);
static ERR_COLOR_ENABLED: AtomicBool = AtomicBool::new(false);

/// Colour on or off for stdout and for stderr.
#[derive(Debug, PartialEq, Eq)]
struct Colors {
    out: bool,
    err: bool,
}

fn colors(force_off: bool, no_color: bool, out_terminal: bool, err_terminal: bool) -> Colors {
    let allowed = !force_off && !no_color;
    Colors {
        out: allowed && out_terminal,
        err: allowed && err_terminal,
    }
}

pub fn init(force_off: bool) {
    let colors = colors(
        force_off,
        std::env::var_os("NO_COLOR").is_some(),
        io::stdout().is_terminal(),
        io::stderr().is_terminal(),
    );
    if colors.out {
        enable_virtual_terminal(Stream::Out);
    }
    if colors.err {
        enable_virtual_terminal(Stream::Err);
    }
    COLOR_ENABLED.store(colors.out, Ordering::Relaxed);
    ERR_COLOR_ENABLED.store(colors.err, Ordering::Relaxed);
}

fn color_on() -> bool {
    COLOR_ENABLED.load(Ordering::Relaxed)
}

fn paint(text: &str, code: &str) -> String {
    paint_if(color_on(), text, code)
}

/// The switches `init` stored.
fn switches() -> Colors {
    Colors {
        out: color_on(),
        err: ERR_COLOR_ENABLED.load(Ordering::Relaxed),
    }
}

/// The `warning: ...` line, coloured by stderr's switch.
fn warn_line(colors: &Colors, msg: &str) -> String {
    format!("{} {msg}", paint_if(colors.err, "warning:", "33"))
}

/// The `error: ...` line, coloured by stderr's switch.
fn error_line(colors: &Colors, msg: &str) -> String {
    format!("{} {msg}", paint_if(colors.err, "error:", "31"))
}

/// Dimmed text inside a message bound for stderr, by stderr's switch.
fn dim_err_with(colors: &Colors, text: &str) -> String {
    paint_if(colors.err, text, "2")
}

fn paint_if(on: bool, text: &str, code: &str) -> String {
    if on {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn bold(text: &str) -> String {
    paint(text, "1")
}
pub fn dim(text: &str) -> String {
    paint(text, "2")
}
pub fn red(text: &str) -> String {
    paint(text, "31")
}
pub fn green(text: &str) -> String {
    paint(text, "32")
}
pub fn yellow(text: &str) -> String {
    paint(text, "33")
}

/// A plain line on stdout.
pub fn info(msg: &str) {
    crate::out::write(format_args!("{msg}\n"));
}

/// `warning: ...` on stderr.
pub fn warn(msg: &str) {
    eprintln!("{}", warn_line(&switches(), msg));
}

/// [`warn`], for when stderr may be gone too.
pub(crate) fn try_warn(msg: &str) {
    let _ = writeln!(io::stderr(), "{}", warn_line(&switches(), msg));
}

/// `error: ...` on stderr.
pub fn error(msg: &str) {
    eprintln!("{}", error_line(&switches(), msg));
}

/// Dimmed text for a message that `warn` or `error` prints.
pub fn dim_err(text: &str) -> String {
    dim_err_with(&switches(), text)
}

/// Ask a yes/no question. Empty input picks the default. When stdin is not a
/// terminal nobody can answer, so the answer is no; `-y` exists for scripts.
pub fn confirm(question: &str, default_yes: bool) -> bool {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    if !io::stdin().is_terminal() {
        return false;
    }
    answer(
        default_yes,
        || crate::out::ask(format_args!("{question} {hint} ")),
        || read_answer(&mut io::stdin().lock()),
    )
}

/// [`confirm`] for a question `--yes` answers. Where nobody can answer, the question is still printed, with why the answer is no.
pub fn confirm_or_yes(question: &str, default_yes: bool) -> bool {
    if !io::stdin().is_terminal() {
        info(&unanswered(question));
        return false;
    }
    confirm(question, default_yes)
}

/// The line for a question `--yes` answers when stdin is not a terminal.
fn unanswered(question: &str) -> String {
    format!("{question} Input is not a terminal, so the answer is no; add --yes to answer yes.")
}

/// One typed line; end of input, such as Ctrl+Z, is no answer.
fn read_answer(input: &mut impl io::BufRead) -> Option<String> {
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(n) if n > 0 => Some(line),
        _ => None,
    }
}

/// The answer to a question put by `show` and read by `read`; one that could not be shown is a no.
fn answer(
    default_yes: bool,
    show: impl FnOnce() -> bool,
    read: impl FnOnce() -> Option<String>,
) -> bool {
    if !show() {
        return false;
    }
    let Some(line) = read() else {
        return false;
    };
    match line.trim().to_lowercase().as_str() {
        "" => default_yes,
        "y" | "yes" => true,
        _ => false,
    }
}

enum Stream {
    Out,
    Err,
}

/// Turn on ANSI escape handling for one stream's console so colour works
/// on `conhost` too.
#[cfg(windows)]
fn enable_virtual_terminal(stream: Stream) {
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    let which = match stream {
        Stream::Out => STD_OUTPUT_HANDLE,
        Stream::Err => STD_ERROR_HANDLE,
    };
    unsafe {
        let Ok(handle) = GetStdHandle(which) else {
            return;
        };
        let mut mode = CONSOLE_MODE(0);
        if GetConsoleMode(handle, &mut mode).is_ok() {
            let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

#[cfg(not(windows))]
fn enable_virtual_terminal(_stream: Stream) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirected_stderr_is_plain_while_stdout_is_a_terminal() {
        assert_eq!(
            colors(false, false, true, false),
            Colors {
                out: true,
                err: false
            }
        );
    }

    #[test]
    fn a_console_stderr_keeps_colour_while_stdout_is_redirected() {
        assert_eq!(
            colors(false, false, false, true),
            Colors {
                out: false,
                err: true
            }
        );
    }

    #[test]
    fn no_color_and_the_flag_turn_off_both_streams() {
        let off = Colors {
            out: false,
            err: false,
        };
        assert_eq!(colors(true, false, true, true), off);
        assert_eq!(colors(false, true, true, true), off);
    }

    #[test]
    fn stdout_follows_its_own_terminal_as_before() {
        assert!(colors(false, false, true, true).out);
        assert!(!colors(false, false, false, false).out);
    }

    #[test]
    fn only_a_stream_with_colour_gets_escape_codes() {
        assert_eq!(paint_if(true, "error:", "31"), "\x1b[31merror:\x1b[0m");
        assert_eq!(paint_if(false, "error:", "31"), "error:");
    }

    #[test]
    fn warnings_and_errors_follow_the_stderr_switch() {
        let err_only = Colors {
            out: false,
            err: true,
        };
        assert_eq!(warn_line(&err_only, "x"), "\x1b[33mwarning:\x1b[0m x");
        assert_eq!(error_line(&err_only, "x"), "\x1b[31merror:\x1b[0m x");
        let out_only = Colors {
            out: true,
            err: false,
        };
        assert_eq!(warn_line(&out_only, "x"), "warning: x");
        assert_eq!(error_line(&out_only, "x"), "error: x");
    }

    #[test]
    fn a_question_that_could_not_be_shown_is_a_no_without_waiting_for_an_answer() {
        for default_yes in [true, false] {
            let read = std::cell::Cell::new(false);
            let yes = answer(
                default_yes,
                || false,
                || {
                    read.set(true);
                    Some("\n".into())
                },
            );
            assert!(!yes, "a question nobody saw is not answered yes");
            assert!(!read.get(), "no answer is waited for");
        }
    }

    #[test]
    fn a_shown_question_takes_the_answer_typed() {
        let typed =
            |line: &'static str, default_yes| answer(default_yes, || true, || Some(line.into()));
        assert!(typed("\n", true));
        assert!(!typed("\n", false));
        assert!(typed("Y\n", false));
        assert!(typed("yes\n", false));
        assert!(!typed("n\n", true));
        assert!(!answer(true, || true, || None), "a failed read is a no");
    }

    #[test]
    fn a_question_nobody_can_answer_is_printed_with_the_answer_and_the_flag() {
        assert_eq!(
            unanswered("Remove it completely?"),
            "Remove it completely? Input is not a terminal, so the answer is no; add --yes to answer yes."
        );
    }

    #[test]
    fn end_of_input_is_a_no_even_when_enter_means_yes() {
        assert!(!answer(true, || true, || read_answer(&mut io::empty())));
        assert!(answer(true, || true, || read_answer(&mut &b"\n"[..])));
    }

    #[test]
    fn text_dimmed_inside_an_error_follows_the_stderr_switch() {
        let out_only = Colors {
            out: true,
            err: false,
        };
        assert_eq!(dim_err_with(&out_only, "Example.App"), "Example.App");
        let err_only = Colors {
            out: false,
            err: true,
        };
        assert_eq!(
            dim_err_with(&err_only, "Example.App"),
            "\x1b[2mExample.App\x1b[0m"
        );
    }
}
