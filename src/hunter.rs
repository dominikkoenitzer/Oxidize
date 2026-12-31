//! Trace a binary or process back to its program. Given a path
//! to an executable/folder, or the name of a running process, trace it back to
//! the installed-program entry it belongs to so the user can uninstall it.
//!
//! Matching is path-first (the strongest signal is "this exe lives inside that
//! program's install folder"), with DisplayIcon and name fallbacks.

use std::path::{Path, PathBuf};

use crate::model::{Package, Program};
use crate::system::path_under;
use crate::util::{self, normalize, significant_tokens};

/// A program matched to the hunter query, with a score and explanation.
#[derive(Debug, Clone)]
pub struct HunterMatch {
    pub program: Program,
    pub score: u32,
    pub reason: String,
}

/// Heuristic: does this query look like a filesystem path (rather than a bare
/// process/exe name)? Used to still seed from a path that isn't on disk now.
fn looks_like_path(q: &str) -> bool {
    q.contains('\\') || q.contains('/') || (q.len() >= 2 && q.as_bytes()[1] == b':')
}

/// Make a path absolute (joining the current dir if relative) and resolve its
/// `.` and `..` parts, so `Foo\..\Bar\bar.exe` is not taken to sit under Foo.
/// No canonicalising: that yields `\\?\` verbatim paths on Windows, which
/// break simple prefix comparisons against registry `InstallLocation`s.
fn absolutize(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Do `a` and `b` name the same file, by their text or, when both exist, by their real names?
fn same_file(a: &Path, b: &Path) -> bool {
    if path_under(a, b) && path_under(b, a) {
        return true;
    }
    matches!(
        (std::fs::canonicalize(a), std::fs::canonicalize(b)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// A running process: its name and, when it could be read, the executable it runs from.
#[derive(Debug, Clone)]
struct Proc {
    name: String,
    exe: Option<PathBuf>,
}

/// The running processes, read now.
fn running() -> Vec<Proc> {
    let Some(sys) = crate::system::process_table() else {
        return Vec::new();
    };
    sys.processes()
        .values()
        .map(|p| Proc {
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(Path::to_path_buf),
        })
        .collect()
}

/// Find the executable paths of the processes in `procs` whose name matches
/// `query` (with or without a `.exe` suffix), and whether one of them runs
/// from where it could not be read.
fn find_process_exes(query: &str, procs: &[Proc]) -> (Vec<PathBuf>, bool) {
    let q = query.to_lowercase();
    let q_exe = if q.ends_with(".exe") {
        q.clone()
    } else {
        format!("{q}.exe")
    };

    let mut out = Vec::new();
    let mut hidden = false;
    for process in procs {
        let name = process.name.to_lowercase();
        // A process opened only for limited queries gives an empty path: not read either.
        let exe = process.exe.clone().filter(|p| !p.as_os_str().is_empty());
        let exe_base = exe
            .as_deref()
            .and_then(|p| util::file_basename_lower(&p.to_string_lossy()));

        let hit = name == q
            || name == q_exe
            || exe_base.as_deref() == Some(q.as_str())
            || exe_base.as_deref() == Some(q_exe.as_str());

        if hit {
            match exe {
                Some(exe) if !out.contains(&exe) => out.push(exe),
                Some(_) => {}
                None => hidden = true,
            }
        }
    }
    (out, hidden)
}

fn dedup(paths: &mut Vec<PathBuf>) {
    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| seen.insert(p.to_string_lossy().to_lowercase()));
}

/// What `trace` read a query as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// A path, as written.
    Path,
    /// A bare name, as the file or folder of that name in the current folder.
    Here,
    /// A bare name, as the running processes of that name.
    Process,
    /// A bare name that no process runs under and nothing in the current folder is called.
    Name,
}

/// The programs `trace` found, best first, and what it read the query as.
#[derive(Debug, Clone)]
pub struct Traced {
    pub matches: Vec<HunterMatch>,
    pub read: Read,
    /// A bare name read as a running process also names a file or folder in the current folder.
    pub here_too: bool,
    /// A process of that name runs from where it could not be read, as an elevated one does for a user without administrator rights.
    pub hidden: bool,
    /// The executables and folders read.
    exes: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

/// Trace `query` (an exe/folder path, or a process name) back to installed
/// programs. Returns matches sorted best-first.
pub fn hunt(query: &str, programs: &[Program]) -> Vec<HunterMatch> {
    trace(query, programs).matches
}

/// `hunt`, saying what the query was read as. A bare name is a running process before it is a file or folder in the current folder.
pub fn trace(query: &str, programs: &[Program]) -> Traced {
    let here = std::env::current_dir().unwrap_or_default();
    let mut traced = trace_in(query, programs, &here, running);
    // An administrator terminal that cannot read a location has nowhere better to send the user.
    traced.hidden &= !crate::safety::is_elevated();
    traced
}

/// `trace` with `query` read in the folder `here` and among the processes `procs` returns.
fn trace_in(
    query: &str,
    programs: &[Program],
    here: &Path,
    procs: impl FnOnce() -> Vec<Proc>,
) -> Traced {
    let mut exe_paths: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();

    let raw = here.join(query);
    let mut here_too = false;
    let mut hidden = false;
    let read = if looks_like_path(query) {
        if raw.exists() {
            seed_existing(&raw, &mut exe_paths, &mut dirs);
        } else {
            // Path-shaped but not present right now (partial removal, disconnected
            // drive, typo). Still seed from it so a registry InstallLocation can match.
            let abs = absolutize(&raw);
            if abs.extension().is_some() {
                if let Some(parent) = abs.parent() {
                    dirs.push(parent.to_path_buf());
                }
                exe_paths.push(abs);
            } else {
                dirs.push(abs);
            }
        }
        Read::Path
    } else {
        // Treat as a process / executable name and look it up among running
        // processes; a file or folder of that name here only when none runs.
        let (exes, unread) = find_process_exes(query, &procs());
        hidden = unread;
        for exe in exes {
            if let Some(parent) = exe.parent() {
                dirs.push(parent.to_path_buf());
            }
            exe_paths.push(exe);
        }
        // An empty name is no file here: joined to the current folder it would be that folder.
        let local = !query.is_empty() && raw.exists();
        if !exe_paths.is_empty() {
            here_too = local;
            Read::Process
        } else if local {
            seed_existing(&raw, &mut exe_paths, &mut dirs);
            Read::Here
        } else {
            Read::Name
        }
    };

    dedup(&mut exe_paths);
    dedup(&mut dirs);
    Traced {
        matches: rank(query, &exe_paths, &dirs, programs),
        read,
        here_too,
        hidden,
        exes: exe_paths,
        dirs,
    }
}

/// The line `trace` prints under its answer when a bare name could also have meant something else, saying which was read.
pub fn read_note(query: &str, traced: &Traced) -> Option<String> {
    match traced.read {
        Read::Process if traced.here_too => Some(format!(
            "read as the running process; for the file or folder here, write .\\{query}"
        )),
        Read::Here => Some("read as the file or folder here, not as a running process".to_string()),
        _ => None,
    }
}

/// What `trace` says when no installed program matches, with what was read when a bare name could also have meant something else.
pub fn no_match(query: &str, traced: &Traced) -> String {
    let said = format!(
        "no installed program matches \"{query}\". Try the full path to the .exe or its folder."
    );
    match read_note(query, traced) {
        Some(note) => format!("{said} ({note})"),
        None => said,
    }
}

/// Why `trace` names no program where an empty answer would say none is installed, or where its best is only a name that matches: a Store app holds what it read, of the `apps` read only then, or a process of that name could not be read.
pub fn untraced(
    query: &str,
    traced: &Traced,
    apps: impl FnOnce() -> Vec<Package>,
) -> Option<String> {
    // What lies here under the name of a process that runs elsewhere is not that process, so `trace --uninstall` must not take the program that holds it. When another copy's location was read, its answer stands.
    if traced.hidden
        && (traced.read == Read::Here || (traced.read == Read::Name && traced.matches.is_empty()))
    {
        let here = if traced.read == Read::Here {
            format!("; for the file or folder here, write .\\{query}")
        } else {
            String::new()
        };
        return Some(format!(
            "\"{query}\" is running, but its location could not be read; an administrator terminal can read it{here}"
        ));
    }
    // 80 is where `trace --uninstall` takes a match as more than a name: an install folder or the program's icon.
    let held = traced.matches.first().is_some_and(|m| m.score >= 80);
    if !held && !(traced.exes.is_empty() && traced.dirs.is_empty()) {
        if let Some(app) = store_app(traced, &apps()) {
            return Some(format!(
                "\"{query}\" belongs to the Store app {}, and trace does not trace Store apps. Find it with: oxidize list --store",
                app.display_name
            ));
        }
    }
    None
}

/// The Store app whose own folder holds the executables `trace` read, or the folders when there are none.
fn store_app<'a>(traced: &Traced, apps: &'a [Package]) -> Option<&'a Package> {
    let read = if traced.exes.is_empty() {
        &traced.dirs
    } else {
        &traced.exes
    };
    apps.iter().find(|app| {
        crate::complete::app_dirs(app)
            .iter()
            .any(|d| read.iter().any(|p| path_under(p, d)))
    })
}

/// Seed the search from a file or folder that is on disk.
fn seed_existing(path: &Path, exe_paths: &mut Vec<PathBuf>, dirs: &mut Vec<PathBuf>) {
    let abs = absolutize(path);
    if abs.is_dir() {
        dirs.push(abs);
    } else {
        if let Some(parent) = abs.parent() {
            dirs.push(parent.to_path_buf());
        }
        exe_paths.push(abs);
    }
}

/// The programs `hunt` matched to the executables and folders it found for `query`, best first.
fn rank(
    query: &str,
    exe_paths: &[PathBuf],
    dirs: &[PathBuf],
    programs: &[Program],
) -> Vec<HunterMatch> {
    let exe_basenames: Vec<String> = exe_paths
        .iter()
        .filter_map(|p| util::file_basename_lower(&p.to_string_lossy()))
        .collect();
    let query_basename = util::file_basename_lower(query);

    let mut matches: Vec<(HunterMatch, Option<Claim>)> = Vec::new();

    for program in programs {
        let mut score = 0u32;
        let mut reasons: Vec<String> = Vec::new();
        let mut claim = None;

        let install = program
            .install_location
            .as_deref()
            .map(util::expand_env_vars)
            .map(|s| {
                s.trim()
                    .trim_matches('"')
                    .trim_end_matches(['\\', '/'])
                    .to_string()
            })
            .map(PathBuf::from)
            // An entry that records a drive or `Program Files` as its folder
            // would own every executable on it.
            .filter(|p| p.is_absolute() && !crate::scanner::is_kept_folder(p));

        // Path signals are weighted an order of magnitude above the name/icon
        // bonuses below, so a genuine "exe lives in this install folder" match
        // can never be outranked by coincidental DisplayIcon + folder hits.
        // Of two folders that both hold it, the deeper one is the closer.
        if let Some(install) = &install {
            let depth = install.components().count() as u32;
            // Depth only decides when the folder holds every hit, not between unrelated folders.
            let closer = |hits: &[PathBuf]| {
                if hits.iter().all(|p| path_under(p, install)) {
                    depth
                } else {
                    0
                }
            };
            let held = |hits: &[PathBuf]| -> Vec<usize> {
                (0..hits.len())
                    .filter(|&i| path_under(&hits[i], install))
                    .collect()
            };
            if exe_paths.iter().any(|exe| path_under(exe, install)) {
                score += 1000 + closer(exe_paths);
                reasons.push("executable runs from this program's install folder".to_string());
                claim = Some(Claim {
                    folder: install.clone(),
                    exe: true,
                    held: held(exe_paths),
                    score: 0,
                });
            } else if dirs.iter().any(|d| path_under(d, install)) {
                score += 500 + closer(dirs);
                reasons.push("located inside this program's install folder".to_string());
                claim = Some(Claim {
                    folder: install.clone(),
                    exe: false,
                    held: held(dirs),
                    score: 0,
                });
            }
        }

        // DisplayIcon usually points at the program's main exe.
        if let Some(icon) = &program.display_icon {
            // Strip only a trailing ",<index>" icon selector (keep commas in paths).
            let without_index = match icon.rsplit_once(',') {
                Some((left, right)) if right.trim().parse::<i32>().is_ok() => left,
                _ => icon.as_str(),
            };
            let expanded = util::expand_env_vars(without_index);
            let icon_path = Path::new(expanded.trim().trim_matches('"'));
            if let Some(icon_base) = util::file_basename_lower(&icon_path.to_string_lossy()) {
                // An icon given with its folder is that one file; one of the same name elsewhere is not it.
                let hit = if exe_paths.is_empty() {
                    query_basename.as_deref() == Some(icon_base.as_str())
                } else if icon_path.is_absolute() {
                    exe_paths.iter().any(|exe| same_file(exe, icon_path))
                } else {
                    exe_basenames.contains(&icon_base)
                };
                if hit {
                    score += 80;
                    reasons.push(format!("matches DisplayIcon ({icon_base})"));
                }
            }
        }

        // Folder-name keyword overlap (weak signal).
        let prog_tokens = significant_tokens(&program.display_name);
        if !prog_tokens.is_empty() {
            let folder_hit = dirs.iter().any(|d| {
                // A folder inside the program's own install folder is named for a part of it, which may be another program's.
                if install
                    .as_ref()
                    .is_some_and(|i| path_under(d, i) && !path_under(i, d))
                {
                    return false;
                }
                d.file_name()
                    .and_then(|s| s.to_str())
                    .map(|name| {
                        let nt = significant_tokens(name);
                        prog_tokens.iter().any(|t| nt.iter().any(|n| n == t))
                            || normalize(name) == normalize(&program.display_name)
                    })
                    .unwrap_or(false)
            });
            if folder_hit {
                score += 30;
                reasons.push("folder name matches the program".to_string());
            }
        }

        if score > 0 {
            let found = HunterMatch {
                program: program.clone(),
                score,
                reason: reasons.join("; "),
            };
            let claim = claim.map(|c| Claim { score, ..c });
            matches.push((found, claim));
        }
    }

    matches.sort_by(|(a, _), (b, _)| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.program.display_name.cmp(&b.program.display_name))
    });
    let claims: Vec<Option<Claim>> = matches.iter_mut().map(|(_, c)| c.take()).collect();
    let mut matches: Vec<Option<HunterMatch>> = matches.into_iter().map(|(m, _)| Some(m)).collect();
    nearer_order(&claims, path_under)
        .into_iter()
        .filter_map(|i| matches[i].take())
        .collect()
}

/// The install folder a match holds hits in, whether they are executables, which hits, and its score.
struct Claim {
    folder: PathBuf,
    exe: bool,
    held: Vec<usize>,
    score: u32,
}

/// The ranked list's order with each folder ahead of an outer one of the same score that holds no hit it does not.
fn nearer_order(claims: &[Option<Claim>], under: impl Fn(&Path, &Path) -> bool) -> Vec<usize> {
    let nearer = |a: &Claim, b: &Claim| {
        // Only a tie is reordered: `trace --uninstall` takes the first and refuses a tie.
        a.score == b.score
            && a.exe == b.exe
            && !a.held.is_empty()
            && a.held == b.held
            && under(&a.folder, &b.folder)
            && !under(&b.folder, &a.folder)
    };
    let mut order: Vec<usize> = (0..claims.len()).collect();
    let mut i = 0;
    while i < order.len() {
        let Some(here) = &claims[order[i]] else {
            i += 1;
            continue;
        };
        // The deepest folder inside this one that holds the same hits takes its place.
        let mut best: Option<(usize, usize)> = None;
        for (j, &k) in order.iter().enumerate().skip(i + 1) {
            if let Some(c) = claims[k].as_ref().filter(|c| nearer(c, here)) {
                let depth = c.folder.components().count();
                if best.is_none_or(|(_, d)| depth > d) {
                    best = Some((j, depth));
                }
            }
        }
        match best {
            Some((j, _)) => {
                let k = order.remove(j);
                order.insert(i, k);
            }
            None => i += 1,
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Hive, RegistrySource, RegistryView};

    fn program(name: &str, install: Option<&str>) -> Program {
        Program {
            registry_key: name.to_string(),
            source: RegistrySource::new(Hive::LocalMachine, RegistryView::Native64),
            display_name: name.to_string(),
            display_version: None,
            publisher: None,
            install_date: None,
            install_location: install.map(str::to_string),
            display_icon: None,
            estimated_size_kb: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            url_info_about: None,
            is_windows_installer: false,
            is_system_component: false,
        }
    }

    #[test]
    fn the_install_folder_outranks_a_name_that_merely_matches() {
        let programs = vec![
            program("Quillmark", Some(r"C:\Program Files\Quillmark")),
            program("Quillmark Sync", None),
        ];
        let matches = hunt(r"C:\Program Files\Quillmark\quillmark.exe", &programs);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].program.display_name, "Quillmark");
        assert!(matches[0].score >= 1000);
        assert!(matches[0].reason.contains("install folder"));
        assert_eq!(matches[1].program.display_name, "Quillmark Sync");
        assert!(matches[1].score > 0);
        assert!(matches[0].score > matches[1].score);
    }

    #[test]
    fn a_folder_inside_an_install_folder_belongs_to_that_program() {
        let programs = vec![program("Quillmark", Some(r"C:\Program Files\Quillmark"))];
        let matches = hunt(r"C:\Program Files\Quillmark\Plugins", &programs);
        assert_eq!(matches.len(), 1);
        assert!(
            (500..1000).contains(&matches[0].score),
            "{}",
            matches[0].score
        );
        assert_eq!(
            matches[0].reason,
            "located inside this program's install folder"
        );
    }

    #[test]
    fn a_process_name_nothing_runs_still_matches_by_its_display_icon() {
        let mut quillmark = program("Quillmark", None);
        quillmark.display_icon = Some(r"C:\Program Files\Quillmark\quillmarkpad.exe,0".into());
        let mut other = program("Example Other", None);
        other.display_icon = Some(r"C:\Program Files\Example Other\other.exe,0".into());
        let matches = hunt("quillmarkpad.exe", &[quillmark, other]);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].program.display_name, "Quillmark");
        assert_eq!(matches[0].score, 80);
        assert_eq!(matches[0].reason, "matches DisplayIcon (quillmarkpad.exe)");
    }

    #[test]
    fn a_folder_named_after_the_program_is_a_weak_match() {
        let programs = vec![program("Quillmark", None)];
        let matches = hunt(r"C:\Archive\Quillmark\notes.txt", &programs);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].score, 30);
        assert_eq!(matches[0].reason, "folder name matches the program");
    }

    #[test]
    fn a_path_that_climbs_out_with_dot_dot_belongs_to_the_folder_it_lands_in() {
        let programs = vec![
            program("Foo", Some(r"C:\Apps\Foo")),
            program("Bar", Some(r"C:\Apps\Bar")),
        ];
        let matches = hunt(r"C:\Apps\Foo\..\Bar\bar.exe", &programs);
        assert_eq!(matches[0].program.display_name, "Bar");
        assert!(matches[0].score >= 1000);
        assert!(matches[0].reason.contains("install folder"));
        assert!(matches
            .iter()
            .all(|m| m.program.display_name != "Foo" || m.score < 500));
    }

    #[test]
    fn an_entry_that_records_a_whole_drive_owns_nothing_on_it() {
        let pf = crate::scanner::env_dir("ProgramFiles").unwrap();
        let exe = pf.join("Example Real").join("real.exe");
        let query = exe.to_string_lossy().to_string();
        for broken in [
            format!("{}\\", pf.display()),
            format!("\"{}\"", pf.display()),
            r"C:\".to_string(),
            "C:".to_string(),
            "Example Real".to_string(),
        ] {
            let mut real = program("Example Real", None);
            real.display_icon = Some(format!("{query},0"));
            let programs = vec![program("Broken Entry", Some(&broken)), real];
            let matches = hunt(&query, &programs);
            assert_eq!(matches[0].program.display_name, "Example Real", "{broken}");
            assert!(
                matches
                    .iter()
                    .all(|m| m.program.display_name != "Broken Entry"),
                "{broken}"
            );
        }
        // Two folders that both hold it: the deeper one is the closer owner.
        let suite = pf.join("Example Suite");
        let tool = suite.join("Tool");
        let programs = vec![
            program("Example Suite", Some(&suite.to_string_lossy())),
            program("Example Tool", Some(&format!("\"{}\\\"", tool.display()))),
        ];
        let matches = hunt(&tool.join("tool.exe").to_string_lossy(), &programs);
        assert_eq!(matches[0].program.display_name, "Example Tool");
        assert!(matches[0].score > matches[1].score);
    }

    #[test]
    fn the_nearer_program_comes_first_when_a_second_copy_runs_elsewhere() {
        let pf = crate::scanner::env_dir("ProgramFiles").unwrap();
        // Names that sort the outer program first and share no word with the folders.
        let suite = pf.join("Example Vendor");
        let tool = suite.join("Modules");
        let programs = vec![
            program("Aster Suite", Some(&suite.to_string_lossy())),
            program("Ridge Helper", Some(&tool.to_string_lossy())),
        ];
        let inside = tool.join("tool.exe");
        let elsewhere = PathBuf::from(r"Z:\oxidize-test-portable\tool.exe");
        for exes in [
            vec![inside.clone(), elsewhere.clone()],
            vec![elsewhere.clone(), inside.clone()],
        ] {
            let dirs: Vec<PathBuf> = exes
                .iter()
                .filter_map(|e| e.parent().map(Path::to_path_buf))
                .collect();
            let matches = rank("tool", &exes, &dirs, &programs);
            let names: Vec<&str> = matches
                .iter()
                .map(|m| m.program.display_name.as_str())
                .collect();
            assert_eq!(names, ["Ridge Helper", "Aster Suite"], "{exes:?}");
            // Only the order changes: both keep the score they had.
            assert!(matches.iter().all(|m| m.score == 1000), "{matches:?}");
        }
    }

    #[test]
    fn a_word_of_the_folder_does_not_put_an_outer_program_ahead_of_the_nearer_one() {
        let pf = crate::scanner::env_dir("ProgramFiles").unwrap();
        let vendor = pf.join("Example Vendor");
        let tool = vendor.join("Tool");
        let exe = tool.join("tool.exe");
        let ranked = |inner: &str| {
            let programs = vec![
                program("Tool Suite", Some(&vendor.to_string_lossy())),
                program(inner, Some(&tool.to_string_lossy())),
            ];
            rank(
                "tool",
                std::slice::from_ref(&exe),
                std::slice::from_ref(&tool),
                &programs,
            )
        };
        let matches = ranked("Ridge Helper");
        let names: Vec<&str> = matches
            .iter()
            .map(|m| m.program.display_name.as_str())
            .collect();
        assert_eq!(names, ["Ridge Helper", "Tool Suite"]);
        assert!(matches[0].score > matches[1].score);
        // The program installed in the folder of that name keeps the word.
        let matches = ranked("Ridge Tool");
        assert_eq!(matches[0].program.display_name, "Ridge Tool");
        assert!(matches[0]
            .reason
            .contains("folder name matches the program"));
    }

    /// `nearer_order` with folders as plain text, `\`-separated, compared case-sensitively.
    fn order_of(claims: &[Option<(&str, bool, &[usize])>]) -> Vec<usize> {
        let scored: Vec<_> = claims
            .iter()
            .map(|c| c.map(|(f, e, h)| (f, e, h, 1000)))
            .collect();
        order_scored(&scored)
    }

    /// A made-up claim: folder, executables or not, the hits held, the score.
    type Row<'a> = (&'a str, bool, &'a [usize], u32);

    /// `order_of` with each match's score given.
    fn order_scored(claims: &[Option<Row>]) -> Vec<usize> {
        let claims: Vec<Option<Claim>> = claims
            .iter()
            .map(|c| {
                c.map(|(folder, exe, held, score)| Claim {
                    folder: PathBuf::from(folder),
                    exe,
                    held: held.to_vec(),
                    score,
                })
            })
            .collect();
        let under = |p: &Path, d: &Path| {
            let (p, d) = (p.to_string_lossy(), d.to_string_lossy());
            p == d || p.starts_with(&format!("{d}\\"))
        };
        nearer_order(&claims, under)
    }

    #[test]
    fn a_folder_inside_another_goes_first_for_the_hits_it_holds() {
        let hit: &[usize] = &[0];
        // The outer folder ranked first, the inner one holds the same hit: the inner goes first.
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, hit)),
                Some((r"C:\Suite\Tool", true, hit))
            ]),
            [1, 0]
        );
        // Already in order, it stays.
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite\Tool", true, hit)),
                Some((r"C:\Suite", true, hit))
            ]),
            [0, 1]
        );
        // Three deep, with an unrelated match between them: deepest first, the rest keep their order.
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, hit)),
                Some((r"D:\Other", true, &[1])),
                Some((r"C:\Suite\Tool", true, hit)),
                None,
                Some((r"C:\Suite\Tool\Helper", true, hit)),
            ]),
            [4, 2, 0, 1, 3]
        );
        // The outer folder holds a hit the inner one does not: the outer keeps its place.
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, &[0, 1])),
                Some((r"C:\Suite\Tool", true, &[0]))
            ]),
            [0, 1]
        );
        // Unrelated folders, or a folder that only begins with the same letters, are not reordered.
        assert_eq!(
            order_of(&[
                Some((r"C:\Apps", true, hit)),
                Some((r"D:\Apps\Tool", true, hit))
            ]),
            [0, 1]
        );
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, hit)),
                Some((r"C:\SuiteTool", true, hit))
            ]),
            [0, 1]
        );
        // An executable in the outer folder against a folder hit in the inner one: not the same hits.
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, hit)),
                Some((r"C:\Suite\Tool", false, hit))
            ]),
            [0, 1]
        );
        // A match without a folder claim, or one holding nothing, is never moved.
        assert_eq!(order_of(&[Some((r"C:\Suite", true, hit)), None]), [0, 1]);
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, &[])),
                Some((r"C:\Suite\Tool", true, &[]))
            ]),
            [0, 1]
        );
        // The same folder twice is not nearer than itself.
        assert_eq!(
            order_of(&[
                Some((r"C:\Suite", true, hit)),
                Some((r"C:\Suite", true, hit))
            ]),
            [0, 1]
        );
        // A higher score above stays above: the uninstall by trace takes the first match.
        assert_eq!(
            order_scored(&[
                Some((r"C:\Suite", true, hit, 1082)),
                Some((r"C:\Suite\Tool", true, hit, 1003))
            ]),
            [0, 1]
        );
        // Among the matches of one score only.
        assert_eq!(
            order_scored(&[
                Some((r"C:\Suite", true, hit, 1080)),
                Some((r"D:\Other", true, &[1], 1080)),
                Some((r"C:\Suite\Tool", true, hit, 1000)),
            ]),
            [0, 1, 2]
        );
    }

    #[test]
    fn a_query_that_belongs_to_nothing_matches_nothing() {
        let programs = vec![program(
            "Vendor Player",
            Some(r"C:\Program Files\VendorPlayer"),
        )];
        assert!(hunt(r"D:\Games\Something\game.exe", &programs).is_empty());
    }

    #[test]
    fn an_exe_of_the_same_name_in_another_folder_is_not_the_programs_own() {
        let mut vendor = program("Example Vendor App", None);
        vendor.display_icon = Some(r#""C:\Program Files\Example Vendor\launcher.exe",0"#.into());
        let programs = vec![vendor];
        let elsewhere = r"Z:\oxidize-test-portable\launcher.exe";
        assert!(hunt(elsewhere, &programs).is_empty());
        // The icon's own file still counts, written in either case.
        let matches = hunt(r"C:\PROGRAM FILES\Example Vendor\Launcher.exe", &programs);
        assert_eq!(matches[0].program.display_name, "Example Vendor App");
        assert!(matches[0].reason.contains("DisplayIcon"));
    }

    #[test]
    fn a_running_process_is_found_by_its_name() {
        let me = std::env::current_exe().unwrap();
        let stem = me.file_stem().unwrap().to_string_lossy().into_owned();
        for query in [stem.clone(), format!("{stem}.exe"), stem.to_uppercase()] {
            let (found, _) = find_process_exes(&query, &running());
            assert!(
                found
                    .iter()
                    .any(|exe| exe.as_os_str().eq_ignore_ascii_case(me.as_os_str())),
                "{query}: {found:?}"
            );
        }
        assert!(find_process_exes("no-such-process-at-all", &running())
            .0
            .is_empty());
    }

    /// A made-up process.
    fn proc(name: &str, exe: Option<&Path>) -> Proc {
        Proc {
            name: name.to_string(),
            exe: exe.map(Path::to_path_buf),
        }
    }

    #[test]
    fn a_bare_name_is_the_running_process_before_a_folder_of_that_name_here() {
        let root = crate::backup::TestDir::new("oxidize_trace_bare_name_test");
        let here = root.join("Downloads");
        let local = here.join("steamline");
        let app = root.join("Apps").join("Steamline");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        let exe = app.join("steamline.exe");
        let programs = vec![
            program("Archive Tool", Some(&local.to_string_lossy())),
            program("Steamline", Some(&app.to_string_lossy())),
        ];
        let running = || vec![proc("steamline.exe", Some(&exe))];
        let names = |t: &Traced| -> Vec<String> {
            t.matches
                .iter()
                .map(|m| m.program.display_name.clone())
                .collect()
        };

        let traced = trace_in("steamline", &programs, &here, running);
        assert_eq!(names(&traced), ["Steamline"]);
        assert!(traced.matches[0].score >= 1000);
        assert_eq!((traced.read, traced.here_too), (Read::Process, true));
        assert_eq!(
            read_note("steamline", &traced).as_deref(),
            Some(r"read as the running process; for the file or folder here, write .\steamline")
        );

        // Written as a path, the folder here is read.
        let dotted = format!(".{}steamline", std::path::MAIN_SEPARATOR);
        let traced = trace_in(&dotted, &programs, &here, running);
        assert_eq!(names(&traced)[0], "Archive Tool");
        assert_eq!(traced.read, Read::Path);
        assert_eq!(read_note(&dotted, &traced), None);

        // With nothing of that name running, the folder here is read, and the answer says so.
        let traced = trace_in("steamline", &programs, &here, Vec::new);
        assert_eq!(names(&traced)[0], "Archive Tool");
        assert_eq!(traced.read, Read::Here);
        assert_eq!(
            read_note("steamline", &traced).as_deref(),
            Some("read as the file or folder here, not as a running process")
        );

        // Neither running nor here.
        let traced = trace_in("steamline", &programs, &root, Vec::new);
        assert_eq!(traced.read, Read::Name);
        assert!(traced.matches.is_empty());
    }

    #[test]
    fn a_bare_name_that_matches_nothing_says_what_was_read_and_an_empty_one_reads_nothing() {
        let root = crate::backup::TestDir::new("oxidize_trace_bare_none_test");
        let here = root.join("Apps").join("Steamline");
        std::fs::create_dir_all(here.join("steamline")).unwrap();
        let programs = vec![program("Steamline", Some(&here.to_string_lossy()))];
        // A portable copy runs from a folder no program holds; the one here is not read.
        let portable = root.join("Portable").join("steamline.exe");
        let traced = trace_in("steamline", &programs, &here, || {
            vec![proc("steamline.exe", Some(&portable))]
        });
        assert!(traced.matches.is_empty());
        assert_eq!(
            no_match("steamline", &traced),
            r#"no installed program matches "steamline". Try the full path to the .exe or its folder. (read as the running process; for the file or folder here, write .\steamline)"#
        );
        let traced = trace_in("steamline", &programs, &root, Vec::new);
        assert_eq!(
            no_match("steamline", &traced),
            r#"no installed program matches "steamline". Try the full path to the .exe or its folder."#
        );
        // An empty name is not the current folder, though that folder is a program's.
        let traced = trace_in("", &programs, &here, Vec::new);
        assert_eq!((traced.read, traced.matches.len()), (Read::Name, 0));
    }

    #[test]
    fn a_process_that_runs_where_it_cannot_be_read_is_not_reported_as_nothing_installed() {
        let root = crate::backup::TestDir::new("oxidize_trace_hidden_process_test");
        let app = root.join("Apps").join("Agentry");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(root.join("agent.exe"), b"").unwrap();
        let programs = vec![program("Agentry", Some(&app.to_string_lossy()))];
        let said = r#""agent.exe" is running, but its location could not be read; an administrator terminal can read it"#;

        // Elevated: its name is read, its executable is not.
        let elevated = || vec![proc("agent.exe", None)];
        let traced = trace_in("agent.exe", &programs, &app, elevated);
        assert!(traced.matches.is_empty());
        assert!(traced.hidden);
        assert_eq!(
            untraced("agent.exe", &traced, Vec::new).as_deref(),
            Some(said)
        );
        // Opened only for limited queries, its executable reads as an empty path.
        let limited = || vec![proc("agent.exe", Some(Path::new("")))];
        let traced = trace_in("agent.exe", &programs, &app, limited);
        assert!(traced.hidden);
        assert_eq!(
            untraced("agent.exe", &traced, Vec::new).as_deref(),
            Some(said)
        );
        // A file of that name here does not hide it, whether it belongs to nothing
        // or a program holds it: that program is not the one that runs.
        let here_said = format!(r"{said}; for the file or folder here, write .\agent.exe");
        let traced = trace_in("agent.exe", &programs, &root, elevated);
        assert_eq!(traced.read, Read::Here);
        assert_eq!(
            untraced("agent.exe", &traced, Vec::new).as_deref(),
            Some(here_said.as_str())
        );
        std::fs::write(app.join("agent.exe"), b"").unwrap();
        let traced = trace_in("agent.exe", &programs, &app, elevated);
        assert_eq!(traced.read, Read::Here);
        assert_eq!(traced.matches[0].program.display_name, "Agentry");
        assert!(traced.matches[0].score >= 80);
        assert_eq!(
            untraced("agent.exe", &traced, Vec::new).as_deref(),
            Some(here_said.as_str())
        );
        // Written as a path, it is the file here that is meant.
        let dotted = format!(".{}agent.exe", std::path::MAIN_SEPARATOR);
        let traced = trace_in(&dotted, &programs, &app, elevated);
        assert_eq!(traced.matches[0].program.display_name, "Agentry");
        assert_eq!(untraced(&dotted, &traced, Vec::new), None);
        std::fs::remove_file(app.join("agent.exe")).unwrap();

        // A second copy whose location is read is traced; nothing is said of the other.
        let exe = app.join("agent.exe");
        let both = || vec![proc("agent.exe", None), proc("agent.exe", Some(&exe))];
        let traced = trace_in("agent", &programs, &root, both);
        assert_eq!(traced.matches[0].program.display_name, "Agentry");
        assert_eq!(untraced("agent", &traced, Vec::new), None);
        // Nor when the copy that is read belongs to nothing: its location was read.
        let loose = root.join("agent.exe");
        let loose_too = || vec![proc("agent.exe", None), proc("agent.exe", Some(&loose))];
        let traced = trace_in("agent", &programs, &app, loose_too);
        assert!(traced.matches.is_empty());
        assert_eq!(untraced("agent", &traced, Vec::new), None);

        // Nothing of that name running: an empty answer, nothing to say.
        let traced = trace_in("agent.exe", &programs, &app, Vec::new);
        assert!(traced.matches.is_empty());
        assert_eq!(untraced("agent.exe", &traced, Vec::new), None);
    }

    #[test]
    fn an_executable_of_a_store_app_is_named_as_one_and_not_as_nothing_or_a_name_that_matches() {
        let root = crate::backup::TestDir::new("oxidize_trace_store_app_test");
        let folder = root
            .join("WindowsApps")
            .join("Vendor.Notepadder_2.1.0.0_x64__8abc");
        std::fs::create_dir_all(&folder).unwrap();
        let exe = folder.join("notepadder.exe");
        std::fs::write(&exe, b"").unwrap();
        let app = Package {
            family_name: "Vendor.Notepadder_8abc".into(),
            full_name: "Vendor.Notepadder_2.1.0.0_x64__8abc".into(),
            name: "Vendor.Notepadder".into(),
            display_name: "Notepadder".into(),
            publisher: Some("Example Vendor".into()),
            version: "2.1.0.0".into(),
            signature: crate::model::SignatureKind::Store,
            is_framework: false,
            is_resource: false,
            is_bundle: false,
            is_sparse: false,
            program_gone: None,
            installed_path: Some(folder.to_string_lossy().into_owned()),
            installed_date: None,
            dependencies: Vec::new(),
        };
        let apps = || vec![app.clone()];
        let said = |q: &str| {
            format!("\"{q}\" belongs to the Store app Notepadder, and trace does not trace Store apps. Find it with: oxidize list --store")
        };
        let query = exe.to_string_lossy().into_owned();

        // No program at all, and one that shares only a word of the folder's name.
        for programs in [Vec::new(), vec![program("Notepadder Sync", None)]] {
            let traced = trace_in(&query, &programs, &root, Vec::new);
            assert!(traced.matches.iter().all(|m| m.score < 500));
            assert_eq!(
                untraced(&query, &traced, apps).as_deref(),
                Some(said(&query).as_str())
            );
        }
        // Its folder, and its running process by name.
        let dir = folder.to_string_lossy().into_owned();
        let traced = trace_in(&dir, &[], &root, Vec::new);
        assert_eq!(untraced(&dir, &traced, apps), Some(said(&dir)));
        let running = || vec![proc("notepadder.exe", Some(&exe))];
        let traced = trace_in("notepadder", &[], &root, running);
        assert_eq!(
            untraced("notepadder", &traced, apps),
            Some(said("notepadder"))
        );

        // A program whose install folder holds it is named as before.
        let owner = vec![program("Notepadder Desktop", Some(&dir))];
        let traced = trace_in(&query, &owner, &root, Vec::new);
        assert_eq!(traced.matches[0].program.display_name, "Notepadder Desktop");
        assert_eq!(untraced(&query, &traced, apps), None);
        // So is one whose icon is the executable of a second copy that runs elsewhere.
        let other = root.join("Tools").join("notepadder.exe");
        let mut iconed = program("Example Tools", None);
        iconed.display_icon = Some(format!("{},0", other.display()));
        let iconed = vec![iconed];
        let both = || {
            vec![
                proc("notepadder.exe", Some(&exe)),
                proc("notepadder.exe", Some(&other)),
            ]
        };
        let traced = trace_in("notepadder", &iconed, &root, both);
        assert_eq!(traced.matches[0].program.display_name, "Example Tools");
        assert_eq!(untraced("notepadder", &traced, apps), None);
        // Outside the app's folder, or with no apps listed, nothing is said.
        let other = root.join("notepadder.exe").to_string_lossy().into_owned();
        let traced = trace_in(&other, &[], &root, Vec::new);
        assert_eq!(untraced(&other, &traced, apps), None);
        let traced = trace_in(&query, &[], &root, Vec::new);
        assert_eq!(untraced(&query, &traced, Vec::new), None);
    }

    #[test]
    fn a_path_query_is_told_from_a_process_name() {
        assert!(looks_like_path(r"C:\Program Files\App"));
        assert!(looks_like_path("folder/app.exe"));
        assert!(!looks_like_path("glide.exe"));
    }
}
