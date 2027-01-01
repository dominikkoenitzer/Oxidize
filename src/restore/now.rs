//! What is there now beside what a backup would put back. Nothing newer is written over.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use winreg::RegKey;

use crate::backup::Undo;
use crate::model::Hive;
use crate::{registry, system};

/// What a restore does with an entry once it was compared.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Compared {
    /// Nothing newer is there.
    Write,
    /// All of it is there already.
    Same,
    /// Something else is there; why it stays, in one sentence.
    Differs(String),
    /// It cannot come back yet, also not over what is there; why, in one sentence.
    NotYet(String),
}

/// One value: its type and its bytes, and its name as it is written.
#[derive(Debug, Clone)]
struct Value {
    name: String,
    vtype: u32,
    bytes: Vec<u8>,
}

/// Keys by their path below the first one, in lower case, each with its values by name in lower case.
type Keys = BTreeMap<String, BTreeMap<String, Value>>;

/// Texts may be stored with or without the zero that ends them.
fn same_value(a: &Value, b: &Value) -> bool {
    let text = matches!(a.vtype, 1 | 2 | 7);
    a.vtype == b.vtype
        && if text {
            without_end(&a.bytes) == without_end(&b.bytes)
        } else {
            a.bytes == b.bytes
        }
}

fn without_end(bytes: &[u8]) -> &[u8] {
    let mut bytes = bytes;
    while let Some(rest) = bytes.strip_suffix(&[0, 0]).filter(|r| r.len() % 2 == 0) {
        bytes = rest;
    }
    bytes
}

/// Compare the entry with what is there now. Files are not looked at: a restore never writes over one.
pub(super) fn compare(action: &Undo) -> Compared {
    match action {
        Undo::MoveBack { .. } | Undo::PathAdd { .. } => Compared::Write,
        Undo::RegImport { file, key } => compare_key(file, key.as_deref()),
        Undo::TaskImport { name, file } => compare_task(&system::task_file(name), file),
        Undo::ValueWrite {
            hive,
            subpath,
            name,
            data,
            vtype,
        } => {
            let bytes = data.encode_utf16().flat_map(u16::to_le_bytes).collect();
            compare_value(*hive, subpath, name, *vtype, bytes)
        }
        Undo::RawValueWrite {
            hive,
            subpath,
            name,
            vtype,
            bytes,
        } => compare_value(*hive, subpath, name, *vtype, bytes.clone()),
    }
}

fn unread() -> Compared {
    Compared::Differs("what is there now cannot be read, so it stays as it is".to_string())
}

fn compare_value(hive: Hive, subpath: &str, name: &str, vtype: u32, bytes: Vec<u8>) -> Compared {
    let backup = Value {
        name: name.to_string(),
        vtype,
        bytes,
    };
    match registry::read_raw_now(hive, subpath, name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Compared::Write,
        Err(_) => unread(),
        Ok(now) => {
            let now = Value {
                name: name.to_string(),
                vtype: now.vtype as u32,
                bytes: now.bytes.to_vec(),
            };
            if same_value(&now, &backup) {
                Compared::Same
            } else {
                Compared::Differs("it has another value now, which stays".to_string())
            }
        }
    }
}

fn compare_task(there: &Path, file: &Path) -> Compared {
    let text = |p: &Path| {
        std::fs::read(p).map(|b| {
            let text = system::decode_utf16_or_utf8(&b);
            text.split_whitespace().collect::<String>()
        })
    };
    match (text(there), text(file)) {
        (Err(e), _) if e.kind() == io::ErrorKind::NotFound => Compared::Write,
        (Ok(now), Ok(backup)) if now == backup => Compared::Same,
        (Ok(_), Ok(_)) => {
            Compared::Differs("a task of that name is there now, and it stays".to_string())
        }
        _ => unread(),
    }
}

fn compare_key(file: &Path, key: Option<&str>) -> Compared {
    let text = std::fs::read(file).map(|b| system::decode_utf16_or_utf8(&b));
    let Ok(text) = text else {
        return Compared::Write;
    };
    let Some(root) = key.map(str::to_string).or_else(|| first_section(&text)) else {
        return unread();
    };
    let Some((hive, sub)) = split_hive(&root) else {
        return unread();
    };
    let now = match registry::open_now(hive, sub) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Compared::Write,
        Err(_) => return unread(),
        Ok(key) => {
            let mut keys = Keys::new();
            match read_keys(&key, String::new(), &mut keys) {
                Ok(()) => keys,
                Err(_) => return unread(),
            }
        }
    };
    if marked_for_deletion(hive, sub, &now) {
        return Compared::NotYet(AFTER_RESTART.to_string());
    }
    match parse(&text, &root) {
        Some(mut backup) => {
            if is_service(hive, sub) {
                if let Some(values) = backup.get_mut("") {
                    values.remove("deleteflag");
                }
            }
            compare_keys(&backup, &now)
        }
        None => unread(),
    }
}

/// Takes the mark for deletion off a service that was just put back: with it Windows would remove the service again at the next restart.
pub(super) fn unmark_service(file: &Path, key: Option<&str>) -> io::Result<()> {
    let root = match key {
        Some(key) => key.to_string(),
        None => {
            let text = system::decode_utf16_or_utf8(&std::fs::read(file)?);
            first_section(&text).unwrap_or_default()
        }
    };
    match split_hive(&root) {
        Some((hive, sub)) if is_service(hive, sub) => {
            match registry::delete_value(hive, sub, "DeleteFlag") {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

fn is_service(hive: Hive, sub: &str) -> bool {
    hive == Hive::LocalMachine
        && sub
            .rsplit_once('\\')
            .is_some_and(|(parent, _)| parent.eq_ignore_ascii_case(system::SERVICES_KEY))
}

const AFTER_RESTART: &str =
    "Windows removes this service at the next restart, so restore it after that";

/// A service key Windows only marked for deletion: it holds a `DeleteFlag` until the restart takes it.
fn marked_for_deletion(hive: Hive, sub: &str, now: &Keys) -> bool {
    let flag = now.get("").and_then(|values| values.get("deleteflag"));
    is_service(hive, sub) && flag.is_some_and(|v| v.vtype == 4 && v.bytes.iter().any(|&b| b != 0))
}

/// Nothing there that the backup does not hold: what is missing comes back. All of the backup there: nothing to do. Otherwise the key was written anew.
fn compare_keys(backup: &Keys, now: &Keys) -> Compared {
    let mut missing = false;
    let mut newer = None;
    for (path, values) in backup {
        let Some(there) = now.get(path) else {
            missing = true;
            continue;
        };
        for (name, value) in values {
            match there.get(name) {
                None => missing = true,
                Some(is) if same_value(is, value) => {}
                Some(is) => {
                    let name = shown(&is.name);
                    return Compared::Differs(format!("{name} has another value now, which stays"));
                }
            }
        }
    }
    for (path, values) in now {
        let known = backup.get(path);
        if known.is_none() {
            newer.get_or_insert_with(|| path.rsplit('\\').next().unwrap_or(path).to_string());
        }
        for (name, value) in values {
            if !known.is_some_and(|k| k.contains_key(name)) {
                newer.get_or_insert_with(|| shown(&value.name));
            }
        }
    }
    match newer {
        _ if !missing => Compared::Same,
        None => Compared::Write,
        Some(what) => Compared::Differs(format!(
            "it was written anew since and holds {what}, so it stays as it is"
        )),
    }
}

fn shown(name: &str) -> String {
    if name.is_empty() {
        "the default value".to_string()
    } else {
        name.to_string()
    }
}

fn read_keys(key: &RegKey, path: String, out: &mut Keys) -> io::Result<()> {
    let mut values = BTreeMap::new();
    for value in key.enum_values() {
        let (name, value) = value?;
        let value = Value {
            name: name.clone(),
            vtype: value.vtype as u32,
            bytes: value.bytes.to_vec(),
        };
        values.insert(name.to_lowercase(), value);
    }
    for sub in key.enum_keys() {
        let sub = sub?;
        let below = format!("{path}\\{}", sub.to_lowercase());
        read_keys(&registry::open_below(key, &sub)?, below, out)?;
    }
    out.insert(path, values);
    Ok(())
}

fn split_hive(root: &str) -> Option<(Hive, &str)> {
    [Hive::CurrentUser, Hive::LocalMachine]
        .into_iter()
        .find_map(|hive| {
            let name = hive.full_name();
            let sub = root.get(name.len()..)?.strip_prefix('\\')?;
            root[..name.len()]
                .eq_ignore_ascii_case(name)
                .then_some((hive, sub))
        })
}

fn first_section(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix('[')?.strip_suffix(']'))
        .map(str::to_string)
}

/// Does `text` read whole as `reg export` writes the key `root`, with no section outside it?
pub(super) fn reads_as_export(text: &str, root: &str) -> bool {
    parse(text, root).is_some()
}

/// The keys and values of a registry export, by their paths below `root`. None when any of it reads otherwise than `reg export` writes it.
fn parse(text: &str, root: &str) -> Option<Keys> {
    let root = root.to_lowercase();
    let mut keys = Keys::new();
    let mut at: Option<String> = None;
    let body = text.trim_start_matches('\u{feff}');
    let mut rest = body.split_once('\n')?.1;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Some(keys);
        }
        if let Some(section) = rest.strip_prefix('[') {
            let (line, after) = section.split_once('\n').unwrap_or((section, ""));
            let path = line.trim_end().strip_suffix(']')?.to_lowercase();
            let below = path.strip_prefix(&root)?;
            if !(below.is_empty() || below.starts_with('\\')) {
                return None;
            }
            keys.entry(below.to_string()).or_default();
            at = Some(below.to_string());
            rest = after;
            continue;
        }
        let (name, after) = match rest.strip_prefix('@') {
            Some(after) => (String::new(), after),
            None => quoted(rest)?,
        };
        let (value, after) = data(after.trim_start().strip_prefix('=')?)?;
        let (vtype, bytes) = value;
        let value = Value {
            name: name.clone(),
            vtype,
            bytes,
        };
        keys.get_mut(at.as_ref()?)?
            .insert(name.to_lowercase(), value);
        rest = after;
    }
}

/// A quoted text at the start of `s`, which may run over lines, and what follows it.
fn quoted(s: &str) -> Option<(String, &str)> {
    let s = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => out.push(chars.next()?.1),
            c => out.push(c),
        }
    }
    None
}

/// The data of a value, with its type, and what follows it.
fn data(s: &str) -> Option<((u32, Vec<u8>), &str)> {
    if s.starts_with('"') {
        let (text, after) = quoted(s)?;
        let bytes = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        return Some(((1, bytes), after));
    }
    let mut line = String::new();
    let mut rest = s;
    loop {
        let (part, after) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = after;
        match part.trim().strip_suffix('\\') {
            Some(goes_on) if !after.is_empty() => line.push_str(goes_on),
            _ => {
                line.push_str(part.trim());
                break;
            }
        }
    }
    if let Some(number) = line.strip_prefix("dword:") {
        let number = u32::from_str_radix(number, 16).ok()?;
        return Some(((4, number.to_le_bytes().to_vec()), rest));
    }
    let hex = line.strip_prefix("hex")?;
    let (vtype, hex) = match hex.strip_prefix('(') {
        Some(typed) => {
            let (vtype, hex) = typed.split_once("):")?;
            (u32::from_str_radix(vtype, 16).ok()?, hex)
        }
        None => (3, hex.strip_prefix(':')?),
    };
    let bytes = hex
        .split(',')
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(|b| u8::from_str_radix(b, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Some(((vtype, bytes), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"HKEY_CURRENT_USER\Software\Example";

    fn export(body: &str) -> Keys {
        let head = "Windows Registry Editor Version 5.00\r\n\r\n";
        parse(&format!("{head}[{ROOT}]\r\n{body}"), ROOT).unwrap()
    }

    #[test]
    fn a_registry_export_is_read_as_windows_writes_it() {
        let keys = export(concat!(
            "@=\"base\"\r\n\"Path\"=\"C:\\\\Apps\\\\a \\\"b\\\"\"\r\n",
            "\"Lines\"=\"one\r\n[two]\"\r\n\"Number\"=dword:0000001f\r\n",
            "\"Raw\"=hex:01,02,\\\r\n  03\r\n\"Wide\"=hex(2):41,00,00,00\r\n\"None\"=hex(0):\r\n\r\n",
            "[HKEY_CURRENT_USER\\Software\\Example\\Sub]\r\n\r\n"
        ));
        let text = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let values = &keys[""];
        let is = |name: &str| (values[name].vtype, values[name].bytes.clone());
        assert_eq!(is(""), (1, text("base")));
        assert_eq!(is("path"), (1, text(r#"C:\Apps\a "b""#)));
        assert_eq!(is("lines"), (1, text("one\r\n[two]")));
        assert_eq!(is("number"), (4, vec![0x1f, 0, 0, 0]));
        assert_eq!(is("raw"), (3, vec![1, 2, 3]));
        assert_eq!(is("wide"), (2, vec![0x41, 0, 0, 0]));
        assert_eq!(is("none"), (0, Vec::new()));
        assert!(keys[r"\sub"].is_empty());
        for bad in [
            "\"Odd\"=what:1\r\n",
            "\"Open\"=\"no end",
            "\"Raw\"=hex:zz\r\n",
        ] {
            assert!(
                parse(&format!("head\r\n[{ROOT}]\r\n{bad}"), ROOT).is_none(),
                "{bad}"
            );
        }
        assert!(parse("head\r\n[HKEY_CURRENT_USER\\Software\\Examples]\r\n", ROOT).is_none());
    }

    #[test]
    fn a_key_written_anew_is_never_written_over() {
        let backup = export("\"Theme\"=\"dark\"\r\n\"Size\"=dword:00000002\r\n");
        let then = |body: &str| compare_keys(&backup, &export(body));
        // One value differs, the rest does not.
        let one = then("\"Theme\"=\"light\"\r\n\"Size\"=dword:00000002\r\n");
        assert_eq!(
            one,
            Compared::Differs("Theme has another value now, which stays".to_string())
        );
        // Installed again and set up, with none of the old values.
        assert!(matches!(
            then("\"Welcome\"=\"seen\"\r\n"),
            Compared::Differs(_)
        ));
        assert_eq!(
            then("\"Theme\"=\"dark\"\r\n\"Size\"=dword:00000002\r\n\"More\"=\"x\"\r\n"),
            Compared::Same
        );
        // What a removal left behind halfway holds nothing newer.
        assert_eq!(then("\"theme\"=\"dark\"\r\n"), Compared::Write);
        assert_eq!(then(""), Compared::Write);
        // The same digits as another type are another value.
        assert!(matches!(
            then("\"Size\"=hex:02,00,00,00\r\n"),
            Compared::Differs(_)
        ));
    }

    #[test]
    fn a_service_marked_for_deletion_waits_for_the_restart() {
        let svc = r"SYSTEM\CurrentControlSet\Services\ExampleSvc";
        let lm =
            |sub: &str, body: &str| marked_for_deletion(Hive::LocalMachine, sub, &export(body));
        let flag = "\"DeleteFlag\"=dword:00000001\r\n";
        assert!(lm(svc, &format!("\"Start\"=dword:00000003\r\n{flag}")));
        assert!(lm(svc, &format!("\"Start\"=dword:00000004\r\n{flag}")));
        assert!(!lm(svc, "\"Start\"=dword:00000003\r\n"));
        assert!(!lm(svc, "\"DeleteFlag\"=dword:00000000\r\n"));
        // Only a service key: another key may hold a value of that name.
        assert!(!marked_for_deletion(Hive::CurrentUser, svc, &export(flag)));
        assert!(!lm(r"SOFTWARE\Example", flag));
        assert!(!lm(&format!(r"{svc}\Parameters"), flag));
    }

    #[test]
    fn a_task_that_is_there_stays() {
        let dir = crate::backup::TestDir::new("oxidize_restore_task");
        std::fs::create_dir_all(&dir).unwrap();
        let (there, copy) = (dir.join("there"), dir.join("copy.xml"));
        std::fs::write(&copy, "<Task>\r\n  <Command>a.exe</Command>\r\n</Task>").unwrap();
        assert_eq!(compare_task(&there, &copy), Compared::Write);
        std::fs::write(&there, "<Task><Command>a.exe</Command></Task>").unwrap();
        assert_eq!(compare_task(&there, &copy), Compared::Same);
        std::fs::write(&there, "<Task><Command>b.exe</Command></Task>").unwrap();
        assert!(matches!(compare_task(&there, &copy), Compared::Differs(_)));
    }

    #[test]
    fn a_text_is_the_same_with_and_without_the_zero_that_ends_it() {
        let value = |vtype, bytes: &[u8]| Value {
            name: String::new(),
            vtype,
            bytes: bytes.to_vec(),
        };
        assert!(same_value(&value(1, &[65, 0]), &value(1, &[65, 0, 0, 0])));
        assert!(!same_value(&value(3, &[65, 0]), &value(3, &[65, 0, 0, 0])));
        assert!(!same_value(&value(1, &[65, 0]), &value(2, &[65, 0])));
    }
}
