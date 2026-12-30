//! Rules of proof that read only names and paths, so they are plain functions.

/// Lower-case letters and digits only.
fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// A version written as a word: `2023`, `2.1`, `v5`.
pub(super) fn is_version(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let bare = lower
        .strip_prefix('v')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(&lower);
    bare.starts_with(|c: char| c.is_ascii_digit())
        && bare.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// An architecture written as a word.
pub(super) fn is_arch(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "x64" | "x86" | "amd64" | "arm64" | "win32" | "win64" | "64bit" | "32bit"
    )
}

/// The versions a name carries, without a leading `v`; "64-bit" is no version.
fn versions(name: &str) -> Vec<String> {
    let mut lower = name.to_lowercase();
    for bits in ["64-bit", "32-bit", "64 bit", "32 bit"] {
        lower = lower.replace(bits, " ");
    }
    lower
        .split(|c: char| !(c.is_alphanumeric() || c == '.'))
        .map(|w| w.trim_matches('.'))
        .filter(|w| is_version(w))
        .map(|w| w.trim_start_matches('v').to_string())
        .collect()
}

/// The parts of a version without the zeros at its end: `2.1.0` is `2.1`.
fn parts(v: &str) -> Vec<&str> {
    let mut p: Vec<&str> = v.split('.').filter(|p| !p.is_empty()).collect();
    while p.len() > 1 && p.last().is_some_and(|l| l.chars().all(|c| c == '0')) {
        p.pop();
    }
    p
}

/// `short` names `long` or a part of it from the front: `2` and `2.1` name `2.1.3`.
fn leads(short: &str, long: &str) -> bool {
    let (s, l) = (parts(short), parts(long));
    s.len() <= l.len()
        && s.iter()
            .zip(&l)
            .all(|(a, b)| a.trim_start_matches('0') == b.trim_start_matches('0'))
}

/// Does a name that is the program's, give or take a version, carry no
/// version but the program's own? "Lumen 2024" is not "Lumen 2023", "Lumen 2"
/// is "Lumen 2.1.3". While another installed program shares the name, a name
/// without the program's own version is the other one's as much: a bare
/// "Lumen" for "Lumen 2023". `others` are the names of the installed programs
/// that share it; a name whose every word one of their names holds proves
/// nothing, the program's own full name too (see `shared_name`).
/// `kin` are those of them by the program's publisher or by none;
/// `publisher` are the publisher's words.
pub(super) fn version_is_own(
    name: &str,
    own: &str,
    name_in_use: bool,
    others: &[String],
    kin: &[String],
    publisher: &[String],
) -> bool {
    if shared_name(name, own, others, kin, publisher) || other_arch(name, own) {
        return false;
    }
    if squash(name) == squash(own) {
        return true;
    }
    let (theirs, mine) = (versions(name), versions(own));
    if mine.is_empty() {
        return !name_in_use || theirs.is_empty();
    }
    let only_mine = theirs
        .iter()
        .all(|t| mine.iter().any(|m| leads(t, m) || leads(m, t)));
    let carries_mine = mine.iter().all(|m| theirs.iter().any(|t| leads(m, t)));
    only_mine && (!name_in_use || carries_mine)
}

/// Lower case with the accents taken off, whether a letter carries them or they follow it as a separate mark: `Français` and `Franc\u{327}ais` are `francais`.
pub(super) fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match c {
            _ if is_mark(c) => {}
            'ß' => out.push_str("ss"),
            'æ' | 'ǣ' | 'ǽ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            'þ' => out.push_str("th"),
            'ø' | 'ǿ' => out.push('o'),
            'ł' | 'ŀ' => out.push('l'),
            'đ' | 'ð' => out.push('d'),
            'ħ' => out.push('h'),
            'ŧ' => out.push('t'),
            'ı' => out.push('i'),
            'ς' => out.push('σ'),
            _ => out.push(plain_letter(c)),
        }
    }
    out
}

/// An accent written as a mark of its own after the letter it belongs to, or the sign that joins two Indic letters, which would cut a word in two.
fn is_mark(c: char) -> bool {
    matches!(
        c,
        '\u{300}'..='\u{36f}'
            | '\u{483}'..='\u{489}'
            | '\u{94d}'
            | '\u{9cd}'
            | '\u{a4d}'
            | '\u{acd}'
            | '\u{b4d}'
            | '\u{bcd}'
            | '\u{c4d}'
            | '\u{ccd}'
            | '\u{d4d}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
    )
}

/// A lower-case letter without its accents, as Unicode decomposes it; any other character as it is.
fn plain_letter(c: char) -> char {
    if c.is_ascii() {
        return c;
    }
    PLAIN_LETTERS
        .iter()
        .find(|(_, marked)| marked.contains(c))
        .map_or(c, |(plain, _)| *plain)
}

/// Each plain letter with the lower-case letters that are it with accents, Latin, Greek and Cyrillic, from the canonical decompositions of Unicode 16.
const PLAIN_LETTERS: &[(char, &str)] = &[
    ('a', "àáâãäåāăąǎǟǡǻȁȃȧḁạảấầẩẫậắằẳẵặ"),
    ('b', "ḃḅḇ"),
    ('c', "çćĉċčḉ"),
    ('d', "ďḋḍḏḑḓ"),
    ('e', "èéêëēĕėęěȅȇȩḕḗḙḛḝẹẻẽếềểễệ"),
    ('f', "ḟ"),
    ('g', "ĝğġģǧǵḡ"),
    ('h', "ĥȟḣḥḧḩḫẖ"),
    ('i', "ìíîïĩīĭįǐȉȋḭḯỉị"),
    ('j', "ĵǰ"),
    ('k', "ķǩḱḳḵ"),
    ('l', "ĺļľḷḹḻḽ"),
    ('m', "ḿṁṃ"),
    ('n', "ñńņňǹṅṇṉṋ"),
    ('o', "òóôõöōŏőơǒǫǭȍȏȫȭȯȱṍṏṑṓọỏốồổỗộớờởỡợ"),
    ('p', "ṕṗ"),
    ('r', "ŕŗřȑȓṙṛṝṟ"),
    ('s', "śŝşšșṡṣṥṧṩ"),
    ('t', "ţťțṫṭṯṱẗ"),
    ('u', "ùúûüũūŭůűųưǔǖǘǚǜȕȗṳṵṷṹṻụủứừửữự"),
    ('v', "ṽṿ"),
    ('w', "ŵẁẃẅẇẉẘ"),
    ('x', "ẋẍ"),
    ('y', "ýÿŷȳẏẙỳỵỷỹ"),
    ('z', "źżžẑẓẕ"),
    ('α', "άἀἁἂἃἄἅἆἇὰάᾀᾁᾂᾃᾄᾅᾆᾇᾰᾱᾲᾳᾴᾶᾷ"),
    ('ε', "έἐἑἒἓἔἕὲέ"),
    ('η', "ήἠἡἢἣἤἥἦἧὴήᾐᾑᾒᾓᾔᾕᾖᾗῂῃῄῆῇ"),
    ('ι', "ΐίϊἰἱἲἳἴἵἶἷὶίῐῑῒΐῖῗ"),
    ('ο', "όὀὁὂὃὄὅὸό"),
    ('ρ', "ῤῥ"),
    ('υ', "ΰϋύὐὑὒὓὔὕὖὗὺύῠῡῢΰῦῧ"),
    ('ω', "ώὠὡὢὣὤὥὦὧὼώᾠᾡᾢᾣᾤᾥᾦᾧῲῳῴῶῷ"),
    ('а', "ӑӓ"),
    ('г', "ѓ"),
    ('е', "ѐёӗ"),
    ('ж', "ӂӝ"),
    ('з', "ӟ"),
    ('и', "йѝӣӥ"),
    ('к', "ќ"),
    ('о', "ӧ"),
    ('у', "ўӯӱӳ"),
    ('ч', "ӵ"),
    ('ы', "ӹ"),
    ('э', "ӭ"),
    ('і', "ї"),
];

/// The words of a name in lower case without accents, a version without its leading `v` and an architecture written one way: `x64` for `64-bit`, `amd64` or `win64`.
fn name_words(name: &str) -> Vec<String> {
    let mut lower = fold(name);
    for (bits, arch) in [
        ("64-bit", " x64 "),
        ("32-bit", " x86 "),
        ("64 bit", " x64 "),
        ("32 bit", " x86 "),
    ] {
        lower = lower.replace(bits, arch);
    }
    lower
        .split(|c: char| !(c.is_alphanumeric() || c == '.'))
        .map(|w| w.trim_matches('.'))
        .filter(|w| !w.is_empty())
        .map(|w| match w {
            "amd64" | "win64" | "64bit" => "x64".to_string(),
            "win32" | "32bit" => "x86".to_string(),
            _ if is_version(w) => w.trim_start_matches('v').to_string(),
            _ => w.to_string(),
        })
        .collect()
}

/// The words without the publisher's, unless nothing else is left.
fn without_publisher(words: Vec<String>, publisher: &[String]) -> Vec<String> {
    let publisher: Vec<String> = publisher.iter().map(|p| fold(p)).collect();
    if words.iter().any(|w| !publisher.contains(w)) {
        words
            .into_iter()
            .filter(|w| !publisher.contains(w))
            .collect()
    } else {
        words
    }
}

/// Is `name`, while it is not the program's own name, made of the words of
/// another installed program's name alone? Then it names that program as much
/// as this one: the bare "Lumen" beside an installed "Lumen", "Lumen (x86)" or
/// "Lumen (de)", "Lumen 3.5" beside "Lumen 3.5". Of a program by the same
/// publisher or by none (`kin`), every word of the name, the publisher's
/// left out, has to stand in its name, which may have more; of one by another
/// publisher (`others`), the words have to be the same. `others` are the
/// installed programs' names that carry the program's.
pub(super) fn names_another(
    name: &str,
    own: &str,
    others: &[String],
    kin: &[String],
    publisher: &[String],
) -> bool {
    let bare =
        |n: &str| -> Vec<String> { name_words(n).into_iter().filter(|w| !is_arch(w)).collect() };
    let words = without_publisher(bare(name), publisher);
    // A name that holds every word of the program's own, the publisher's aside
    // and an architecture beside it or not, is its own here.
    let all = name_words(name);
    if words.is_empty()
        || squash(name) == squash(own)
        || without_publisher(name_words(own), publisher)
            .iter()
            .all(|w| all.contains(w))
    {
        return false;
    }
    let plain = |words: &[String]| {
        let mut w: Vec<String> = words.iter().filter(|w| !is_version(w)).cloned().collect();
        w.sort();
        w.dedup();
        w
    };
    let written = bare(name);
    // The same words as another publisher's program's name, versions to any precision.
    let same = |other: &String| {
        let theirs = bare(other);
        squash(name) == squash(other)
            || (plain(&written) == plain(&theirs)
                && written.iter().all(|w| holds_word(&theirs, w, true)))
    };
    // Every word in the name of a program of the publisher's, versions to any precision.
    let within = |other: &String| {
        let theirs = bare(other);
        squash(name) == squash(other) || words.iter().all(|w| holds_word(&theirs, w, true))
    };
    others.iter().any(same) || kin.iter().any(within)
}

/// Is `name` made of the words of `other` alone, both read as they are written, without a cut at a capital?
fn carried_by(name: &str, other: &str) -> bool {
    let words = name_words(name);
    let theirs = name_words(other);
    !words.is_empty() && words.iter().all(|w| holds_word(&theirs, w, false))
}

/// Does `theirs` hold the word, a version also written with zeros at its end
/// (`2.1` in `2.1.0`) or, `loose`, to any precision (`3.5` in `3.5.2`)?
fn holds_word(theirs: &[String], word: &str, loose: bool) -> bool {
    theirs.iter().any(|t| {
        t == word
            || (is_version(word)
                && is_version(t)
                && if loose {
                    leads(word, t) || leads(t, word)
                } else {
                    leads(word, t) && leads(t, word)
                })
    })
}

/// A display name without what says only which build it is: brackets that hold nothing but architectures, versions and a language, "(x64 de)", and a language with its region at the end, "de-DE".
pub(super) fn without_build_note(name: &str) -> String {
    let mut out = String::new();
    let mut rest = name;
    while let Some((before, inner, after)) = rest.split_once('(').and_then(|(before, tail)| {
        let (inner, after) = tail.split_once(')')?;
        Some((before, inner, after))
    }) {
        out.push_str(before);
        if !is_build_note(inner) {
            // A bracket written onto a word keeps its words apart from that word.
            if !out.is_empty() && !out.ends_with(char::is_whitespace) {
                out.push(' ');
            }
            out.push_str(inner);
        }
        out.push(' ');
        rest = after;
    }
    out.push_str(rest);
    let end = out.trim_end();
    match end.rsplit_once(char::is_whitespace) {
        Some((name, last)) if last.contains(['-', '_']) && is_language_tag(last) => name.into(),
        _ => end.into(),
    }
}

fn is_build_note(inner: &str) -> bool {
    let (builds, others): (Vec<&str>, Vec<&str>) = inner
        .split([' ', ',', ';'])
        .filter(|w| !w.is_empty())
        .partition(|w| is_arch(&w.replace('-', "")) || is_version(w) || *w == "bit");
    // Without a region only a build beside it tells a language from a word such as "vr".
    others
        .iter()
        .all(|w| is_language_tag(w) && (w.contains(['-', '_']) || !builds.is_empty()))
}

/// A language as an installer writes it: "de", or with its region "en-US", "pt_BR". By its form alone "vr" or "web-UI" would be one too.
fn is_language_tag(word: &str) -> bool {
    let (language, region) = match word.split_once(['-', '_']) {
        Some((language, region)) => (language, Some(region)),
        None => (word, None),
    };
    LANGUAGES.split(' ').any(|code| code == language)
        && region.is_none_or(|r| r.len() == 2 && r.chars().all(|c| c.is_ascii_uppercase()))
}

/// The two-letter language codes of ISO 639-1.
const LANGUAGES: &str = "aa ab ae af ak am an ar as av ay az ba be bg bi bm bn bo br bs ca ce ch \
    co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy \
    ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it \
    iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo \
    lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny \
    oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl \
    sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty \
    ug uk ur uz ve vi vo wa wo xh yi yo za zh zu";

/// Does `name` carry an architecture and the program's name another one?
fn other_arch(name: &str, own: &str) -> bool {
    let archs =
        |n: &str| -> Vec<String> { name_words(n).into_iter().filter(|w| is_arch(w)).collect() };
    let (theirs, mine) = (archs(name), archs(own));
    !theirs.is_empty() && !mine.is_empty() && !theirs.iter().any(|a| mine.contains(a))
}

/// Does `name` hold a word of one or two letters that is in none of `own`, the names of the program and its maker, and is no language: "hours-pf" beside "Lantern of Hours"? Such a word is too short to be compared, but it is somebody else's.
pub(super) fn short_strange_word(name: &str, own: [&str; 2]) -> bool {
    let known: Vec<String> = own.into_iter().flat_map(plain_words).collect();
    plain_words(name).iter().any(|w| {
        w.chars().count() < 3
            && w.chars().all(char::is_alphabetic)
            && !is_language_tag(w)
            && !crate::util::is_stopword(w)
            && !known.contains(w)
    })
}

/// The words of a name as they stand, without accents: short and common ones too.
pub(super) fn plain_words(name: &str) -> Vec<String> {
    fold(name)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// Does another installed program carry the program's name, the accents taken off both sides: its name and its publisher's hold every one of `tokens`, the words of note of the program's name, or its name holds them joined when that is four letters or more, an accented one counted as two? A name with no word of note, all short, common or numbers, is looked for by the words of `name` as they stand.
pub(super) fn carries_name(
    tokens: &[String],
    name: &str,
    other: &str,
    other_publisher: Option<&str>,
) -> bool {
    let mut own: Vec<String> = tokens.iter().map(|t| fold(t)).collect();
    if own.is_empty() {
        own = plain_words(name);
    }
    let mut theirs = plain_words(other);
    theirs.extend(other_publisher.map(plain_words).unwrap_or_default());
    let joined = own.concat();
    let squashed: String = fold(other)
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    (!own.is_empty() && own.iter().all(|w| theirs.contains(w)))
        || ((joined.len() >= 4 || tokens.concat().len() >= 4) && squashed.contains(&joined))
}

/// The words of a name as `held_by` reads them, cut before the letters are made small: at a blank or a sign, at a full stop outside a version, where a capital letter begins a word joined to another (`LumenStudio`) and before a number written onto a name (`Lumen2`), while `x64`, `win32` and the like stay one word. Then as `name_words` gives them: without accents, a version without its `v`, an architecture written one way.
fn split_words(name: &str) -> Vec<String> {
    let mut text: String = name.chars().filter(|c| !is_mark(*c)).collect();
    for (bits, arch) in [
        ("64-bit", " x64 "),
        ("32-bit", " x86 "),
        ("64 bit", " x64 "),
        ("32 bit", " x86 "),
    ] {
        while let Some(at) = text.to_ascii_lowercase().find(bits) {
            text.replace_range(at..at + bits.len(), arch);
        }
    }
    let chars: Vec<char> = text.chars().collect();
    let mut pieces: Vec<String> = Vec::new();
    let mut piece = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|p| chars[p]);
        let next = chars.get(i + 1).copied();
        let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
        if c == '.' && digit(prev) && digit(next) {
            piece.push(c);
            continue;
        }
        if !c.is_alphanumeric() {
            pieces.push(std::mem::take(&mut piece));
            continue;
        }
        let capital = c.is_uppercase()
            && prev.is_some_and(|p| {
                p.is_lowercase() || (p.is_uppercase() && next.is_some_and(char::is_lowercase))
            });
        if capital {
            pieces.push(std::mem::take(&mut piece));
        }
        piece.push(c);
    }
    pieces.push(piece);
    let mut words = Vec::new();
    for piece in pieces.into_iter().filter(|p| !p.is_empty()) {
        // A number written onto a name is a word of its own, unless the whole is an architecture or a version.
        let lower = fold(&piece);
        let cut = if is_arch(&lower) || is_version(&lower) {
            None
        } else {
            lower
                .char_indices()
                .find(|&(i, c)| {
                    c.is_ascii_digit()
                        && lower[..i].chars().last().is_some_and(|p| p.is_alphabetic())
                })
                .map(|(i, _)| i)
        };
        let parts = match cut {
            Some(i) => vec![lower[..i].to_string(), lower[i..].to_string()],
            None => vec![lower],
        };
        words.extend(parts.into_iter().flat_map(|p| name_words(&p)));
    }
    words
}

/// The words of `name` that `held_by` compares: the publisher's words left out (`without_publisher`), and an architecture that the program's own name `own` does not carry left out.
fn compared_words(name: &str, own: &str, publisher: &[String]) -> Vec<String> {
    let own_archs: Vec<String> = split_words(own)
        .into_iter()
        .filter(|w| is_arch(w))
        .collect();
    let words: Vec<String> = split_words(name)
        .into_iter()
        .filter(|w| !is_arch(w) || own_archs.contains(w))
        .collect();
    without_publisher(words, publisher)
}

/// `words` with the publisher's words taken off the front or the end of each, when at least three letters are left: `brightwaylumen` is `lumen`.
fn without_publisher_affixes(words: &[String], publisher: &[String]) -> Vec<String> {
    let mut affixes: Vec<String> = publisher
        .iter()
        .map(|p| fold(p))
        .filter(|p| !p.is_empty())
        .collect();
    affixes.push(affixes.concat());
    affixes.retain(|a| !a.is_empty());
    affixes.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let letters = |s: &str| s.chars().count();
    words
        .iter()
        .map(|word| {
            let mut word = word.clone();
            if let Some(rest) = affixes
                .iter()
                .find_map(|a| word.strip_prefix(a.as_str()).filter(|r| letters(r) >= 3))
            {
                word = rest.to_string();
            }
            if let Some(rest) = affixes
                .iter()
                .find_map(|a| word.strip_suffix(a.as_str()).filter(|r| letters(r) >= 3))
            {
                word = rest.to_string();
            }
            word
        })
        .collect()
}

/// Does the name `other` hold every one of `words`: each word for word, a version also written with zeros at its end (`2.1` in `2.1.0`, never `2` in `2.5`), or as some of its words in a row joined; or are the words joined some of its words in a row, joined?
fn held_by(other: &str, words: &[String]) -> bool {
    if words.is_empty() {
        return false;
    }
    let theirs = split_words(other);
    let runs: Vec<String> = (0..theirs.len())
        .flat_map(|i| (i + 1..=theirs.len()).map(move |j| (i, j)))
        .map(|(i, j)| theirs[i..j].concat())
        .collect();
    let joined = words.concat();
    words
        .iter()
        .all(|w| holds_word(&theirs, w, false) || runs.contains(w))
        || runs.contains(&joined)
}

/// Does `name` prove nothing of this program because another installed
/// program carries it too: the name of another installed program, of any
/// publisher, holds every word of it (`held_by`, with the words `compared_words`
/// gives, the publisher's taken off a word or not), also with capitals set
/// elsewhere (`carried_by`), or is it written another way (`squash`), the
/// program's own full name too; or it is made of that one's words alone, a version to any precision (`names_another`).
pub(super) fn shared_name(
    name: &str,
    own: &str,
    others: &[String],
    kin: &[String],
    publisher: &[String],
) -> bool {
    let words = compared_words(name, own, publisher);
    let cut = without_publisher_affixes(&words, publisher);
    others.iter().any(|other| {
        squash(name) == squash(other)
            || carried_by(name, other)
            || held_by(other, &words)
            || held_by(other, &cut)
    }) || names_another(name, own, others, kin, publisher)
}

/// Is a folder's name the program's name cut down to one word by dropping the
/// publisher's words: `Photo` or `Photo Backup` for "Halvern Photo Studio" by
/// Halvern Studio? Of the name's words it carries the one left alone, a common
/// one, so such a folder needs the publisher's above it. All three are given
/// as words, versions and noise left out.
pub(super) fn cut_to_one_word(leaf: &[String], name: &[String], product: &[String]) -> bool {
    let [word] = product else {
        return false;
    };
    let mut carried: Vec<&String> = leaf.iter().filter(|w| name.contains(w)).collect();
    carried.dedup();
    name.len() > 1 && carried == [word]
}

/// Is `path` inside the install folder of another installed program? All
/// paths are keys: lower case, backslashes, no trailing separator. The
/// program's own folders inside such a folder are still its own.
pub(super) fn inside_other_install(path: &str, own: &[String], others: &[String]) -> bool {
    let under = |dir: &str, p: &str| p == dir || p.starts_with(&format!("{dir}\\"));
    others.iter().any(|other| {
        under(other, path)
            && !own
                .iter()
                .any(|o| o != other && under(other, o) && under(o, path))
    })
}

/// A path with each run of backslashes written once, as Windows reads it:
/// `c:\\program files\\lumen` is `c:\program files\lumen`. The two that open a
/// share or a `\\?\` path stay two.
pub(super) fn single_separators(p: &str) -> String {
    let (mut out, rest) = match p.strip_prefix("\\\\") {
        Some(rest) => (String::from("\\\\"), rest.trim_start_matches('\\')),
        None => (String::new(), p),
    };
    for c in rest.chars() {
        if !(c == '\\' && out.ends_with('\\')) {
            out.push(c);
        }
    }
    out
}

/// Words that say what a company does, not who it is. Many publishers share
/// them, and programs name their own folders with them (`Games`, `Tools`),
/// so the leading word of a publisher's name proves nothing when it is one.
pub(super) const GENERIC_PUBLISHER_WORDS: &[&str] = &[
    "apps",
    "code",
    "company",
    "computer",
    "computing",
    "corp",
    "corporation",
    "data",
    "design",
    "development",
    "digital",
    "electronics",
    "entertainment",
    "games",
    "gaming",
    "global",
    "group",
    "inc",
    "interactive",
    "international",
    "labs",
    "media",
    "mobile",
    "network",
    "networks",
    "online",
    "open",
    "productions",
    "project",
    "publishing",
    "security",
    "soft",
    "software",
    "solutions",
    "studio",
    "studios",
    "systems",
    "team",
    "technologies",
    "technology",
    "the",
    "tools",
];

/// Is a folder or key named after the publisher, as a proof: the whole
/// name, or its leading word when that word is not a generic one. `words`
/// are the publisher's words without its company form, in order.
pub(super) fn names_publisher(name: &str, words: &[String]) -> bool {
    let name = squash(name);
    if name.len() < 3 || words.is_empty() {
        return false;
    }
    if name == words.concat() {
        return true;
    }
    let lead = &words[0];
    lead.len() >= 4 && name == *lead && !GENERIC_PUBLISHER_WORDS.contains(&lead.as_str())
}

/// Does the brand name the publisher, as a proof: the rule of `names_publisher`,
/// or the whole name written apart with the generic words and the letters of a
/// dotted company form after it left out, `brightway` for "Bright Way B.V.". A
/// leading "The" is no word of the name. A piece of the name ("Nordlicht
/// Backup") or the start of a word ("Backupland") is not.
pub(super) fn brand_names_publisher(brand: &str, words: &[String]) -> bool {
    let words = match words {
        [the, rest @ ..] if the == "the" && !rest.is_empty() => rest,
        _ => words,
    };
    if names_publisher(brand, words) {
        return true;
    }
    let mut core = words;
    while let [rest @ .., last] = core {
        if !(GENERIC_PUBLISHER_WORDS.contains(&last.as_str()) || last.len() <= 2) {
            break;
        }
        core = rest;
    }
    core.len() > 1 && squash(brand) == core.concat()
}

/// Does a name carry the brand, given as its words: one of them starts with
/// it, or words written apart do once joined (`bright way` for `brightway`).
pub(super) fn carries_joined(words: &[String], brand: &str) -> bool {
    (0..words.len()).any(|i| words[i..].concat().starts_with(brand))
}

/// Does a file another program records, its uninstaller or its icon, tell
/// where that program is? Not in a folder of Windows (`msiexec`, `rundll32`),
/// not as a bare name or at a drive's root, and not when it is one of the
/// removed program's own files that the other entry repeats. Paths are keys.
pub(super) fn file_tells_folder(file: &str, own: &[String], in_windows: bool) -> bool {
    !in_windows
        && !own.iter().any(|o| o == file)
        && file
            .rsplit_once('\\')
            .is_some_and(|(dir, _)| dir.contains('\\'))
}

/// Removed program, the program that stays installed.
#[cfg(test)]
pub(super) const OTHER_COPY_ROWS: &[(&str, &str)] = &[
    ("Lumen (x64 en-US)", "Lumen (x64 de)"),
    ("Lumen (x64 en-US)", "Lumen (x86 de)"),
    ("Lumen (en)", "Lumen (de)"),
    ("Lumen", "Lumen (User Setup)"),
    ("Lumen", "Lumen 64-bit edition"),
    ("Lumen", "Lumen version 2.1"),
    ("Lumen", "Brightway Lumen"),
    ("Lumen Pro", "Lumen Home"),
    // A preview beside the release, a language pack, one per user beside one per machine.
    ("Lumen", "Lumen Preview"),
    ("Lumen Insiders", "Lumen"),
    ("Lumen", "Lumen Language Pack (de)"),
    ("Lumen", "Lumen - German Language Pack"),
    ("Lumen (Machine - MSI)", "Lumen (User)"),
    ("Lumen (per-user)", "Lumen (machine-wide)"),
    ("Lumen", "Lumen (current user)"),
    ("Brightway Lumen", "Lumen"),
    // A 32-bit copy, its architecture written three ways.
    ("Lumen", "Lumen x86"),
    ("Lumen", "Lumen 32-bit"),
    ("Lumen", "Lumen (32 bit)"),
    ("Lumen (64-bit)", "Lumen (32 bit)"),
    ("Lumen 2023 (x64)", "Lumen 2023 (32-bit)"),
    // An edition, a channel or a support line that stays beside the normal one.
    ("Lumen", "Lumen ESR"),
    ("Lumen", "Lumen LTS"),
    ("Lumen", "Lumen Dev"),
    ("Lumen", "Lumen Developer Edition"),
    ("Lumen", "Lumen RC"),
    ("Lumen", "Lumen Community"),
    ("Lumen", "Lumen Enterprise"),
    ("Lumen", "Lumen Portable"),
    ("Lumen", "Lumen (remove only)"),
    ("Lumen", "Lumen Business"),
    ("Lumen", "Lumen Education"),
    ("Lumen", "Lumen Home"),
    ("Lumen", "Lumen Personal"),
    ("Lumen", "Lumen Standard"),
    ("Lumen", "Lumen Student"),
    ("Lumen", "Lumen Team"),
    ("Lumen", "Lumen Ultimate"),
    ("Lumen", "Lumen Stable"),
    ("Lumen ESR", "Lumen"),
    ("Lumen", "Lumen Extended Support Release"),
    ("Lumen", "Lumen Long Term Support"),
    ("Lumen", "Lumen Lite"),
    ("Lumen", "Lumen Express"),
    ("Lumen", "Lumen Trial"),
    ("Lumen", "Lumen Early Access"),
    ("Lumen", "Lumen Classic"),
    ("Lumen", "Lumen Server"),
    ("Lumen", "Lumen Launcher"),
    // A language as installers write it: with its accents, with a separate mark, in its own script.
    ("Lumen", "Lumen (Français)"),
    ("Lumen", "Lumen (Türkçe)"),
    ("Lumen", "Lumen (Svenska)"),
    ("Lumen", "Lumen (Franc\u{327}ais)"),
    ("Lumen", "Lumen (Tu\u{308}rkc\u{327}e)"),
    ("Lumen", "Lumen (Español)"),
    ("Lumen", "Lumen (Português (Brasil))"),
    ("Lumen", "Lumen (Čeština)"),
    ("Lumen", "Lumen (Norsk bokmål)"),
    ("Lumen", "Lumen (Русский)"),
    ("Lumen", "Lumen (Українська)"),
    ("Lumen", "Lumen (Ελληνικά)"),
    ("Lumen", "Lumen (日本語)"),
    ("Lumen", "Lumen (简体中文)"),
    ("Lumen", "Lumen (繁體中文)"),
    ("Lumen", "Lumen (한국어)"),
    ("Lumen", "Lumen (العربية)"),
    ("Lumen", "Lumen (עברית)"),
    ("Lumen", "Lumen (ไทย)"),
    ("Lumen", "Lumen (Tiếng Việt)"),
    ("Lumen", "Lumen - Turkish"),
    ("Lumen", "Lumen (Swedish)"),
    ("Lumen (Türkçe)", "Lumen (Svenska)"),
    // A language with its region, a locale code, a channel glued to its number, a script's own suffix.
    ("Lumen", "Lumen (Portuguese (Brazil))"),
    ("Lumen", "Lumen (Deutsch (Deutschland))"),
    ("Lumen", "Lumen (English (United States))"),
    ("Lumen", "Lumen (中文(简体))"),
    ("Lumen", "Lumen (sv-SE)"),
    ("Lumen", "Lumen (cs-CZ)"),
    ("Lumen", "Lumen LTSC"),
    ("Lumen", "Lumen Daily"),
    ("Lumen", "Lumen Release Candidate"),
    ("Lumen", "Lumen Public Beta"),
    ("Lumen", "Lumen Home and Student"),
    ("Lumen", "Lumen RC1"),
    ("Lumen", "Lumen 2.0.0-rc.1"),
    ("Lumen", "Lumen Nightly 126.0a1"),
    ("Lumen", "Lumen 日本語版"),
    ("Lumen", "Lumen (हिन्दी)"),
    ("Lumen", "Lumen - Deutsches Sprachpaket"),
    ("Lumen", "Lumen für jdoe"),
    // A service pack, a second release, a hotfix, a channel, the store or the package it came as.
    ("Lumen", "Lumen SP1"),
    ("Lumen", "Lumen 2.0 SP2"),
    ("Lumen", "Lumen Service Pack 2"),
    ("Lumen", "Lumen 2008 R2"),
    ("Lumen", "Lumen Hotfix"),
    ("Lumen", "Lumen Maintenance Release"),
    ("Lumen", "Lumen Early Adopter"),
    ("Lumen", "Lumen Evergreen"),
    ("Lumen", "Lumen (Store)"),
    ("Lumen", "Lumen MSIX"),
    // How it is sold or licensed, and an edition.
    ("Lumen", "Lumen Freeware"),
    ("Lumen", "Lumen Open Source"),
    ("Lumen", "Lumen (Open-Source)"),
    ("Lumen", "Lumen Unlimited"),
    ("Lumen", "Lumen Max"),
    ("Lumen", "Lumen Mini"),
    ("Lumen", "Lumen Core"),
    ("Lumen", "Lumen Secure"),
    ("Lumen", "Lumen Debug"),
    ("Lumen", "Lumen LE"),
    ("Lumen", "Lumen Kids"),
    ("Lumen", "Lumen NFR"),
    ("Lumen", "Lumen Site License"),
    ("Lumen", "Lumen Site Licence"),
    // A company form in the name, with its dots or without.
    ("Lumen", "Lumen Ltd"),
    ("Lumen", "Lumen (Brightway Ltd)"),
    ("Lumen", "Lumen Limited"),
    ("Lumen", "Lumen Inc."),
    ("Lumen", "Lumen LLC"),
    ("Lumen", "Lumen GmbH"),
    ("Lumen", "Lumen AG"),
    ("Lumen", "Lumen Corporation"),
    ("Lumen", "Lumen Co., Ltd."),
    ("Lumen", "Lumen Pty Ltd"),
    ("Lumen", "Lumen S.A."),
    ("Lumen", "Lumen B.V."),
    // 64-bit and 32-bit in Chinese, with the space and without.
    ("Lumen", "Lumen 64位"),
    ("Lumen", "Lumen (64 位)"),
    ("Lumen", "Lumen (32位)"),
    // More languages, in English and in their own spelling.
    ("Lumen", "Lumen (Azerbaijani)"),
    ("Lumen", "Lumen (Azərbaycan)"),
    ("Lumen", "Lumen (Азәрбајҹан)"),
    ("Lumen", "Lumen (Mongolian)"),
    ("Lumen", "Lumen (Монгол)"),
    ("Lumen", "Lumen (Uzbek)"),
    ("Lumen", "Lumen (O'zbek)"),
    ("Lumen", "Lumen (O\u{2018}zbek)"),
    ("Lumen", "Lumen (O\u{2019}zbek)"),
    ("Lumen", "Lumen (O\u{2bb}zbek)"),
    ("Lumen", "Lumen (Ўзбек)"),
    ("Lumen", "Lumen (Swahili)"),
    ("Lumen", "Lumen (Kiswahili)"),
    ("Lumen", "Lumen (Punjabi)"),
    ("Lumen", "Lumen (ਪੰਜਾਬੀ)"),
    ("Lumen", "Lumen (پنجابی)"),
    ("Lumen", "Lumen (Luxembourgish)"),
    ("Lumen", "Lumen (Lëtzebuergesch)"),
    ("Lumen", "Lumen (Scottish Gaelic)"),
    ("Lumen", "Lumen (Gàidhlig)"),
    // Forms of a company that had no row, and those added after the review.
    ("Lumen", "Lumen Corp"),
    ("Lumen", "Lumen Company"),
    ("Lumen", "Lumen Incorporated"),
    ("Lumen", "Lumen LLP"),
    ("Lumen", "Lumen PLC"),
    ("Lumen", "Lumen SAS"),
    ("Lumen", "Lumen S.A.S."),
    ("Lumen", "Lumen SRL"),
    ("Lumen", "Lumen S.r.l."),
    ("Lumen", "Lumen BV"),
    ("Lumen", "Lumen NV"),
    ("Lumen", "Lumen N.V."),
    ("Lumen", "Lumen Pvt. Ltd."),
    ("Lumen", "Lumen Pte. Ltd."),
    ("Lumen", "Lumen GmbH & Co. KG"),
    ("Lumen", "Lumen L.L.C."),
    ("Lumen", "Lumen Co.Ltd."),
    ("Lumen", "Lumen S.p.A."),
    ("Lumen", "Lumen SARL"),
    // 64-bit and 32-bit in Traditional Chinese, and 32-bit with a space.
    ("Lumen", "Lumen (64 位元)"),
    ("Lumen", "Lumen (32 位元)"),
    ("Lumen", "Lumen 64位元"),
    ("Lumen", "Lumen (32 位)"),
    // Spellings in common use, and the word for language after a language.
    ("Lumen", "Lumen (O\u{2bb}zbekcha)"),
    ("Lumen", "Lumen (Ўзбекча)"),
    ("Lumen", "Lumen (Azeri)"),
    ("Lumen", "Lumen (Panjabi)"),
    ("Lumen", "Lumen (Azərbaycan dili)"),
    ("Lumen", "Lumen (Монгол хэл)"),
    // A service pack written apart, and a hotfix in two words.
    ("Lumen", "Lumen SP 1"),
    ("Lumen", "Lumen SP-1"),
    ("Lumen", "Lumen Hot Fix"),
];

/// Removed program, the copy that stays: its own full name is no proof either, read with the words apart as well as joined.
#[cfg(test)]
pub(super) const TWIN_ROWS: &[(&str, &str)] = &[
    ("Lumen Service", "Lumen Service Pack 2"),
    ("Lumen Maintenance", "Lumen Maintenance Release"),
];

/// Removed program, another maker's program that stays: its name holds the removed one's, so that name is asked about; the other's publisher does not matter.
#[cfg(test)]
pub(super) const ANOTHER_MAKER_ROWS: &[(&str, &str)] = &[
    ("Lumen", "Lumen Secure"),
    ("Lumen", "Lumen Core"),
    ("Lumen", "Lumen Max"),
    ("Lumen", "Lumen Mini"),
    ("Lumen", "Lumen Store"),
    ("Lumen", "Lumen Kids"),
    ("Lumen", "Lumen Debug"),
    ("Lumen", "Lumen LE"),
    ("Lumen", "Lumen AG"),
    ("Lumen", "Lumen PLC"),
];

/// Removed program, the program that stays: the removed one's full name is still its own.
#[cfg(test)]
pub(super) const OWN_NAME_ROWS: &[(&str, &str)] = &[
    ("Lumen 2", "Lumen 2.5"),
    ("Lumen Beta", "Lumen"),
    ("Lumen Pro 3", "Lumen 3"),
    ("Lumen 2023", "Lumen 2024"),
    ("Lumen Preview", "Lumen"),
    ("Lumen (de)", "Lumen (en)"),
];

/// Removed program, the program that stays: its name holds every word of the removed one's, so that full name proves nothing and is asked about.
#[cfg(test)]
pub(super) const HELD_NAME_ROWS: &[(&str, &str)] = &[
    ("Lumen", "Lumen.NET"),
    // Another program of the maker's, as a viewer is.
    ("Lumen", "Lumen Viewer"),
    ("Lumen", "Lumen Tools"),
    ("Lumen", "Lumen Runtime"),
    ("Lumen", "Lumen Mobile"),
    ("Lumen", "Lumen Service"),
    ("Lumen", "Lumen License Server"),
    // A product line numbered with R, a tag after digits, a word that only follows a language.
    ("Lumen", "Lumen R7"),
    ("Lumen", "Lumen 2.0r2"),
    ("Lumen", "Lumen Dili"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_name_or_no_publisher_words_is_no_proof() {
        assert!(!names_publisher("HP", &["hp".to_string()]));
        assert!(!names_publisher("Lumen", &[]));
    }

    #[test]
    fn brackets_that_are_no_build_note_keep_their_words_apart() {
        assert_eq!(
            plain_words(&without_build_note("Lumen(tm) Studio")),
            ["lumen", "tm", "studio"]
        );
        assert_eq!(without_build_note("Lumen (x64 de)"), "Lumen");
        assert_eq!(without_build_note("Lumen (Beta)"), "Lumen Beta");
        assert_eq!(without_build_note("Lumen (Pro de-DE)"), "Lumen Pro");
    }

    #[test]
    fn another_version_is_another_program() {
        assert!(!version_is_own(
            "Lumen 2024",
            "Lumen 2023",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 2024",
            "Lumen 2023",
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own("Lumen", "Lumen 2023", true, &[], &[], &[]));
        assert!(version_is_own(
            "Lumen 2023",
            "Lumen 2023",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2023 x64",
            "Lumen 2023",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen2023",
            "Lumen 2023",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own("Lumen", "Lumen 2023", false, &[], &[], &[]));
        assert!(version_is_own("Glide 2.1", "Glide", false, &[], &[], &[]));
        assert!(version_is_own(
            "Glide v2.1",
            "Glide 2.1",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own("Glide 2.1", "Glide", true, &[], &[], &[]));
        assert!(version_is_own(
            "Lumen 2023",
            "Lumen 2023 (64-bit)",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide 2.1",
            "Glide (64-bit)",
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Glide 2.1",
            "Glide 32 bit",
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2.1",
            "Lumen 2.1.0",
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2",
            "Lumen 2.1.3",
            false,
            &[],
            &[],
            &[]
        ));
        assert!(version_is_own(
            "Lumen 2.1.3",
            "Lumen 2.1",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 2",
            "Lumen 2.1.3",
            true,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own(
            "Lumen 2.2",
            "Lumen 2.1.3",
            false,
            &[],
            &[],
            &[]
        ));
        assert!(!version_is_own("Lumen 20", "Lumen 2", false, &[], &[], &[]));
        assert!(version_is_own("Glide x64", "Glide", false, &[], &[], &[]));
        assert!(version_is_own("Glide x64", "Glide", true, &[], &[], &[]));
        assert!(version_is_own("Glide", "Glide", true, &[], &[], &[]));
    }

    #[test]
    fn the_bare_name_another_installed_program_carries_is_not_the_programs() {
        let own = |name: &str, own: &str, others: &[&str]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            version_is_own(name, own, !others.is_empty(), &others, &others, &[])
        };
        // Lumen Pro removed, Lumen installed.
        assert!(!own("Lumen", "Lumen Pro", &["Lumen"]));
        assert!(own("Lumen Pro", "Lumen Pro", &["Lumen"]));
        // Lumen (x64) removed, Lumen (x86) installed.
        assert!(!own("Lumen", "Lumen (x64)", &["Lumen (x86)"]));
        assert!(!own("Lumen x86", "Lumen (x64)", &["Lumen (x86)"]));
        assert!(!own("Lumen 32-bit", "Lumen (x64)", &["Lumen (x86)"]));
        assert!(!own("Lumen x86", "Lumen (64-bit)", &["Lumen (32-bit)"]));
        assert!(own("Lumen x64", "Lumen (x64)", &["Lumen (x86)"]));
        // Lumen 3 removed, Lumen 3.5 installed.
        assert!(!own("Lumen 3.5", "Lumen 3", &["Lumen 3.5"]));
        assert!(!own("Lumen v3.5", "Lumen 3", &["Lumen 3.5"]));
        assert!(own("Lumen 3", "Lumen 3", &["Lumen 3.5"]));
        // Lumen 2023 Pro removed, Lumen 2023 installed.
        assert!(!own("Lumen 2023", "Lumen 2023 Pro", &["Lumen 2023"]));
        assert!(!own("Lumen2023", "Lumen 2023 Pro", &["Lumen 2023"]));
        assert!(own("Lumen 2023 Pro", "Lumen 2023 Pro", &["Lumen 2023"]));
        // Lumen 2023 removed, Lumen 2024 installed: the own version still proves.
        assert!(own("Lumen 2023", "Lumen 2023", &["Lumen 2024"]));
        assert!(own("Lumen 2023 x64", "Lumen 2023", &["Lumen 2024"]));
        assert!(!own("Lumen 2024", "Lumen 2023", &["Lumen 2024"]));
        assert!(!own("Lumen", "Lumen 2023", &["Lumen 2024"]));
        // An architecture the program's own name does not carry says nothing: Glide Studio holds the rest.
        assert!(!own("Glide x64", "Glide", &["Glide Studio"]));
    }

    #[test]
    fn a_name_beside_another_programs_is_read_with_its_architecture_and_version() {
        let own = |name: &str, own: &str, others: &[&str]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            version_is_own(name, own, !others.is_empty(), &others, &others, &[])
        };
        // An architecture the other program's name does not spell out, or one against the program's own.
        assert!(!own("Lumen x86", "Lumen (x64)", &["Lumen"]));
        assert!(!own("Lumen x64", "Lumen Pro", &["Lumen"]));
        assert!(!own("Lumen 2023 x64", "Lumen 2023 Pro", &["Lumen 2023"]));
        assert!(!own("Glide x64", "Glide", &["Glide Studio"]));
        // A version written to another precision.
        assert!(!own("Lumen 3.5", "Lumen 3", &["Lumen 3.5.2"]));
        assert!(!own("Lumen 3.5.1", "Lumen 3", &["Lumen 3.5"]));
        assert!(!own("Lumen 2023.1", "Lumen 2023 Pro", &["Lumen 2023"]));
        // A name another program's name holds is asked about; one no other program has stays the program's.
        assert!(!own("Lumen", "Lumen", &["Lumen Viewer"]));
        assert!(own(
            "Lumen 2023 x64",
            "Lumen 2023 (64-bit)",
            &["Lumen 2023 SDK"]
        ));
        // Every word of "Lumen 2023" stands in the SDK's name, so it is the SDK's as much.
        assert!(!own(
            "Lumen 2023",
            "Lumen 2023 (64-bit)",
            &["Lumen 2023 SDK"]
        ));
        // Any program whose name holds the program's own caps it, an edition or another product.
        assert!(!own(
            "Lumen 2023",
            "Lumen 2023",
            &["Lumen 2024", "Lumen 2023 Studio"]
        ));
        assert!(!own(
            "Lumen 2023",
            "Lumen 2023",
            &["Lumen 2024", "Lumen 2023 Pro"]
        ));
        assert!(!own("Lumen 2.1", "Lumen 2.1", &["Lumen 2.1.0"]));
        assert!(!own("Lumen", "Lumen", &["Lumen (User)"]));
        assert!(!own("Lumen", "Lumen", &["Lumen for jdoe"]));
    }

    #[test]
    fn an_app_id_of_another_installed_program_is_named_another() {
        let others = vec!["Lumen".to_string()];
        assert!(names_another("lumen", "Lumen Pro", &others, &others, &[]));
        assert!(!names_another(
            "lumen pro",
            "Lumen Pro",
            &others,
            &others,
            &[]
        ));
        assert!(!names_another(
            "lumenpro",
            "Lumen Pro",
            &others,
            &others,
            &[]
        ));
        assert!(!names_another("lumen", "Lumen Pro", &[], &[], &[]));
        assert!(!names_another("", "Lumen Pro", &others, &others, &[]));
    }

    #[test]
    fn a_short_word_of_neither_the_program_nor_its_maker_is_strange() {
        let own = ["Tale of Quillmark: Lantern of Hours", "Ox Games"];
        for name in ["hours-pf", "Hours VR", "qt_hours"] {
            assert!(short_strange_word(name, own), "{name}");
        }
        for name in ["Hours", "Tale of Hours", "ox-hours", "hours-de", "hours 2"] {
            assert!(!short_strange_word(name, own), "{name}");
        }
    }

    #[test]
    fn a_folder_name_cut_down_to_one_word_is_found() {
        let w = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        // "Halvern Photo Studio" by Halvern Studio at D:\Photo.
        assert!(cut_to_one_word(
            &w("photo"),
            &w("halvern photo studio"),
            &w("photo")
        ));
        // "Halvern Photo" by Halvern at D:\Photo.
        assert!(cut_to_one_word(
            &w("photo"),
            &w("halvern photo"),
            &w("photo")
        ));
        // "Example Games" by Example at D:\Games.
        assert!(cut_to_one_word(
            &w("games"),
            &w("example games"),
            &w("games")
        ));
        // The whole name, or a name of one word, is not cut down.
        assert!(!cut_to_one_word(
            &w("halvern photo"),
            &w("halvern photo"),
            &w("photo")
        ));
        assert!(!cut_to_one_word(
            &w("photo studio"),
            &w("photo studio"),
            &w("photo studio")
        ));
        assert!(!cut_to_one_word(&w("lumen"), &w("lumen"), &w("lumen")));
        assert!(!cut_to_one_word(&[], &w("halvern photo"), &w("photo")));
        // Another word beside the one left is no word of the name either.
        assert!(cut_to_one_word(
            &w("old games"),
            &w("example games"),
            &w("games")
        ));
        assert!(cut_to_one_word(
            &w("photo studio"),
            &w("halvern photo"),
            &w("photo")
        ));
        assert!(cut_to_one_word(
            &w("photo backup"),
            &w("halvern photo studio"),
            &w("photo")
        ));
        // A publisher word too short to count as a token still makes the name longer.
        assert!(cut_to_one_word(&w("games"), &w("xy games"), &w("games")));
        assert!(!cut_to_one_word(
            &w("halvern photo backup"),
            &w("halvern photo"),
            &w("photo")
        ));
    }

    #[test]
    fn only_the_whole_publisher_or_its_leading_word_proves_a_brand() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        // "Backup Wizard" by Nordlicht Labs: `backup` is a word of the program's name.
        assert!(!brand_names_publisher("backup", &words("nordlicht labs")));
        assert!(!brand_names_publisher("backup", &words("nordlicht backup")));
        assert!(!brand_names_publisher("backup", &words("backupland")));
        assert!(!brand_names_publisher("light", &words("nordlicht labs")));
        assert!(!brand_names_publisher("nord", &words("nordlicht labs")));
        assert!(brand_names_publisher("nordlicht", &words("nordlicht labs")));
        assert!(brand_names_publisher(
            "nordlichtlabs",
            &words("nordlicht labs")
        ));
        // Written apart, with a generic word after it.
        assert!(brand_names_publisher(
            "brightway",
            &words("bright way software")
        ));
        assert!(brand_names_publisher("brightway", &words("brightway")));
        assert!(brand_names_publisher(
            "bright",
            &words("bright way software")
        ));
        assert!(!brand_names_publisher("games", &words("games workshop")));
        // A dotted company form leaves letters behind; a leading "The" is no word of the name.
        assert!(brand_names_publisher("brightway", &words("bright way b v")));
        // "Bright Way GmbH & Co. KG" as `company_words` leaves it.
        assert!(brand_names_publisher("brightway", &words("bright way kg")));
        assert!(brand_names_publisher("nordlicht", &words("the nordlicht")));
        assert!(!brand_names_publisher(
            "backup",
            &words("the nordlicht backup")
        ));
    }

    #[test]
    fn a_publisher_written_apart_carries_the_brand_joined() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        assert!(carries_joined(&words("bright way software"), "brightway"));
        assert!(carries_joined(&words("the bright way"), "brightway"));
        assert!(carries_joined(&words("brightway software"), "brightway"));
        assert!(carries_joined(&words("brightwaysoft"), "brightway"));
        assert!(!carries_joined(&words("halvern notes"), "brightway"));
        assert!(!carries_joined(&words("bright day software"), "brightway"));
        assert!(!carries_joined(&words("casanova player"), "nova"));
        assert!(!carries_joined(&[], "brightway"));
    }

    #[test]
    fn an_uninstaller_or_icon_tells_where_another_program_is() {
        let own = vec![r"c:\program files\lumen\uninst.exe".to_string()];
        let quill = r"c:\program files\lumen\plugins\quill\uninst.exe";
        assert!(file_tells_folder(quill, &own, false));
        assert!(file_tells_folder(
            r"c:\program files\lumen\plugins\quill\quill.ico",
            &own,
            false
        ));
        // The removed program's own uninstaller, repeated by another entry, says nothing.
        assert!(!file_tells_folder(
            r"c:\program files\lumen\uninst.exe",
            &own,
            false
        ));
        // Nor does a program of Windows, a bare name or a file at a drive's root.
        assert!(!file_tells_folder(
            r"c:\windows\system32\msiexec.exe",
            &own,
            true
        ));
        assert!(!file_tells_folder("msiexec.exe", &own, false));
        assert!(!file_tells_folder(r"d:\uninst.exe", &own, false));
    }

    #[test]
    fn a_twin_installed_caps_the_programs_own_name() {
        let own = |name: &str, own: &str, others: &[&str]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            version_is_own(name, own, !others.is_empty(), &others, &others, &[])
        };
        // One copy per user and one per machine.
        assert!(!own("Lumen", "Lumen", &["Lumen"]));
        assert!(!own("lumen", "Lumen", &["Lumen"]));
        assert!(!own("Lumen", "Lumen", &["Lumen 5.2"]));
        assert!(!own("Lumen 2023", "Lumen 2023", &["Lumen 2023 (x64)"]));
        // A version or architecture the other copy lacks still sets the program apart.
        assert!(own("Lumen 2023", "Lumen 2023", &["Lumen 2024"]));
        assert!(own("Lumen x64", "Lumen (x64)", &["Lumen (x86)"]));
        // Another product whose name holds the name caps it, as an edition does.
        assert!(!own("Lumen", "Lumen", &["Lumen Studio"]));
        assert!(!own("Lumen", "Lumen", &["Lumen Pro"]));
        assert!(own("Lumen", "Lumen", &[]));
    }

    /// Is `name` the removed program `own`'s, beside the installed `others`, all by Brightway?
    fn own_beside(name: &str, own: &str, others: &[&str]) -> bool {
        let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
        let publisher = vec!["brightway".to_string()];
        version_is_own(name, own, !others.is_empty(), &others, &others, &publisher)
    }

    #[test]
    fn another_copy_whose_name_is_not_nearly_equal_takes_the_proof() {
        let still: Vec<_> = OTHER_COPY_ROWS
            .iter()
            .filter(|(removed, stays)| own_beside("Lumen", removed, &[stays]))
            .collect();
        let lost: Vec<_> = OWN_NAME_ROWS
            .iter()
            .filter(|(removed, stays)| !own_beside(removed, removed, &[stays]))
            .collect();
        let held: Vec<_> = HELD_NAME_ROWS
            .iter()
            .filter(|(removed, stays)| own_beside(removed, removed, &[stays]))
            .collect();
        let proves: Vec<_> = TWIN_ROWS
            .iter()
            .filter(|(removed, stays)| own_beside(removed, removed, &[stays]))
            .collect();
        // Another maker's program: in `others`, not in `kin`.
        let publisher = vec!["brightway".to_string()];
        let kept: Vec<_> = ANOTHER_MAKER_ROWS
            .iter()
            .filter(|(removed, stays)| {
                let others = vec![stays.to_string()];
                version_is_own(removed, removed, true, &others, &[], &publisher)
            })
            .collect();
        assert!(
            still.is_empty()
                && lost.is_empty()
                && held.is_empty()
                && proves.is_empty()
                && kept.is_empty(),
            "Brightway\\Lumen still proves: {still:?}; no longer their own: {lost:?}; still their own though another name holds it: {held:?}; still proves beside its copy: {proves:?}; still proves beside another maker's: {kept:?}"
        );
        // A word that counted before counts for another maker's program still.
        // Lumen.NET holds `Lumen`, a full stop cutting the words.
        assert!(!own_beside("Lumen", "Lumen", &["Lumen.NET"]));
        // Every word of the name stands in the other program's name.
        let others = vec!["Lumen (de)".to_string()];
        assert!(names_another("Lumen", "Lumen (en)", &others, &others, &[]));
        assert!(names_another(
            "Lumen",
            "Lumen Pro",
            &["Lumen Home".to_string()],
            &["Lumen Home".to_string()],
            &[]
        ));
        assert!(!names_another(
            "Lumen Pro",
            "Lumen Pro",
            &["Lumen Home".to_string()],
            &["Lumen Home".to_string()],
            &[]
        ));
        assert!(!names_another(
            "Lumen Studio",
            "Lumen",
            &["Lumen Viewer".to_string()],
            &["Lumen Viewer".to_string()],
            &[]
        ));
    }

    #[test]
    fn every_other_copy_row_holds_by_the_rule_alone() {
        // The rule alone: the folder `Lumen`, and the removed program's name in one small word wherever its full name is asked about.
        let publisher = vec!["brightway".to_string()];
        let high = |folder: &str, removed: &str, stays: &str| {
            let others = vec![stays.to_string()];
            version_is_own(folder, removed, true, &others, &others, &publisher)
        };
        let mut wrong = Vec::new();
        for (removed, stays) in OTHER_COPY_ROWS {
            if high("Lumen", removed, stays) {
                wrong.push(("Lumen".to_string(), removed, stays));
            }
            let small = squash(removed);
            if !high(removed, removed, stays) && high(&small, removed, stays) {
                wrong.push((small, removed, stays));
            }
        }
        assert_eq!(OTHER_COPY_ROWS.len(), 181);
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_name_made_of_edition_words_alone_keeps_its_own_full_name() {
        // Its own full name stays its own beside other programs.
        assert!(own_beside("Team", "Team", &["Lumen"]));
        assert!(!own_beside("Team", "Team", &["Team Viewer"]));
        assert!(own_beside("Studio Home", "Studio Home", &["Studio"]));
        assert!(own_beside("Studio Home", "Studio Home", &["Studio Pro"]));
        // A second copy of it is still known as one.
        assert!(!own_beside("Team", "Team", &["Team (User)"]));
        assert!(!own_beside("Home", "Home", &["Home x64"]));
        // Accents on both sides, precomposed or with a separate mark.
        assert!(!own_beside(
            "Lumen (Français)",
            "Lumen (Français)",
            &["Lumen (Franc\u{327}ais)"]
        ));
        assert!(!own_beside("Lume\u{301}n", "Lume\u{301}n", &["Lumén (de)"]));
    }

    #[test]
    fn a_copy_named_by_its_publisher_alone_or_a_namesake_of_another_publisher() {
        let lumen_labs = vec!["lumen".to_string(), "labs".to_string()];
        let brightway = vec!["brightway".to_string()];
        let own = |name: &str, own: &str, others: &[&str], kin: &[&str], publisher: &[String]| {
            let others: Vec<String> = others.iter().map(|o| o.to_string()).collect();
            let kin: Vec<String> = kin.iter().map(|o| o.to_string()).collect();
            version_is_own(name, own, true, &others, &kin, publisher)
        };
        // "Lumen" by Lumen Labs, once per user and once per machine: the name is asked about.
        assert!(!own("Lumen", "Lumen", &["Lumen"], &["Lumen"], &lumen_labs));
        assert!(!own(
            "Lumen",
            "Lumen",
            &["Lumen (64-bit)"],
            &["Lumen (64-bit)"],
            &lumen_labs
        ));
        // The publisher of a program whose name holds the name does not matter.
        assert!(!own(
            "Lumen",
            "Lumen (x64)",
            &["Lumen Viewer"],
            &[],
            &brightway
        ));
        assert!(!own(
            "Lumen",
            "Brightway Lumen",
            &["Lumen Viewer"],
            &[],
            &brightway
        ));
        assert!(!own(
            "Lumen",
            "Lumen (x64)",
            &["Lumen Viewer"],
            &["Lumen Viewer"],
            &brightway
        ));
        // The own full name, the publisher's words aside, stays the program's.
        assert!(own(
            "Lumen 2",
            "Brightway Lumen 2",
            &["Brightway Lumen 2.5"],
            &["Brightway Lumen 2.5"],
            &brightway
        ));
        assert!(own(
            "Brightway Lumen 2",
            "Brightway Lumen 2",
            &["Brightway Lumen 2.5"],
            &["Brightway Lumen 2.5"],
            &brightway
        ));
        // ... unless a copy carries it: Brightway Lumen beside Lumen.
        assert!(!own(
            "Lumen",
            "Brightway Lumen",
            &["Lumen"],
            &["Lumen"],
            &brightway
        ));
        // Two letters that are a word of a name are no language.
        for other in ["Lumen AI", "Lumen Go", "Lumen VR"] {
            assert!(
                !own("Lumen", "Lumen", &[other], &[other], &brightway),
                "{other}"
            );
        }
    }

    /// The removed program's words of note, its name, the installed program, its publisher, and whether that one is a namesake.
    type NamesakeRow<'a> = (Vec<String>, &'a str, &'a str, Option<&'a str>, bool);

    #[test]
    fn a_namesake_is_found_without_accents_and_by_the_words_of_a_name_that_has_no_other() {
        let words = |w: &[&str]| -> Vec<String> { w.iter().map(|w| w.to_string()).collect() };
        let rows: &[NamesakeRow] = &[
            (words(&["lumén"]), "Lumén", "Lumen Viewer", None, true),
            (words(&["lumen"]), "Lumen", "Lumén Studio", None, true),
            (
                words(&["lumen"]),
                "Lumen",
                "Lume\u{301}n Viewer",
                None,
                true,
            ),
            (words(&["lumen"]), "Lumen", "LUMÉN", None, true),
            (words(&["team"]), "Team", "Team Viewer", None, true),
            // Names whose words are all short or common: the words as they stand.
            (words(&[]), "Go", "Go Studio", None, true),
            (words(&[]), "VR", "VR Studio", Some("Brightway"), true),
            (words(&[]), "Go", "Brightway Tools", Some("Go"), true),
            // Three letters, one of them with an accent, joined to another word.
            (words(&["zoé"]), "Zoé", "ZoéStudio", None, true),
            (words(&["zoe"]), "Zoe", "Overzoeker", None, false),
            // A short name is found by whole words only, never inside another word.
            (words(&[]), "Go", "Google Chrome", None, false),
            (words(&[]), "VR", "Overdrive", None, false),
            (words(&["lumen"]), "Lumen", "Quillmark", None, false),
        ];
        let wrong: Vec<_> = rows
            .iter()
            .filter(|(tokens, name, other, publisher, want)| {
                carries_name(tokens, name, other, *publisher) != *want
            })
            .map(|(_, name, other, publisher, want)| (name, other, publisher, want))
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
        assert_eq!(
            plain_words("Lume\u{301}n (x64) 2.1"),
            ["lumen", "x64", "2", "1"]
        );
        assert_eq!(plain_words("Go"), ["go"]);
        assert_eq!(fold("Français"), "francais");
        assert_eq!(fold("Franc\u{327}ais"), "francais");
        assert_eq!(fold("TÜRKÇE"), "turkce");
        assert_eq!(fold("Tiếng Việt"), "tieng viet");
        assert_eq!(fold("Ελληνικά"), fold("ΕΛΛΗΝΙΚΆ"));
        assert_eq!(fold("Straße"), "strasse");
    }

    /// Is `folder` the removed program's own name (High) beside `installed`, by Brightway as it is or by another publisher?
    fn grade_beside(folder: &str, removed: &str, installed: &[&str], same_publisher: bool) -> bool {
        let others: Vec<String> = installed.iter().map(|o| o.to_string()).collect();
        let kin: &[String] = if same_publisher { &others } else { &[] };
        let publisher = vec!["brightway".to_string()];
        version_is_own(folder, removed, true, &others, kin, &publisher)
    }

    /// Folder, removed program, the programs installed beside it, whether they are by its publisher, and whether the folder's name is its own (High) or asked about (Medium).
    type HeldRow<'a> = (&'a str, &'a str, &'a [&'a str], bool, bool);

    #[test]
    fn a_name_another_installed_program_holds_proves_nothing() {
        let (mine, theirs, high, medium) = (true, false, true, false);
        let rows: &[HeldRow] = &[
            ("Lumen", "Lumen", &["Lumen Viewer"], mine, medium),
            ("Lumen", "Lumen", &["Lumen Studio"], mine, medium),
            ("Lumen", "Lumen", &["Lumen.NET"], mine, medium),
            ("Lumen", "Lumen", &["LumenStudio"], mine, medium),
            ("Lumen", "Lumen", &["Lumen AI"], mine, medium),
            ("Lumen", "Lumen", &["Lumenary"], mine, high),
            ("Team", "Team", &["Team Viewer"], mine, medium),
            ("Studio Home", "Studio Home", &["Studio Pro"], mine, high),
            ("Lumen Studio", "Lumen Studio", &["Lumen"], mine, high),
            (
                "Brightway Lumen",
                "Brightway Lumen",
                &["Lumen ESR"],
                mine,
                medium,
            ),
            ("Lumen 2", "Lumen 2", &["Lumen 2.5"], mine, high),
            // An architecture the removed program's own name does not carry says nothing of it.
            ("Lumen x64", "Lumen", &["Lumen"], mine, medium),
            ("Lumen x64", "Lumen", &["Lumen ESR"], mine, medium),
            ("Lumen x64", "Lumen", &["Lumen Viewer"], mine, medium),
            ("Lumen x64", "Lumen (x64)", &["Lumen (x86)"], mine, high),
            // A number written onto a name is a word of its own; the other program's publisher does not matter.
            ("Lumen", "Lumen", &["Lumen2"], mine, medium),
            ("Lumen", "Lumen", &["Lumen 2"], mine, medium),
            ("Lumen", "Lumen (x64)", &["Lumen Viewer"], theirs, medium),
            // The name joined in one small word, as many folders carry it.
            (
                "lumenviewer",
                "Lumen Viewer",
                &["Lumen Viewer"],
                mine,
                medium,
            ),
            (
                "lumenviewer",
                "Lumen Viewer",
                &["Lumen Viewer ESR"],
                mine,
                medium,
            ),
            (
                "Lumen Viewer",
                "Lumen Viewer",
                &["Lumenviewer Beta"],
                mine,
                medium,
            ),
            ("lumen2023", "Lumen 2023", &["Lumen 2023 ESR"], mine, medium),
            ("lumenpdf", "Lumen PDF", &["Lumen PDF Pro"], mine, medium),
            (
                "brightwaylumen",
                "Brightway Lumen",
                &["Lumen"],
                mine,
                medium,
            ),
            // The same word with its capitals elsewhere, and another word between it and the number.
            (
                "PdfViewer 2",
                "PdfViewer 2",
                &["Pdfviewer SP1 2"],
                mine,
                medium,
            ),
            (
                "eLumen R2",
                "eLumen R2",
                &["Elumen 64-bit R2"],
                mine,
                medium,
            ),
            (
                "LumenStudio 2",
                "LumenStudio 2",
                &["Lumenstudio ESR 2"],
                mine,
                medium,
            ),
            // A copy that holds the name as it is written, as a twin did.
            (
                "brightwaylumen",
                "brightwaylumen",
                &["brightwaylumen pro"],
                mine,
                medium,
            ),
            ("Lumen 2.1", "Lumen 2.1", &["Lumen 21"], mine, medium),
        ];
        let wrong: Vec<_> = rows
            .iter()
            .filter(|(folder, removed, installed, same_publisher, high)| {
                grade_beside(folder, removed, installed, *same_publisher) != *high
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_folder_inside_another_programs_install_folder_is_no_proof() {
        let others = vec![r"c:\program files\brightway\lumen 2024".to_string()];
        let inside = r"c:\program files\brightway\lumen 2024\plugins";
        assert!(inside_other_install(inside, &[], &others));
        assert!(inside_other_install(
            r"c:\program files\brightway\lumen 2024",
            &[],
            &others
        ));
        assert!(!inside_other_install(
            r"c:\program files\brightway\lumen 2023",
            &[],
            &others
        ));
        assert!(!inside_other_install(
            r"c:\program files\brightway\lumen 20245",
            &[],
            &others
        ));
        // The program's own recorded folder inside the other's stays its own.
        let host = vec![r"c:\host".to_string()];
        assert!(!inside_other_install(
            r"c:\host\plugins\x\data",
            &[r"c:\host\plugins\x".to_string()],
            &host
        ));
        assert!(inside_other_install(
            r"c:\host\other",
            &[r"c:\host\plugins\x".to_string()],
            &host
        ));
        assert!(inside_other_install(
            r"c:\host\x",
            &[r"c:\host".to_string()],
            &host
        ));
    }

    #[test]
    fn a_path_with_doubled_separators_is_read_as_windows_reads_it() {
        assert_eq!(
            single_separators(r"c:\\program files\\lumen studio\\x.exe"),
            r"c:\program files\lumen studio\x.exe"
        );
        assert_eq!(
            single_separators(r"c:\program files\\\lumen"),
            r"c:\program files\lumen"
        );
        assert_eq!(single_separators(r"\\host\share\\a"), r"\\host\share\a");
        assert_eq!(single_separators(r"\\\\host\\share"), r"\\host\share");
        assert_eq!(single_separators(r"\\?\c:\a\\b"), r"\\?\c:\a\b");
        assert_eq!(single_separators(r"c:\a\b"), r"c:\a\b");
        // Such a path inside another program's folder is inside it.
        let others = vec![r"c:\program files\brightway\lumen studio".to_string()];
        let doubled = r"c:\\program files\\brightway\\lumen studio\\studio.exe";
        assert!(inside_other_install(
            &single_separators(doubled),
            &[],
            &others
        ));
    }

    #[test]
    fn a_piece_of_the_publishers_name_is_no_proof() {
        let words = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
        let example = words("example games");
        assert!(!names_publisher("Games", &example));
        assert!(!names_publisher("Game", &example));
        assert!(!names_publisher("Exam", &example));
        assert!(names_publisher("Example", &example));
        assert!(names_publisher("Example Games", &example));
        assert!(names_publisher("ExampleGames", &example));
        let generic = words("games workshop");
        assert!(!names_publisher("Games", &generic));
        assert!(names_publisher("Games Workshop", &generic));
        assert!(names_publisher("Belko", &words("belko software")));
        assert!(names_publisher("BelkoSoftware", &words("belko software")));
    }
}
