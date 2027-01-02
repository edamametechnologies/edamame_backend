//! One name for a folder on Windows, macOS and Linux, and the matcher of the
//! folder allow list.
//!
//! A device reports the folders its AI agents used, an administrator allows
//! folders with rules, and the two are compared here. Everything in this module
//! is text: nothing touches the file system. Links, short (8.3) names and the
//! home of the account are resolved on the device before a folder is reported.
//!
//! The canonical name of a folder:
//! - `/` separates names, on Windows too;
//! - the home of the account that ran the agent is `~`;
//! - a Windows drive is upper case (`C:/Work`), a network folder is
//!   `//server/share/...`, the `\\?\` prefix is dropped;
//! - macOS `/private/tmp`, `/private/var` and `/private/etc` are `/tmp`, `/var`
//!   and `/etc`;
//! - `.`, `..`, doubled and trailing slashes are resolved;
//! - letters with accents are in the composed form (Unicode NFC).
//!
//! A rule is written the same way, may name the home by the variable of its
//! system (`%USERPROFILE%`, `$HOME`, ...), and has two wildcards:
//! - `*` stands for any run of characters inside one name, an empty run
//!   included, never for a missing name;
//! - `**` as a whole name stands for any number of names, none included.
//!
//! A rule allows the folder it names and everything below it. Case is ignored
//! on Windows and macOS and counts on Linux.
//!
//! `vectors/ai-folder-match-vectors.json` is the reference: every other
//! implementation of these names runs the same file.

use std::fmt;

use unicode_normalization::UnicodeNormalization;

/// The longest canonical folder or rule, in Unicode characters.
pub const MAX_FOLDER_CHARACTERS: usize = 512;

/// The longest text looked at. A canonical name may be shorter than what was
/// typed (doubled slashes, a variable), so the text itself is only bounded to
/// keep the work bounded.
const MAX_TEXT_BYTES: usize = 64 * 1024;

/// The system a folder belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FolderSystem {
    Windows,
    Macos,
    Linux,
}

impl FolderSystem {
    const ALL: [Self; 3] = [Self::Windows, Self::Macos, Self::Linux];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|system| system.as_str() == name.trim())
    }

    /// The system this build runs on, `None` where no agent is followed
    /// (phones and tablets).
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "windows") {
            Some(Self::Windows)
        } else if cfg!(target_os = "macos") {
            Some(Self::Macos)
        } else if cfg!(target_os = "linux") {
            Some(Self::Linux)
        } else {
            None
        }
    }

    fn ignores_case(&self) -> bool {
        !matches!(self, Self::Linux)
    }

    fn index(&self) -> usize {
        match self {
            Self::Windows => 0,
            Self::Macos => 1,
            Self::Linux => 2,
        }
    }
}

impl fmt::Display for FolderSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a text is no folder and no rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FolderRefusal {
    /// Nothing was given.
    Empty,
    /// A line break, a tab or another control character.
    ControlCharacter,
    /// It does not start at the home, at a root, at a drive or at a server.
    Relative,
    /// `..` above the home, or after a wildcard: the name alone cannot tell
    /// which folder is meant.
    Parent,
    /// A variable this list does not know.
    UnknownVariable,
    /// Longer than [`MAX_FOLDER_CHARACTERS`].
    TooLong,
}

impl FolderRefusal {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::ControlCharacter => "control_character",
            Self::Relative => "relative",
            Self::Parent => "parent",
            Self::UnknownVariable => "unknown_variable",
            Self::TooLong => "too_long",
        }
    }
}

impl fmt::Display for FolderRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for FolderRefusal {}

/// Where a name starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    /// Anywhere: a rule that starts with `**`.
    Anywhere,
    /// `~`
    Home,
    /// `/`
    Top,
    /// `//server`
    Network,
    /// `C:/`
    Drive(char),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    root: Root,
    names: Vec<String>,
}

impl Place {
    fn render(&self) -> String {
        let body = self.names.join("/");
        match self.root {
            Root::Anywhere => body,
            Root::Home if self.names.is_empty() => "~".to_string(),
            Root::Home => format!("~/{body}"),
            Root::Top => format!("/{body}"),
            Root::Network => format!("//{body}"),
            Root::Drive(letter) => format!("{letter}:/{body}"),
        }
    }
}

/// The variables of Windows a rule may start with, lower case.
const WINDOWS_VARIABLES: [(&str, &str); 5] = [
    ("%userprofile%", "~"),
    ("%appdata%", "~/AppData/Roaming"),
    ("%localappdata%", "~/AppData/Local"),
    ("%temp%", "~/AppData/Local/Temp"),
    ("%programdata%", "C:/ProgramData"),
];

/// The variables of Linux a rule may start with, by their default value. Their
/// case counts.
const LINUX_VARIABLES: [(&str, &str); 4] = [
    ("$XDG_CONFIG_HOME", "~/.config"),
    ("$XDG_DATA_HOME", "~/.local/share"),
    ("$XDG_STATE_HOME", "~/.local/state"),
    ("$XDG_CACHE_HOME", "~/.cache"),
];

/// The first name of `text` and the rest with its slash.
fn split_first(text: &str) -> (&str, &str) {
    match text.find('/') {
        Some(at) => text.split_at(at),
        None => (text, ""),
    }
}

fn drive_letter(name: &str) -> Option<char> {
    let mut chars = name.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(letter), Some(':'), None) if letter.is_ascii_alphabetic() => {
            Some(letter.to_ascii_uppercase())
        }
        _ => None,
    }
}

/// `text` without the prefixes that turn off Windows' own reading of a path:
/// `//?/C:/x`, `//./C:/x` and `//?/UNC/server/share`. A volume that has no
/// letter keeps its name.
fn without_device_prefix(text: String) -> String {
    let Some(rest) = text
        .strip_prefix("//?/")
        .or_else(|| text.strip_prefix("//./"))
    else {
        return text;
    };
    let (first, tail) = split_first(rest);
    if first.eq_ignore_ascii_case("UNC") && !tail.is_empty() {
        return format!("/{tail}");
    }
    if drive_letter(first).is_some() {
        return rest.to_string();
    }
    text
}

/// `text` with the variable it starts with replaced.
fn without_variable(text: String, system: FolderSystem) -> Result<String, FolderRefusal> {
    let (first, tail) = split_first(&text);
    let value = if system == FolderSystem::Windows && is_windows_variable(first) {
        let name = first.to_lowercase();
        WINDOWS_VARIABLES
            .iter()
            .find(|(variable, _)| *variable == name)
            .map(|(_, value)| *value)
    } else if first == "$HOME" {
        Some("~")
    } else if first.starts_with('$') {
        LINUX_VARIABLES
            .iter()
            .filter(|_| system == FolderSystem::Linux)
            .find(|(variable, _)| *variable == first)
            .map(|(_, value)| *value)
    } else {
        return Ok(text);
    };
    match value {
        Some(value) => Ok(format!("{value}{tail}")),
        None => Err(FolderRefusal::UnknownVariable),
    }
}

/// `%NAME%`
fn is_windows_variable(name: &str) -> bool {
    name.strip_prefix('%')
        .and_then(|rest| rest.strip_suffix('%'))
        .is_some_and(|inner| !inner.contains('%'))
}

fn only_stars(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c == '*')
}

/// A run of stars inside a name reads as one.
fn single_stars(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c != '*' || !out.ends_with('*') {
            out.push(c);
        }
    }
    out
}

/// The canonical form of a folder, or of a rule (`rule`): in a folder's name a
/// star or a dollar is a character like another.
fn canonical(text: &str, system: FolderSystem, rule: bool) -> Result<Place, FolderRefusal> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(FolderRefusal::TooLong);
    }
    let text = if rule {
        text.trim_matches([' ', '\t', '\r', '\n'])
    } else {
        text
    };
    if text.is_empty() {
        return Err(FolderRefusal::Empty);
    }
    if text.chars().any(|c| c.is_ascii_control()) {
        return Err(FolderRefusal::ControlCharacter);
    }
    let mut text: String = text.nfc().collect();
    if system == FolderSystem::Windows {
        text = without_device_prefix(text.replace('\\', "/"));
    }
    if rule {
        text = without_variable(text, system)?;
    }

    let (first, tail) = split_first(&text);
    // Names of a root that `..` never leaves: a server and its share.
    let mut fixed = 0;
    let (root, body) = if system == FolderSystem::Windows && drive_letter(first).is_some() {
        let letter = drive_letter(first).ok_or(FolderRefusal::Relative)?;
        (Root::Drive(letter), tail.to_string())
    } else if system == FolderSystem::Windows && text.starts_with("//") {
        if text.chars().all(|c| c == '/') {
            return Err(FolderRefusal::Relative);
        }
        fixed = 2;
        (Root::Network, text.clone())
    } else if system != FolderSystem::Windows && text.starts_with('/') {
        (Root::Top, text.clone())
    } else if first == "~" {
        (Root::Home, tail.to_string())
    } else if rule
        && only_stars(first)
        && (first.len() > 1 || tail.chars().all(|character| character == '/'))
    {
        (Root::Anywhere, format!("**{tail}"))
    } else {
        return Err(FolderRefusal::Relative);
    };

    let mut names: Vec<String> = Vec::new();
    for name in body.split('/') {
        match name {
            "" | "." => {}
            ".." => {
                if names.is_empty() && matches!(root, Root::Home | Root::Anywhere) {
                    return Err(FolderRefusal::Parent);
                }
                if names.len() <= fixed {
                    continue;
                }
                if rule && names.last().is_some_and(|last| last.contains('*')) {
                    return Err(FolderRefusal::Parent);
                }
                names.pop();
            }
            _ if rule && name.len() > 1 && only_stars(name) => {
                if names.last().is_none_or(|last| last != "**") {
                    names.push("**".to_string());
                }
            }
            _ if rule => names.push(single_stars(name)),
            _ => names.push(name.to_string()),
        }
    }
    if system == FolderSystem::Macos
        && root == Root::Top
        && names.len() >= 2
        && fold(&names[0]) == "private"
        && matches!(fold(&names[1]).as_str(), "tmp" | "var" | "etc")
    {
        names.remove(0);
    }
    let place = Place { root, names };
    if place.render().chars().count() > MAX_FOLDER_CHARACTERS {
        return Err(FolderRefusal::TooLong);
    }
    Ok(place)
}

/// Characters whose simple case folding (Unicode's CaseFolding.txt, statuses C
/// and S) is not their lower case: first and last of the run, and the folding
/// of the first.
const FOLDED_OTHERWISE: [(u32, u32, u32); 26] = [
    (0x00B5, 0x00B5, 0x03BC),
    (0x017F, 0x017F, 0x0073),
    (0x0345, 0x0345, 0x03B9),
    (0x03C2, 0x03C2, 0x03C3),
    (0x03D0, 0x03D0, 0x03B2),
    (0x03D1, 0x03D1, 0x03B8),
    (0x03D5, 0x03D5, 0x03C6),
    (0x03D6, 0x03D6, 0x03C0),
    (0x03F0, 0x03F0, 0x03BA),
    (0x03F1, 0x03F1, 0x03C1),
    (0x03F5, 0x03F5, 0x03B5),
    (0x13A0, 0x13EF, 0x13A0),
    (0x13F0, 0x13F5, 0x13F0),
    (0x13F8, 0x13FD, 0x13F0),
    (0x1C80, 0x1C80, 0x0432),
    (0x1C81, 0x1C81, 0x0434),
    (0x1C82, 0x1C82, 0x043E),
    (0x1C83, 0x1C83, 0x0441),
    (0x1C84, 0x1C84, 0x0442),
    (0x1C85, 0x1C85, 0x0442),
    (0x1C86, 0x1C86, 0x044A),
    (0x1C87, 0x1C87, 0x0463),
    (0x1C88, 0x1C88, 0xA64B),
    (0x1E9B, 0x1E9B, 0x1E61),
    (0x1FBE, 0x1FBE, 0x03B9),
    (0xAB70, 0xABBF, 0x13A0),
];

/// One character folded to one character: two names that differ in case only
/// fold to the same text. A character whose folding takes several characters
/// stays as it is, so a sharp s is not two letters.
fn fold_char(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_lowercase();
    }
    let code = u32::from(c);
    if let Some((first, _, folded)) = FOLDED_OTHERWISE
        .iter()
        .find(|(first, last, _)| (*first..=*last).contains(&code))
    {
        return char::from_u32(folded + (code - first)).unwrap_or(c);
    }
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(single), None) => single,
        _ => c,
    }
}

fn fold(text: &str) -> String {
    text.chars().map(fold_char).collect()
}

fn compared(names: &[String], system: FolderSystem) -> Vec<String> {
    if system.ignores_case() {
        names.iter().map(|name| fold(name)).collect()
    } else {
        names.to_vec()
    }
}

/// A folder by its canonical name, ready to be compared with many rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalFolder {
    system: FolderSystem,
    text: String,
    root: Root,
    /// The names as they are compared: folded where case is ignored.
    names: Vec<String>,
}

impl CanonicalFolder {
    /// The canonical name of `path`, a folder of `system`, home written as `~`
    /// or not. A folder without one matches no rule and is not reported.
    pub fn parse(path: &str, system: FolderSystem) -> Result<Self, FolderRefusal> {
        Ok(Self::of(canonical(path, system, false)?, system))
    }

    /// The canonical name of the real path `path`, given `home`, the home of
    /// the account that ran the agent: a folder below it is written from `~`,
    /// another account's home keeps its whole path. A home that is empty, not
    /// absolute, or a root, is no home.
    pub fn parse_with_home(
        path: &str,
        home: &str,
        system: FolderSystem,
    ) -> Result<Self, FolderRefusal> {
        let folder = canonical(path, system, false)?;
        let Ok(home) = canonical(home, system, false) else {
            return Ok(Self::of(folder, system));
        };
        let below = !home.names.is_empty()
            && home.root != Root::Home
            && home.root == folder.root
            && folder.names.len() >= home.names.len()
            && compared(&folder.names[..home.names.len()], system) == compared(&home.names, system);
        if !below {
            return Ok(Self::of(folder, system));
        }
        Ok(Self::of(
            Place {
                root: Root::Home,
                names: folder.names[home.names.len()..].to_vec(),
            },
            system,
        ))
    }

    fn of(place: Place, system: FolderSystem) -> Self {
        Self {
            system,
            text: place.render(),
            root: place.root,
            names: compared(&place.names, system),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn system(&self) -> FolderSystem {
        self.system
    }
}

impl fmt::Display for CanonicalFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// One name of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NamePattern {
    Exact(String),
    /// Text around stars: how the name begins, what follows in order, and how
    /// it ends.
    Stars {
        begins: String,
        holds: Vec<String>,
        ends: String,
    },
}

impl NamePattern {
    fn new(name: &str) -> Self {
        let mut parts: Vec<String> = name.split('*').map(str::to_string).collect();
        if parts.len() < 2 {
            return Self::Exact(name.to_string());
        }
        let begins = parts.remove(0);
        let ends = parts.pop().unwrap_or_default();
        Self::Stars {
            begins,
            holds: parts,
            ends,
        }
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(exact) => exact == name,
            Self::Stars {
                begins,
                holds,
                ends,
            } => {
                let Some(mut rest) = name
                    .strip_prefix(begins.as_str())
                    .and_then(|rest| rest.strip_suffix(ends.as_str()))
                else {
                    return false;
                };
                // The leftmost place of each part leaves the most to the next
                // ones: nothing is ever tried again.
                holds
                    .iter()
                    .all(|part| match rest.split_once(part.as_str()) {
                        Some((_, after)) => {
                            rest = after;
                            true
                        }
                        None => false,
                    })
            }
        }
    }
}

/// A rule read for one system.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern {
    root: Root,
    /// The runs of names between the `**`: the first stands at the root, each
    /// other one anywhere after the one before it.
    runs: Vec<Vec<NamePattern>>,
    everything: bool,
}

impl Pattern {
    fn new(place: &Place, system: FolderSystem) -> Self {
        let mut runs = vec![Vec::new()];
        for name in compared(&place.names, system) {
            if name == "**" {
                runs.push(Vec::new());
            } else if let Some(run) = runs.last_mut() {
                run.push(NamePattern::new(&name));
            }
        }
        // The roots everything lies below. The other drives of Windows hold no
        // home.
        let widest = matches!(place.root, Root::Anywhere | Root::Top | Root::Drive('C'));
        let named: Vec<&String> = place.names.iter().filter(|name| *name != "**").collect();
        let everything = widest
            && match named.as_slice() {
                [] => true,
                [only] => *only == "*",
                _ => false,
            };
        Self {
            root: place.root,
            runs,
            everything,
        }
    }

    fn allows(&self, folder: &CanonicalFolder) -> bool {
        // The home is a folder below the root (below the system drive on
        // Windows), written from `~` only so that one rule serves every
        // account: a rule that allows everything allows it too.
        if self.everything && folder.root == Root::Home {
            return true;
        }
        if self.root != Root::Anywhere && self.root != folder.root {
            return false;
        }
        let mut names = folder.names.as_slice();
        for (position, run) in self.runs.iter().enumerate() {
            let found = if position == 0 {
                begins_with(names, run).then_some(0)
            } else {
                (0..=names.len().saturating_sub(run.len()))
                    .find(|start| begins_with(&names[*start..], run))
            };
            match found {
                Some(start) => names = &names[start + run.len()..],
                None => return false,
            }
        }
        // What is left lies below the folder the rule names.
        true
    }
}

fn begins_with(names: &[String], run: &[NamePattern]) -> bool {
    names.len() >= run.len()
        && run
            .iter()
            .zip(names)
            .all(|(pattern, name)| pattern.matches(name))
}

/// A rule of the folder allow list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderRule {
    key: String,
    system: Option<FolderSystem>,
    /// How the rule reads on each system, `None` where it does not apply.
    patterns: [Option<Pattern>; 3],
}

impl FolderRule {
    /// Read a rule as it is typed or as it is stored. `system` is the system
    /// it is for, `None` for any: it then becomes a rule for the one system
    /// that can read it, when there is only one (a drive letter is Windows).
    pub fn parse(typed: &str, system: Option<FolderSystem>) -> Result<Self, FolderRefusal> {
        let trimmed = typed.trim_matches([' ', '\t', '\r', '\n']);
        // `//server/share` could be read as `/server/share` elsewhere: it is
        // what Windows calls a network folder.
        let candidates: &[FolderSystem] = match system {
            Some(FolderSystem::Windows) => &[FolderSystem::Windows],
            Some(FolderSystem::Macos) => &[FolderSystem::Macos],
            Some(FolderSystem::Linux) => &[FolderSystem::Linux],
            None if trimmed.starts_with("//") => &[FolderSystem::Windows],
            None => &FolderSystem::ALL,
        };
        let mut read = Vec::new();
        let mut refusals = Vec::new();
        for candidate in candidates {
            match canonical(typed, *candidate, true) {
                Ok(place) => read.push((*candidate, place)),
                Err(refusal) => refusals.push(refusal),
            }
        }
        // Linux changes the least of what was typed: its form is the one kept
        // for a rule several systems read.
        let Some((kept_for, kept)) = read
            .iter()
            .find(|(system, _)| *system == FolderSystem::Linux)
            .or_else(|| read.first())
        else {
            // The most telling reason: a rule for one system is relative on
            // the others.
            return Err(refusals
                .into_iter()
                .find(|refusal| *refusal != FolderRefusal::Relative)
                .unwrap_or(FolderRefusal::Relative));
        };
        let key = kept.render();
        let system = if read.len() == 1 {
            Some(*kept_for)
        } else {
            system
        };
        let mut patterns = [None, None, None];
        for target in FolderSystem::ALL {
            if system.is_some_and(|only| only != target) {
                continue;
            }
            // Read again from what is stored, so that a stored rule and a
            // typed one never differ.
            if let Ok(place) = canonical(&key, target, true) {
                patterns[target.index()] = Some(Pattern::new(&place, target));
            }
        }
        Ok(Self {
            key,
            system,
            patterns,
        })
    }

    /// The rule as it is stored and shown.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The system the rule is for, `None` for any.
    pub fn system(&self) -> Option<FolderSystem> {
        self.system
    }

    /// The rule allows every folder of a system: worth a warning, never
    /// refused.
    pub fn allows_everything(&self) -> bool {
        self.patterns
            .iter()
            .flatten()
            .any(|pattern| pattern.everything)
    }

    /// The rule allows `folder`: it names the folder or one above it.
    pub fn allows(&self, folder: &CanonicalFolder) -> bool {
        self.patterns[folder.system.index()]
            .as_ref()
            .is_some_and(|pattern| pattern.allows(folder))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    /// The reference file, the same in every implementation of these names.
    const VECTORS: &str = include_str!("../vectors/ai-folder-match-vectors.json");

    #[derive(Deserialize)]
    struct Vectors {
        max_characters: usize,
        folders: Vec<FolderVector>,
        rules: Vec<RuleVector>,
        matches: Vec<MatchVector>,
        homes: Vec<HomeVector>,
    }

    #[derive(Deserialize)]
    struct FolderVector {
        name: String,
        system: String,
        path: String,
        canonical: Option<String>,
        refused: Option<String>,
    }

    #[derive(Deserialize)]
    struct RuleVector {
        name: String,
        typed: String,
        system: String,
        key: Option<String>,
        stored_system: Option<String>,
        allows_everything: Option<bool>,
        refused: Option<String>,
    }

    #[derive(Deserialize)]
    struct MatchVector {
        name: String,
        rule: String,
        rule_system: String,
        folder: String,
        folder_system: String,
        matches: bool,
    }

    #[derive(Deserialize)]
    struct HomeVector {
        name: String,
        system: String,
        home: String,
        path: String,
        reported: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(VECTORS).expect("the reference file parses")
    }

    /// The Hub and its screens run the same two files: a change to one of them
    /// is made everywhere, and shows here.
    #[test]
    fn the_reference_files_are_the_ones_the_hub_holds() {
        use sha2::{Digest, Sha256};
        let signature = include_str!("../vectors/ai-folders-signature-vectors.json");
        for (text, digest) in [
            (
                VECTORS,
                "ba2a3987b4627d526c037a447ad672775dbdab283f52dda5e03cc947f6d1c4e0",
            ),
            (
                signature,
                "1ef98843c1e23de15f415800d3a01d0bef321741bcf617c7bd61d4f839df6a8b",
            ),
        ] {
            assert_eq!(hex::encode(Sha256::digest(text)), digest);
        }
    }

    fn system(name: &str) -> FolderSystem {
        FolderSystem::parse(name).expect("a known system")
    }

    /// The system of a rule: `any` is none.
    fn rule_system(name: &str) -> Option<FolderSystem> {
        (name != "any").then(|| system(name))
    }

    fn stored_system(rule: &FolderRule) -> &'static str {
        rule.system().map_or("any", |system| system.as_str())
    }

    fn told<T: ToString>(result: Result<T, FolderRefusal>) -> Result<String, String> {
        result
            .map(|value| value.to_string())
            .map_err(|refusal| refusal.to_string())
    }

    fn expected(value: &Option<String>, refused: &Option<String>) -> Result<String, String> {
        match (value, refused) {
            (Some(value), None) => Ok(value.clone()),
            (None, Some(refused)) => Err(refused.clone()),
            _ => panic!("a vector gives one answer"),
        }
    }

    #[test]
    fn folders_have_the_canonical_name_of_the_reference() {
        let vectors = vectors();
        assert_eq!(vectors.max_characters, MAX_FOLDER_CHARACTERS);
        assert!(vectors.folders.len() >= 60);
        for vector in &vectors.folders {
            let system = system(&vector.system);
            let want = expected(&vector.canonical, &vector.refused);
            let got = told(CanonicalFolder::parse(&vector.path, system));
            assert_eq!(got, want, "{}", vector.name);
            // A canonical name is its own canonical name.
            if let Ok(canonical) = want {
                assert_eq!(
                    told(CanonicalFolder::parse(&canonical, system)),
                    Ok(canonical),
                    "{}",
                    vector.name
                );
            }
        }
    }

    #[test]
    fn rules_are_stored_and_refused_as_in_the_reference() {
        for vector in &vectors().rules {
            let parsed = FolderRule::parse(&vector.typed, rule_system(&vector.system));
            let want = expected(&vector.key, &vector.refused);
            let got = parsed
                .as_ref()
                .map(|rule| rule.key().to_string())
                .map_err(|refusal| refusal.to_string());
            assert_eq!(got, want, "{}", vector.name);
            let Ok(rule) = parsed else { continue };
            assert_eq!(
                Some(stored_system(&rule).to_string()),
                vector.stored_system,
                "{}",
                vector.name
            );
            assert_eq!(
                Some(rule.allows_everything()),
                vector.allows_everything,
                "{}",
                vector.name
            );
            // What is stored reads as what was typed.
            assert_eq!(
                FolderRule::parse(rule.key(), rule.system()).as_ref(),
                Ok(&rule),
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn rules_allow_the_folders_of_the_reference() {
        let vectors = vectors();
        assert!(vectors.matches.len() >= 160);
        for vector in &vectors.matches {
            let rule = FolderRule::parse(&vector.rule, rule_system(&vector.rule_system));
            let folder = CanonicalFolder::parse(&vector.folder, system(&vector.folder_system));
            let got = match (&rule, &folder) {
                (Ok(rule), Ok(folder)) => rule.allows(folder),
                _ => false,
            };
            assert_eq!(got, vector.matches, "{}", vector.name);
        }
    }

    #[test]
    fn a_real_path_is_written_from_its_home_as_in_the_reference() {
        for vector in &vectors().homes {
            let got = told(CanonicalFolder::parse_with_home(
                &vector.path,
                &vector.home,
                system(&vector.system),
            ));
            assert_eq!(got, Ok(vector.reported.clone()), "{}", vector.name);
        }
    }

    /// Letters whose folding is not their lower case, each to its own letter:
    /// two neighbours of the table never share a folding by mistake.
    #[test]
    fn each_letter_folds_to_its_own_letter() {
        for (letter, folded) in [
            ('\u{1C82}', '\u{043E}'),
            ('\u{1C83}', '\u{0441}'),
            ('\u{1C84}', '\u{0442}'),
            ('\u{1C85}', '\u{0442}'),
            ('\u{13A0}', '\u{13A0}'),
            ('\u{13FD}', '\u{13F5}'),
            ('\u{ABBF}', '\u{13EF}'),
            ('\u{03C2}', '\u{03C3}'),
        ] {
            assert_eq!(fold_char(letter), folded, "{:04X}", u32::from(letter));
        }
        assert!(FOLDED_OTHERWISE
            .windows(2)
            .all(|pair| pair[0].1 < pair[1].0));
    }

    /// No rule makes the comparison long: the worst ones known, against the
    /// number of folders one agent can have.
    #[test]
    fn a_crafted_rule_costs_what_its_length_says() {
        let rules = [
            format!("~/{}b", "a*".repeat(250)),
            format!("~/{}b", "**/a/".repeat(100)),
            format!("~/{}b", "**/*a*/".repeat(70)),
        ];
        let folders = [
            format!("~/{}", "a".repeat(500)),
            format!("~/{}a", "a/".repeat(250)),
            format!("~/{}aa", "aa/".repeat(165)),
        ];
        let started = std::time::Instant::now();
        for rule in &rules {
            let rule = FolderRule::parse(rule, None).expect("a rule");
            for folder in &folders {
                let folder =
                    CanonicalFolder::parse(folder, FolderSystem::Windows).expect("a folder");
                for _ in 0..200 {
                    assert!(!rule.allows(&folder));
                }
            }
        }
        // 1,800 comparisons. Backtracking would not end in a lifetime.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
    }

    /// A text far longer than any name is refused before it is worked on.
    #[test]
    fn a_huge_text_is_refused() {
        let huge = "/".repeat(10 * 1024 * 1024);
        assert_eq!(
            CanonicalFolder::parse(&huge, FolderSystem::Linux).err(),
            Some(FolderRefusal::TooLong)
        );
        assert_eq!(
            FolderRule::parse(&huge, None).err(),
            Some(FolderRefusal::TooLong)
        );
    }
}
