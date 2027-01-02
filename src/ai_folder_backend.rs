//! The folders AI agents used on a device, as the device tells the Hub.
//!
//! The report carries a digest of each agent's list
//! ([`AiFoldersSummaryBackend`]); the lists themselves travel in a request of
//! their own, `PUT /api/ai-folders` ([`AiFoldersUpdateBackend`]), only when
//! they change. The Hub compares them with the folder rules of its allow lists
//! ([`crate::ai_folder_rule`]).
//!
//! Folder names are canonical ([`crate::ai_folder_rule`]) before they are put
//! in any of these types.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ai_folder_rule::{CanonicalFolder, FolderSystem};

/// The kind of a folder in an allow list and in its answer.
///
/// Not a [`crate::detail_backend::FailureSelectorKindBackend`]: no check fails
/// because of a folder, so a folder is never the reason of a failed check.
pub const FOLDER_KIND: &str = "folder";

/// Most folders of one agent.
pub const MAX_FOLDERS_PER_AGENT: usize = 5_000;
/// Most agents in one request.
pub const MAX_AI_FOLDER_AGENTS: usize = 32;
/// Largest body, as sent (compressed).
pub const MAX_AI_FOLDERS_COMPRESSED_BYTES: usize = 256 * 1024;
/// Largest body once decompressed: checked while decompressing.
pub const MAX_AI_FOLDERS_BYTES: usize = 8 * 1024 * 1024;

/// The use is written in the agent's own record of its session.
pub const FOLDER_SOURCE_RECORD: &str = "record";
/// The use is a file change the system attributed to the agent.
pub const FOLDER_SOURCE_SYSTEM: &str = "system";

/// What a device shares of its AI detail, one name per category. Strings on
/// the wire: a category this build does not know never breaks a report.
pub const AI_CATEGORY_AGENTS: &str = "agents";
pub const AI_CATEGORY_MCP_SERVERS: &str = "mcp_servers";
pub const AI_CATEGORY_PROGRAMS: &str = "programs";
pub const AI_CATEGORY_FOLDERS: &str = "folders";
pub const AI_CATEGORY_SECRETS: &str = "secrets";
pub const AI_CATEGORY_FINDINGS: &str = "findings";
pub const AI_CATEGORIES: [&str; 6] = [
    AI_CATEGORY_AGENTS,
    AI_CATEGORY_MCP_SERVERS,
    AI_CATEGORY_PROGRAMS,
    AI_CATEGORY_FOLDERS,
    AI_CATEGORY_SECRETS,
    AI_CATEGORY_FINDINGS,
];

/// The categories a person or an administrator typed, in any order and case:
/// the known ones sorted and each once, then what is none of them, as typed.
/// `mcp` is read as `mcp_servers`. Nothing between two commas is not a name.
pub fn ai_categories_from<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> (Vec<String>, Vec<String>) {
    let mut known = std::collections::BTreeSet::new();
    let mut unknown = Vec::new();
    for name in names {
        let name = name.trim();
        let lower = name.to_ascii_lowercase();
        let id = if lower == "mcp" {
            AI_CATEGORY_MCP_SERVERS
        } else {
            lower.as_str()
        };
        if AI_CATEGORIES.contains(&id) {
            known.insert(id.to_string());
        } else if !name.is_empty() {
            unknown.push(name.to_string());
        }
    }
    (known.into_iter().collect(), unknown)
}

/// Times on this surface are written to the second.
mod to_the_second {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(at: &DateTime<Utc>, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(&at.to_rfc3339_opts(SecondsFormat::Secs, true))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<DateTime<Utc>, D::Error> {
        DateTime::<Utc>::deserialize(from)
    }
}

/// What the report says of one agent's folders.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AiFoldersSummaryBackend {
    /// [`folders_digest`] of the list.
    pub digest: String,
    pub count: u32,
    /// Folders were left out ([`bound_folders`]).
    pub truncated: bool,
    /// Uses before this time are not in the list.
    #[serde(with = "to_the_second")]
    pub since: DateTime<Utc>,
}

/// One folder an agent used. An agent's list holds one row per `path`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AiFolderBackend {
    /// Canonical name ([`crate::ai_folder_rule`]).
    pub path: String,
    /// `windows`, `macos` or `linux` ([`FolderSystem`]).
    pub system: String,
    pub read: bool,
    pub changed: bool,
    /// [`FOLDER_SOURCE_RECORD`] or [`FOLDER_SOURCE_SYSTEM`].
    pub source: String,
    /// The uses this row tells are known to have taken place, and to be the
    /// agent's. `false`: seen, not certain. The record shows a call and not
    /// what became of it, or a program the agent started changed the file. A
    /// device stops no agent for such a folder.
    pub confirmed: bool,
    /// The device found the folder in the published always-allowed set.
    pub builtin: bool,
    /// The folder no longer exists: its name is as it was recorded.
    pub missing: bool,
    #[serde(with = "to_the_second")]
    pub first_seen: DateTime<Utc>,
    #[serde(with = "to_the_second")]
    pub last_seen: DateTime<Utc>,
}

impl AiFolderBackend {
    /// The line of this folder in the digest of its list.
    fn digest_line(&self) -> String {
        format!(
            "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\n",
            self.path, self.system, self.read, self.changed, self.builtin, self.confirmed
        )
    }
}

/// The digest of an agent's list: `sha256:` and the hexadecimal SHA-256 of one
/// line per folder, `path`, `system`, `read`, `changed`, `builtin` and
/// `confirmed` with a unit separator (U+001F) between them and a line feed at
/// the end, booleans as `true` and `false`, sorted by bytes. The times are not
/// part of it: they change at every use.
pub fn folders_digest(folders: &[AiFolderBackend]) -> String {
    let mut lines: Vec<String> = folders.iter().map(AiFolderBackend::digest_line).collect();
    lines.sort_unstable();
    let mut hasher = Sha256::new();
    for line in &lines {
        hasher.update(line.as_bytes());
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// The request id a device signs for `PUT /api/ai-folders`
/// ([`crate::signature::generate_signature`]): the report's signature, the
/// domain and the SHA-256 of the body as it is sent, compressed. The body is
/// part of it because the list decides whether an agent may go on.
pub fn ai_folders_request_id(report_signature: &str, domain_name: &str, body: &[u8]) -> String {
    format!(
        "{report_signature}_{domain_name}_{}",
        hex::encode(Sha256::digest(body))
    )
}

/// Body of `PUT /api/ai-folders`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AiFoldersUpdateBackend {
    /// Signature of the device's last report.
    pub signature: String,
    pub domain_name: String,
    pub agents: Vec<AiAgentFoldersUpdateBackend>,
}

/// What changed in one agent's list.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AiAgentFoldersUpdateBackend {
    /// Agent slug.
    pub agent: String,
    /// The digest of the list `put` and `drop` apply to; `null` when `put` is
    /// the whole list.
    pub base: Option<String>,
    /// The digest of the list once `put` and `drop` are applied.
    pub digest: String,
    pub truncated: bool,
    /// New folders, and folders whose row changed.
    pub put: Vec<AiFolderBackend>,
    /// Canonical names of the folders no longer in the list.
    pub drop: Vec<String>,
}

/// Answer of `PUT /api/ai-folders`, agent slugs.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AiFoldersAnswerBackend {
    pub accepted: Vec<String>,
    /// Send these agents again, whole (`base: null`).
    pub send_all: Vec<String>,
}

/// Why an update cannot be applied: the device sends the whole list again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldersNotApplied {
    /// The list held is not the one the update starts from.
    OtherBase,
    /// The result does not have the digest the update announces.
    OtherDigest,
    /// The result has more than [`MAX_FOLDERS_PER_AGENT`] folders.
    TooMany,
}

/// The change that turns `held`, the list the Hub acknowledged, into
/// `current`. `None` sends the whole list.
pub fn folders_update(
    agent: &str,
    held: Option<&[AiFolderBackend]>,
    current: &[AiFolderBackend],
    truncated: bool,
) -> AiAgentFoldersUpdateBackend {
    let before: BTreeMap<&str, &AiFolderBackend> = held
        .unwrap_or_default()
        .iter()
        .map(|row| (row.path.as_str(), row))
        .collect();
    let after: BTreeSet<&str> = current.iter().map(|row| row.path.as_str()).collect();
    AiAgentFoldersUpdateBackend {
        agent: agent.to_string(),
        base: held.map(folders_digest),
        digest: folders_digest(current),
        truncated,
        put: current
            .iter()
            .filter(|row| before.get(row.path.as_str()) != Some(row))
            .cloned()
            .collect(),
        drop: before
            .into_keys()
            .filter(|path| !after.contains(path))
            .map(str::to_string)
            .collect(),
    }
}

/// The list `held` becomes with `update`, sorted by folder: `drop` first, then
/// `put`, whose last row for a folder is the one kept.
pub fn apply_folders_update(
    held: &[AiFolderBackend],
    update: &AiAgentFoldersUpdateBackend,
) -> Result<Vec<AiFolderBackend>, FoldersNotApplied> {
    let start: &[AiFolderBackend] = match &update.base {
        None => &[],
        Some(base) if *base == folders_digest(held) => held,
        Some(_) => return Err(FoldersNotApplied::OtherBase),
    };
    let dropped: BTreeSet<&str> = update.drop.iter().map(String::as_str).collect();
    let rows: BTreeMap<&str, &AiFolderBackend> = start
        .iter()
        .filter(|row| !dropped.contains(row.path.as_str()))
        .chain(&update.put)
        .map(|row| (row.path.as_str(), row))
        .collect();
    if rows.len() > MAX_FOLDERS_PER_AGENT {
        return Err(FoldersNotApplied::TooMany);
    }
    let rows: Vec<AiFolderBackend> = rows.into_values().cloned().collect();
    if folders_digest(&rows) != update.digest {
        return Err(FoldersNotApplied::OtherDigest);
    }
    Ok(rows)
}

/// The first row of an update whose folder is not in canonical form, or whose
/// system is unknown: a Hub refuses such an update, since a rule compared with
/// the name would not mean what it says.
pub fn first_row_out_of_form(update: &AiAgentFoldersUpdateBackend) -> Option<&AiFolderBackend> {
    update.put.iter().find(|row| {
        FolderSystem::parse(&row.system)
            .and_then(|system| CanonicalFolder::parse(&row.path, system).ok())
            .is_none_or(|folder| folder.as_str() != row.path)
    })
}

/// The list within [`MAX_FOLDERS_PER_AGENT`], sorted by folder, and whether
/// folders were left out. The folders no rule allows (`outside_the_rules`)
/// stay first, among them those whose use is certain, then the most recently
/// used ones: the bound never hides what a rule would refuse behind what it
/// allows, nor a certain use behind one that is not.
pub fn bound_folders(
    folders: Vec<AiFolderBackend>,
    outside_the_rules: impl Fn(&AiFolderBackend) -> bool,
) -> (Vec<AiFolderBackend>, bool) {
    let truncated = folders.len() > MAX_FOLDERS_PER_AGENT;
    let mut ranked: Vec<(bool, AiFolderBackend)> = folders
        .into_iter()
        .map(|row| (outside_the_rules(&row), row))
        .collect();
    if truncated {
        ranked.sort_by(|(a_outside, a), (b_outside, b)| {
            b_outside
                .cmp(a_outside)
                .then_with(|| b.confirmed.cmp(&a.confirmed))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.path.cmp(&b.path))
        });
        ranked.truncate(MAX_FOLDERS_PER_AGENT);
    }
    let mut kept: Vec<AiFolderBackend> = ranked.into_iter().map(|(_, row)| row).collect();
    kept.sort_by(|a, b| a.path.cmp(&b.path));
    (kept, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_798_880_400 + seconds, 0).expect("a time")
    }

    fn row(path: &str, last_seen: i64) -> AiFolderBackend {
        AiFolderBackend {
            path: path.to_string(),
            system: "macos".to_string(),
            read: true,
            changed: false,
            source: FOLDER_SOURCE_RECORD.to_string(),
            confirmed: true,
            builtin: false,
            missing: false,
            first_seen: at(0),
            last_seen: at(last_seen),
        }
    }

    #[test]
    fn the_categories_typed_are_read_in_any_order_and_a_mistake_is_told() {
        let read = |typed: &str| ai_categories_from(typed.split(','));
        let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(
            read(" MCP,agents,, folders ,mcp_servers"),
            (names(&["agents", "folders", "mcp_servers"]), Vec::new())
        );
        assert_eq!(
            read("agents,Folder"),
            (names(&["agents"]), names(&["Folder"]))
        );
        assert_eq!(read(" , "), (Vec::new(), Vec::new()));
        let (all, mistakes) = ai_categories_from(AI_CATEGORIES);
        assert_eq!((all.len(), mistakes.len()), (AI_CATEGORIES.len(), 0));
    }

    /// The request, name for name: the Hub reads what is written here.
    #[test]
    fn the_request_has_the_names_of_the_contract() {
        let body = AiFoldersUpdateBackend {
            signature: "report-signature".to_string(),
            domain_name: "example.com".to_string(),
            agents: vec![folders_update(
                "cursor",
                None,
                &[row("~/Work/client-x", 60)],
                false,
            )],
        };
        let digest = "sha256:5fbb9a9d0f5b5e4bd0cd8b1a5fb5b2ae7e5b1ad5a3b0b1f66ed0c6b2f7c0c0aa";
        let mut value = serde_json::to_value(&body).expect("serialize");
        assert!(value["agents"][0]["digest"]
            .as_str()
            .is_some_and(|told| told.starts_with("sha256:") && told.len() == digest.len()));
        value["agents"][0]["digest"] = digest.into();
        assert_eq!(
            value,
            serde_json::json!({
                "signature": "report-signature",
                "domain_name": "example.com",
                "agents": [{
                    "agent": "cursor",
                    "base": null,
                    "digest": digest,
                    "truncated": false,
                    "put": [{
                        "path": "~/Work/client-x",
                        "system": "macos",
                        "read": true,
                        "changed": false,
                        "source": "record",
                        "confirmed": true,
                        "builtin": false,
                        "missing": false,
                        "first_seen": "2027-01-02T09:00:00Z",
                        "last_seen": "2027-01-02T09:01:00Z"
                    }],
                    "drop": []
                }]
            })
        );
        let answer: AiFoldersAnswerBackend =
            serde_json::from_str(r#"{ "accepted": ["cursor"], "send_all": ["codex"] }"#)
                .expect("deserialize");
        assert_eq!(answer.accepted, ["cursor"]);
        assert_eq!(answer.send_all, ["codex"]);
    }

    /// The digest covers what a verdict depends on, in any order, and no time.
    #[test]
    fn the_digest_is_of_the_folders_and_not_of_their_times() {
        let one = row("~/Work", 0);
        let two = row("~/Private", 0);
        // The lines, written out: this is what the Hub computes.
        let lines = "~/Private\u{1f}macos\u{1f}true\u{1f}false\u{1f}false\u{1f}true\n\
                     ~/Work\u{1f}macos\u{1f}true\u{1f}false\u{1f}false\u{1f}true\n";
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(lines)));
        assert_eq!(folders_digest(&[one.clone(), two.clone()]), digest);
        assert_eq!(folders_digest(&[two.clone(), one.clone()]), digest);

        let mut later = one.clone();
        later.last_seen = at(3_600);
        later.first_seen = at(-3_600);
        later.missing = true;
        later.source = FOLDER_SOURCE_SYSTEM.to_string();
        assert_eq!(folders_digest(&[later, two.clone()]), digest);

        for change in [
            |row: &mut AiFolderBackend| row.read = false,
            |row: &mut AiFolderBackend| row.changed = true,
            |row: &mut AiFolderBackend| row.builtin = true,
            |row: &mut AiFolderBackend| row.confirmed = false,
            |row: &mut AiFolderBackend| row.system = "linux".to_string(),
            |row: &mut AiFolderBackend| row.path = "~/Work/x".to_string(),
        ] {
            let mut other = one.clone();
            change(&mut other);
            assert_ne!(folders_digest(&[other, two.clone()]), digest);
        }
        assert_eq!(
            folders_digest(&[]),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// The reference file, the same on the device and in the Hub.
    const VECTORS: &str = include_str!("../vectors/ai-folders-signature-vectors.json");

    #[derive(Deserialize)]
    struct Vectors {
        limits: Limits,
        digests: Vec<DigestVector>,
        changes: Vec<ChangeVector>,
        messages: Vec<MessageVector>,
    }

    #[derive(Deserialize)]
    struct Limits {
        agents: usize,
        folders_per_agent: usize,
        path_characters: usize,
        compressed_bytes: usize,
        decompressed_bytes: usize,
    }

    #[derive(Deserialize)]
    struct DigestVector {
        name: String,
        folders: Vec<AiFolderBackend>,
        digest: String,
    }

    #[derive(Deserialize)]
    struct ChangeVector {
        name: String,
        held: Vec<AiFolderBackend>,
        put: Vec<AiFolderBackend>,
        drop: Vec<String>,
        base: Option<String>,
        result: Vec<String>,
        digest: String,
    }

    #[derive(Deserialize)]
    struct MessageVector {
        name: String,
        secret: String,
        timestamp: u64,
        report_signature: String,
        domain_name: String,
        body_base64: String,
        request_id: String,
        signature: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(VECTORS).expect("the reference file parses")
    }

    fn from_base64(text: &str) -> Vec<u8> {
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut bits, mut held) = (0u32, 0);
        for byte in text.bytes().filter(|byte| *byte != b'=') {
            let value = LETTERS.iter().position(|letter| *letter == byte);
            bits = (bits << 6) | value.expect("a base64 letter") as u32;
            held += 6;
            if held >= 8 {
                held -= 8;
                out.push((bits >> held) as u8);
            }
        }
        out
    }

    #[test]
    fn the_limits_are_those_of_the_reference() {
        let limits = vectors().limits;
        assert_eq!(limits.agents, MAX_AI_FOLDER_AGENTS);
        assert_eq!(limits.folders_per_agent, MAX_FOLDERS_PER_AGENT);
        assert_eq!(
            limits.path_characters,
            crate::ai_folder_rule::MAX_FOLDER_CHARACTERS
        );
        assert_eq!(limits.compressed_bytes, MAX_AI_FOLDERS_COMPRESSED_BYTES);
        assert_eq!(limits.decompressed_bytes, MAX_AI_FOLDERS_BYTES);
    }

    #[test]
    fn lists_have_the_digest_of_the_reference() {
        for vector in &vectors().digests {
            assert_eq!(
                folders_digest(&vector.folders),
                vector.digest,
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn changes_apply_as_in_the_reference() {
        for vector in &vectors().changes {
            let update = AiAgentFoldersUpdateBackend {
                agent: "cursor".to_string(),
                base: vector.base.clone(),
                digest: vector.digest.clone(),
                truncated: false,
                put: vector.put.clone(),
                drop: vector.drop.clone(),
            };
            let applied = apply_folders_update(&vector.held, &update).expect("applied");
            let paths: Vec<&str> = applied.iter().map(|row| row.path.as_str()).collect();
            assert_eq!(paths, vector.result, "{}", vector.name);
        }
    }

    /// The body is part of what is signed, as it is sent.
    #[test]
    fn requests_are_signed_as_in_the_reference() {
        for vector in &vectors().messages {
            let request_id = ai_folders_request_id(
                &vector.report_signature,
                &vector.domain_name,
                &from_base64(&vector.body_base64),
            );
            assert_eq!(request_id, vector.request_id, "{}", vector.name);
            crate::signature::verify_signature_no_timestamp_check(
                &vector.secret,
                vector.timestamp,
                &request_id,
                &vector.signature,
            )
            .unwrap_or_else(|error| panic!("{}: {error}", vector.name));
        }
    }

    /// A change applied to the list it starts from gives the new list, and to
    /// another list nothing.
    #[test]
    fn a_change_gives_the_new_list_only_on_the_list_it_starts_from() {
        let held = vec![row("~/A", 0), row("~/B", 0), row("~/C", 0)];
        let mut written = row("~/B", 90);
        written.changed = true;
        let current = vec![row("~/A", 0), written.clone(), row("~/D", 90)];

        let update = folders_update("codex", Some(&held), &current, false);
        assert_eq!(update.base, Some(folders_digest(&held)));
        assert_eq!(update.put, [written, row("~/D", 90)]);
        assert_eq!(update.drop, ["~/C"]);
        assert_eq!(apply_folders_update(&held, &update), Ok(current.clone()));
        assert_eq!(
            apply_folders_update(&held[..2], &update),
            Err(FoldersNotApplied::OtherBase)
        );
        let mut forged = update.clone();
        forged.put[0].builtin = true;
        assert_eq!(
            apply_folders_update(&held, &forged),
            Err(FoldersNotApplied::OtherDigest)
        );

        let whole = folders_update("codex", None, &current, true);
        assert_eq!(whole.base, None);
        assert!(whole.truncated);
        assert_eq!(apply_folders_update(&held, &whole), Ok(current));
    }

    /// Only the times moved: the digest is the one the Hub holds, and the rows
    /// carry the new times.
    #[test]
    fn a_refresh_of_the_times_keeps_the_digest() {
        let held = vec![row("~/A", 0), row("~/B", 0)];
        let current = vec![row("~/A", 0), row("~/B", 86_400)];
        let update = folders_update("cursor", Some(&held), &current, false);
        assert_eq!(update.base.as_ref(), Some(&update.digest));
        assert_eq!(update.put, [row("~/B", 86_400)]);
        assert!(update.drop.is_empty());
        assert_eq!(apply_folders_update(&held, &update), Ok(current));
    }

    /// A folder whose use becomes certain is told again, whatever its times.
    #[test]
    fn a_use_that_becomes_certain_changes_the_digest() {
        let mut seen = row("~/A", 60);
        seen.confirmed = false;
        let held = vec![seen, row("~/B", 0)];
        let current = vec![row("~/A", 60), row("~/B", 0)];
        let update = folders_update("cursor", Some(&held), &current, false);
        assert_ne!(update.base.as_ref(), Some(&update.digest));
        assert_eq!(update.put, [row("~/A", 60)]);
        assert_eq!(apply_folders_update(&held, &update), Ok(current));
    }

    /// Always there: a row that does not say it is not read as certain.
    #[test]
    fn a_row_says_whether_its_use_is_certain() {
        let mut value = serde_json::to_value(row("~/A", 0)).expect("serialize");
        assert!(serde_json::from_value::<AiFolderBackend>(value.clone()).is_ok());
        value
            .as_object_mut()
            .and_then(|row| row.remove("confirmed"))
            .expect("the field is written");
        assert!(serde_json::from_value::<AiFolderBackend>(value).is_err());
    }

    #[test]
    fn a_list_over_the_bound_is_not_applied() {
        let many: Vec<_> = (0..=MAX_FOLDERS_PER_AGENT)
            .map(|index| row(&format!("~/{index}"), 0))
            .collect();
        let update = folders_update("cursor", None, &many, false);
        assert_eq!(
            apply_folders_update(&[], &update),
            Err(FoldersNotApplied::TooMany)
        );
    }

    #[test]
    fn a_row_whose_name_is_not_canonical_is_found() {
        let mut update = folders_update("cursor", None, &[row("~/A", 0), row("~/A/b", 0)], false);
        assert_eq!(first_row_out_of_form(&update), None);
        for path in ["~/A/", "~/A/../B", "/private/tmp/x", "A", "", "~/a\u{1f}b"] {
            update.put[1] = row(path, 0);
            assert_eq!(
                first_row_out_of_form(&update).map(|row| row.path.as_str()),
                Some(path)
            );
        }
        update.put[1] = row("~/A/b", 0);
        update.put[1].system = "beos".to_string();
        assert!(first_row_out_of_form(&update).is_some());
    }

    /// Over the bound the oldest uses go, and never one a rule would refuse
    /// while one that is allowed stays.
    #[test]
    fn the_bound_keeps_what_no_rule_allows_then_the_most_recent() {
        let few = vec![row("~/B", 0), row("~/A", 0)];
        assert_eq!(
            bound_folders(few, |_| true),
            (vec![row("~/A", 0), row("~/B", 0)], false)
        );

        // The two folders no rule allows are the two least recently used.
        let mut many: Vec<_> = (0..MAX_FOLDERS_PER_AGENT as i64)
            .map(|index| row(&format!("~/Work/{index:05}"), 100 + index))
            .collect();
        many.push(row("~/Private/a", 1));
        many.push(row("~/Private/b", 0));
        let (kept, truncated) = bound_folders(many, |row| row.path.starts_with("~/Private"));
        assert!(truncated);
        assert_eq!(kept.len(), MAX_FOLDERS_PER_AGENT);
        let has = |path: &str| kept.iter().any(|row| row.path == path);
        assert!(has("~/Private/a") && has("~/Private/b"));
        assert!(!has("~/Work/00000") && !has("~/Work/00001"));
        assert!(has("~/Work/00002") && has("~/Work/04999"));

        // None is allowed: the certain use stays, the oldest as it is.
        let mut many: Vec<_> = (0..MAX_FOLDERS_PER_AGENT as i64)
            .map(|index| AiFolderBackend {
                confirmed: false,
                ..row(&format!("~/Work/{index:05}"), 100 + index)
            })
            .collect();
        many.push(row("~/Private", 0));
        let (kept, truncated) = bound_folders(many, |_| true);
        assert!(truncated);
        assert!(kept.iter().any(|row| row.path == "~/Private"));
        assert!(!kept.iter().any(|row| row.path == "~/Work/00000"));
    }

    /// A time with a fraction is written to the second, and any RFC 3339 time
    /// reads.
    #[test]
    fn times_are_written_to_the_second() {
        let mut fine = row("~/A", 0);
        fine.last_seen = at(5) + Duration::milliseconds(750);
        let text = serde_json::to_string(&fine).expect("serialize");
        assert!(
            text.contains(r#""last_seen":"2027-01-02T09:00:05Z""#),
            "{text}"
        );
        let text = text.replace("2027-01-02T09:00:05Z", "2027-01-02T10:00:05.250+01:00");
        let read: AiFolderBackend = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(read.last_seen, at(5) + Duration::milliseconds(250));
    }
}
