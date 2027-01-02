use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Client-side mirror of the Hub's `GET /api/ai-whitelists` response.
///
/// An admin defines in the Hub what AI posture is acceptable on their fleet; a
/// device asks whether it complies. The Hub answers by matching the device's
/// most recent detail bundle (see [`crate::detail_backend`]) against the
/// domain's whitelists, so this endpoint is the read side of the same
/// `FailureCauseBackend` model the client already emits on the score report.
///
/// Two properties of the Hub contract shape everything below:
///
/// - **`kind` is open.** A selector kind the Hub does not recognise is
///   displayed, never dropped, so a new [`crate::detail_backend::FailureSelectorKindBackend`]
///   ships without a Hub release. Kinds are therefore `String` here too --
///   never parse one back into the closed Rust enum for display purposes.
/// - **Signature resolution is live-table only.** `details` exists on the live
///   device-report table but not on the history table, so a signature the Hub
///   can only resolve from history 404s rather than answering from no evidence.
///   An absent answer must never render as "compliant" -- that is why the core
///   caches `Option<AiWhitelistStatus>` and the UI distinguishes "not
///   evaluated" from `fits: false`.
///
/// Wire casing is camelCase: this endpoint was written Hub-side without an
/// `edamame_backend` type, so we match what it already serves rather than
/// asking for a rename. The fields that came with the folder kind are read in
/// either casing.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AiWhitelistStatusBackend {
    /// The device satisfies every whitelist that covers it. False when any
    /// covering whitelist reports a violation, and also false when the device
    /// is covered by nothing (nothing has vouched for it).
    pub fits: bool,
    /// How many of the domain's whitelists cover this device.
    pub covered_by: u32,
    /// The device shared its AI detail bundle. When false the Hub is matching
    /// against no evidence and cannot derive a pass -- consent was withheld,
    /// or the client predates the detail domain.
    pub evidence_shared: bool,
    /// Emit-time capping dropped causes from the evidence. A truncated bundle
    /// can never derive a pass: the dropped causes are unknown, so "everything
    /// is covered" is unprovable.
    pub truncated: bool,
    /// Flattened union of everything blocking a pass, across all covering
    /// whitelists. Convenience for a summary row; per-whitelist detail lives
    /// in [`AiWhitelistBackend::not_permitted`] / `not_accepted`.
    pub violations: Vec<AiWhitelistSelectorBackend>,
    /// Every whitelist the Hub evaluated for this device.
    pub whitelists: Vec<AiWhitelistBackend>,
    /// Flattened union of the observations no covering whitelist could
    /// judge: an entry allows them unless the host meets a condition, and
    /// the host's state was not assessed. Neither permitted nor a violation:
    /// an answer that holds one says nothing of that observation either
    /// way.
    ///
    /// `#[serde(default)]`: the Hub deploys on its own schedule and this
    /// field post-dates the first `/api/ai-whitelists` rollout; absent means
    /// none. Left out of the output when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_assessed: Vec<AiWhitelistSelectorBackend>,
    /// How many folders each agent used that no list allows. The lists above
    /// name the most recent ones only, at most
    /// [`MAX_FOLDER_VIOLATIONS_PER_AGENT`] for each agent.
    ///
    /// `#[serde(default)]` for the same rollout reason as `not_assessed`:
    /// absent or empty means the Hub does not count them. Left out of the
    /// output when empty.
    #[serde(
        default,
        alias = "violation_totals",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub violation_totals: BTreeMap<String, u32>,
}

/// Most folders of one agent the Hub names in an answer.
pub const MAX_FOLDER_VIOLATIONS_PER_AGENT: usize = 20;

/// Why an agent's folders could not be judged
/// ([`AiWhitelistSelectorBackend::why`]). Strings on the wire: a reason this
/// build does not know reads as "not judged" too.
///
/// The device does not share the category.
pub const WHY_NOT_SHARED: &str = "not_shared";
/// The Hub has no list of this agent yet.
pub const WHY_NOT_RECEIVED: &str = "not_received";
/// The list the Hub has is not the one of the last report.
pub const WHY_OUTDATED: &str = "outdated";
/// Folders were left out of the list.
pub const WHY_TRUNCATED: &str = "truncated";
/// The agent's use of folders cannot be measured.
pub const WHY_NOT_MEASURED: &str = "not_measured";

impl AiWhitelistStatusBackend {
    /// The answer left something unjudged: an observation at the top or in
    /// a covering whitelist that could not be assessed. What it does not
    /// name is then not cleared by it.
    pub fn has_unassessed(&self) -> bool {
        !self.not_assessed.is_empty()
            || self
                .whitelists
                .iter()
                .any(|whitelist| whitelist.covered && !whitelist.not_assessed.is_empty())
    }

    /// No whitelist covers this device, so the domain has expressed no opinion
    /// about it. Distinct from a failing evaluation: there is nothing to fix.
    pub fn is_uncovered(&self) -> bool {
        self.covered_by == 0
    }

    /// The Hub answered from incomplete evidence, so `fits` carries no weight
    /// either way and must not be rendered as a verdict.
    pub fn evidence_is_inconclusive(&self) -> bool {
        !self.evidence_shared || self.truncated
    }
}

/// One admin-defined whitelist and how this device measures against it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AiWhitelistBackend {
    pub whitelist_id: String,
    /// Operator-chosen display name.
    pub name: String,
    /// Selector kinds this whitelist governs. A kind absent from this list is
    /// not enforced, so an observation of that kind can never be a violation
    /// -- which is why `allowed` alone is not enough to read the verdict.
    ///
    /// `#[serde(default)]`: the Hub deploys on its own schedule and this field
    /// post-dates the first `/api/ai-whitelists` rollout. Absent means "not
    /// reported"; render the enforced set as unknown rather than as empty.
    #[serde(default)]
    pub enforced_kinds: Vec<String>,
    /// Observations the admin permits outright, for the enforced kinds.
    ///
    /// `#[serde(default)]` for the same rollout reason as `enforced_kinds`.
    #[serde(default)]
    pub allowed: Vec<AiWhitelistSelectorBackend>,
    /// Failure causes the admin accepts even though the underlying check fails.
    ///
    /// `#[serde(default)]` for the same rollout reason as `enforced_kinds`.
    #[serde(default)]
    pub accepted: Vec<AiWhitelistSelectorBackend>,
    /// This whitelist applies to this device.
    pub covered: bool,
    /// This device satisfies this whitelist. Only meaningful when `covered`.
    pub fits: bool,
    /// Observations of an enforced kind that `allowed` does not permit.
    pub not_permitted: Vec<AiWhitelistSelectorBackend>,
    /// Failing checks whose causes `accepted` does not cover.
    pub not_accepted: Vec<AiWhitelistUncoveredCheckBackend>,
    /// Observations this whitelist could not judge because the host's state
    /// was not assessed (see [`AiWhitelistStatusBackend::not_assessed`]). A
    /// whitelist that holds one does not fit, with nothing named for it.
    ///
    /// `#[serde(default)]` for the same rollout reason as `enforced_kinds`.
    /// Left out of the output when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_assessed: Vec<AiWhitelistSelectorBackend>,
    /// Folders used before this time are not held against an agent: when the
    /// list began to restrict folders, or was last narrowed.
    ///
    /// `#[serde(default)]` for the same rollout reason as `enforced_kinds`;
    /// absent means the list never restricted folders. Left out of the output
    /// when `None`.
    #[serde(
        default,
        alias = "folders_since",
        skip_serializing_if = "Option::is_none"
    )]
    pub folders_since: Option<DateTime<Utc>>,
}

impl AiWhitelistBackend {
    /// Total blocking observations, for a count badge.
    pub fn violation_count(&self) -> usize {
        self.not_permitted.len()
            + self
                .not_accepted
                .iter()
                .map(|c| c.causes.len())
                .sum::<usize>()
    }
}

/// One named observation: a [`crate::detail_backend::FailureSelectorBackend`]
/// with its subject folded in.
///
/// The detail bundle keeps `scope` on the cause because a cause groups
/// alternative names for one condition; here each selector is already resolved
/// against a subject, so the two travel together.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AiWhitelistSelectorBackend {
    /// Open vocabulary -- see [`crate::detail_backend::FailureSelectorKindBackend`]
    /// for the kinds this client emits. Display an unrecognised kind verbatim.
    pub kind: String,
    /// Normalized stable key (process basename, MCP server name, secret label).
    pub key: String,
    /// Subject this observation belongs to (agent slug). Empty when host-global.
    pub scope: String,
    /// The host condition that made this observation a violation
    /// (`admin_user`, `passwordless_root`, `elevated_session`): an entry
    /// allowed unless the host meets it. `None` when no condition applies.
    ///
    /// `#[serde(default)]`: the Hub deploys on its own schedule and this field
    /// post-dates the first `/api/ai-whitelists` rollout; absent means no
    /// condition. Left out of the output when `None`, so what this client
    /// sends is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// For a folder, the system it is on or the rule is for: `windows`,
    /// `macos`, `linux`, and `any` for a rule. `None` for the other kinds.
    ///
    /// `#[serde(default)]` for the same rollout reason as `condition`. Left
    /// out of the output when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// For a folder the lists do not allow, when the agent last used it.
    ///
    /// `#[serde(default)]` for the same rollout reason as `condition`. Left
    /// out of the output when `None`.
    #[serde(
        default,
        rename = "lastSeen",
        alias = "last_seen",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_seen: Option<DateTime<Utc>>,
    /// For a folder the lists do not allow, whether its use is certain
    /// ([`crate::ai_folder_backend::AiFolderBackend::confirmed`]): a screen
    /// says "seen, not certain" when it is `false`. `None` for the other
    /// kinds.
    ///
    /// `#[serde(default)]` for the same rollout reason as `condition`. Left
    /// out of the output when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<bool>,
    /// For an observation that could not be judged, why ([`WHY_NOT_SHARED`]
    /// and the others).
    ///
    /// `#[serde(default)]` for the same rollout reason as `condition`. Left
    /// out of the output when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

impl AiWhitelistSelectorBackend {
    /// Display token: `kind:key`, matching
    /// [`crate::detail_backend::FailureSelectorBackend::token`].
    pub fn token(&self) -> String {
        format!("{}:{}", self.kind, self.key)
    }
}

/// A failing check whose causes the whitelist does not accept.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AiWhitelistUncoveredCheckBackend {
    /// Metric name of the failing check (`agents_with_blast_radius`, ...).
    pub check: String,
    /// The uncovered causes, already resolved to selector + subject.
    pub causes: Vec<AiWhitelistSelectorBackend>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape the Hub serves today, verbatim from the contract notes.
    const DEPLOYED_RESPONSE: &str = r#"{
        "fits": false,
        "coveredBy": 1,
        "evidenceShared": true,
        "truncated": false,
        "violations": [{ "kind": "mcp_server", "key": "gojiberry", "scope": "cursor" }],
        "whitelists": [{
            "whitelistId": "076093c3-0000-0000-0000-000000000000",
            "name": "quentin test",
            "enforcedKinds": ["mcp_server"],
            "allowed":  [{ "kind": "mcp_server", "key": "postman", "scope": "" }],
            "accepted": [{ "kind": "critical_process", "key": "ssh", "scope": "cursor" }],
            "covered": true,
            "fits": false,
            "notPermitted": [{ "kind": "mcp_server", "key": "gojiberry", "scope": "cursor" }],
            "notAccepted": [{
                "check": "agents_with_blast_radius",
                "causes": [{ "kind": "critical_process", "key": "ssh", "scope": "cursor" }]
            }]
        }]
    }"#;

    #[test]
    fn deserializes_deployed_response() {
        let status: AiWhitelistStatusBackend =
            serde_json::from_str(DEPLOYED_RESPONSE).expect("deserialize");
        assert!(!status.fits);
        assert_eq!(status.covered_by, 1);
        assert!(status.evidence_shared);
        assert!(!status.is_uncovered());
        assert!(!status.evidence_is_inconclusive());

        let wl = &status.whitelists[0];
        assert_eq!(wl.name, "quentin test");
        assert_eq!(wl.enforced_kinds, vec!["mcp_server"]);
        assert!(wl.covered);
        assert!(!wl.fits);
        assert_eq!(wl.violation_count(), 2);
        assert_eq!(status.violations[0].token(), "mcp_server:gojiberry");
    }

    /// A selector's `condition` post-dates the first rollout: an answer
    /// without it reads as no condition, and one with it carries the value.
    #[test]
    fn a_selector_condition_is_optional_on_the_wire() {
        let status: AiWhitelistStatusBackend =
            serde_json::from_str(DEPLOYED_RESPONSE).expect("deserialize");
        assert_eq!(status.violations[0].condition, None);
        assert_eq!(status.whitelists[0].not_permitted[0].condition, None);

        let with: AiWhitelistSelectorBackend = serde_json::from_str(
            r#"{ "kind": "agent", "key": "claude_code", "scope": "claude_code",
                 "condition": "admin_user" }"#,
        )
        .expect("deserialize");
        assert_eq!(with.condition.as_deref(), Some("admin_user"));
        let null: AiWhitelistSelectorBackend = serde_json::from_str(
            r#"{ "kind": "agent", "key": "codex", "scope": "codex", "condition": null }"#,
        )
        .expect("deserialize");
        assert_eq!(null.condition, None);
    }

    /// The list of what could not be assessed post-dates the first rollout:
    /// an answer without it reads as none, one with it carries the items at
    /// the top and per whitelist, and a status without any serializes as it
    /// did before the field existed.
    #[test]
    fn the_unassessed_observations_are_optional_on_the_wire() {
        let deployed: AiWhitelistStatusBackend =
            serde_json::from_str(DEPLOYED_RESPONSE).expect("deserialize");
        assert!(deployed.not_assessed.is_empty());
        assert!(deployed.whitelists[0].not_assessed.is_empty());
        assert!(!deployed.has_unassessed());
        let again = serde_json::to_string(&deployed).expect("serialize");
        assert!(!again.contains("notAssessed"), "{again}");

        // A host that was not assessed: the list does not fit, nothing is
        // named, and the item says which conditions nobody could check.
        let unassessed: AiWhitelistStatusBackend = serde_json::from_str(
            r#"{
                "fits": false, "coveredBy": 1, "evidenceShared": true, "truncated": false,
                "violations": [],
                "notAssessed": [{ "kind": "agent", "key": "claude_code", "scope": "claude_code",
                                  "unlessHost": ["admin_user"] }],
                "whitelists": [{
                    "whitelistId": "w1", "name": "Engineering",
                    "allowed": [{ "kind": "agent", "key": "claude_code", "scope": "",
                                  "unlessHost": ["admin_user"] }],
                    "covered": true, "fits": false,
                    "notPermitted": [], "notAccepted": [],
                    "notAssessed": [{ "kind": "agent", "key": "claude_code",
                                      "scope": "claude_code", "unlessHost": ["admin_user"] }]
                }]
            }"#,
        )
        .expect("deserialize");
        assert!(unassessed.violations.is_empty());
        assert_eq!(unassessed.not_assessed[0].token(), "agent:claude_code");
        assert_eq!(unassessed.whitelists[0].not_assessed.len(), 1);
        assert_eq!(unassessed.whitelists[0].violation_count(), 0);
        assert!(unassessed.has_unassessed());

        // One in a whitelist that does not cover the device is context only.
        let mut elsewhere = unassessed.clone();
        elsewhere.not_assessed.clear();
        elsewhere.whitelists[0].covered = false;
        assert!(!elsewhere.has_unassessed());
    }

    /// A selector without a condition serializes as it did before the field
    /// existed.
    #[test]
    fn a_selector_without_a_condition_serializes_as_before() {
        let selector = AiWhitelistSelectorBackend {
            kind: "mcp_server".to_string(),
            key: "gojiberry".to_string(),
            scope: "cursor".to_string(),
            condition: None,
            system: None,
            last_seen: None,
            confirmed: None,
            why: None,
        };
        assert_eq!(
            serde_json::to_string(&selector).expect("serialize"),
            r#"{"kind":"mcp_server","key":"gojiberry","scope":"cursor"}"#
        );
    }

    /// `enforcedKinds` / `allowed` / `accepted` post-date the first rollout, so
    /// a response predating the Hub redeploy must still parse.
    #[test]
    fn deserializes_response_predating_enforced_kinds_redeploy() {
        let status: AiWhitelistStatusBackend = serde_json::from_str(
            r#"{"fits":true,"coveredBy":1,"evidenceShared":true,"truncated":false,
                "violations":[],
                "whitelists":[{"whitelistId":"a","name":"n","covered":true,"fits":true,
                               "notPermitted":[],"notAccepted":[]}]}"#,
        )
        .expect("deserialize");
        let wl = &status.whitelists[0];
        assert!(wl.enforced_kinds.is_empty());
        assert!(wl.allowed.is_empty());
        assert!(wl.accepted.is_empty());
        assert_eq!(wl.violation_count(), 0);
    }

    /// A kind this build does not know must survive to the UI rather than
    /// failing the payload -- the Hub validates but does not close the set.
    #[test]
    fn unknown_selector_kind_still_deserializes() {
        let status: AiWhitelistStatusBackend = serde_json::from_str(
            r#"{"fits":false,"coveredBy":1,"evidenceShared":true,"truncated":false,
                "violations":[{"kind":"future_kind","key":"x","scope":"cursor"}],
                "whitelists":[]}"#,
        )
        .expect("deserialize");
        assert_eq!(status.violations[0].kind, "future_kind");
        assert_eq!(status.violations[0].token(), "future_kind:x");
    }

    /// Nothing covers the device: distinct from a failing evaluation.
    #[test]
    fn uncovered_device_is_not_a_violation() {
        let status: AiWhitelistStatusBackend = serde_json::from_str(
            r#"{"fits":false,"coveredBy":0,"evidenceShared":true,"truncated":false,
                "violations":[],"whitelists":[]}"#,
        )
        .expect("deserialize");
        assert!(status.is_uncovered());
        assert!(status.violations.is_empty());
    }

    /// Truncated or unshared evidence makes `fits` unusable as a verdict.
    #[test]
    fn inconclusive_evidence_is_flagged() {
        let truncated: AiWhitelistStatusBackend = serde_json::from_str(
            r#"{"fits":false,"coveredBy":1,"evidenceShared":true,"truncated":true,
                "violations":[],"whitelists":[]}"#,
        )
        .expect("deserialize");
        assert!(truncated.evidence_is_inconclusive());

        let denied: AiWhitelistStatusBackend = serde_json::from_str(
            r#"{"fits":false,"coveredBy":1,"evidenceShared":false,"truncated":false,
                "violations":[],"whitelists":[]}"#,
        )
        .expect("deserialize");
        assert!(denied.evidence_is_inconclusive());
    }

    /// The folder fields post-date the first rollout: an answer without them
    /// reads as none and is written back without them.
    #[test]
    fn an_answer_without_the_folder_fields_reads_and_writes_as_before() {
        let deployed: AiWhitelistStatusBackend =
            serde_json::from_str(DEPLOYED_RESPONSE).expect("deserialize");
        assert!(deployed.violation_totals.is_empty());
        assert_eq!(deployed.whitelists[0].folders_since, None);
        let item = &deployed.violations[0];
        assert_eq!(
            (&item.system, &item.last_seen, &item.confirmed, &item.why),
            (&None, &None, &None, &None)
        );
        let before: serde_json::Value =
            serde_json::from_str(DEPLOYED_RESPONSE).expect("deserialize");
        assert_eq!(serde_json::to_value(&deployed).expect("serialize"), before);
    }

    /// An answer about folders, in the casing this endpoint has and in the
    /// casing of the other new endpoint.
    #[test]
    fn an_answer_about_folders_reads_in_either_casing() {
        let answer = r#"{
            "fits": false, "coveredBy": 1, "evidenceShared": true, "truncated": false,
            "violations": [{ "kind": "folder", "key": "~/Private", "scope": "cursor",
                             "system": "macos", "lastSeen": "2027-01-05T10:00:00Z",
                             "confirmed": false }],
            "violationTotals": { "cursor": 134 },
            "notAssessed": [{ "kind": "folder", "key": "", "scope": "codex",
                              "why": "not_received" }],
            "whitelists": [{
                "whitelistId": "w1", "name": "Engineering",
                "enforcedKinds": ["folder"],
                "allowed": [{ "kind": "folder", "key": "~/Work", "scope": "", "system": "any" }],
                "accepted": [],
                "covered": true, "fits": false,
                "notPermitted": [{ "kind": "folder", "key": "~/Private", "scope": "cursor",
                                   "system": "macos", "lastSeen": "2027-01-05T10:00:00Z" }],
                "notAccepted": [],
                "foldersSince": "2027-01-04T09:00:00Z"
            }]
        }"#;
        let status: AiWhitelistStatusBackend = serde_json::from_str(answer).expect("deserialize");
        let used = &status.violations[0];
        assert_eq!(used.kind, crate::ai_folder_backend::FOLDER_KIND);
        assert_eq!(used.system.as_deref(), Some("macos"));
        assert_eq!(used.confirmed, Some(false));
        assert_eq!(status.violation_totals["cursor"], 134);
        assert_eq!(
            status.not_assessed[0].why.as_deref(),
            Some(WHY_NOT_RECEIVED)
        );
        let list = &status.whitelists[0];
        assert!(used.last_seen > list.folders_since);
        assert_eq!(list.allowed[0].system.as_deref(), Some("any"));
        assert_eq!(list.not_permitted[0].confirmed, None);

        let snake = answer
            .replace("lastSeen", "last_seen")
            .replace("violationTotals", "violation_totals")
            .replace("foldersSince", "folders_since");
        assert_ne!(snake, answer);
        let read: AiWhitelistStatusBackend = serde_json::from_str(&snake).expect("deserialize");
        assert_eq!(read, status);
        // What is written has the casing of the endpoint.
        let written = serde_json::to_value(&status).expect("serialize");
        let expected: serde_json::Value = serde_json::from_str(answer).expect("deserialize");
        assert_eq!(written, expected);
    }
}
