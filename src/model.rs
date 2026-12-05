use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub schema_version: u32,
    pub title: String,
    pub originals: Vec<Original>,
    pub derivatives: Vec<Derivative>,
    pub selection: Vec<Selection>,
    pub findings: Vec<Finding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Original {
    pub id: String,
    pub path: String,
    pub collection: Collection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Derivative {
    pub id: String,
    pub original: String,
    pub path: String,
    pub transformation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub id: String,
    pub derivative: String,
    pub pointer: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    pub collector: String,
    pub method: String,
    pub collected_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub title: String,
    pub evidence: Vec<Excerpt>,
    pub findings: Vec<Finding>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Excerpt {
    pub id: String,
    pub derivative: String,
    pub original: String,
    pub pointer: String,
    pub collection: Collection,
    pub transformation: String,
    pub sha256: String,
}

impl Excerpt {
    pub fn file(&self) -> String {
        format!("{}.json", self.id)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub original: Observation,
    pub retest: Observation,
    pub decision: Decision,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub request: String,
    pub state: String,
    pub claims: Vec<Claim>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub text: String,
    pub evidence: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub reviewer: String,
    pub reviewed_at: String,
    pub disposition: Disposition,
    pub scope: String,
    pub rationale: String,
    pub evidence: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Open,
    Closed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestTrace {
    pub actor: String,
    pub operation: String,
    pub target: String,
    pub fixture: String,
    pub http_status: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateRecord {
    pub target: String,
    pub fixture: String,
    pub before: String,
    pub after: String,
}

pub struct Captures {
    pub request: RequestTrace,
    pub state: StateRecord,
}

pub struct Comparison {
    pub original: Captures,
    pub retest: Captures,
}

impl Comparison {
    pub fn fields(&self) -> [(&'static str, &str, &str, bool); 5] {
        let a = &self.original.request;
        let b = &self.retest.request;
        [
            ("Actor", &a.actor, &b.actor, false),
            ("Operation", &a.operation, &b.operation, false),
            ("Target", &a.target, &b.target, false),
            ("Fixture", &a.fixture, &b.fixture, false),
            (
                "Starting state",
                &self.original.state.before,
                &self.retest.state.before,
                true,
            ),
        ]
    }

    pub fn mismatches(&self) -> Vec<&'static str> {
        self.fields()
            .into_iter()
            .filter_map(|(name, original, retest, _)| (original != retest).then_some(name))
            .collect()
    }

    pub fn supports_closure(&self) -> bool {
        self.mismatches().is_empty()
            && self.retest.request.http_status == 403
            && self.retest.state.before == self.retest.state.after
    }
}

pub fn nonempty(name: &str, value: &str) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{name} must not be blank");
    Ok(())
}

fn links<'a>(
    refs: &'a [String],
    evidence: &BTreeMap<&str, &Excerpt>,
    used: &mut BTreeSet<&'a str>,
) -> Result<()> {
    ensure!(
        !refs.is_empty(),
        "a claim or decision has no evidence links"
    );
    for id in refs {
        ensure!(evidence.contains_key(id.as_str()), "unknown excerpt {id:?}");
        used.insert(id);
    }
    Ok(())
}

fn captures<'a>(
    obs: &'a Observation,
    evidence: &BTreeMap<&str, &Excerpt>,
    values: &BTreeMap<String, Value>,
    used: &mut BTreeSet<&'a str>,
) -> Result<Captures> {
    let request_excerpt = evidence
        .get(obs.request.as_str())
        .with_context(|| format!("unknown request excerpt {:?}", obs.request))?;
    let state_excerpt = evidence
        .get(obs.state.as_str())
        .with_context(|| format!("unknown state excerpt {:?}", obs.state))?;
    ensure!(
        request_excerpt.original != state_excerpt.original,
        "request and state excerpts must come from distinct originals"
    );
    let request = RequestTrace::deserialize(&values[&obs.request])
        .with_context(|| format!("invalid request trace in {:?}", obs.request))?;
    let state = StateRecord::deserialize(&values[&obs.state])
        .with_context(|| format!("invalid state record in {:?}", obs.state))?;
    ensure!(
        (100..=599).contains(&request.http_status),
        "HTTP status is outside 100–599"
    );
    nonempty("actor", &request.actor)?;
    nonempty("operation", &request.operation)?;
    nonempty("target", &request.target)?;
    nonempty("fixture", &request.fixture)?;
    ensure!(
        request.target == state.target && request.fixture == state.fixture,
        "state excerpt must describe the request's target and fixture"
    );
    used.extend([obs.request.as_str(), obs.state.as_str()]);
    for claim in &obs.claims {
        nonempty("claim text", &claim.text)?;
        links(&claim.evidence, evidence, used)?;
    }
    Ok(Captures { request, state })
}

pub fn compare(manifest: &Manifest, values: &BTreeMap<String, Value>) -> Result<Vec<Comparison>> {
    let evidence: BTreeMap<_, _> = manifest
        .evidence
        .iter()
        .map(|e| (e.id.as_str(), e))
        .collect();
    let mut used = BTreeSet::new();
    let mut finding_ids = BTreeSet::new();
    ensure!(
        !manifest.findings.is_empty(),
        "case must declare at least one finding"
    );
    let comparisons = manifest.findings.iter().map(|finding| {
        let mut compare_finding = || -> Result<Comparison> {
            nonempty("finding ID", &finding.id)?;
            ensure!(finding_ids.insert(&finding.id), "duplicate finding ID");
            nonempty("finding title", &finding.title)?;
            let original = captures(&finding.original, &evidence, values, &mut used)?;
            let retest = captures(&finding.retest, &evidence, values, &mut used)?;
            let capture_ids = [&finding.original.request, &finding.original.state,
                &finding.retest.request, &finding.retest.state];
            let originals: BTreeSet<_> = capture_ids.iter().map(|id| &evidence[id.as_str()].original).collect();
            ensure!(originals.len() == capture_ids.len(), "original and retest must use distinct captures");
            ensure!((200..300).contains(&original.request.http_status) && original.state.before != original.state.after,
                "original evidence must show a successful request and a changed record");
            let comparison = Comparison { original, retest };
            let decision = &finding.decision;
            nonempty("reviewer", &decision.reviewer)?;
            nonempty("review time", &decision.reviewed_at)?;
            nonempty("decision scope", &decision.scope)?;
            nonempty("decision rationale", &decision.rationale)?;
            links(&decision.evidence, &evidence, &mut used)?;
            ensure!(decision.disposition != Disposition::Closed || comparison.supports_closure(),
                "a closed decision requires matching conditions, HTTP 403, and independently observed unchanged state");
            Ok(comparison)
        };
        compare_finding().with_context(|| format!("finding {:?}", finding.id))
    }).collect::<Result<Vec<_>>>()?;
    for id in evidence.keys() {
        ensure!(
            used.contains(id),
            "selected excerpt {id:?} has no report reference"
        );
    }
    Ok(comparisons)
}
