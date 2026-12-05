use std::collections::BTreeMap;
use std::fmt::Write;

use anyhow::Result;
use serde_json::Value;

use crate::VERIFICATION_LIMIT;
use crate::model::{Captures, Comparison, Disposition, Manifest, Observation};

fn escape(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn link(id: &str) -> String {
    let id = escape(id);
    format!("<a class=\"cite\" href=\"#evidence-{id}\">{id}</a>")
}

fn links(ids: &[String]) -> String {
    ids.iter().map(|id| link(id)).collect::<Vec<_>>().join(" ")
}

fn observation(
    html: &mut String,
    title: &str,
    obs: &Observation,
    capture: &Captures,
) -> Result<()> {
    let request_link = link(&obs.request);
    let state_link = link(&obs.state);
    writeln!(
        html,
        "<article><h3>{title}</h3><dl><div><dt>Response</dt><dd>HTTP {} {request_link}</dd></div><div><dt>Independent state</dt><dd>{} → {} {state_link}</dd></div></dl>",
        capture.request.http_status,
        escape(&capture.state.before),
        escape(&capture.state.after)
    )?;
    for claim in &obs.claims {
        writeln!(
            html,
            "<p>{} {}</p>",
            escape(&claim.text),
            links(&claim.evidence)
        )?;
    }
    writeln!(html, "</article>")?;
    Ok(())
}

pub fn render(
    manifest: &Manifest,
    comparisons: &[Comparison],
    values: &BTreeMap<String, Value>,
) -> Result<String> {
    let title = escape(&manifest.title);
    let mut html = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title} · Quirekit</title><style>{}</style></head>\n<body><main><header><p class=\"brand\">Quirekit · Retest report</p><h1>{title}</h1><nav aria-label=\"Bundle\"><a href=\"#evidence\">Selected evidence</a> <a href=\"manifest.json\">Manifest</a></nav></header>\n",
        include_str!("report.css")
    );
    for (finding, comparison) in manifest.findings.iter().zip(comparisons) {
        let decision = &finding.decision;
        let (disposition, class) = match decision.disposition {
            Disposition::Open => ("Open for review", "open"),
            Disposition::Closed => ("Closed under tested conditions", "closed"),
        };
        writeln!(
            html,
            "<section class=\"finding\"><h2>{} · {}</h2><div class=\"decision {class}\"><h3>{disposition}</h3><p class=\"metadata\">Reviewer {} · {}</p><p><strong>Scope.</strong> {} {}</p><p>{} {}</p></div>",
            escape(&finding.id),
            escape(&finding.title),
            escape(&decision.reviewer),
            escape(&decision.reviewed_at),
            escape(&decision.scope),
            links(&decision.evidence),
            escape(&decision.rationale),
            links(&decision.evidence)
        )?;
        let mismatches = comparison.mismatches();
        let (summary, outcome) = if !mismatches.is_empty() {
            (
                format!(
                    "Inconclusive · mismatch in {}",
                    mismatches.join(", ").to_lowercase()
                ),
                "open",
            )
        } else if comparison.supports_closure() {
            (
                "Comparable · denial and unchanged state support closure".to_owned(),
                "closed",
            )
        } else {
            (
                "Comparable · response and state do not support closure".to_owned(),
                "open",
            )
        };
        let comparison_sources = [
            &finding.original.request,
            &finding.original.state,
            &finding.retest.request,
            &finding.retest.state,
        ]
        .into_iter()
        .map(|id| link(id))
        .collect::<Vec<_>>()
        .join(" ");
        writeln!(
            html,
            "<h3>Evidence comparison</h3><p class=\"outcome {outcome}\">{} {comparison_sources}</p><div class=\"observations\">",
            escape(&summary)
        )?;
        observation(
            &mut html,
            "Original assessment",
            &finding.original,
            &comparison.original,
        )?;
        observation(&mut html, "Retest", &finding.retest, &comparison.retest)?;
        writeln!(
            html,
            "</div><div class=\"table-scroll\"><table><caption>Conditions exercised</caption><thead><tr><th scope=\"col\">Condition</th><th scope=\"col\">Original</th><th scope=\"col\">Retest</th><th scope=\"col\">Result</th></tr></thead><tbody>"
        )?;
        for (field, original, retest, from_state) in comparison.fields() {
            let (original_id, retest_id) = if from_state {
                (&finding.original.state, &finding.retest.state)
            } else {
                (&finding.original.request, &finding.retest.request)
            };
            let result = if original == retest {
                "Match"
            } else {
                "Mismatch"
            };
            writeln!(
                html,
                "<tr><th scope=\"row\">{field}</th><td>{} {}</td><td>{} {}</td><td>{result}</td></tr>",
                escape(original),
                link(original_id),
                escape(retest),
                link(retest_id)
            )?;
        }
        writeln!(html, "</tbody></table></div></section>")?;
    }

    writeln!(html, "<section id=\"evidence\"><h2>Selected evidence</h2>")?;
    for excerpt in &manifest.evidence {
        let id = escape(&excerpt.id);
        let collection = &excerpt.collection;
        let pointer = if excerpt.pointer.is_empty() {
            "whole document".to_owned()
        } else {
            escape(&excerpt.pointer)
        };
        let json = escape(&serde_json::to_string_pretty(&values[&excerpt.id])?);
        writeln!(
            html,
            "<article class=\"excerpt\" id=\"evidence-{id}\"><h3>{id}</h3><p><a href=\"evidence/{}\">Open excerpt JSON</a></p><dl><div><dt>Derivative / original</dt><dd><code>{}</code> / <code>{}</code></dd></div><div><dt>JSON Pointer</dt><dd><code>{pointer}</code></dd></div><div><dt>Collected</dt><dd>{} · {} · {}</dd></div><div><dt>Transformation</dt><dd>{}</dd></div></dl><pre>{json}</pre></article>",
            escape(&excerpt.file()),
            escape(&excerpt.derivative),
            escape(&excerpt.original),
            escape(&collection.collector),
            escape(&collection.collected_at),
            escape(&collection.method),
            escape(&excerpt.transformation)
        )?;
    }
    writeln!(
        html,
        "</section><footer><h2>Verification</h2><p>Run <code>quirekit verify &lt;bundle&gt;</code> to check file hashes, references and the generated report.</p><p>{VERIFICATION_LIMIT}</p></footer></main></body></html>"
    )?;
    Ok(html)
}
