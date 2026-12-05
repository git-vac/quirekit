use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::input;
use crate::model::{self, Case, Excerpt, Manifest, SCHEMA_VERSION};
use crate::report;

const MANIFEST: &str = "manifest.json";
const REPORT: &str = "index.html";
const EVIDENCE: &str = "evidence";

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn check_version(version: u32) -> Result<()> {
    ensure!(
        version == SCHEMA_VERSION,
        "unsupported schema version {version} (expected {SCHEMA_VERSION})"
    );
    Ok(())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn build(case_path: &Path, out: &Path) -> Result<()> {
    input::checked_entry(case_path, false)?;
    let case: Case = serde_json::from_slice(&fs::read(case_path)?)
        .with_context(|| format!("reading case {}", case_path.display()))?;
    check_version(case.schema_version)?;
    let case_root = parent(case_path).canonicalize()?;
    let private = input::resolve(&case_root, "private", true)?;
    let redacted = input::resolve(&case_root, "redacted", true)?;

    let mut artifact_ids = BTreeSet::new();
    let mut originals = BTreeMap::new();
    let mut original_paths = BTreeSet::new();
    for original in &case.originals {
        input::id(&original.id)?;
        ensure!(
            artifact_ids.insert(&original.id),
            "duplicate artifact ID {:?}",
            original.id
        );
        let path = input::resolve(&private, &original.path, false)?;
        ensure!(
            original_paths.insert(path),
            "multiple originals refer to the same file"
        );
        originals.insert(original.id.as_str(), original);
    }
    let mut derivatives = BTreeMap::new();
    for derivative in &case.derivatives {
        input::id(&derivative.id)?;
        ensure!(
            artifact_ids.insert(&derivative.id),
            "duplicate artifact ID {:?}",
            derivative.id
        );
        ensure!(
            originals.contains_key(derivative.original.as_str()),
            "derivative {:?} refers to unknown original {:?}",
            derivative.id,
            derivative.original
        );
        input::portable_path(&derivative.path)?;
        derivatives.insert(derivative.id.as_str(), derivative);
    }

    let mut excerpts = Vec::new();
    let mut bytes = BTreeMap::new();
    let mut values = BTreeMap::new();
    let mut loaded = BTreeMap::<&str, Value>::new();
    let mut derivative_paths = BTreeSet::new();
    for selection in case.selection {
        input::id(&selection.id)?;
        ensure!(
            !values.contains_key(&selection.id),
            "duplicate excerpt ID {:?}",
            selection.id
        );
        let derivative = derivatives
            .get(selection.derivative.as_str())
            .with_context(|| {
                format!(
                    "excerpt {:?} refers to unknown derivative {:?}",
                    selection.id, selection.derivative
                )
            })?;
        let original = originals[derivative.original.as_str()];
        if !loaded.contains_key(derivative.id.as_str()) {
            let path = input::resolve(&redacted, &derivative.path, false)?;
            ensure!(
                derivative_paths.insert(path.clone()),
                "multiple selected derivatives refer to the same file"
            );
            let source = input::json(&fs::read(&path)?)
                .with_context(|| format!("reading JSON derivative {:?}", derivative.id))?;
            loaded.insert(&derivative.id, source);
        }
        let value = input::select(&loaded[derivative.id.as_str()], &selection.pointer)
            .with_context(|| {
                format!(
                    "selecting excerpt {:?} from derivative {:?}",
                    selection.id, derivative.id
                )
            })?;
        let content = encode(value)?;
        let excerpt = Excerpt {
            id: selection.id,
            derivative: derivative.id.clone(),
            original: original.id.clone(),
            pointer: selection.pointer,
            collection: original.collection.clone(),
            transformation: derivative.transformation.clone(),
            sha256: hash(&content),
        };
        bytes.insert(excerpt.file(), content);
        values.insert(excerpt.id.clone(), value.clone());
        excerpts.push(excerpt);
    }
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        title: case.title,
        evidence: excerpts,
        findings: case.findings,
    };
    validate_manifest(&manifest)?;
    let comparisons = model::compare(&manifest, &values)?;
    let html = report::render(&manifest, &comparisons, &values)?;
    let manifest_bytes = encode(&manifest)?;

    fs::create_dir_all(parent(out))?;
    let stage = tempfile::Builder::new()
        .prefix(".quirekit-")
        .tempdir_in(parent(out))?;
    fs::create_dir(stage.path().join(EVIDENCE))?;
    for (name, content) in bytes {
        fs::write(stage.path().join(EVIDENCE).join(name), content)?;
    }
    fs::write(stage.path().join(REPORT), html)?;
    fs::write(stage.path().join(MANIFEST), manifest_bytes)?;

    // Reserve the name without replacing an existing directory. Publish the manifest last,
    // so an interrupted publication can never verify as a complete bundle.
    fs::create_dir(out)
        .with_context(|| format!("creating new output directory {}", out.display()))?;
    for name in [EVIDENCE, REPORT, MANIFEST] {
        fs::rename(stage.path().join(name), out.join(name))
            .with_context(|| format!("publishing {name} to {}", out.display()))?;
    }
    Ok(())
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    check_version(manifest.schema_version)?;
    model::nonempty("case title", &manifest.title)?;
    let mut excerpt_ids = BTreeSet::new();
    let mut original_context = BTreeMap::new();
    let mut derivative_sources = BTreeMap::new();
    let mut pointers = BTreeMap::new();
    for excerpt in &manifest.evidence {
        for id in [&excerpt.id, &excerpt.original, &excerpt.derivative] {
            input::id(id)?;
        }
        ensure!(
            excerpt_ids.insert(&excerpt.id),
            "duplicate excerpt ID {:?}",
            excerpt.id
        );
        input::pointer_tokens(&excerpt.pointer)?;
        ensure!(
            excerpt.sha256.len() == 64
                && excerpt
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid SHA-256 for excerpt {:?}",
            excerpt.id
        );
        model::nonempty("collector", &excerpt.collection.collector)?;
        model::nonempty("collection method", &excerpt.collection.method)?;
        model::nonempty("collection time", &excerpt.collection.collected_at)?;
        model::nonempty("derivative transformation", &excerpt.transformation)?;
        let former = original_context.insert(&excerpt.original, &excerpt.collection);
        ensure!(
            former.is_none_or(|context| context == &excerpt.collection),
            "conflicting collection contexts for original {:?}",
            excerpt.original
        );
        let source = (&excerpt.original, &excerpt.transformation);
        let former = derivative_sources.insert(&excerpt.derivative, source);
        ensure!(
            former.is_none_or(|prior| prior == source),
            "conflicting provenance for derivative {:?}",
            excerpt.derivative
        );
        let former = pointers.insert((&excerpt.derivative, &excerpt.pointer), &excerpt.sha256);
        ensure!(
            former.is_none_or(|prior| prior == &excerpt.sha256),
            "conflicting evidence hashes for pointer {:?} in derivative {:?}",
            excerpt.pointer,
            excerpt.derivative
        );
    }
    for id in derivative_sources.keys() {
        ensure!(
            !original_context.contains_key(id),
            "duplicate artifact ID {id:?}"
        );
    }
    Ok(())
}

fn check_entries<'a>(dir: &Path, expected: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let expected: BTreeSet<_> = expected.into_iter().collect();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        ensure!(
            name.to_str().is_some_and(|name| expected.contains(name)),
            "unexpected bundle entry {}",
            dir.join(name).display()
        );
    }
    Ok(())
}

pub fn verify(bundle: &Path) -> Result<usize> {
    input::checked_entry(bundle, true)?;
    let root = bundle.canonicalize()?;
    let manifest_file =
        input::resolve(&root, MANIFEST, false).context("bundle has no usable manifest")?;
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(manifest_file)?).context("reading manifest.json")?;
    validate_manifest(&manifest)?;
    let evidence_dir = input::resolve(&root, EVIDENCE, true)?;
    let mut values = BTreeMap::new();
    for excerpt in &manifest.evidence {
        let name = excerpt.file();
        let relative = format!("{EVIDENCE}/{name}");
        let file = input::resolve(&evidence_dir, &name, false)
            .with_context(|| format!("unavailable evidence file {relative}"))?;
        let bytes = fs::read(file).with_context(|| format!("reading evidence file {relative}"))?;
        ensure!(
            hash(&bytes) == excerpt.sha256,
            "SHA-256 mismatch: {relative}"
        );
        values.insert(
            excerpt.id.clone(),
            input::json(&bytes).with_context(|| format!("invalid JSON in {relative}"))?,
        );
    }
    let comparisons = model::compare(&manifest, &values)?;
    let html = report::render(&manifest, &comparisons, &values)?;
    let report_path =
        input::resolve(&root, REPORT, false).context("bundle has no usable index.html")?;
    ensure!(
        fs::read(report_path)? == html.as_bytes(),
        "index.html differs from the report generated from this manifest and its evidence"
    );
    check_entries(&root, [MANIFEST, REPORT, EVIDENCE])?;
    let names: Vec<_> = manifest.evidence.iter().map(Excerpt::file).collect();
    check_entries(&evidence_dir, names.iter().map(String::as_str))?;
    Ok(values.len())
}
