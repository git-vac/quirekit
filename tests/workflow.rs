use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

#[path = "../example/synthetic.rs"]
mod synthetic;

use synthetic::PRIVATE_MARKER;
const UNSELECTED_MARKER: &str = "QUIREKIT_UNSELECTED_8D63174B";

fn cli(args: &[&str], paths: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quirekit"))
        .args(args)
        .args(paths)
        .output()
        .unwrap()
}

fn build(case: &Path, out: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quirekit"))
        .arg("build")
        .arg("--case")
        .arg(case)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn failure(output: Output, expected: &str) {
    assert!(!output.status.success());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains(expected), "{message}");
}

fn copy_dir(source: &Path, destination: &Path) {
    fs::create_dir(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn fixture() -> (TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("case");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("example");
    fs::create_dir(&path).unwrap();
    for case in ["comparable.json", "inconclusive.json"] {
        fs::copy(source.join(case), path.join(case)).unwrap();
    }
    copy_dir(&source.join("redacted"), &path.join("redacted"));
    synthetic::prepare(&path).unwrap();
    (temp, path)
}

fn edit_json(path: &Path, edit: impl FnOnce(&mut Value)) {
    let mut value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    edit(&mut value);
    fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

#[cfg(unix)]
fn link_directory(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(windows)]
fn link_directory(link: &Path, target: &Path) {
    success(Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "New-Item -ItemType Junction -Path $env:QUIREKIT_TEST_LINK -Target $env:QUIREKIT_TEST_TARGET -ErrorAction Stop | Out-Null"])
        .env("QUIREKIT_TEST_LINK", link)
        .env("QUIREKIT_TEST_TARGET", target)
        .output().unwrap());
}

fn assert_no_private_material(path: &Path) {
    let name = path.file_name().unwrap().to_string_lossy();
    for marker in [PRIVATE_MARKER, UNSELECTED_MARKER] {
        assert!(!name.contains(marker));
        if path.is_file() {
            let bytes = fs::read(path).unwrap();
            assert!(
                !bytes
                    .windows(marker.len())
                    .any(|window| window == marker.as_bytes())
            );
        }
    }
    if path.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            assert_no_private_material(&entry.unwrap().path());
        }
    }
}

#[test]
fn builds_and_verifies_portable_reports_with_distinct_judgments() {
    let (temp, source) = fixture();
    assert!(
        fs::read_to_string(source.join("private/original-original-request.json"))
            .unwrap()
            .contains(PRIVATE_MARKER)
    );
    assert!(
        fs::read_to_string(source.join("redacted/redacted-original-state.json"))
            .unwrap()
            .contains(UNSELECTED_MARKER)
    );
    for (name, disposition, summary) in [
        (
            "comparable",
            "Closed under tested conditions",
            "Comparable · denial and unchanged state support closure",
        ),
        (
            "inconclusive",
            "Open for review",
            "Inconclusive · mismatch in actor",
        ),
    ] {
        let out = temp.path().join(name);
        success(build(&source.join(format!("{name}.json")), &out));
        let moved = temp.path().join(format!("copied-{name}"));
        copy_dir(&out, &moved);
        let verified = success(cli(&["verify"], &[&moved]));
        assert!(verified.contains("4 evidence excerpts"));
        assert!(verified.contains("rewritten unsigned manifest"));
        let report = fs::read_to_string(moved.join("index.html")).unwrap();
        for text in [
            disposition,
            summary,
            "HTTP 403",
            "normal → normal",
            "Mira Chen",
        ] {
            assert!(report.contains(text), "missing {text:?}");
        }
        for entry in fs::read_dir(moved.join("evidence")).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let id = path.file_stem().unwrap().to_str().unwrap();
            assert!(report.contains(&format!("href=\"#evidence-{id}\"")));
            assert!(report.contains(&format!("id=\"evidence-{id}\"")));
            assert!(report.contains(&format!("href=\"evidence/{id}.json\"")));
        }
        assert_no_private_material(&moved);
    }
}

#[test]
fn catches_tampering_missing_files_and_extra_files() {
    let (temp, source) = fixture();
    let out = temp.path().join("bundle");
    success(build(&source.join("comparable.json"), &out));
    let evidence = out.join("evidence/comparable-state.json");
    let bytes = fs::read(&evidence).unwrap();
    fs::write(&evidence, b"{}\n").unwrap();
    failure(
        cli(&["verify"], &[&out]),
        "SHA-256 mismatch: evidence/comparable-state.json",
    );
    fs::remove_file(&evidence).unwrap();
    failure(
        cli(&["verify"], &[&out]),
        "unavailable evidence file evidence/comparable-state.json",
    );
    fs::write(&evidence, &bytes).unwrap();
    let extra = out.join("extra.txt");
    fs::write(&extra, b"unlisted").unwrap();
    failure(cli(&["verify"], &[&out]), "unexpected bundle entry");
    fs::remove_file(extra).unwrap();
    fs::write(out.join("index.html"), b"replacement report").unwrap();
    failure(cli(&["verify"], &[&out]), "index.html differs");
}

#[test]
fn rejects_duplicate_ids_and_broken_excerpts_without_publishing() {
    let (temp, source) = fixture();
    let case = source.join("comparable.json");
    let initial = fs::read(&case).unwrap();
    let out = temp.path().join("bundle");
    edit_json(&case, |v| {
        v["derivatives"][0]["id"] = v["originals"][0]["id"].clone()
    });
    failure(build(&case, &out), "duplicate artifact ID");
    assert!(!out.exists());
    fs::write(&case, &initial).unwrap();
    edit_json(&case, |v| v["selection"][0]["pointer"] = json!("/absent"));
    failure(build(&case, &out), "does not resolve");
    assert!(!out.exists());
    fs::write(&case, &initial).unwrap();
    edit_json(&case, |v| {
        v["findings"][0]["original"]["claims"][0]["evidence"][0] = json!("unknown")
    });
    failure(build(&case, &out), "unknown excerpt");
    assert!(!out.exists());
    fs::write(&case, &initial).unwrap();
    success(build(&case, &out));
    failure(build(&case, &out), "creating new output directory");
    success(cli(&["verify"], &[&out]));
}

#[test]
fn requires_independent_unchanged_state_and_a_reviewers_decision_to_close() {
    let (temp, source) = fixture();
    let comparable = source.join("comparable.json");
    let inconclusive = source.join("inconclusive.json");
    let out = temp.path().join("bundle");
    edit_json(&inconclusive, |v| {
        v["findings"][0]["decision"]["disposition"] = json!("closed")
    });
    failure(
        build(&inconclusive, &out),
        "closed decision requires matching conditions",
    );
    edit_json(&comparable, |v| {
        v["findings"][0]["decision"]["disposition"] = json!("open")
    });
    let held = temp.path().join("held");
    success(build(&comparable, &held));
    let html = fs::read_to_string(held.join("index.html")).unwrap();
    assert!(html.contains("Open for review"));
    assert!(html.contains("denial and unchanged state support closure"));

    edit_json(&comparable, |v| {
        v["findings"][0]["decision"]["disposition"] = json!("closed")
    });
    edit_json(
        &source.join("redacted/redacted-comparable-state.json"),
        |v| v["snapshot"]["after"] = json!("urgent"),
    );
    failure(
        build(&comparable, &out),
        "independently observed unchanged state",
    );
    edit_json(&comparable, |v| {
        v["derivatives"][3]["original"] = v["derivatives"][2]["original"].clone()
    });
    failure(build(&comparable, &out), "distinct originals");
    assert!(!out.exists());
}

#[test]
fn rejects_nonportable_paths_and_linked_directories() {
    let (temp, source) = fixture();
    let case = source.join("comparable.json");
    let out = temp.path().join("bundle");
    for path in [
        "../private/original-original-request.json",
        "/etc/passwd",
        "C:/outside.json",
        "x\\..\\outside.json",
        "sub//capture.json",
        "NUL.json",
        "trail./file.json",
        "file.json:stream",
    ] {
        edit_json(&case, |v| v["derivatives"][0]["path"] = json!(path));
        failure(build(&case, &out), "invalid portable relative path");
    }
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("trace.json"), "{}").unwrap();
    let link = source.join("redacted/linked");
    #[cfg(any(unix, windows))]
    {
        link_directory(&link, &outside);
        let initial_path = "redacted-original-request.json";
        edit_json(&case, |v| {
            v["derivatives"][0]["path"] = json!("linked/trace.json")
        });
        failure(
            build(&case, &out),
            "links and reparse points are not allowed",
        );
        edit_json(&case, |v| v["derivatives"][0]["path"] = json!(initial_path));
        success(build(&case, &out));
        let evidence = out.join("evidence");
        fs::rename(&evidence, temp.path().join("saved-evidence")).unwrap();
        link_directory(&evidence, &outside);
        failure(
            cli(&["verify"], &[&out]),
            "links and reparse points are not allowed",
        );
    }
}

#[test]
fn escapes_labels_and_artifact_text_and_validates_pointer_syntax() {
    let (temp, source) = fixture();
    let case = source.join("comparable.json");
    let out = temp.path().join("bundle");
    let artifact = source.join("redacted/redacted-comparable-state.json");
    let snippet = "</pre><script>alert('excerpt & label')</script>";
    let decimal = "123456789012345678901234567890.000001";
    edit_json(&artifact, |v| {
        let snapshot = v["snapshot"].clone();
        let precise = decimal.parse::<serde_json::Number>().unwrap();
        *v = json!({"a/b~c": [snapshot, [snippet, precise]]});
    });
    edit_json(&case, |v| {
        v["title"] = json!(snippet);
        v["derivatives"][3]["transformation"] = json!(snippet);
        v["selection"][3]["pointer"] = json!("/a~1b~0c/0");
        v["selection"].as_array_mut().unwrap().push(json!({
            "id": "quoted-excerpt", "derivative": "redacted-comparable-state", "pointer": "/a~1b~0c/1"
        }));
        v["findings"][0]["retest"]["claims"][0]["evidence"]
            .as_array_mut()
            .unwrap()
            .push(json!("quoted-excerpt"));
    });
    success(build(&case, &out));
    let report = fs::read_to_string(out.join("index.html")).unwrap();
    assert!(!report.contains("<script>"));
    assert!(report.contains("&lt;script&gt;alert(&#39;excerpt &amp; label&#39;)&lt;/script&gt;"));
    let excerpt = fs::read_to_string(out.join("evidence/quoted-excerpt.json")).unwrap();
    assert!(excerpt.contains(snippet));
    assert!(excerpt.contains(decimal));
    for (pointer, error) in [
        ("/a~2b/0", "invalid JSON Pointer escape"),
        ("/a~1b~0c/01", "does not resolve"),
    ] {
        edit_json(&case, |v| v["selection"][3]["pointer"] = json!(pointer));
        failure(build(&case, &temp.path().join("bad-pointer")), error);
    }
    fs::write(&artifact, r#"{"snapshot":0,"snapshot":1}"#).unwrap();
    failure(
        build(&case, &temp.path().join("ambiguous")),
        "duplicate JSON object key",
    );
}
