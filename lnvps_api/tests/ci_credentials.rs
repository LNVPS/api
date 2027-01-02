use std::path::{Path, PathBuf};

const PUBLIC_BUILD_ARGS: [&str; 2] = ["DEMO_TOKEN", "API_TOKEN=$DEMO_TOKEN"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn collect(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && name != "node_modules" && name != ".git" {
                collect(&path, out);
            }
        } else if name.ends_with("Dockerfile")
            || name.ends_with(".hcl")
            || path.parent().unwrap().ends_with(".github/workflows")
        {
            let text = std::fs::read_to_string(&path).unwrap();
            out.push((path.display().to_string(), text.replace("\\\n", " ")));
        }
    }
}

fn build_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    collect(&root(), &mut out);
    assert!(out.iter().any(|(p, _)| p.ends_with("build.yml")));
    out
}

fn is_credential(text: &str) -> bool {
    ["PASS", "SECRET", "TOKEN", "KEY"]
        .iter()
        .any(|word| text.to_uppercase().contains(word))
}

#[test]
fn no_credential_is_a_build_argument() {
    for (path, text) in build_files() {
        for line in text.lines().map(str::trim) {
            if path.ends_with("Dockerfile") {
                let declared = line
                    .strip_prefix("ARG ")
                    .or_else(|| line.strip_prefix("ENV "));
                if let Some(declared) = declared {
                    let public = PUBLIC_BUILD_ARGS.iter().any(|a| declared.starts_with(a));
                    assert!(public || !is_credential(declared), "{path}: {line}");
                }
            } else if path.ends_with(".hcl") {
                if let Some((name, _)) = line.split_once('=') {
                    let passed_on = text.contains(&format!("= {}\n", name.trim()));
                    assert!(!(passed_on && is_credential(name)), "{path}: {line}");
                }
            } else {
                assert!(!line.starts_with("build-args"), "{path}: {line}");
                assert!(!line.contains("--build-arg"), "{path}: {line}");
            }
        }
    }
}

#[test]
fn registry_logins_leave_nothing_in_a_layer() {
    for (path, text) in build_files() {
        if !path.ends_with("Dockerfile") {
            continue;
        }
        for line in text.lines().filter(|l| l.contains(" login ")) {
            assert!(line.contains("--mount=type=secret"), "{path}: {line}");
            assert!(
                line.contains("--mount=type=tmpfs,target=/root/.docker"),
                "{path}: {line}"
            );
            assert!(line.contains("--password-stdin"), "{path}: {line}");
        }
    }
}

#[test]
fn image_builds_publish_no_record_or_provenance() {
    for (path, text) in build_files() {
        let builds = text.matches("uses: docker/build-push-action@").count()
            + text.matches("uses: docker/bake-action@").count();
        if builds == 0 {
            continue;
        }
        assert_eq!(text.matches("provenance: false").count(), builds, "{path}");
        for setting in ["DOCKER_BUILD_RECORD_UPLOAD", "DOCKER_BUILD_SUMMARY"] {
            assert!(text.contains(&format!("\n  {setting}: false\n")), "{path}");
        }
    }
}

#[test]
fn images_are_pushed_to_the_lnvps_project() {
    for (path, text) in build_files() {
        assert!(!text.contains("registry.v0l.io"), "{path}");
        for line in text.lines() {
            for host in ["harbor.v0l.io/", "${REGISTRY}/"] {
                let scoped = !line.contains(host) || line.contains(&format!("{host}lnvps/"));
                assert!(scoped, "{path}: {line}");
            }
        }
    }
}

#[test]
fn database_tests_are_not_skipped() {
    let files = build_files();
    let (_, build) = files
        .iter()
        .find(|(p, _)| p.ends_with("build.yml"))
        .unwrap();
    let job = build.split("\n  test:\n").nth(1).unwrap();
    let job = job.split("\n  build:\n").next().unwrap();
    for needed in [
        "image: mariadb:",
        "LNVPS_TEST_DATABASE_URL: mysql://",
        "--package lnvps_api ",
        "-p lnvps_db --features admin",
    ] {
        assert!(job.contains(needed), "{needed}");
    }
}

#[test]
fn workflows_never_splice_secrets_into_commands() {
    for (path, text) in build_files() {
        for line in text.lines().filter(|l| l.contains("${{ secrets.")) {
            let command = line.trim().starts_with("command:") || line.contains("echo ");
            assert!(!command, "{path}: {line}");
        }
    }
}
