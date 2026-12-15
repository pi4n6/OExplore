//! Inscrit dans le programme le commit dont il est issu, pour que chaque
//! journal, manifeste et rapport dise exactement quelle version a servi.
//! Ordre : variable d'environnement OEXPLORE_COMMIT (compilation hors dépôt,
//! chaîne de publication), puis `git describe`, sinon « commit inconnu ».

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=OEXPLORE_COMMIT");
    for p in ["../../.git/HEAD", "../../.git/index"] {
        if std::path::Path::new(p).exists() {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    let commit = std::env::var("OEXPLORE_COMMIT").ok().filter(|c| !c.trim().is_empty()).or_else(|| {
        let out = Command::new("git").args(["describe", "--always", "--dirty", "--abbrev=12"]).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
    });
    println!("cargo:rustc-env=OEXPLORE_COMMIT={}", commit.unwrap_or_else(|| "commit inconnu".into()));
}
