//! Narrow, read-only Git fast path for ci-lint's temporary test repositories.
//! None means use Git itself, including for errors and unsupported syntax.

use git2::{Commit, ObjectType, Oid, Repository, RepositoryOpenFlags};
use pyo3::prelude::*;
use std::path::Path;

fn commit<'repo>(repo: &'repo Repository, rev: &str) -> Option<Commit<'repo>> {
    match rev {
        "HEAD" => repo.head().ok()?.peel_to_commit().ok(),
        id if id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()) => {
            repo.find_commit(Oid::from_str(id).ok()?).ok()
        }
        _ => None,
    }
}

// Restrict tree queries to literal, unquoted paths. Git handles pathspecs,
// directory expansion, non-ASCII quoting, submodules and symlinks.
fn literal(path: &str) -> bool {
    path.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

fn file(repo: &Repository, rev: &str, path: &str, show: bool) -> Option<String> {
    if !literal(path) {
        return None;
    }
    let mut tree = commit(repo, rev)?.tree().ok()?;
    let mut parts = path.split('/').peekable();
    let entry = loop {
        let Some(entry) = tree.get_name(parts.next()?).map(|e| e.to_owned()) else {
            return (!show).then(String::new);
        };
        if parts.peek().is_none() {
            break entry;
        }
        // An absent directory entry is different from an unreadable tree.
        tree = repo.find_tree(entry.id()).ok()?;
    };
    if entry.kind() != Some(ObjectType::Blob) || !matches!(entry.filemode(), 0o100644 | 0o100755) {
        return None;
    }
    if show {
        let blob = repo.find_blob(entry.id()).ok()?;
        return Some(String::from_utf8_lossy(blob.content()).into_owned());
    }
    Some(format!(
        "{:06o} blob {}\t{path}\n",
        entry.filemode(),
        entry.id()
    ))
}

#[pyclass(frozen, rename_all = "SCREAMING_SNAKE_CASE", skip_from_py_object)]
#[derive(Clone, Copy)]
enum Operation {
    GitDir,
    CommitId,
    TreeId,
    Message,
    Parents,
    Blob,
    Entry,
    TreeNames,
    TreeRecords,
    MergeBase,
}

#[derive(FromPyObject)]
struct ReadRequest {
    root: std::path::PathBuf,
    revision: String,
    path: Option<String>,
    other_revision: Option<String>,
}

fn listing(repo: &Repository, rev: &str, names_only: bool) -> Option<String> {
    use git2::{TreeWalkMode, TreeWalkResult};
    use std::fmt::Write;

    let tree = match commit(repo, rev) {
        Some(c) => c.tree().ok()?,
        None if rev.len() == 40 => repo.find_tree(Oid::from_str(rev).ok()?).ok()?,
        None => return None,
    };
    let mut out = String::new();
    tree.walk(TreeWalkMode::PreOrder, |prefix, entry| {
        let Some(name) = entry.name().ok().filter(|name| literal(name)) else {
            return TreeWalkResult::Abort;
        };
        match entry.kind() {
            Some(ObjectType::Tree) => return TreeWalkResult::Ok,
            Some(ObjectType::Blob) => (),
            _ => return TreeWalkResult::Abort,
        }
        if names_only {
            let _ = writeln!(out, "{prefix}{name}");
        } else {
            let _ = write!(
                out,
                "{:06o} blob {}\t{prefix}{name}\0",
                entry.filemode(),
                entry.id()
            );
        }
        TreeWalkResult::Ok
    })
    .ok()?;
    Some(out)
}

#[pyfunction]
fn read(py: Python<'_>, operation: &Operation, request: ReadRequest) -> Option<String> {
    let op = *operation;
    py.detach(move || execute(op, request))
}

fn execute(operation: Operation, request: ReadRequest) -> Option<String> {
    let root = request.root;
    let rev = &request.revision;
    if !root.join(".git").is_dir() {
        return None;
    }
    // Reopen instead of caching a mutable HEAD or reusing a repository after
    // its fixture was deleted and a new one created at the same path.
    let repo = Repository::open_ext(
        root,
        RepositoryOpenFlags::NO_SEARCH,
        std::iter::empty::<&Path>(),
    )
    .ok()?;
    if repo.is_bare()
        || repo.is_shallow()
        || repo.is_worktree()
        || repo.path().join("info/grafts").exists()
        || repo
            .references_glob("refs/replace/*")
            .ok()?
            .next()
            .is_some()
    {
        return None;
    }
    match operation {
        Operation::GitDir => Some(".git\n".into()),
        Operation::MergeBase => {
            let other = request.other_revision.as_deref()?;
            let bases = repo
                .merge_bases(commit(&repo, rev)?.id(), commit(&repo, other)?.id())
                .ok()?;
            // Let Git select the result for a criss-cross merge.
            (bases.len() == 1).then(|| format!("{}\n", bases[0]))
        }
        Operation::TreeNames => listing(&repo, rev, true),
        Operation::TreeRecords => listing(&repo, rev, false),
        Operation::CommitId => Some(format!("{}\n", commit(&repo, rev)?.id())),
        Operation::TreeId => Some(format!("{}\n", commit(&repo, rev)?.tree_id())),
        Operation::Parents => {
            let parents = commit(&repo, rev)?
                .parent_ids()
                .map(|id| id.to_string())
                .collect::<Vec<_>>();
            Some(format!("{}\n", parents.join(" ")))
        }
        Operation::Message => {
            let c = commit(&repo, rev)?;
            if c.message_encoding().ok()?.is_some() {
                return None;
            }
            Some(format!(
                "{}\n",
                std::str::from_utf8(c.message_raw_bytes()).ok()?
            ))
        }
        Operation::Blob => file(&repo, rev, request.path.as_deref()?, true),
        Operation::Entry => file(&repo, rev, request.path.as_deref()?, false),
    }
}

#[pymodule]
fn ci_lint_git2(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Operation>()?;
    module.add_function(wrap_pyfunction!(read, module)?)
}
