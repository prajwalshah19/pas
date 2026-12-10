//! Write governance policy shared across single writes, batches, browser edits, and review approval.

use crate::auth::Who;
use crate::error::{ApiError, ApiResult};

/// Root instruction files (`README.md` and `AGENTS.md`) that only the owner can mutate.
/// Nested hubs like `people/README.md` or `sources/google-drive/README.md` are not root files.
pub fn is_owner_only(path: &str) -> bool {
    !path.contains('/')
        && (path.eq_ignore_ascii_case("README.md") || path.eq_ignore_ascii_case("AGENTS.md"))
}

/// High-impact paths where any agent create, edit, move, or delete waits for review.
pub fn is_review_protected_path(path: &str) -> bool {
    path == "profile.md" || path.starts_with("preferences/")
}

/// Canonical top-level directories for agent writes.
pub const CANONICAL_TOP_DIRS: &[&str] = &[
    "people",
    "projects",
    "preferences",
    "places",
    "accounts",
    "timeline",
    "threads",
    "sources",
];

/// Canonical root files (`README.md` and `AGENTS.md` remain owner-only).
pub const CANONICAL_ROOT_FILES: &[&str] = &["README.md", "AGENTS.md", "INDEX.md", "profile.md"];

/// True if `path` falls inside the canonical memory layout.
pub fn is_canonical_path(path: &str) -> bool {
    match path.split_once('/') {
        None => CANONICAL_ROOT_FILES.contains(&path),
        Some((top, _)) => CANONICAL_TOP_DIRS.contains(&top),
    }
}

/// Hard-denies agent mutations to root instruction files.
pub fn check_agent_paths(who: &Who, paths: &[&str]) -> ApiResult<()> {
    if matches!(who, Who::Owner) {
        return Ok(());
    }
    if paths.iter().any(|p| is_owner_only(p)) {
        return Err(ApiError::Forbidden(
            "only the owner can change root README.md and AGENTS.md".into(),
        ));
    }
    Ok(())
}

/// Checks root instruction protection AND canonical layout for agent write targets
/// (`PUT`, move destination, and `POST /batch` writes). Deletes and move sources only need
/// `check_agent_paths` so agents can clean up legacy non-canonical paths.
pub fn check_agent_write_paths(who: &Who, paths: &[&str]) -> ApiResult<()> {
    check_agent_paths(who, paths)?;
    if matches!(who, Who::Owner) {
        return Ok(());
    }
    if let Some(bad) = paths.iter().find(|p| !is_canonical_path(p)) {
        return Err(ApiError::BadPath(format!(
            "'{bad}' is outside the canonical layout; write under one of {} or root profile.md / INDEX.md",
            CANONICAL_TOP_DIRS
                .iter()
                .map(|d| format!("{d}/"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(())
}

/// One effective change (already filtered for no-ops) evaluated against the current repo tree.
#[derive(Debug, Clone, Copy)]
pub struct ProposedChange<'a> {
    pub path: &'a str,
    pub is_delete: bool,
    pub is_move: bool,
}

/// One review rule: protected paths (`profile.md`, `preferences/`), deletes, and moves
/// proposed by an agent require one approval from any other agent or the owner.
/// Empty means the write can commit directly. Owner writes always return empty.
pub fn review_reasons(who: &Who, items: &[ProposedChange<'_>]) -> Vec<String> {
    if matches!(who, Who::Owner) {
        return Vec::new();
    }
    let mut reasons = Vec::new();

    if items.iter().any(|i| i.is_move) {
        reasons.push("moves a file".into());
    }

    let deletes = items.iter().filter(|i| i.is_delete && !i.is_move).count();
    if deletes == 1 {
        reasons.push("deletes a file".into());
    } else if deletes > 1 {
        reasons.push(format!("deletes {deletes} files"));
    }

    if items.iter().any(|i| i.path == "profile.md") {
        reasons.push("changes profile.md".into());
    }
    if items.iter().any(|i| i.path.starts_with("preferences/")) {
        reasons.push("changes preferences/".into());
    }

    reasons
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Who {
        Who::Agent {
            id: "agt_1".into(),
            name: "grok".into(),
            provider: "grok".into(),
        }
    }

    #[test]
    fn root_instruction_files_are_owner_only_but_nested_readmes_are_not() {
        assert!(is_owner_only("README.md"));
        assert!(is_owner_only("AGENTS.md"));
        assert!(is_owner_only("readme.md"));
        assert!(is_owner_only("agents.md"));
        assert!(!is_owner_only("people/README.md"));
        assert!(!is_owner_only("sources/google-drive/README.md"));
        assert!(!is_owner_only("notes/AGENTS.md"));
        assert!(!is_owner_only("profile.md"));

        assert!(check_agent_paths(&agent(), &["README.md"]).is_err());
        assert!(check_agent_paths(&agent(), &["notes/a.md", "AGENTS.md"]).is_err());
        assert!(check_agent_paths(&agent(), &["people/README.md"]).is_ok());
        assert!(check_agent_paths(&Who::Owner, &["README.md", "AGENTS.md"]).is_ok());
    }

    #[test]
    fn review_triggers_match_single_rule() {
        let a = agent();
        // Routine creates and edits land directly regardless of batch size.
        let many: Vec<ProposedChange<'_>> = (0..25)
            .map(|_| ProposedChange {
                path: "projects/a.md",
                is_delete: false,
                is_move: false,
            })
            .collect();
        assert!(review_reasons(&a, &many).is_empty());

        // Protected paths, deletes, and moves trigger review.
        for item in [
            ProposedChange {
                path: "profile.md",
                is_delete: false,
                is_move: false,
            },
            ProposedChange {
                path: "preferences/writing.md",
                is_delete: false,
                is_move: false,
            },
            ProposedChange {
                path: "people/old.md",
                is_delete: true,
                is_move: false,
            },
            ProposedChange {
                path: "people/new.md",
                is_delete: false,
                is_move: true,
            },
        ] {
            assert!(!review_reasons(&a, &[item]).is_empty());
            assert!(review_reasons(&Who::Owner, &[item]).is_empty());
        }
    }

    #[test]
    fn canonical_layout_rejects_stray_root_and_extra_dirs_for_agents() {
        let a = agent();
        for ok in [
            "profile.md",
            "INDEX.md",
            "people/mom.md",
            "projects/pas.md",
            "preferences/food.md",
            "places/home.md",
            "accounts/github.md",
            "timeline/2026-11.md",
            "threads/handoff.md",
            "sources/google-drive/doc.pdf",
        ] {
            assert!(check_agent_write_paths(&a, &[ok]).is_ok(), "{ok}");
        }
        for bad in [
            "context-sources.md",
            "notes/foo.md",
            "career/README.md",
            "context/coverage.md",
            "general/notes.md",
        ] {
            assert!(check_agent_write_paths(&a, &[bad]).is_err(), "{bad}");
            assert!(
                check_agent_write_paths(&Who::Owner, &[bad]).is_ok(),
                "{bad}"
            );
        }
    }
}
