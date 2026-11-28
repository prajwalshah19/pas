//! Write governance policy shared across single writes, batches, browser edits, and review approval.

use crate::auth::Who;
use crate::error::{ApiError, ApiResult};

/// A single agent request changing or deleting more than this many existing files waits for peer review.
pub const BULK_MODIFY_THRESHOLD: usize = 20;
/// Deleting more than this many files in a single request counts as bulk destructive (2-peer quorum when available).
pub const BULK_DELETE_THRESHOLD: usize = 5;
/// After 24 hours without reaching quorum, a pending review surfaces passively on `/reviews` and Home.
pub const REVIEW_TIMEOUT_SECS: i64 = 24 * 3600;

/// Root instruction files (`README.md` and `AGENTS.md`) that only the owner can mutate.
/// Nested hubs like `people/README.md` or `sources/google-drive/README.md` are not root files.
pub fn is_owner_only(path: &str) -> bool {
    !path.contains('/')
        && (path.eq_ignore_ascii_case("README.md") || path.eq_ignore_ascii_case("AGENTS.md"))
}

/// High-impact paths where any agent create, edit, move, or delete waits for owner review.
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
/// (`PUT`, `mv` destination, and `POST /batch` writes). Deletes and `mv` sources only need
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

/// Auto-fill missing YAML frontmatter fields (`id`, `source`, `as_of`, `status`) on agent-written
/// Markdown notes outside `sources/`. Never touches `sources/` originals, binaries, root
/// `README.md`/`AGENTS.md`/`INDEX.md`, or area `*/README.md` hubs.
pub fn ensure_frontmatter(
    path: &str,
    actor: &str,
    today: &str,
    bytes: Vec<u8>,
) -> (Vec<u8>, Vec<&'static str>) {
    if path.starts_with("sources/")
        || !path.ends_with(".md")
        || matches!(path, "README.md" | "AGENTS.md" | "INDEX.md")
        || path.ends_with("/README.md")
    {
        return (bytes, Vec::new());
    }
    let Some(text) = crate::repo::as_text(&bytes) else {
        return (bytes, Vec::new());
    };
    let required: [(&'static str, &str); 4] = [
        ("id", path),
        ("source", actor),
        ("as_of", today),
        ("status", "current"),
    ];

    if let Some(rest) = text.strip_prefix("---\n") {
        // Find closing frontmatter fence on its own line.
        let mut offset = 0usize;
        let mut closing = None;
        for line in rest.split_inclusive('\n') {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed == "---" {
                closing = Some(offset);
                break;
            }
            offset += line.len();
        }
        if let Some(end) = closing {
            let fm_block = &rest[..end];
            let mut present = std::collections::HashSet::new();
            for line in fm_block.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && !k.starts_with(' ')
                    && !k.starts_with('\t')
                    && !v.trim().is_empty()
                {
                    present.insert(k.trim());
                }
            }
            let mut filled = Vec::new();
            let mut added = String::new();
            for (k, v) in required {
                if !present.contains(k) {
                    filled.push(k);
                    added.push_str(&format!("{k}: {v}\n"));
                }
            }
            if filled.is_empty() {
                return (bytes, Vec::new());
            }
            let mut out = String::with_capacity(text.len() + added.len());
            out.push_str("---\n");
            out.push_str(fm_block);
            out.push_str(&added);
            out.push_str(&rest[end..]);
            return (out.into_bytes(), filled);
        }
    }

    let mut out = String::with_capacity(text.len() + 128);
    out.push_str("---\n");
    for (k, v) in required {
        out.push_str(&format!("{k}: {v}\n"));
    }
    out.push_str("---\n\n");
    out.push_str(text);
    (out.into_bytes(), vec!["id", "source", "as_of", "status"])
}

/// One effective change (already filtered for no-ops) evaluated against the current repo tree.
#[derive(Debug, Clone, Copy)]
pub struct ProposedChange<'a> {
    pub path: &'a str,
    pub is_delete: bool,
    pub is_move: bool,
    pub existed_before: bool,
}

/// Reasons an agent write must wait for owner review. Empty means the write can commit directly.
/// Owner writes always return empty.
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

    let existing_touched = items.iter().filter(|i| i.existed_before).count();
    if existing_touched > BULK_MODIFY_THRESHOLD {
        reasons.push(format!(
            "changes {existing_touched} existing files (over {BULK_MODIFY_THRESHOLD})"
        ));
    }

    reasons
}

/// True when a request changes >20 existing files or deletes >5 files (bulk destructive tier).
pub fn is_bulk_destructive(items: &[ProposedChange<'_>]) -> bool {
    let existing_touched = items.iter().filter(|i| i.existed_before).count();
    let deletes = items.iter().filter(|i| i.is_delete && !i.is_move).count();
    existing_touched > BULK_MODIFY_THRESHOLD || deletes > BULK_DELETE_THRESHOLD
}

/// Peer consensus quorum for a high-impact agent write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quorum {
    pub required_approvals: i64,
    pub require_cross_provider: bool,
}

/// Compute the required peer quorum given the author's provider and the providers of all other
/// active agents in the org.
///
/// Returns `None` for a single-agent org (`peer_providers.is_empty()`), meaning the write
/// auto-commits directly rather than waiting for the human owner.
pub fn quorum_for_peers(
    author_provider: &str,
    peer_providers: &[&str],
    bulk_destructive: bool,
) -> Option<Quorum> {
    if peer_providers.is_empty() {
        return None;
    }
    let required_approvals = if bulk_destructive && peer_providers.len() >= 2 {
        2
    } else {
        1
    };
    let require_cross_provider = peer_providers.iter().any(|p| *p != author_provider);
    Some(Quorum {
        required_approvals,
        require_cross_provider,
    })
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
    fn review_triggers_match_high_impact_rules() {
        let a = agent();
        // Routine create / edit lands directly.
        assert!(
            review_reasons(
                &a,
                &[ProposedChange {
                    path: "people/mom.md",
                    is_delete: false,
                    is_move: false,
                    existed_before: true,
                }]
            )
            .is_empty()
        );
        // Brand-new create under preferences/ still requires review.
        assert_eq!(
            review_reasons(
                &a,
                &[ProposedChange {
                    path: "preferences/coffee.md",
                    is_delete: false,
                    is_move: false,
                    existed_before: false,
                }]
            ),
            vec!["changes preferences/"]
        );
        // Bulk new creates (e.g. 50-file import) land directly.
        let imports: Vec<ProposedChange<'_>> = (0..50)
            .map(|_| ProposedChange {
                path: "sources/drive/doc.md",
                is_delete: false,
                is_move: false,
                existed_before: false,
            })
            .collect();
        assert!(review_reasons(&a, &imports).is_empty());
        // 20 existing edits land directly; 21 triggers review.
        let twenty: Vec<ProposedChange<'_>> = (0..20)
            .map(|_| ProposedChange {
                path: "notes/x.md",
                is_delete: false,
                is_move: false,
                existed_before: true,
            })
            .collect();
        assert!(review_reasons(&a, &twenty).is_empty());
        let twenty_one: Vec<ProposedChange<'_>> = (0..21)
            .map(|_| ProposedChange {
                path: "notes/x.md",
                is_delete: false,
                is_move: false,
                existed_before: true,
            })
            .collect();
        assert_eq!(
            review_reasons(&a, &twenty_one),
            vec!["changes 21 existing files (over 20)"]
        );
        // Owner never triggers review.
        assert!(review_reasons(&Who::Owner, &twenty_one).is_empty());
    }

    #[test]
    fn peer_quorum_scales_with_peers_and_provider_diversity() {
        // Single-agent org auto-commits directly.
        assert_eq!(quorum_for_peers("instinct", &[], false), None);
        assert_eq!(quorum_for_peers("instinct", &[], true), None);

        // 2-agent org (1 peer) always needs 1 approval; cross-provider required if peer differs.
        assert_eq!(
            quorum_for_peers("instinct", &["muse"], false),
            Some(Quorum {
                required_approvals: 1,
                require_cross_provider: true,
            })
        );
        assert_eq!(
            quorum_for_peers("instinct", &["muse"], true),
            Some(Quorum {
                required_approvals: 1,
                require_cross_provider: true,
            })
        );

        // 3+ agent org (2+ peers): 1 for normal high-impact, 2 for bulk destructive.
        assert_eq!(
            quorum_for_peers("instinct", &["instinct", "muse"], false),
            Some(Quorum {
                required_approvals: 1,
                require_cross_provider: true,
            })
        );
        assert_eq!(
            quorum_for_peers("instinct", &["instinct", "muse"], true),
            Some(Quorum {
                required_approvals: 2,
                require_cross_provider: true,
            })
        );
        // Same-provider peers only: cross-provider not required.
        assert_eq!(
            quorum_for_peers("other", &["other", "other"], true),
            Some(Quorum {
                required_approvals: 2,
                require_cross_provider: false,
            })
        );
    }

    #[test]
    fn canonical_layout_rejects_stray_root_and_extra_dirs_for_agents() {
        let a = agent();
        for ok in [
            "profile.md",
            "INDEX.md",
            "people/mom.md",
            "projects/career.md",
            "preferences/coffee.md",
            "places/austin.md",
            "accounts/github.md",
            "timeline/2026-11.md",
            "threads/import-plan.md",
            "sources/google-drive/career/resume.pdf",
        ] {
            assert!(check_agent_write_paths(&a, &[ok]).is_ok(), "{ok}");
        }
        for bad in [
            "context-sources.md",
            "career/README.md",
            "context/coverage.md",
            "random.md",
        ] {
            assert!(check_agent_write_paths(&a, &[bad]).is_err(), "{bad}");
            // Owner is unrestricted.
            assert!(
                check_agent_write_paths(&Who::Owner, &[bad]).is_ok(),
                "{bad}"
            );
        }
    }

    #[test]
    fn frontmatter_autofills_missing_keys_and_skips_sources() {
        let (out, filled) = ensure_frontmatter(
            "projects/conway.md",
            "agent:grok",
            "2026-11-28",
            b"# Conway\nNotes\n".to_vec(),
        );
        let s = String::from_utf8(out).unwrap();
        assert_eq!(filled, vec!["id", "source", "as_of", "status"]);
        assert!(s.starts_with("---\nid: projects/conway.md\nsource: agent:grok\nas_of: 2026-11-28\nstatus: current\n---\n\n# Conway\n"));

        // Partial frontmatter only fills missing keys.
        let partial = b"---\nid: custom-1\nstatus: historical\n---\nBody\n".to_vec();
        let (out2, filled2) =
            ensure_frontmatter("people/mom.md", "agent:instinct", "2026-11-28", partial);
        let s2 = String::from_utf8(out2).unwrap();
        assert_eq!(filled2, vec!["source", "as_of"]);
        assert!(
            s2.contains("id: custom-1\n")
                && s2.contains("status: historical\n")
                && s2.contains("source: agent:instinct\n")
                && s2.contains("as_of: 2026-11-28\n")
        );

        // Complete frontmatter is untouched.
        let (out3, filled3) = ensure_frontmatter(
            "people/mom.md",
            "agent:instinct",
            "2026-11-28",
            s2.clone().into_bytes(),
        );
        assert!(filled3.is_empty());
        assert_eq!(String::from_utf8(out3).unwrap(), s2);

        // sources/ originals and hubs are never altered.
        let orig = b"# Original doc\n".to_vec();
        let (out4, filled4) = ensure_frontmatter(
            "sources/google-drive/doc.md",
            "agent:instinct",
            "2026-11-28",
            orig.clone(),
        );
        assert!(filled4.is_empty() && out4 == orig);
        let (out5, filled5) = ensure_frontmatter(
            "projects/README.md",
            "agent:instinct",
            "2026-11-28",
            orig.clone(),
        );
        assert!(filled5.is_empty() && out5 == orig);
    }
}
