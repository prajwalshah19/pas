//! Property-based tests for PAS's pure transforms, path parser, quorum math, and repo budget checks.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use pas::fs::fits_repo_budget;
use pas::secrets::mask;
use pas::types::{MAX_REPO_BYTES, MemPath, PathKind};
use proptest::prelude::*;

proptest! {
    #[test]
    fn secret_masking_is_always_idempotent(input in "\\PC{0,300}") {
        let (once, _) = mask(&input);
        let (twice, second_masked) = mask(&once);
        prop_assert_eq!(once, twice);
        prop_assert!(second_masked.is_empty());
    }

    #[test]
    fn secret_masking_scrubs_embedded_anthropic_and_pas_keys(
        prefix in "[a-zA-Z0-9 \n]{0,40}",
        suffix in "[a-zA-Z0-9 \n]{0,40}",
        anth_body in "[a-zA-Z0-9_-]{93}",
        pas_prefix in "[1-9A-HJ-NP-Za-km-z]{8}",
        pas_body in "[A-Za-z0-9_-]{32}",
    ) {
        let anth = format!("sk-ant-api03-{anth_body}AA");
        let pas_key = format!("pas_{pas_prefix}_{pas_body}");
        let doc = format!("{prefix} {anth} mid {pas_key} {suffix}");
        let (masked, findings) = mask(&doc);
        prop_assert!(!masked.contains(&anth), "anthropic key survived masking");
        prop_assert!(!masked.contains(&pas_key), "pas key survived masking");
        prop_assert!(findings.len() >= 2);
        let (again, second) = mask(&masked);
        prop_assert_eq!(masked, again);
        prop_assert!(second.is_empty());
    }

    #[test]
    fn mempath_never_accepts_traversal_hidden_git_or_control_bytes(raw in "\\PC{0,120}") {
        if let Ok(parsed) = MemPath::parse(&raw, PathKind::File) {
            let s = parsed.as_str();
            prop_assert!(!s.is_empty());
            prop_assert!(!s.starts_with('/'));
            prop_assert!(!s.ends_with('/'));
            prop_assert!(!s.contains('\\'));
            prop_assert!(!s.contains('\0'));
            for seg in s.split('/') {
                prop_assert!(!seg.is_empty());
                prop_assert_ne!(seg, ".");
                prop_assert_ne!(seg, "..");
                prop_assert!(!seg.eq_ignore_ascii_case(".git"));
            }
            // Any accepted path must round-trip identically.
            let reparsed = MemPath::parse(s, PathKind::File).unwrap();
            prop_assert_eq!(parsed, reparsed);
        }
    }

    #[test]
    fn fits_repo_budget_matches_exact_u128_arithmetic(
        current in any::<u64>(),
        replaced in any::<u64>(),
        added in any::<u64>(),
    ) {
        let exact = (current as u128).saturating_sub(replaced as u128) + (added as u128)
            <= MAX_REPO_BYTES as u128;
        prop_assert_eq!(fits_repo_budget(current, replaced, added), exact);
    }
}
