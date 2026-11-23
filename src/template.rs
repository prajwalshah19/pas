//! The memory repo template, embedded so the memory backend (and tests) can seed a repo.
//! The same files go into the `pas-memory-template` GitHub repo.

pub const FILES: &[(&str, &str)] = &[
    ("README.md", include_str!("../template/README.md")),
    ("AGENTS.md", include_str!("../template/AGENTS.md")),
    ("profile.md", include_str!("../template/profile.md")),
    (
        "people/README.md",
        include_str!("../template/people/README.md"),
    ),
    (
        "projects/README.md",
        include_str!("../template/projects/README.md"),
    ),
    (
        "preferences/README.md",
        include_str!("../template/preferences/README.md"),
    ),
    (
        "places/README.md",
        include_str!("../template/places/README.md"),
    ),
    (
        "accounts/README.md",
        include_str!("../template/accounts/README.md"),
    ),
    (
        "timeline/README.md",
        include_str!("../template/timeline/README.md"),
    ),
    (
        "threads/README.md",
        include_str!("../template/threads/README.md"),
    ),
    (
        "sources/README.md",
        include_str!("../template/sources/README.md"),
    ),
];

pub fn render(content: &str, owner: &str, slug: &str, pas_url: &str) -> String {
    content
        .replace("{{OWNER_NAME}}", owner)
        .replace("{{ORG_SLUG}}", slug)
        .replace("{{PAS_URL}}", pas_url)
}

pub fn rendered(owner: &str, slug: &str, pas_url: &str) -> Vec<(String, String)> {
    FILES
        .iter()
        .map(|(p, c)| (p.to_string(), render(c, owner, slug, pas_url)))
        .collect()
}
