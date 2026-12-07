//! GitHub backend against a mock GitHub API (wiremock). The key in tests/fixtures is a
//! throwaway generated for these tests only.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use pas::config::GitHubConfig;
use pas::repo::github::GitHub;
use pas::repo::{Author, Change, CommitOutcome, RepoBackend, RepoRef};
use serde_json::json;
use wiremock::matchers::{body_partial_json, header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn gh(server: &MockServer) -> GitHub {
    GitHub::new(GitHubConfig {
        app_id: "12345".into(),
        app_slug: "pas-test".into(),
        private_key_pem: include_str!("fixtures/test-app-key.pem").into(),
        client_id: "cid".into(),
        client_secret: "csecret".into(),
        webhook_secret: "whsec".into(),
        oauth_client_id: None,
        oauth_client_secret: None,
        api_url: server.uri(),
        web_url: server.uri(),
    })
    .unwrap()
}

fn repo() -> RepoRef {
    RepoRef {
        installation_id: 7,
        repo_id: 99,
        full_name: "o/memory".into(),
        oauth_token: None,
    }
}

async fn mock_token(server: &MockServer, expect: u64) {
    Mock::given(method("POST"))
        .and(path("/app/installations/7/access_tokens"))
        .and(header_exists("authorization"))
        .and(body_partial_json(json!({ "repository_ids": [99] })))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(
                json!({ "token": "ghs_test", "expires_at": "2099-01-01T00:00:00Z" }),
            ),
        )
        .expect(expect)
        .mount(server)
        .await;
}

#[tokio::test]
async fn commit_sequence_and_not_fast_forward() {
    let server = MockServer::start().await;
    mock_token(&server, 1).await; // cached across calls
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/commits/head0"))
        .and(header("authorization", "Bearer ghs_test"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "sha": "head0", "tree": { "sha": "tree0" } })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/trees"))
        .and(body_partial_json(json!({ "base_tree": "tree0", "tree": [{ "path": "people/mom.md", "mode": "100644", "type": "blob", "content": "# Mom\n" }] })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "tree1" })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/commits"))
        .and(body_partial_json(json!({ "tree": "tree1", "parents": ["head0"], "author": { "name": "grok", "email": "grok@agents.pas.test" } })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "commit1" })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/o/memory/git/refs/heads/main"))
        .and(body_partial_json(
            json!({ "sha": "commit1", "force": false }),
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "object": { "sha": "commit1" } })),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/o/memory/git/refs/heads/main"))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(json!({ "message": "Update is not a fast forward" })),
        )
        .mount(&server)
        .await;

    let g = gh(&server);
    let author = Author {
        name: "grok".into(),
        email: "grok@agents.pas.test".into(),
    };
    let changes = [Change {
        path: "people/mom.md".into(),
        content: Some("# Mom\n".into()),
    }];
    match g
        .commit(
            &repo(),
            "head0",
            &changes,
            &author,
            "grok: put people/mom.md",
        )
        .await
        .unwrap()
    {
        CommitOutcome::Committed(sha) => assert_eq!(sha, "commit1"),
        other => panic!("expected commit, got {other:?}"),
    }
    // second attempt: main moved → NotFastForward, not an error
    match g
        .commit(
            &repo(),
            "head0",
            &changes,
            &author,
            "grok: put people/mom.md",
        )
        .await
        .unwrap()
    {
        CommitOutcome::NotFastForward => {}
        other => panic!("expected NotFastForward, got {other:?}"),
    }
}

#[tokio::test]
async fn head_uses_etag_and_reads_files() {
    let server = MockServer::start().await;
    mock_token(&server, 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/ref/heads/main"))
        .and(header("if-none-match", "\"e1\""))
        .respond_with(ResponseTemplate::new(304))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/ref/heads/main"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"e1\"")
                .set_body_json(json!({ "object": { "sha": "abc123" } })),
        )
        .expect(2) // first call + the fresh (write-path) call
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/contents/people/mom.md"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "type": "file", "sha": "blob1", "encoding": "base64", "content": "IyBNb20K\n"
        })))
        .mount(&server)
        .await;

    let g = gh(&server);
    assert_eq!(g.head(&repo(), false).await.unwrap(), "abc123");
    assert_eq!(
        g.head(&repo(), false).await.unwrap(),
        "abc123",
        "304 served from cache"
    );
    assert_eq!(
        g.head(&repo(), true).await.unwrap(),
        "abc123",
        "fresh skips the etag"
    );
    let f = g
        .read_file(&repo(), "abc123", "people/mom.md")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((f.sha.as_str(), f.text().unwrap()), ("blob1", "# Mom\n"));
    assert!(
        g.read_file(&repo(), "abc123", "people/none.md")
            .await
            .unwrap()
            .is_none(),
        "404 → None"
    );
    // git's blob id for "# Mom\n"
    assert_eq!(
        pas::repo::git_blob_sha(b"hello\n"),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
}

#[tokio::test]
async fn rate_limit_is_reported() {
    let server = MockServer::start().await;
    mock_token(&server, 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/ref/heads/main"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("retry-after", "42")
                .set_body_json(json!({ "message": "secondary rate limit" })),
        )
        .mount(&server)
        .await;
    match gh(&server).head(&repo(), true).await {
        Err(pas::repo::RepoError::RateLimited(42)) => {}
        other => panic!("expected RateLimited(42), got {other:?}"),
    }
}

#[tokio::test]
async fn binary_files_are_uploaded_as_base64_blobs() {
    use base64::Engine;
    let server = MockServer::start().await;
    mock_token(&server, 1).await;
    let pdf: Vec<u8> = vec![b'%', b'P', b'D', b'F', 0, 255, 254, 1];
    let b64 = base64::engine::general_purpose::STANDARD.encode(&pdf);
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/commits/head0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "sha": "head0", "tree": { "sha": "tree0" } })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/blobs"))
        .and(body_partial_json(
            json!({ "content": b64, "encoding": "base64" }),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "blobpdf" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/trees"))
        .and(body_partial_json(json!({ "base_tree": "tree0", "tree": [
            { "path": "doc.pdf", "mode": "100644", "type": "blob", "sha": "blobpdf" },
            { "path": "doc.pdf.md", "mode": "100644", "type": "blob", "content": "text copy\n" },
        ] })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "tree1" })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "commit1" })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/o/memory/git/refs/heads/main"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "object": { "sha": "commit1" } })),
        )
        .mount(&server)
        .await;
    let changes = [
        Change {
            path: "doc.pdf".into(),
            content: Some(pdf),
        },
        Change {
            path: "doc.pdf.md".into(),
            content: Some(b"text copy\n".to_vec()),
        },
    ];
    let author = Author {
        name: "instinct".into(),
        email: "instinct@agents.pas.test".into(),
    };
    match gh(&server)
        .commit(&repo(), "head0", &changes, &author, "instinct: batch")
        .await
        .unwrap()
    {
        CommitOutcome::Committed(sha) => assert_eq!(sha, "commit1"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn stage_read_blob_and_history_work_against_github_api() {
    use base64::Engine;
    use wiremock::matchers::query_param;

    let server = MockServer::start().await;
    mock_token(&server, 1).await;

    let bytes = b"staged content\n";
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/blobs"))
        .and(body_partial_json(
            json!({ "content": b64, "encoding": "base64" }),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "blobsha1" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/blobs/blobsha1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "sha": "blobsha1", "encoding": "base64", "content": format!("{b64}\n") }),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/blobs/missing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/o/memory/commits"))
        .and(query_param("sha", "c2"))
        .and(query_param("per_page", "2"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "sha": "c2",
                "parents": [{ "sha": "c1" }],
                "commit": { "author": { "name": "instinct", "date": "2026-11-26T12:00:00Z" }, "message": "second" }
            },
            {
                "sha": "c1",
                "parents": [{ "sha": "c0" }],
                "commit": { "author": { "name": "owner", "date": "2026-11-25T12:00:00Z" }, "message": "first" }
            }
        ])))
        .mount(&server)
        .await;

    let g = gh(&server);
    assert_eq!(g.stage_blob(&repo(), bytes).await.unwrap(), "blobsha1");
    assert_eq!(
        g.read_blob(&repo(), "blobsha1").await.unwrap().as_deref(),
        Some(bytes.as_slice())
    );
    assert_eq!(g.read_blob(&repo(), "missing").await.unwrap(), None);

    let (commits, truncated) = g.history(&repo(), "c2", 2).await.unwrap();
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0].sha, "c2");
    assert_eq!(commits[0].parent.as_deref(), Some("c1"));
    assert!(!commits[0].is_merge);
    assert!(commits[0].timestamp > commits[1].timestamp);
    assert!(truncated, "c1 still has parent c0 beyond limit=2");
}

#[tokio::test]
async fn initialize_empty_repo_creates_main() {
    let server = MockServer::start().await;
    mock_token(&server, 1).await;
    // Empty repo: refs answer 409 until the first commit, then main exists only if the
    // account's default branch is main. Here it isn't, so PAS creates main itself.
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/ref/heads/main"))
        .respond_with(
            ResponseTemplate::new(409)
                .set_body_json(json!({ "message": "Git Repository is empty." })),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({ "message": "Not Found" })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/repos/o/memory/contents/README.md"))
        .and(body_partial_json(
            json!({ "content": "IyBQQVMK", "author": { "name": "pas" } }),
        ))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(json!({ "commit": { "sha": "c1" } })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/o/memory/git/refs"))
        .and(body_partial_json(
            json!({ "ref": "refs/heads/main", "sha": "c1" }),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "ref": "refs/heads/main" })))
        .expect(1)
        .mount(&server)
        .await;
    let first = Change {
        path: "README.md".into(),
        content: Some(b"# PAS\n".to_vec()),
    };
    let author = Author {
        name: "pas".into(),
        email: "pas@agents.pas.test".into(),
    };
    assert!(
        gh(&server)
            .initialize(&repo(), &first, &author, "start")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn initialize_skips_repo_with_main() {
    let server = MockServer::start().await;
    mock_token(&server, 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/o/memory/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "object": { "sha": "h" } })))
        .mount(&server)
        .await;
    let first = Change {
        path: "README.md".into(),
        content: Some(b"x".to_vec()),
    };
    let author = Author {
        name: "pas".into(),
        email: "pas@agents.pas.test".into(),
    };
    assert!(
        !gh(&server)
            .initialize(&repo(), &first, &author, "start")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn manifest_conversion_returns_credentials_and_owner() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app-manifests/abc123/conversions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 77, "slug": "pas-alice", "client_id": "Iv1.x", "client_secret": "cs",
            "webhook_secret": "wh", "pem": "-----BEGIN RSA PRIVATE KEY-----\n...",
            "owner": { "login": "alice" }, "name": "PAS alice"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (creds, owner) = pas::repo::github::convert_manifest(&server.uri(), "abc123")
        .await
        .unwrap();
    assert_eq!(
        (creds.id, creds.slug.as_str(), owner.as_str()),
        (77, "pas-alice", "alice")
    );
    assert!(
        pas::repo::github::convert_manifest(&server.uri(), "../x")
            .await
            .is_err()
    );
}
