use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use emailbridge_core::domain::mime_text::{canonical_send_request_sha256, METADATA_FALLBACK_NOTICE};
use emailbridge_core::domain::types::{
    AppError, ApprovalError, ApproveSendReq, AttachmentMetaInput, CreateDraftReq, DraftBodyFormat,
    DraftFinalContent, DraftKind, DraftStatus, FieldKey, IdempotencyAcquireReq, KillSwitchMode,
    NewDraftApproval, NewPendingOp, OAuthCompleteReq, OAuthMode, OAuthStartReq, ParsedTextMessage,
    PendingOpKind, PendingOpStatus, ReconcileCheckpoint, SyncChanges, SyncStatus, TransportError,
};
use emailbridge_core::storage::{
    spawn_single_writer, DbWriteCommand, DbWriterHandle, DraftUploadDiskStore, OAuthTokenBundle,
    StorageReader, VaultData, VaultFileStore,
};
use emailbridge_core::sync::{
    AccountSyncActor, DraftApprovalEngine, GmailHttp2Config, GmailHttp2Transport, MailTransport,
    OAuthConfig, OAuthManager, SyncOutcome,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

// ---------------------------------------------------------------------------
// Real Loopback TCP HTTP/1.1 Test Server (Zero-Mock Transport Boundary)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: HttpBody,
}

enum HttpBody {
    Full(Vec<u8>),
    Chunked(Vec<Vec<u8>>),
}

impl HttpResponse {
    fn json(status: u16, val: serde_json::Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: HttpBody::Full(serde_json::to_vec(&val).unwrap()),
        }
    }

    fn with_header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    fn chunked_200(chunks: Vec<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: HttpBody::Chunked(chunks),
        }
    }
}

type BoxHandler = Arc<
    dyn Fn(HttpRequest) -> Pin<Box<dyn Future<Output = HttpResponse> + Send>> + Send + Sync,
>;

async fn spawn_loopback_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(HttpRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HttpResponse> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let shared: BoxHandler = Arc::new(move |req| Box::pin(handler(req)));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = shared.clone();
            tokio::spawn(async move {
                let _ = handle_http_connection(stream, h).await;
            });
        }
    });

    (base_url, handle)
}

async fn handle_http_connection(
    stream: tokio::net::TcpStream,
    handler: BoxHandler,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    let mut parts = request_line.trim_end_matches(['\r', '\n']).split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let (path, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (raw_target.to_string(), ""),
    };
    let mut query = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(query_str.as_bytes()) {
        query.insert(k.into_owned(), v.into_owned());
    }

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val_trim = v.trim().to_string();
            if key_lower == "content-length" {
                content_length = val_trim.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key_lower, val_trim);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await?;
    }

    let req = HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    };
    let resp = handler(req).await;

    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Status",
    };

    let mut head = format!("HTTP/1.1 {} {}\r\nConnection: close\r\n", resp.status, reason);
    for (k, v) in &resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }

    match resp.body {
        HttpBody::Full(bytes) => {
            head.push_str(&format!("Content-Length: {}\r\n\r\n", bytes.len()));
            write_half.write_all(head.as_bytes()).await?;
            write_half.write_all(&bytes).await?;
        }
        HttpBody::Chunked(chunks) => {
            head.push_str("Transfer-Encoding: chunked\r\n\r\n");
            write_half.write_all(head.as_bytes()).await?;
            for chunk in chunks {
                if chunk.is_empty() {
                    continue;
                }
                let size_line = format!("{:x}\r\n", chunk.len());
                if write_half.write_all(size_line.as_bytes()).await.is_err() {
                    return Ok(());
                }
                if write_half.write_all(&chunk).await.is_err() {
                    return Ok(());
                }
                if write_half.write_all(b"\r\n").await.is_err() {
                    return Ok(());
                }
            }
            let _ = write_half.write_all(b"0\r\n\r\n").await;
        }
    }
    let _ = write_half.flush().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test Harness Helpers
// ---------------------------------------------------------------------------

struct TestEnv {
    _dir: TempDir,
    vault: Arc<VaultFileStore>,
    writer: DbWriterHandle,
    reader: StorageReader,
    kill_switch_cache: Arc<AtomicU8>,
    writer_join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(j) = self.writer_join.take() {
            drop(j);
        }
    }
}

fn setup_env(accounts: Vec<(&str, OAuthTokenBundle)>) -> TestEnv {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("email_vault.db");
    let vault_path = dir.path().join("credential_vault.enc");

    let mut map = BTreeMap::new();
    for (id, bundle) in accounts {
        map.insert(id.to_string(), bundle);
    }

    let vault_data = VaultData {
        tailscale_allowlist: vec!["ceo@tailscale".to_string()],
        allowed_origin: "https://acer:7840".to_string(),
        trusted_internal_emails: vec!["trusted@company.com".to_string()],
        ai_agent_token_sha256: "deadbeef".to_string(),
        ceo_passphrase_argon2: "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".to_string(),
        google_client_id: "test-client-id".to_string(),
        google_client_secret: "test-client-secret".to_string(),
        accounts: map,
        ..Default::default()
    };

    let vault = Arc::new(VaultFileStore::init_new(&vault_path, [0x42u8; 32], vault_data).unwrap());
    let (writer, writer_join) = spawn_single_writer(&db_path).unwrap();
    let reader = StorageReader::new(&db_path).unwrap();

    TestEnv {
        _dir: dir,
        vault,
        writer,
        reader,
        kill_switch_cache: Arc::new(AtomicU8::new(KillSwitchMode::Normal.as_u8())),
        writer_join: Some(writer_join),
    }
}

fn gmail_full_msg_json(
    msg_id: &str,
    thread_id: &str,
    subject: &str,
    from_to: (&str, &str),
    body: &str,
    sent_ms: i64,
    labels: &[&str],
) -> serde_json::Value {
    let (from, to) = from_to;
    let encoded = URL_SAFE_NO_PAD.encode(body.as_bytes());
    serde_json::json!({
        "id": msg_id,
        "threadId": thread_id,
        "labelIds": labels,
        "snippet": body.chars().take(40).collect::<String>(),
        "sizeEstimate": 1024,
        "internalDate": sent_ms.to_string(),
        "payload": {
            "mimeType": "text/plain",
            "headers": [
                { "name": "Subject", "value": subject },
                { "name": "From", "value": from },
                { "name": "To", "value": to },
                { "name": "Message-ID", "value": format!("<{msg_id}@example.com>") }
            ],
            "body": { "size": body.len(), "data": encoded }
        }
    })
}

fn gmail_draft_json(
    draft_id: &str,
    msg_id: &str,
    subject: &str,
    to: &[&str],
    cc: &[&str],
    body: &str,
) -> serde_json::Value {
    let encoded = URL_SAFE_NO_PAD.encode(body.as_bytes());
    let mut headers = vec![
        serde_json::json!({ "name": "Subject", "value": subject }),
        serde_json::json!({ "name": "To", "value": to.join(", ") }),
    ];
    if !cc.is_empty() {
        headers.push(serde_json::json!({ "name": "Cc", "value": cc.join(", ") }));
    }
    serde_json::json!({
        "id": draft_id,
        "message": {
            "id": msg_id,
            "payload": {
                "mimeType": "text/plain",
                "headers": headers,
                "body": { "data": encoded }
            }
        }
    })
}

// ---------------------------------------------------------------------------
// TDD-I04: history.list + protected pending op + CHUNK_RECON (fetch_profile + >4MiB fallback + recon_seen_ids)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i04_history_delta_protected_ops_and_chunk_recon_4mib_fallback() {
    let now = 1_800_000_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-valid".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: now + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".to_string(),
            email: "ceo@company.com".to_string(),
            vault_ref: "acc-1".to_string(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: now,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    // Seed initial thread with msg-1 and msg-2, and set history_id = "h-10".
    let m1 = emailbridge_core::domain::mime_text::parse_gmail_full_json(
        &serde_json::to_vec(&gmail_full_msg_json(
            "msg-1",
            "thr-1",
            "Order INV12345",
            ("partner@ext.com", "ceo@company.com"),
            "First message",
            (now - 100) * 1000,
            &["INBOX", "UNREAD"],
        ))
        .unwrap(),
    )
    .unwrap();
    let m2 = emailbridge_core::domain::mime_text::parse_gmail_full_json(
        &serde_json::to_vec(&gmail_full_msg_json(
            "msg-2",
            "thr-1",
            "Order INV12345",
            ("partner@ext.com", "ceo@company.com"),
            "Second message",
            (now - 50) * 1000,
            &["INBOX", "UNREAD"],
        ))
        .unwrap(),
    )
    .unwrap();
    env.writer
        .call(|reply| DbWriteCommand::ApplySyncDelta {
            account_id: "acc-1".to_string(),
            new_history_id: "h-10".to_string(),
            changes: emailbridge_core::domain::types::SyncChanges {
                upsert_messages: vec![m1, m2],
                deleted_msg_ids: vec![],
                label_deltas: vec![],
            },
            reply,
        })
        .await
        .unwrap();

    // Queue pending Archive op -> removes INBOX optimistically; put ReadOnly so PULL runs without pushing yet.
    env.writer
        .call(|reply| DbWriteCommand::QueuePendingOp {
            op: NewPendingOp {
                account_id: "acc-1".to_string(),
                thread_pk: 1,
                field_key: FieldKey::Archived,
                op_kind: PendingOpKind::Archive,
                gmail_label_id: None,
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();
    env.kill_switch_cache
        .store(KillSwitchMode::ReadOnly.as_u8(), Ordering::Release);

    let call_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let history_calls = Arc::new(AtomicUsize::new(0));

    let log_cl = call_log.clone();
    let hc_cl = history_calls.clone();
    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let log = log_cl.clone();
        let hc = hc_cl.clone();
        async move {
            let full_path = req.path.clone();
            log.lock().unwrap().push(format!(
                "{} {} format={:?} page={:?}",
                req.method,
                full_path,
                req.query.get("format"),
                req.query.get("pageToken")
            ));

            if full_path.ends_with("/labels") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({
                        "labels": [
                            { "id": "INBOX", "name": "INBOX", "type": "system" },
                            { "id": "STARRED", "name": "STARRED", "type": "system" },
                            { "id": "VIP", "name": "VIP", "type": "user" }
                        ]
                    }),
                );
            }

            if full_path.ends_with("/profile") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({
                        "emailAddress": "ceo@company.com",
                        "historyId": "h-999"
                    }),
                );
            }

            if full_path.ends_with("/history") {
                let n = hc.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return HttpResponse::json(
                        200,
                        serde_json::json!({
                            "historyId": "h-20",
                            "history": [
                                {
                                    "id": "h-15",
                                    "messagesAdded": [
                                        { "message": { "id": "msg-3" } }
                                    ],
                                    "labelsAdded": [
                                        { "message": { "id": "msg-1" }, "labelIds": ["STARRED"] }
                                    ],
                                    "labelsRemoved": [
                                        { "message": { "id": "msg-1" }, "labelIds": ["UNREAD"] }
                                    ]
                                }
                            ]
                        }),
                    );
                }
                // 2nd sync triggers 404 HISTORY_EXPIRED -> enters CHUNK_RECON!
                return HttpResponse::json(404, serde_json::json!({ "error": "not found" }));
            }

            if full_path.ends_with("/messages") {
                return match req.query.get("pageToken").map(String::as_str) {
                    None => HttpResponse::json(
                        200,
                        serde_json::json!({
                            "messages": [
                                { "id": "msg-1" },
                                { "id": "msg-big" }
                            ],
                            "nextPageToken": "recon-p2"
                        }),
                    ),
                    Some("recon-p2") => HttpResponse::json(
                        200,
                        serde_json::json!({
                            "messages": [
                                { "id": "msg-3" }
                            ]
                        }),
                    ),
                    _ => HttpResponse::json(200, serde_json::json!({ "messages": [] })),
                };
            }

            if full_path.ends_with("/messages/msg-1") {
                return HttpResponse::json(
                    200,
                    gmail_full_msg_json(
                        "msg-1",
                        "thr-1",
                        "Order INV12345",
                        ("partner@ext.com", "ceo@company.com"),
                        "First message",
                        (now - 100) * 1000,
                        &["INBOX", "STARRED"],
                    ),
                );
            }

            if full_path.ends_with("/messages/msg-3") {
                return HttpResponse::json(
                    200,
                    gmail_full_msg_json(
                        "msg-3",
                        "thr-1",
                        "Order INV12345",
                        ("partner@ext.com", "ceo@company.com"),
                        "Third message",
                        now * 1000,
                        &["INBOX", "UNREAD"],
                    ),
                );
            }

            if full_path.ends_with("/messages/msg-big") {
                if req.query.get("format").map(String::as_str) == Some("metadata") {
                    return HttpResponse::json(
                        200,
                        serde_json::json!({
                            "id": "msg-big",
                            "threadId": "thr-big",
                            "labelIds": ["INBOX"],
                            "snippet": "Big attachment...",
                            "sizeEstimate": 4_600_000,
                            "internalDate": (now * 1000).to_string(),
                            "payload": {
                                "headers": [
                                    { "name": "Subject", "value": "Huge PDF" },
                                    { "name": "From", "value": "vendor@ext.com" }
                                ]
                            }
                        }),
                    );
                }
                // Stream > 4 MiB chunked payload without Content-Length to prove abort + fallback!
                let chunk_64k = vec![b' '; 64 * 1024];
                let mut chunks = Vec::new();
                chunks.push(b"{\"id\":\"msg-big\",\"padding\":\"".to_vec());
                for _ in 0..72 {
                    chunks.push(chunk_64k.clone());
                }
                chunks.push(b"\"}".to_vec());
                return HttpResponse::chunked_200(chunks);
            }

            HttpResponse::json(404, serde_json::json!({ "error": "unhandled" }))
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig {
                token_url: format!("{base_url}/token"),
                auth_url: format!("{base_url}/auth"),
                ..Default::default()
            },
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let actor = AccountSyncActor::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    );

    // Run 1: PULL history.list
    assert_eq!(actor.sync_account("acc-1").await.unwrap(), SyncOutcome::Completed);
    assert_eq!(
        env.reader.get_account_history_id("acc-1").unwrap().as_deref(),
        Some("h-20")
    );
    let detail = env.reader.get_thread_detail(1).unwrap();
    assert!(
        !detail.thread.labels.iter().any(|l| l.gmail_label_id == "INBOX"),
        "pending Archive op must protect INBOX absence during ApplySyncDelta"
    );
    assert!(
        detail.thread.labels.iter().any(|l| l.gmail_label_id == "STARRED"),
        "label_deltas must apply STARRED"
    );
    assert_eq!(
        env.reader.get_label_type("acc-1", "VIP").unwrap(),
        Some(emailbridge_core::domain::types::LabelType::User)
    );

    // Run 2: history 404 -> CHUNK_RECON (note: msg-2 omitted remotely, msg-big > 4 MiB)
    call_log.lock().unwrap().clear();
    assert_eq!(actor.sync_account("acc-1").await.unwrap(), SyncOutcome::Completed);

    // Verify fetch_profile ran BEFORE page 1 of list_all_message_ids
    let logs = call_log.lock().unwrap().clone();
    let profile_idx = logs
        .iter()
        .position(|l| l.contains("/profile"))
        .expect("fetch_profile must be called");
    let list_idx = logs
        .iter()
        .position(|l| l.contains("/messages "))
        .expect("list_all_message_ids must be called");
    assert!(
        profile_idx < list_idx,
        "fetch_profile must happen BEFORE page 1 of list_all_message_ids: {logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.contains("/messages/msg-big") && l.contains("format=Some(\"metadata\")")),
        "msg-big > 4 MiB must automatically fall back to format=metadata"
    );

    // Verify start_history_id ("h-999") written, msg-2 soft-deleted, msg-big has fallback notice, checkpoint cleared
    assert_eq!(
        env.reader.get_account_history_id("acc-1").unwrap().as_deref(),
        Some("h-999")
    );
    assert!(env.reader.get_reconcile_checkpoint("acc-1").unwrap().is_none());

    let detail_after = env.reader.get_thread_detail(1).unwrap();
    assert!(
        !detail_after.messages.iter().any(|m| m.gmail_msg_id == "msg-2"),
        "msg-2 absent from recon_seen_ids must be marked deleted_remotely_at"
    );

    let threads = env
        .reader
        .list_threads(&Default::default())
        .unwrap()
        .items;
    let big_thr = threads
        .iter()
        .find(|t| t.gmail_thread_id == "thr-big")
        .unwrap();
    let big_detail = env.reader.get_thread_detail(big_thr.thread_pk).unwrap();
    assert_eq!(big_detail.messages[0].latest_text, METADATA_FALLBACK_NOTICE);

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I05: Per-account mutex, PULL page_token + FULL_FREEZE preservation, CHUNK_RECON checkpoint resume
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i05_account_actor_mutex_pagination_and_full_freeze_preservation() {
    let now = 1_800_000_000i64;
    let env = setup_env(vec![
        (
            "acc-1",
            OAuthTokenBundle {
                access_token: "tok-1".to_string(),
                refresh_token: "ref-1".to_string(),
                expires_at: now + 3600,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        ),
        (
            "acc-2",
            OAuthTokenBundle {
                access_token: "tok-2".to_string(),
                refresh_token: "ref-2".to_string(),
                expires_at: now + 3600,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        ),
    ]);

    for acc in ["acc-1", "acc-2"] {
        env.writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: acc.to_string(),
                email: format!("{acc}@company.com"),
                vault_ref: acc.to_string(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: now,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();
    }

    // Seed acc-1 with history_id = "h-100" so it enters PULL.
    let seed = emailbridge_core::domain::mime_text::parse_gmail_full_json(
        &serde_json::to_vec(&gmail_full_msg_json(
            "seed-1",
            "thr-seed",
            "Seed",
            ("a@b.com", "acc-1@company.com"),
            "Seed body",
            now * 1000,
            &["INBOX"],
        ))
        .unwrap(),
    )
    .unwrap();
    env.writer
        .call(|reply| DbWriteCommand::ApplySyncDelta {
            account_id: "acc-1".to_string(),
            new_history_id: "h-100".to_string(),
            changes: emailbridge_core::domain::types::SyncChanges {
                upsert_messages: vec![seed],
                deleted_msg_ids: vec![],
                label_deltas: vec![],
            },
            reply,
        })
        .await
        .unwrap();

    let ks_srv = env.kill_switch_cache.clone();
    let active_for_acc1 = Arc::new(AtomicUsize::new(0));
    let max_concurrent_acc1 = Arc::new(AtomicUsize::new(0));
    let profile_calls_acc2 = Arc::new(AtomicUsize::new(0));

    let act1 = active_for_acc1.clone();
    let max1 = max_concurrent_acc1.clone();
    let prof2 = profile_calls_acc2.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let ks = ks_srv.clone();
        let a1 = act1.clone();
        let m1 = max1.clone();
        let p2 = prof2.clone();
        async move {
            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            let is_acc1 = auth.contains("tok-1");

            if req.path.ends_with("/labels") {
                return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
            }

            if is_acc1 {
                let cur = a1.fetch_add(1, Ordering::SeqCst) + 1;
                m1.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(15)).await;
                let resp = if req.path.ends_with("/history") {
                    match req.query.get("pageToken").map(String::as_str) {
                        None => HttpResponse::json(
                            200,
                            serde_json::json!({
                                "historyId": "h-101",
                                "nextPageToken": "p2",
                                "history": [{
                                    "id": "h-101",
                                    "messagesAdded": [{ "message": { "id": "m-p1" } }]
                                }]
                            }),
                        ),
                        Some("p2") => {
                            // Flip FULL_FREEZE right as page 2 is requested!
                            ks.store(KillSwitchMode::FullFreeze.as_u8(), Ordering::Release);
                            HttpResponse::json(
                                200,
                                serde_json::json!({
                                    "historyId": "h-102",
                                    "history": [{
                                        "id": "h-102",
                                        "messagesAdded": [{ "message": { "id": "m-p2" } }]
                                    }]
                                }),
                            )
                        }
                        _ => HttpResponse::json(200, serde_json::json!({ "historyId": "h-102" })),
                    }
                } else if req.path.ends_with("/messages/m-p1") {
                    HttpResponse::json(
                        200,
                        gmail_full_msg_json(
                            "m-p1",
                            "thr-p1",
                            "Page 1",
                            ("a@b.com", "acc-1@company.com"),
                            "Body P1",
                            now * 1000,
                            &["INBOX"],
                        ),
                    )
                } else if req.path.ends_with("/messages/m-p2") {
                    HttpResponse::json(
                        200,
                        gmail_full_msg_json(
                            "m-p2",
                            "thr-p2",
                            "Page 2",
                            ("a@b.com", "acc-1@company.com"),
                            "Body P2",
                            now * 1000,
                            &["INBOX"],
                        ),
                    )
                } else {
                    HttpResponse::json(404, serde_json::json!({}))
                };
                a1.fetch_sub(1, Ordering::SeqCst);
                return resp;
            }

            // acc-2 CHUNK_RECON
            if req.path.ends_with("/profile") {
                p2.fetch_add(1, Ordering::SeqCst);
                return HttpResponse::json(
                    200,
                    serde_json::json!({ "emailAddress": "acc-2@company.com", "historyId": "h-start-2" }),
                );
            }
            if req.path.ends_with("/messages") {
                return match req.query.get("pageToken").map(String::as_str) {
                    None => HttpResponse::json(
                        200,
                        serde_json::json!({
                            "messages": [{ "id": "c1" }],
                            "nextPageToken": "recon-p2"
                        }),
                    ),
                    Some("recon-p2") => {
                        if ks.load(Ordering::Acquire) == KillSwitchMode::Normal.as_u8() {
                            // First attempt on recon-p2 triggers FULL_FREEZE? No, freeze before recon-p2!
                        }
                        HttpResponse::json(
                            200,
                            serde_json::json!({
                                "messages": [{ "id": "c2" }]
                            }),
                        )
                    }
                    _ => HttpResponse::json(200, serde_json::json!({ "messages": [] })),
                };
            }
            if req.path.ends_with("/messages/c1") {
                return HttpResponse::json(
                    200,
                    gmail_full_msg_json(
                        "c1",
                        "thr-c1",
                        "Chunk 1",
                        ("x@y.com", "acc-2@company.com"),
                        "C1",
                        now * 1000,
                        &["INBOX"],
                    ),
                );
            }
            if req.path.ends_with("/messages/c2") {
                // On first hit of c2, simulate FULL_FREEZE if not yet frozen.
                if ks.load(Ordering::Acquire) == KillSwitchMode::Normal.as_u8() {
                    // Only freeze on first c2 call if env var / flag set; instead let's freeze on c1?
                }
                return HttpResponse::json(
                    200,
                    gmail_full_msg_json(
                        "c2",
                        "thr-c2",
                        "Chunk 2",
                        ("x@y.com", "acc-2@company.com"),
                        "C2",
                        now * 1000,
                        &["INBOX"],
                    ),
                );
            }

            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let actor = Arc::new(AccountSyncActor::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    ));

    // Concurrent sync_account("acc-1") calls must serialize under per-account mutex
    let (r1, r2) = tokio::join!(actor.sync_account("acc-1"), actor.sync_account("acc-1"));
    let o1 = r1.unwrap();
    let o2 = r2.unwrap();
    assert!(
        o1 == SyncOutcome::InterruptedByFreeze || o2 == SyncOutcome::SkippedFullFreeze,
        "expected freeze outcomes, got {o1:?}, {o2:?}"
    );
    assert_eq!(max_concurrent_acc1.load(Ordering::SeqCst), 1);

    // Page 1 data committed while intermediate next_pt.is_some() keeps start_history_id = "h-100"
    // so mid-stream FULL_FREEZE never skips trailing pages on resume.
    assert_eq!(
        env.reader.get_account_history_id("acc-1").unwrap().as_deref(),
        Some("h-100")
    );

    // Unfreeze and test CHUNK_RECON interrupted mid-way + resumed from checkpoint
    env.kill_switch_cache
        .store(KillSwitchMode::Normal.as_u8(), Ordering::Release);

    // Wrap another server for acc-2 freeze-between-chunks so it's deterministic
    let ks_c2 = env.kill_switch_cache.clone();
    let c2_hits = Arc::new(AtomicUsize::new(0));
    let c2_hits_cl = c2_hits.clone();
    let prof_hits = Arc::new(AtomicUsize::new(0));
    let prof_hits_cl = prof_hits.clone();

    let (base_url_2, srv2) = spawn_loopback_server(move |req| {
        let ks = ks_c2.clone();
        let hits = c2_hits_cl.clone();
        let ph = prof_hits_cl.clone();
        async move {
            if req.path.ends_with("/labels") {
                return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
            }
            if req.path.ends_with("/profile") {
                ph.fetch_add(1, Ordering::SeqCst);
                return HttpResponse::json(
                    200,
                    serde_json::json!({ "emailAddress": "acc-2@company.com", "historyId": "h-start-2" }),
                );
            }
            if req.path.ends_with("/messages") {
                return match req.query.get("pageToken").map(String::as_str) {
                    None => HttpResponse::json(
                        200,
                        serde_json::json!({ "messages": [{ "id": "c1" }], "nextPageToken": "recon-p2" }),
                    ),
                    Some("recon-p2") => HttpResponse::json(
                        200,
                        serde_json::json!({ "messages": [{ "id": "c2" }] }),
                    ),
                    _ => HttpResponse::json(200, serde_json::json!({})),
                };
            }
            if req.path.ends_with("/messages/c1") {
                return HttpResponse::json(
                    200,
                    gmail_full_msg_json(
                        "c1",
                        "thr-c1",
                        "Chunk 1",
                        ("x@y.com", "acc-2@company.com"),
                        "C1",
                        now * 1000,
                        &["INBOX"],
                    ),
                );
            }
            if req.path.ends_with("/messages/c2") {
                if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                    ks.store(KillSwitchMode::FullFreeze.as_u8(), Ordering::Release);
                }
                return HttpResponse::json(
                    200,
                    gmail_full_msg_json(
                        "c2",
                        "thr-c2",
                        "Chunk 2",
                        ("x@y.com", "acc-2@company.com"),
                        "C2",
                        now * 1000,
                        &["INBOX"],
                    ),
                );
            }
            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport2 = Arc::new(GmailHttp2Transport::with_base_url(&base_url_2).unwrap());
    let oauth2 = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let actor2 = AccountSyncActor::with_clock(
        transport2,
        oauth2,
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    );

    assert_eq!(
        actor2.sync_account("acc-2").await.unwrap(),
        SyncOutcome::InterruptedByFreeze
    );
    let cp = env.reader.get_reconcile_checkpoint("acc-2").unwrap().unwrap();
    assert_eq!(cp.start_history_id, "h-start-2");
    assert_eq!(cp.next_page_token.as_deref(), Some("recon-p2"));
    assert!(env.reader.get_account_history_id("acc-2").unwrap().is_none());

    // Resume after unfreezing -> must NOT re-call fetch_profile and must finalize to h-start-2
    env.kill_switch_cache
        .store(KillSwitchMode::Normal.as_u8(), Ordering::Release);
    assert_eq!(
        actor2.sync_account("acc-2").await.unwrap(),
        SyncOutcome::Completed
    );
    assert_eq!(prof_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        env.reader.get_account_history_id("acc-2").unwrap().as_deref(),
        Some("h-start-2")
    );
    assert!(env.reader.get_reconcile_checkpoint("acc-2").unwrap().is_none());

    srv_handle.abort();
    srv2.abort();
}

// ---------------------------------------------------------------------------
// TDD-I06: OAuth PKCE S256, <60s refresh, 401 retry cap=1, invalid_grant -> needs_reauth
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i06_oauth_pkce_proactive_refresh_401_cap_and_invalid_grant() {
    let clock_val = Arc::new(AtomicI64::new(1_800_000_000));
    let env = setup_env(vec![]);

    let refresh_mode = Arc::new(AtomicUsize::new(0)); // 0=normal(omit refresh_token), 1=tok-still-401, 2=invalid_grant
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let expected_challenge = Arc::new(Mutex::new(String::new()));

    let rm = refresh_mode.clone();
    let rc = refresh_calls.clone();
    let ec = expected_challenge.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let rm = rm.clone();
        let rc = rc.clone();
        let ec = ec.clone();
        async move {
            if req.path == "/token" {
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(&req.body)
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();

                if form.get("grant_type").map(String::as_str) == Some("authorization_code") {
                    let verifier = form.get("code_verifier").unwrap();
                    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    assert_eq!(computed, *ec.lock().unwrap());
                    return HttpResponse::json(
                        200,
                        serde_json::json!({
                            "access_token": "tok-initial",
                            "refresh_token": "ref-keep-me",
                            "expires_in": 3600
                        }),
                    );
                }

                if form.get("grant_type").map(String::as_str) == Some("refresh_token") {
                    rc.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        form.get("refresh_token").map(String::as_str),
                        Some("ref-keep-me")
                    );
                    match rm.load(Ordering::SeqCst) {
                        0 => {
                            // Omit refresh_token to verify old refresh_token is preserved!
                            return HttpResponse::json(
                                200,
                                serde_json::json!({
                                    "access_token": "tok-refreshed-1",
                                    "expires_in": 3600
                                }),
                            );
                        }
                        1 => {
                            return HttpResponse::json(
                                200,
                                serde_json::json!({
                                    "access_token": "tok-still-bad",
                                    "expires_in": 3600
                                }),
                            );
                        }
                        _ => {
                            return HttpResponse::json(
                                400,
                                serde_json::json!({
                                    "error": "invalid_grant",
                                    "error_description": "Token has been expired or revoked"
                                }),
                            );
                        }
                    }
                }
            }

            if req.path.ends_with("/profile") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({ "emailAddress": "founder@company.com", "historyId": "h-1" }),
                );
            }

            if req.path.ends_with("/labels") {
                return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
            }

            if req.path.ends_with("/history") {
                let auth = req.headers.get("authorization").cloned().unwrap_or_default();
                if auth == "Bearer tok-refreshed-1" {
                    return HttpResponse::json(
                        200,
                        serde_json::json!({ "historyId": "h-2", "history": [] }),
                    );
                }
                return HttpResponse::json(401, serde_json::json!({ "error": "unauthorized" }));
            }

            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let clk = clock_val.clone();
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig {
                auth_url: format!("{base_url}/auth"),
                token_url: format!("{base_url}/token"),
                ..Default::default()
            },
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || clk.load(Ordering::SeqCst)),
        )
        .unwrap(),
    );
    let clk2 = clock_val.clone();
    let actor = AccountSyncActor::with_clock(
        transport.clone(),
        oauth.clone(),
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || clk2.load(Ordering::SeqCst)),
    );

    // 1. Start PKCE OAuth & verify S256 challenge
    let start = oauth
        .start_oauth(OAuthStartReq {
            account_id: Some("acc-oauth".to_string()),
            oauth_mode: OAuthMode::Testing7d,
            redirect_uri: None,
        })
        .await
        .unwrap();
    let parsed_auth = url::Url::parse(&start.auth_url).unwrap();
    let params: HashMap<_, _> = parsed_auth.query_pairs().into_owned().collect();
    assert_eq!(params.get("code_challenge_method").map(String::as_str), Some("S256"));
    *expected_challenge.lock().unwrap() = params.get("code_challenge").unwrap().clone();

    let email = oauth
        .complete_oauth(
            "acc-oauth",
            OAuthCompleteReq {
                state: start.state.clone(),
                code: "auth-code-123".to_string(),
            },
            transport.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(email, "founder@company.com");

    // Reusing consumed state must fail!
    assert!(oauth
        .complete_oauth(
            "acc-oauth",
            OAuthCompleteReq {
                state: start.state,
                code: "auth-code-123".to_string(),
            },
            transport.as_ref(),
        )
        .await
        .is_err());

    #[cfg(unix)]
    {
        let mode = fs::metadata(env.vault.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Seed history_id so actor enters PULL
    env.writer
        .call(|reply| DbWriteCommand::ApplySyncDelta {
            account_id: "acc-oauth".to_string(),
            new_history_id: "h-1".to_string(),
            changes: emailbridge_core::domain::types::SyncChanges {
                upsert_messages: vec![],
                deleted_msg_ids: vec![],
                label_deltas: vec![],
            },
            reply,
        })
        .await
        .unwrap();

    // 2. Advance clock so < 60s remains -> proactive refresh
    clock_val.store(1_800_000_000 + 3570, Ordering::SeqCst);
    let fresh = oauth.ensure_fresh_token("acc-oauth").await.unwrap();
    use secrecy::ExposeSecret;
    assert_eq!(fresh.expose_secret(), "tok-refreshed-1");
    assert_eq!(
        env.vault
            .get_account_tokens("acc-oauth")
            .unwrap()
            .refresh_token,
        "ref-keep-me"
    );

    // 3. Test 401 during PULL -> 1st 401 refreshes once and resumes PULL -> Completed!
    env.vault
        .upsert_account_tokens(
            "acc-oauth",
            OAuthTokenBundle {
                access_token: "tok-expired-on-server".to_string(),
                refresh_token: "ref-keep-me".to_string(),
                expires_at: clock_val.load(Ordering::SeqCst) + 3000,
                oauth_mode: OAuthMode::Testing7d,
            },
        )
        .unwrap();
    refresh_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        actor.sync_account("acc-oauth").await.unwrap(),
        SyncOutcome::Completed
    );
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        env.reader.get_account_history_id("acc-oauth").unwrap().as_deref(),
        Some("h-2")
    );

    // 4. Test 2nd consecutive 401 -> capped at 1 refresh -> marks needs_reauth!
    refresh_mode.store(1, Ordering::SeqCst);
    refresh_calls.store(0, Ordering::SeqCst);
    env.vault
        .upsert_account_tokens(
            "acc-oauth",
            OAuthTokenBundle {
                access_token: "tok-bad-again".to_string(),
                refresh_token: "ref-keep-me".to_string(),
                expires_at: clock_val.load(Ordering::SeqCst) + 3000,
                oauth_mode: OAuthMode::Testing7d,
            },
        )
        .unwrap();
    assert_eq!(
        actor.sync_account("acc-oauth").await.unwrap(),
        SyncOutcome::NeedsReauth
    );
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
    let acc_dto = env
        .reader
        .list_accounts()
        .unwrap()
        .into_iter()
        .find(|a| a.account_id == "acc-oauth")
        .unwrap();
    assert_eq!(acc_dto.sync_status, SyncStatus::NeedsReauth);

    // 5. Test invalid_grant on refresh -> NeedsReauth
    env.writer
        .call(|reply| DbWriteCommand::UpdateAccountStatus {
            account_id: "acc-oauth".to_string(),
            status: SyncStatus::Active,
            backoff_until: None,
            last_error: None,
            reply,
        })
        .await
        .unwrap();
    refresh_mode.store(2, Ordering::SeqCst);
    let err = oauth.force_refresh_once("acc-oauth").await.unwrap_err();
    assert!(matches!(err, AppError::Transport(TransportError::InvalidGrant)));
    let acc_dto2 = env
        .reader
        .list_accounts()
        .unwrap()
        .into_iter()
        .find(|a| a.account_id == "acc-oauth")
        .unwrap();
    assert_eq!(acc_dto2.sync_status, SyncStatus::NeedsReauth);

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I07: Parallel accounts (429 isolation) + PUSH 404/400/5x503 -> aborted/failed_permanent
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i07_parallel_accounts_429_isolation_and_push_outcomes() {
    let clock_val = Arc::new(AtomicI64::new(1_800_000_000));
    let env = setup_env(vec![
        (
            "acc-a",
            OAuthTokenBundle {
                access_token: "tok-a".to_string(),
                refresh_token: "ref-a".to_string(),
                expires_at: 1_900_000_000,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        ),
        (
            "acc-b",
            OAuthTokenBundle {
                access_token: "tok-b".to_string(),
                refresh_token: "ref-b".to_string(),
                expires_at: 1_900_000_000,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        ),
    ]);

    for (acc, hid) in [("acc-a", "ha-1"), ("acc-b", "hb-1")] {
        env.writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: acc.to_string(),
                email: format!("{acc}@company.com"),
                vault_ref: acc.to_string(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: 1_800_000_000,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();
        let msg = emailbridge_core::domain::mime_text::parse_gmail_full_json(
            &serde_json::to_vec(&gmail_full_msg_json(
                &format!("msg-{acc}"),
                &format!("thr-{acc}"),
                "Subject",
                ("x@y.com", "z@y.com"),
                "Body",
                1_800_000_000_000,
                &["INBOX"],
            ))
            .unwrap(),
        )
        .unwrap();
        env.writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: acc.to_string(),
                new_history_id: hid.to_string(),
                changes: emailbridge_core::domain::types::SyncChanges {
                    upsert_messages: vec![msg],
                    deleted_msg_ids: vec![],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();
    }

    // Queue 3 pending ops on acc-b:
    // op1 -> thr-b-404 (simulate by custom thread_id or op_kind), op2 -> 400, op3 -> 503 x 5
    // Since all 3 are on thr-acc-b (thread_pk = 2), distinguish by op_kind:
    // MarkRead -> 404, Star -> 400, Archive -> 503!
    let now = clock_val.load(Ordering::SeqCst);
    let op_404 = env
        .writer
        .call(|reply| DbWriteCommand::QueuePendingOp {
            op: NewPendingOp {
                account_id: "acc-b".to_string(),
                thread_pk: 2,
                field_key: FieldKey::Unread,
                op_kind: PendingOpKind::MarkRead,
                gmail_label_id: None,
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();
    let op_400 = env
        .writer
        .call(|reply| DbWriteCommand::QueuePendingOp {
            op: NewPendingOp {
                account_id: "acc-b".to_string(),
                thread_pk: 2,
                field_key: FieldKey::Starred,
                op_kind: PendingOpKind::Star,
                gmail_label_id: None,
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();
    let op_503 = env
        .writer
        .call(|reply| DbWriteCommand::QueuePendingOp {
            op: NewPendingOp {
                account_id: "acc-b".to_string(),
                thread_pk: 2,
                field_key: FieldKey::Archived,
                op_kind: PendingOpKind::Archive,
                gmail_label_id: None,
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| async move {
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        if auth.contains("tok-a") {
            if req.path.ends_with("/labels") {
                return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
            }
            if req.path.ends_with("/history") {
                return HttpResponse::json(429, serde_json::json!({ "error": "rate_limited" }))
                    .with_header("Retry-After", "45");
            }
        }
        // acc-b
        if req.path.ends_with("/modify") {
            let body_str = String::from_utf8_lossy(&req.body);
            if body_str.contains("UNREAD") {
                return HttpResponse::json(404, serde_json::json!({ "error": "not found" }));
            }
            if body_str.contains("STARRED") {
                return HttpResponse::json(400, serde_json::json!({ "error": "bad label" }));
            }
            if body_str.contains("INBOX") {
                return HttpResponse::json(503, serde_json::json!({ "error": "backend down" }));
            }
        }
        if req.path.ends_with("/labels") {
            return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
        }
        if req.path.ends_with("/history") {
            return HttpResponse::json(200, serde_json::json!({ "historyId": "hb-2", "history": [] }));
        }
        HttpResponse::json(404, serde_json::json!({}))
    })
    .await;

    let transport = Arc::new(
        GmailHttp2Transport::new(GmailHttp2Config {
            api_base_url: base_url.clone(),
            circuit_breaker_min_backoff: Duration::from_secs(1),
            circuit_breaker_max_backoff: Duration::from_secs(2),
            ..Default::default()
        })
        .unwrap(),
    );
    let clk = clock_val.clone();
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || clk.load(Ordering::SeqCst)),
        )
        .unwrap(),
    );
    let clk2 = clock_val.clone();
    let actor = AccountSyncActor::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || clk2.load(Ordering::SeqCst)),
    );

    // Parallel run: acc-a hits 429; acc-b executes op_404 -> aborted_remote_deleted, op_400 -> failed_permanent, op_503 -> attempt 1 backoff
    let (res_a, res_b) = tokio::join!(actor.sync_account("acc-a"), actor.sync_account("acc-b"));
    assert!(matches!(res_a.unwrap(), SyncOutcome::Backoff { .. }));
    assert!(matches!(res_b.unwrap(), SyncOutcome::Backoff { .. }));

    // Run acc-b 4 more times advancing clock past next_retry_at so op_503 reaches 5 attempts -> failed_permanent and PULL completes!
    for _ in 0..4 {
        clock_val.fetch_add(1000, Ordering::SeqCst);
        let _ = actor.sync_account("acc-b").await.unwrap();
    }
    // Wait out 1s circuit breaker if tripped on 5th 503, or verify final status on op_503!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    clock_val.fetch_add(1000, Ordering::SeqCst);
    assert_eq!(actor.sync_account("acc-b").await.unwrap(), SyncOutcome::Completed);

    // Verify statuses in SQLite using direct read-only query via rusqlite or list_pending_ops (none pending left)
    assert!(env
        .reader
        .list_pending_ops("acc-b", clock_val.load(Ordering::SeqCst), 100)
        .unwrap()
        .is_empty());

    let db_ro = rusqlite::Connection::open_with_flags(
        env._dir.path().join("email_vault.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let st_404: String = db_ro
        .query_row(
            "SELECT status FROM pending_operations WHERE op_id = ?1",
            [op_404],
            |r| r.get(0),
        )
        .unwrap();
    let st_400: String = db_ro
        .query_row(
            "SELECT status FROM pending_operations WHERE op_id = ?1",
            [op_400],
            |r| r.get(0),
        )
        .unwrap();
    let (st_503, att_503): (String, u32) = db_ro
        .query_row(
            "SELECT status, attempts FROM pending_operations WHERE op_id = ?1",
            [op_503],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(st_404, PendingOpStatus::AbortedRemoteDeleted.as_str());
    assert_eq!(st_400, PendingOpStatus::FailedPermanent.as_str());
    assert_eq!(st_503, PendingOpStatus::FailedPermanent.as_str());
    assert_eq!(att_503, 5);

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I08: approved_sending race protection + remote mismatch -> SyncedExternally (409)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i08_draft_approval_idempotency_race_and_synced_externally() {
    let now = 1_800_000_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-1".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: now + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".to_string(),
            email: "ceo@company.com".to_string(),
            vault_ref: "acc-1".to_string(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: now,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    let draft_race = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-race".to_string(),
                gmail_draft_message_id: "gdm-race".to_string(),
                subject: "Internal Memo".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Ready".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();

    let draft_ext = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-ext".to_string(),
                gmail_draft_message_id: "gdm-local-old".to_string(),
                subject: "External Edit".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Old".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();

    let send_count = Arc::new(AtomicUsize::new(0));
    let sc = send_count.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let sc = sc.clone();
        async move {
            if req.path.ends_with("/drafts/gd-race") {
                tokio::time::sleep(Duration::from_millis(40)).await;
                return HttpResponse::json(
                    200,
                    gmail_draft_json(
                        "gd-race",
                        "gdm-race",
                        "Internal Memo",
                        &["ops@company.com"],
                        &[],
                        "Ready",
                    ),
                );
            }
            if req.path.ends_with("/drafts/gd-ext") {
                return HttpResponse::json(
                    200,
                    gmail_draft_json(
                        "gd-ext",
                        "gdm-changed-on-gmail",
                        "External Edit",
                        &["ops@company.com"],
                        &[],
                        "Edited in Gmail UI",
                    ),
                );
            }
            if req.path.ends_with("/drafts/send") {
                sc.fetch_add(1, Ordering::SeqCst);
                return HttpResponse::json(200, serde_json::json!({ "id": "sent-race-1" }));
            }
            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let engine = Arc::new(DraftApprovalEngine::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.vault.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    ));

    // Double-click race across 2 tabs
    let (r1, r2) = tokio::join!(
        engine.approve_and_send(
            &draft_race.approval_id,
            ApproveSendReq {
                idempotency_key: "tab-1".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            }
        ),
        engine.approve_and_send(
            &draft_race.approval_id,
            ApproveSendReq {
                idempotency_key: "tab-2".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            }
        )
    );

    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(ok_count, 1, "exactly one tab must send: r1={r1:?}, r2={r2:?}");
    let err = r1.err().or_else(|| r2.err()).unwrap();
    assert_eq!(err.http_status_code(), 409);
    assert_eq!(send_count.load(Ordering::SeqCst), 1);

    // Remote mismatch -> SyncedExternally (409)
    let ext_err = engine
        .approve_and_send(
            &draft_ext.approval_id,
            ApproveSendReq {
                idempotency_key: "ext-key-1".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        ext_err,
        AppError::Approval(ApprovalError::SyncedExternally)
    );
    assert_eq!(ext_err.http_status_code(), 409);
    let dto_ext = env.reader.get_draft_approval(&draft_ext.approval_id).unwrap();
    assert_eq!(dto_ext.status, DraftStatus::SyncedExternally);

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I09: CEO edits, external confirm 422, CRLF 422, drafts.update 503 SHA match recovery -> send
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i09_ceo_edit_external_confirm_422_and_update_crash_sha_recovery() {
    let now = 1_800_000_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-1".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: now + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".to_string(),
            email: "ceo@company.com".to_string(),
            vault_ref: "acc-1".to_string(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: now,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    let draft = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-9".to_string(),
                gmail_draft_message_id: "gdm-9-orig".to_string(),
                subject: "Initial".to_string(),
                to_addrs: vec!["finance@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Initial body".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();

    // Server state: initially holds gdm-9-orig; when PUT /drafts/gd-9 arrives, updates remote to gdm-9-patched
    // with the edited content, then returns 503 on PUT to simulate timeout/crash after upstream succeeded!
    let remote_state = Arc::new(Mutex::new((
        "gdm-9-orig".to_string(),
        "Initial".to_string(),
        vec!["finance@company.com".to_string()],
        Vec::<String>::new(),
        "Initial body".to_string(),
    )));
    let rs = remote_state.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let rs = rs.clone();
        async move {
            if req.method == "GET" && req.path.ends_with("/drafts/gd-9") {
                let st = rs.lock().unwrap().clone();
                let to_refs: Vec<&str> = st.2.iter().map(String::as_str).collect();
                let cc_refs: Vec<&str> = st.3.iter().map(String::as_str).collect();
                return HttpResponse::json(
                    200,
                    gmail_draft_json("gd-9", &st.0, &st.1, &to_refs, &cc_refs, &st.4),
                );
            }
            if req.method == "PUT" && req.path.ends_with("/drafts/gd-9") {
                let mut st = rs.lock().unwrap();
                st.0 = "gdm-9-patched".to_string();
                st.1 = "Edited Subject".to_string();
                st.2 = vec!["finance@company.com".to_string()];
                st.3 = vec!["outsider@gmail.com".to_string()];
                st.4 = "Edited body".to_string();
                return HttpResponse::json(503, serde_json::json!({ "error": "timeout" }));
            }
            if req.method == "POST" && req.path.ends_with("/drafts/send") {
                return HttpResponse::json(200, serde_json::json!({ "id": "sent-msg-9" }));
            }
            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let engine = DraftApprovalEngine::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.vault.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    );

    // 1. Adding freemail Cc without confirmation -> 422 + restored to pending_ceo
    let err_422 = engine
        .approve_and_send(
            &draft.approval_id,
            ApproveSendReq {
                idempotency_key: "k-1".to_string(),
                subject: Some("Edited Subject".to_string()),
                to_addrs: None,
                cc_addrs: Some(vec!["outsider@gmail.com".to_string()]),
                body_text: Some("Edited body".to_string()),
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_422.http_status_code(), 422);
    assert_eq!(
        env.reader.get_draft_approval(&draft.approval_id).unwrap().status,
        DraftStatus::PendingCeo
    );

    // 2. CRLF header injection -> 422 Validation + restored to pending_ceo
    let err_crlf = engine
        .approve_and_send(
            &draft.approval_id,
            ApproveSendReq {
                idempotency_key: "k-2".to_string(),
                subject: Some("Bad\r\nBcc: spy@evil.com".to_string()),
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: true,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_crlf.http_status_code(), 422);
    assert_eq!(
        env.reader.get_draft_approval(&draft.approval_id).unwrap().status,
        DraftStatus::PendingCeo
    );

    // 3. Confirmed edit: drafts.update returns 503 after patching remotely -> probes drafts.get, matches SHA -> UpdateDraftAfterRemotePatch!
    let err_503 = engine
        .approve_and_send(
            &draft.approval_id,
            ApproveSendReq {
                idempotency_key: "k-3".to_string(),
                subject: Some("Edited Subject".to_string()),
                to_addrs: None,
                cc_addrs: Some(vec!["outsider@gmail.com".to_string()]),
                body_text: Some("Edited body".to_string()),
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: true,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_503.http_status_code(), 503);

    let after_patch = env.reader.get_draft_approval(&draft.approval_id).unwrap();
    assert_eq!(after_patch.status, DraftStatus::PendingCeo);
    assert_eq!(after_patch.gmail_draft_message_id, "gdm-9-patched");
    assert_eq!(after_patch.subject, "Edited Subject");
    assert!(after_patch.has_external_recipient);

    // 4. Retry approve_and_send -> drafts.get matches gdm-9-patched, drafts.send succeeds!
    let receipt = engine
        .approve_and_send(
            &draft.approval_id,
            ApproveSendReq {
                idempotency_key: "k-4".to_string(),
                subject: Some("Edited Subject".to_string()),
                to_addrs: None,
                cc_addrs: Some(vec!["outsider@gmail.com".to_string()]),
                body_text: Some("Edited body".to_string()),
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(receipt.gmail_sent_msg_id.as_deref(), Some("sent-msg-9"));
    assert_eq!(
        env.reader.get_draft_approval(&draft.approval_id).unwrap().status,
        DraftStatus::Sent
    );

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I10: drafts.send 429 & 503 probe (still present / 404 sent / 503 network down)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i10_send_429_and_503_probe_404_vs_still_unsent_vs_network_down() {
    let now = 1_800_000_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-1".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: now + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".to_string(),
            email: "ceo@company.com".to_string(),
            vault_ref: "acc-1".to_string(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: now,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    let draft_a = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-10a".to_string(),
                gmail_draft_message_id: "gdm-10a".to_string(),
                subject: "Draft A".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Body A".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();

    let draft_b = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-10b".to_string(),
                gmail_draft_message_id: "gdm-10b".to_string(),
                subject: "Draft B".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Body B".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: now,
            },
            reply,
        })
        .await
        .unwrap();

    // Modes for gd-10a: 0 = 429 on send, 1 = 503 on send & still present on probe, 2 = 503 on send & 404 on probe
    let mode_a = Arc::new(AtomicUsize::new(0));
    let ma = mode_a.clone();
    let get_calls_a = Arc::new(AtomicUsize::new(0));
    let gca = get_calls_a.clone();
    let get_calls_b = Arc::new(AtomicUsize::new(0));
    let gcb = get_calls_b.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let ma = ma.clone();
        let gca = gca.clone();
        let gcb = gcb.clone();
        async move {
            if req.method == "GET" && req.path.ends_with("/drafts/gd-10a") {
                let n = gca.fetch_add(1, Ordering::SeqCst);
                let cur_mode = ma.load(Ordering::SeqCst);
                if cur_mode == 2 && n % 2 == 1 {
                    return HttpResponse::json(404, serde_json::json!({ "error": "sent" }));
                }
                return HttpResponse::json(
                    200,
                    gmail_draft_json("gd-10a", "gdm-10a", "Draft A", &["ops@company.com"], &[], "Body A"),
                );
            }
            if req.method == "PUT" && req.path.ends_with("/drafts/gd-10a") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({ "id": "gd-10a", "message": { "id": "gdm-10a-v2" } }),
                );
            }
            if req.method == "GET" && req.path.ends_with("/drafts/gd-10b") {
                let n = gcb.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return HttpResponse::json(
                        200,
                        gmail_draft_json("gd-10b", "gdm-10b", "Draft B", &["ops@company.com"], &[], "Body B"),
                    );
                }
                return HttpResponse::json(503, serde_json::json!({ "error": "network down" }));
            }
            if req.method == "POST" && req.path.ends_with("/drafts/send") {
                let body_str = String::from_utf8_lossy(&req.body);
                if body_str.contains("gd-10b") {
                    return HttpResponse::json(503, serde_json::json!({ "error": "send 503" }));
                }
                match ma.load(Ordering::SeqCst) {
                    0 => HttpResponse::json(429, serde_json::json!({ "error": "429" }))
                        .with_header("Retry-After", "10"),
                    _ => HttpResponse::json(503, serde_json::json!({ "error": "send 503" })),
                }
            } else {
                HttpResponse::json(404, serde_json::json!({}))
            }
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let engine = DraftApprovalEngine::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.vault.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    );

    // Case A: update succeeds -> send 429 -> AbortSendIdempotency(PendingCeo) preserving new gmail_draft_message_id
    let err_429 = engine
        .approve_and_send(
            &draft_a.approval_id,
            ApproveSendReq {
                idempotency_key: "k-429".to_string(),
                subject: Some("Draft A v2".to_string()),
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_429.http_status_code(), 429);
    let dto_a1 = env.reader.get_draft_approval(&draft_a.approval_id).unwrap();
    assert_eq!(dto_a1.status, DraftStatus::PendingCeo);
    assert_eq!(dto_a1.gmail_draft_message_id, "gdm-10a-v2");

    // Reset local draft_a msg_id to match loopback for Case B & C
    env.writer
        .call(|reply| DbWriteCommand::UpdateDraftAfterRemotePatch {
            approval_id: draft_a.approval_id.clone(),
            new_gmail_draft_msg_id: "gdm-10a".to_string(),
            content: DraftFinalContent {
                subject: "Draft A".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Body A".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                content_sha256: String::new(),
                has_external_recipient: false,
            },
            reply,
        })
        .await
        .unwrap();

    // Case B: send 503, probe finds draft still exists -> AbortSendIdempotency(PendingCeo)
    mode_a.store(1, Ordering::SeqCst);
    get_calls_a.store(0, Ordering::SeqCst);
    let err_b = engine
        .approve_and_send(
            &draft_a.approval_id,
            ApproveSendReq {
                idempotency_key: "k-503-unsent".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_b.http_status_code(), 503);
    assert_eq!(
        env.reader.get_draft_approval(&draft_a.approval_id).unwrap().status,
        DraftStatus::PendingCeo
    );

    // Case C: send 503, probe returns 404 -> FinalizeDraftSent(None)!
    mode_a.store(2, Ordering::SeqCst);
    get_calls_a.store(0, Ordering::SeqCst);
    let sent_none = engine
        .approve_and_send(
            &draft_a.approval_id,
            ApproveSendReq {
                idempotency_key: "k-503-sent".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(sent_none.gmail_sent_msg_id, None);
    let dto_a_final = env.reader.get_draft_approval(&draft_a.approval_id).unwrap();
    assert_eq!(dto_a_final.status, DraftStatus::Sent);
    assert_eq!(dto_a_final.gmail_sent_msg_id, None);

    // Case D: send 503 + probe 503 -> leaves approved_sending for reconciler!
    let err_d = engine
        .approve_and_send(
            &draft_b.approval_id,
            ApproveSendReq {
                idempotency_key: "k-503-down".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_d.http_status_code(), 503);
    assert_eq!(
        env.reader.get_draft_approval(&draft_b.approval_id).unwrap().status,
        DraftStatus::ApprovedSending
    );

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I11: 600s duplicate window blocked at 599s, expired & allowed at 601s
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i11_idempotency_600s_dedup_and_601s_expiry() {
    let t0 = 1_800_000_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-1".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: t0 + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".to_string(),
            email: "ceo@company.com".to_string(),
            vault_ref: "acc-1".to_string(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: t0,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    let d1 = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-11-1".to_string(),
                gmail_draft_message_id: "gdm-11-1".to_string(),
                subject: "Identical".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Same body".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: t0,
            },
            reply,
        })
        .await
        .unwrap();

    let d2 = env
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval {
            draft: NewDraftApproval {
                account_id: "acc-1".to_string(),
                thread_pk: None,
                gmail_draft_id: "gd-11-2".to_string(),
                gmail_draft_message_id: "gdm-11-2".to_string(),
                subject: "Identical".to_string(),
                to_addrs: vec!["ops@company.com".to_string()],
                cc_addrs: vec![],
                body_text: "Same body".to_string(),
                body_format: DraftBodyFormat::Plain,
                body_html: None,
                attachments: vec![],
                draft_kind: DraftKind::NewOrReply,
                source_message_pk: None,
                content_sha256: String::new(),
                has_external_recipient: false,
                created_by: "ai_agent".to_string(),
                now_epoch: t0,
            },
            reply,
        })
        .await
        .unwrap();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| async move {
        if req.path.ends_with("/drafts/gd-11-1") {
            return HttpResponse::json(
                200,
                gmail_draft_json("gd-11-1", "gdm-11-1", "Identical", &["ops@company.com"], &[], "Same body"),
            );
        }
        if req.path.ends_with("/drafts/gd-11-2") {
            return HttpResponse::json(
                200,
                gmail_draft_json("gd-11-2", "gdm-11-2", "Identical", &["ops@company.com"], &[], "Same body"),
            );
        }
        if req.path.ends_with("/drafts/send") {
            return HttpResponse::json(200, serde_json::json!({ "id": "sent-ok" }));
        }
        HttpResponse::json(404, serde_json::json!({}))
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || t0),
        )
        .unwrap(),
    );
    let engine = DraftApprovalEngine::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.vault.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || t0),
    );

    // 1. Send d1 at t0
    engine
        .approve_and_send_at(
            &d1.approval_id,
            ApproveSendReq {
                idempotency_key: "key-1".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
            t0,
        )
        .await
        .unwrap();

    // 2. Send d2 (same content SHA) at t0 + 599 -> blocked 409 DuplicateWindow600s
    let dup_err = engine
        .approve_and_send_at(
            &d2.approval_id,
            ApproveSendReq {
                idempotency_key: "key-2".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
            t0 + 599,
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err, AppError::Approval(ApprovalError::DuplicateWindow600s));
    assert_eq!(dup_err.http_status_code(), 409);

    // 3. Send d2 at t0 + 601 -> expired row purged, succeeds!
    let ok2 = engine
        .approve_and_send_at(
            &d2.approval_id,
            ApproveSendReq {
                idempotency_key: "key-3".to_string(),
                subject: None,
                to_addrs: None,
                cc_addrs: None,
                body_text: None,
                body_format: None,
                attachment_upload_ids: None,
                bcc: None,
                bcc_addrs: None,
                confirm_external_recipient: false,
            },
            t0 + 601,
        )
        .await
        .unwrap();
    assert_eq!(ok2.gmail_sent_msg_id.as_deref(), Some("sent-ok"));

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I12: reconcile_stuck_approvals (BOOT_INIT None vs 5m Some(now-600) + update crash SHA match + GC)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i12_reconcile_stuck_approvals_boot_none_timer_600_and_gc() {
    let now = 1_800_001_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-1".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: now + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".to_string(),
            email: "ceo@company.com".to_string(),
            vault_ref: "acc-1".to_string(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: now,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    // Seed 4 drafts and lock all 4 in approved_sending (seed newer <600s rows first so their
    // AcquireSendIdempotency does not purge the older >600s rows' send_idempotency entries):
    // A: < 600s old (now - 10), crash after drafts.update -> remote has new_msg_id & matching SHA
    // D: < 600s old (now - 20), remote untouched -> skipped by timer, reconciled by BOOT_INIT(None) -> PendingCeo
    // B: > 600s old (now - 700), remote 404 -> FinalizeDraftSent(None)
    // C: > 600s old (now - 700), remote altered differently -> SyncedExternally
    let mut ids_by_suffix = HashMap::new();
    for (suffix, age, subj, body) in [
        ("a", 10i64, "Orig A", "Body A"),
        ("d", 20, "Orig D", "Body D"),
        ("b", 700, "Orig B", "Body B"),
        ("c", 700, "Orig C", "Body C"),
    ] {
        let dto = env
            .writer
            .call(|reply| DbWriteCommand::UpsertDraftApproval {
                draft: NewDraftApproval {
                    account_id: "acc-1".to_string(),
                    thread_pk: None,
                    gmail_draft_id: format!("gd-{suffix}"),
                    gmail_draft_message_id: format!("gdm-{suffix}-old"),
                    subject: subj.to_string(),
                    to_addrs: vec!["ops@company.com".to_string()],
                    cc_addrs: vec![],
                    body_text: body.to_string(),
                    body_format: DraftBodyFormat::Plain,
                    body_html: None,
                    attachments: vec![],
                    draft_kind: DraftKind::NewOrReply,
                    source_message_pk: None,
                    content_sha256: String::new(),
                    has_external_recipient: false,
                    created_by: "ai_agent".to_string(),
                    now_epoch: now - age,
                },
                reply,
            })
            .await
            .unwrap();

        let expected_sha = if suffix == "a" {
            canonical_send_request_sha256(
                "acc-1",
                None,
                "Edited A After Crash",
                &["ops@company.com".to_string()],
                &[],
                "Edited Body A",
            )
        } else {
            canonical_send_request_sha256(
                "acc-1",
                None,
                subj,
                &["ops@company.com".to_string()],
                &[],
                body,
            )
        };

        env.writer
            .call(|reply| DbWriteCommand::AcquireSendIdempotency {
                req: IdempotencyAcquireReq {
                    approval_id: dto.approval_id.clone(),
                    idempotency_key: format!("idem-{suffix}"),
                    account_id: "acc-1".to_string(),
                    request_sha256: expected_sha,
                    now_epoch: now - age,
                },
                reply,
            })
            .await
            .unwrap();

        ids_by_suffix.insert(suffix, dto.approval_id);
    }
    let ids = [
        ids_by_suffix["a"].clone(),
        ids_by_suffix["b"].clone(),
        ids_by_suffix["c"].clone(),
        ids_by_suffix["d"].clone(),
    ];

    let (base_url, srv_handle) = spawn_loopback_server(move |req| async move {
        if req.path.ends_with("/drafts/gd-a") {
            return HttpResponse::json(
                200,
                gmail_draft_json(
                    "gd-a",
                    "gdm-a-patched",
                    "Edited A After Crash",
                    &["ops@company.com"],
                    &[],
                    "Edited Body A",
                ),
            );
        }
        if req.path.ends_with("/drafts/gd-b") {
            return HttpResponse::json(404, serde_json::json!({ "error": "gone" }));
        }
        if req.path.ends_with("/drafts/gd-c") {
            return HttpResponse::json(
                200,
                gmail_draft_json(
                    "gd-c",
                    "gdm-c-other",
                    "Tampered Externally",
                    &["ops@company.com"],
                    &[],
                    "Different body",
                ),
            );
        }
        if req.path.ends_with("/drafts/gd-d") {
            return HttpResponse::json(
                200,
                gmail_draft_json("gd-d", "gdm-d-old", "Orig D", &["ops@company.com"], &[], "Body D"),
            );
        }
        HttpResponse::json(404, serde_json::json!({}))
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let engine = DraftApprovalEngine::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.vault.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    );

    // 1. Timer 5m call (cutoff = Some(now - 600)) reconciles B & C only; A & D stay approved_sending
    let timer_count = engine
        .reconcile_stuck_approvals_at(Some(now - 600), now)
        .await
        .unwrap();
    assert_eq!(timer_count, 2);
    assert_eq!(
        env.reader.get_draft_approval(&ids[0]).unwrap().status,
        DraftStatus::ApprovedSending
    );
    assert_eq!(
        env.reader.get_draft_approval(&ids[1]).unwrap().status,
        DraftStatus::Sent
    );
    assert_eq!(
        env.reader.get_draft_approval(&ids[1]).unwrap().gmail_sent_msg_id,
        None
    );
    assert_eq!(
        env.reader.get_draft_approval(&ids[2]).unwrap().status,
        DraftStatus::SyncedExternally
    );
    assert_eq!(
        env.reader.get_draft_approval(&ids[3]).unwrap().status,
        DraftStatus::ApprovedSending
    );

    // 2. BOOT_INIT call (cutoff = None) reconciles A (<600s, SHA match -> UpdateDraftAfterRemotePatch + PendingCeo) & D (PendingCeo)
    let boot_count = engine.reconcile_stuck_approvals_at(None, now).await.unwrap();
    assert_eq!(boot_count, 2);

    let dto_a = env.reader.get_draft_approval(&ids[0]).unwrap();
    assert_eq!(dto_a.status, DraftStatus::PendingCeo);
    assert_eq!(dto_a.gmail_draft_message_id, "gdm-a-patched");
    assert_eq!(dto_a.subject, "Edited A After Crash");
    assert_eq!(dto_a.body_text, "Edited Body A");

    let dto_d = env.reader.get_draft_approval(&ids[3]).unwrap();
    assert_eq!(dto_d.status, DraftStatus::PendingCeo);

    // 3. Maintenance GC purges expired records cleanly
    let gc = env
        .writer
        .call(|reply| DbWriteCommand::RunMaintenanceGc {
            now_epoch: now + 1000,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(gc.purged_idem, 1); // idem-b was state='sent' and expired at now-700+600

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I13: Google 403 rateLimitExceeded -> Backoff + partial chunk commit + resume skip + genuine 403 BadRequest
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i13_gmail_403_rate_limit_backoff_partial_commit_and_resume() {
    let clock_val = Arc::new(AtomicI64::new(1_800_000_000));
    let env = setup_env(vec![
        (
            "acc-403",
            OAuthTokenBundle {
                access_token: "tok-403".to_string(),
                refresh_token: "ref-403".to_string(),
                expires_at: 1_900_000_000,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        ),
        (
            "acc-perm",
            OAuthTokenBundle {
                access_token: "tok-perm".to_string(),
                refresh_token: "ref-perm".to_string(),
                expires_at: 1_900_000_000,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        ),
    ]);

    for acc in ["acc-403", "acc-perm"] {
        env.writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: acc.to_string(),
                email: format!("{acc}@company.com"),
                vault_ref: acc.to_string(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: 1_800_000_000,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();
    }

    let allow_tail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fetched_first_12_pass2 = Arc::new(AtomicUsize::new(0));
    let allow_tail_srv = allow_tail.clone();
    let fetched_pass2_srv = fetched_first_12_pass2.clone();
    let now_srv = clock_val.load(Ordering::SeqCst);

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let allow_tail = allow_tail_srv.clone();
        let fetched_pass2 = fetched_pass2_srv.clone();
        async move {
            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            if auth.contains("tok-perm") {
                if req.path.ends_with("/labels") {
                    return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
                }
                if req.path.ends_with("/profile") {
                    return HttpResponse::json(
                        403,
                        serde_json::json!({
                            "error": {
                                "code": 403,
                                "message": "Insufficient Permission",
                                "errors": [{ "domain": "global", "reason": "insufficientPermissions" }],
                                "status": "PERMISSION_DENIED"
                            }
                        }),
                    );
                }
            }

            if req.path.ends_with("/labels") {
                return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
            }
            if req.path.ends_with("/profile") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({
                        "emailAddress": "acc-403@company.com",
                        "historyId": "h-403-start"
                    }),
                );
            }
            if req.path.ends_with("/messages") {
                let msgs: Vec<serde_json::Value> = (1..=14)
                    .map(|i| serde_json::json!({ "id": format!("m{i}") }))
                    .collect();
                return HttpResponse::json(200, serde_json::json!({ "messages": msgs }));
            }
            if let Some(msg_id) = req.path.rsplit('/').next() {
                if let Some(num_str) = msg_id.strip_prefix('m') {
                    if let Ok(idx) = num_str.parse::<usize>() {
                        let tail_ok = allow_tail.load(Ordering::SeqCst);
                        if idx >= 13 && !tail_ok {
                            return HttpResponse::json(
                                403,
                                serde_json::json!({
                                    "error": {
                                        "code": 403,
                                        "message": "Quota exceeded for quota metric 'Total Query Cost' and limit 'Units per minute per user' of service 'gmail.googleapis.com' for consumer 'project_number:450838904583'.",
                                        "errors": [{ "domain": "usageLimits", "reason": "rateLimitExceeded" }],
                                        "status": "PERMISSION_DENIED",
                                        "details": [{
                                            "reason": "RATE_LIMIT_EXCEEDED",
                                            "metadata": {
                                                "quota_limit_value": "6000",
                                                "quota_metric": "gmail.googleapis.com/total_query_cost",
                                                "quota_limit": "totalQueryCostPerMinutePerUser"
                                            }
                                        }]
                                    }
                                }),
                            );
                        }
                        if tail_ok && idx <= 12 {
                            fetched_pass2.fetch_add(1, Ordering::SeqCst);
                        }
                        return HttpResponse::json(
                            200,
                            gmail_full_msg_json(
                                msg_id,
                                &format!("thr-{idx}"),
                                &format!("Subject {idx}"),
                                ("sender@partner.com", "acc-403@company.com"),
                                &format!("Body message {idx}"),
                                (now_srv - idx as i64) * 1000,
                                &["INBOX"],
                            ),
                        );
                    }
                }
            }

            HttpResponse::json(404, serde_json::json!({ "error": "unhandled" }))
        }
    })
    .await;

    let transport = Arc::new(
        GmailHttp2Transport::new(GmailHttp2Config {
            api_base_url: base_url.clone(),
            quota_units_per_sec: 10_000,
            quota_units_per_min: 100_000,
            quota_burst_units: 10_000,
            ..Default::default()
        })
        .unwrap(),
    );
    let clk = clock_val.clone();
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || clk.load(Ordering::SeqCst)),
        )
        .unwrap(),
    );
    let clk2 = clock_val.clone();
    let actor = AccountSyncActor::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || clk2.load(Ordering::SeqCst)),
    );

    // 1. Pass 1 hits Google 403 rateLimitExceeded on m13/m14 -> Backoff (not Err 502) and keeps m1..m12
    let outcome_1 = actor.sync_account("acc-403").await.unwrap();
    let expected_backoff_until = clock_val.load(Ordering::SeqCst) + 65;
    assert_eq!(
        outcome_1,
        SyncOutcome::Backoff {
            backoff_until: expected_backoff_until
        }
    );

    let acc_after_1 = env
        .reader
        .list_accounts()
        .unwrap()
        .into_iter()
        .find(|a| a.account_id == "acc-403")
        .unwrap();
    assert_eq!(acc_after_1.sync_status, SyncStatus::Backoff);
    assert!(env.reader.get_reconcile_checkpoint("acc-403").unwrap().is_some());

    let db_ro = rusqlite::Connection::open_with_flags(
        env._dir.path().join("email_vault.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let committed_msgs_1: i64 = db_ro
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE account_id = 'acc-403'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let seen_1: i64 = db_ro
        .query_row(
            "SELECT COUNT(*) FROM recon_seen_ids WHERE account_id = 'acc-403'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(committed_msgs_1, 12);
    assert_eq!(seen_1, 12);

    // Resume eligibility respects backoff_until window
    let now_cur = clock_val.load(Ordering::SeqCst);
    assert!(!env
        .reader
        .list_accounts_needing_resume(now_cur)
        .unwrap()
        .contains(&"acc-403".to_string()));
    assert!(env
        .reader
        .list_accounts_needing_resume(now_cur + 120)
        .unwrap()
        .contains(&"acc-403".to_string()));

    // 2. Pass 2 resumes after backoff, skips m1..m12 via recon_seen_ids, and completes
    allow_tail.store(true, Ordering::SeqCst);
    clock_val.fetch_add(120, Ordering::SeqCst);
    let outcome_2 = actor.sync_account_if_idle("acc-403").await.unwrap();
    assert_eq!(outcome_2, Some(SyncOutcome::Completed));
    assert_eq!(
        fetched_first_12_pass2.load(Ordering::SeqCst),
        0,
        "already-seen m1..m12 must not be re-fetched on resume"
    );

    let committed_msgs_2: i64 = db_ro
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE account_id = 'acc-403'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(committed_msgs_2, 14);
    assert_eq!(
        env.reader.get_account_history_id("acc-403").unwrap().as_deref(),
        Some("h-403-start")
    );
    assert!(env.reader.get_reconcile_checkpoint("acc-403").unwrap().is_none());

    let acc_after_2 = env
        .reader
        .list_accounts()
        .unwrap()
        .into_iter()
        .find(|a| a.account_id == "acc-403")
        .unwrap();
    assert_eq!(acc_after_2.sync_status, SyncStatus::Active);

    // 3. Genuine non-quota 403 (insufficientPermissions) still errors as BadRequest400
    let perm_err = actor.sync_account("acc-perm").await;
    assert!(
        matches!(perm_err, Err(AppError::Transport(TransportError::BadRequest400(_)))),
        "non-quota 403 must stay BadRequest400, got: {perm_err:?}"
    );

    srv_handle.abort();
}

// ---------------------------------------------------------------------------
// TDD-I14: Multi-hour chunk reconcile refreshes across >1 non-consecutive 401 & proactive ticks,
//          restores resumed NeedsReauth status, and persists Gmail profile totals.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tdd_i14_long_reconcile_multi_hour_token_refresh_and_remote_profile() {
    let base_now = 1_800_000_000i64;
    let clock_val = Arc::new(AtomicI64::new(base_now));
    let env = setup_env(vec![(
        "acc-big",
        OAuthTokenBundle {
            access_token: "tok-h0".to_string(),
            refresh_token: "ref-big".to_string(),
            expires_at: base_now + 3600,
            oauth_mode: OAuthMode::Testing7d,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-big".to_string(),
            email: "big@company.com".to_string(),
            vault_ref: "acc-big".to_string(),
            oauth_mode: OAuthMode::Testing7d,
            token_issued_at: base_now - 7200,
            sync_status: SyncStatus::NeedsReauth,
            reply,
        })
        .await
        .unwrap();

    // Seed an existing reconcile checkpoint (simulating resume after 2h pause).
    env.writer
        .call(|reply| DbWriteCommand::SaveReconcileCheckpoint {
            account_id: "acc-big".to_string(),
            checkpoint: Some(ReconcileCheckpoint {
                start_history_id: "h-big".to_string(),
                next_page_token: None,
            }),
            reply,
        })
        .await
        .unwrap();

    let refresh_seq = Arc::new(AtomicUsize::new(0));
    let force_401_for_tok = Arc::new(Mutex::new(HashSet::<String>::new()));
    let clock_srv = clock_val.clone();
    let rs_srv = refresh_seq.clone();
    let f401_srv = force_401_for_tok.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let clk = clock_srv.clone();
        let rs = rs_srv.clone();
        let f401 = f401_srv.clone();
        async move {
            if req.path == "/token" {
                let n = rs.fetch_add(1, Ordering::SeqCst) + 1;
                let tok = format!("tok-h{n}");
                return HttpResponse::json(
                    200,
                    serde_json::json!({
                        "access_token": tok,
                        "expires_in": 3600
                    }),
                );
            }

            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            let bearer = auth.strip_prefix("Bearer ").unwrap_or("");
            if !bearer.is_empty() && f401.lock().unwrap().remove(bearer) {
                return HttpResponse::json(401, serde_json::json!({ "error": "expired_early" }));
            }

            if req.path.ends_with("/labels") {
                return HttpResponse::json(200, serde_json::json!({ "labels": [] }));
            }

            if req.path.ends_with("/profile") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({
                        "emailAddress": "big@company.com",
                        "historyId": "h-big",
                        "messagesTotal": 300,
                        "threadsTotal": 250
                    }),
                );
            }

            if req.path.ends_with("/messages") {
                let pt = req.query.get("pageToken").map(String::as_str);
                match pt {
                    None => {
                        // Simulate >1h elapsed before page 2 -> triggers proactive refresh!
                        clk.fetch_add(3650, Ordering::SeqCst);
                        return HttpResponse::json(
                            200,
                            serde_json::json!({
                                "messages": [{ "id": "b1" }],
                                "nextPageToken": "pt-2"
                            }),
                        );
                    }
                    Some("pt-2") => {
                        // Force an early 401 on the current token once page 2 completes -> tests 1st 401 recovery + reset!
                        f401.lock().unwrap().insert(bearer.to_string());
                        return HttpResponse::json(
                            200,
                            serde_json::json!({
                                "messages": [{ "id": "b2" }],
                                "nextPageToken": "pt-3"
                            }),
                        );
                    }
                    Some("pt-3") => {
                        // Force a 2nd non-consecutive 401 later in the run -> must NOT hit false NeedsReauth!
                        f401.lock().unwrap().insert(bearer.to_string());
                        return HttpResponse::json(
                            200,
                            serde_json::json!({
                                "messages": [{ "id": "b3" }]
                            }),
                        );
                    }
                    _ => {}
                }
            }

            if let Some(msg_id) = req.path.rsplit('/').next() {
                if msg_id.starts_with('b') {
                    return HttpResponse::json(
                        200,
                        gmail_full_msg_json(
                            msg_id,
                            &format!("thr-{msg_id}"),
                            &format!("Long Sync {msg_id}"),
                            ("list@newsletter.com", "big@company.com"),
                            "Content",
                            base_now * 1000,
                            &["INBOX"],
                        ),
                    );
                }
            }

            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport = Arc::new(
        GmailHttp2Transport::new(GmailHttp2Config {
            api_base_url: base_url.clone(),
            quota_units_per_sec: 10_000,
            quota_units_per_min: 100_000,
            quota_burst_units: 10_000,
            ..Default::default()
        })
        .unwrap(),
    );
    let clk = clock_val.clone();
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig {
                token_url: format!("{base_url}/token"),
                ..Default::default()
            },
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || clk.load(Ordering::SeqCst)),
        )
        .unwrap(),
    );
    let clk2 = clock_val.clone();
    let actor = AccountSyncActor::with_clock(
        transport.clone(),
        oauth.clone(),
        env.reader.clone(),
        env.writer.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || clk2.load(Ordering::SeqCst)),
    );

    // Resuming multi-hour reconcile must complete across >=3 token refreshes without false NeedsReauth.
    let outcome = actor.sync_account("acc-big").await.unwrap();
    assert_eq!(outcome, SyncOutcome::Completed);
    assert!(refresh_seq.load(Ordering::SeqCst) >= 3);

    // Fetch remote totals into DB via fetch_profile + UpdateAccountRemoteProfile as /ops/stats?refresh_remote=true does.
    let fresh_tok = oauth.ensure_fresh_token("acc-big").await.unwrap();
    let prof = transport.fetch_profile("acc-big", &fresh_tok).await.unwrap();
    env.writer
        .call(|reply| DbWriteCommand::UpdateAccountRemoteProfile {
            account_id: "acc-big".to_string(),
            remote_messages_total: prof.messages_total,
            remote_threads_total: prof.threads_total,
            updated_at: clock_val.load(Ordering::SeqCst),
            reply,
        })
        .await
        .unwrap();

    let acc = env
        .reader
        .list_accounts()
        .unwrap()
        .into_iter()
        .find(|a| a.account_id == "acc-big")
        .unwrap();
    assert_eq!(acc.sync_status, SyncStatus::Active);
    assert_eq!(acc.last_error_code, None);
    assert_eq!(acc.synced_messages_count, 3);
    assert_eq!(acc.synced_threads_count, 3);
    assert_eq!(acc.remote_messages_total, Some(300));
    assert_eq!(acc.remote_threads_total, Some(250));
    assert!(!acc.has_reconcile_checkpoint);

    srv_handle.abort();
}

#[tokio::test]
async fn tdd_v43a_05_reply_all_normalization_and_forward_attachments() {
    let now = 1_800_005_000i64;
    let env = setup_env(vec![(
        "acc-1",
        OAuthTokenBundle {
            access_token: "tok-1".to_string(),
            refresh_token: "ref-1".to_string(),
            expires_at: now + 3600,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    )]);

    env.writer
        .call(|reply| DbWriteCommand::UpsertAccountAuth {
            account_id: "acc-1".into(),
            email: "hoang.minh@gmail.com".into(),
            vault_ref: "acc-1".into(),
            oauth_mode: OAuthMode::WorkspaceInternal,
            token_issued_at: now,
            sync_status: SyncStatus::Active,
            reply,
        })
        .await
        .unwrap();

    env.writer
        .call(|reply| DbWriteCommand::ApplySyncDelta {
            account_id: "acc-1".into(),
            new_history_id: "50".into(),
            changes: SyncChanges {
                upsert_messages: vec![
                    ParsedTextMessage {
                        gmail_msg_id: "msg-ra-1".into(),
                        gmail_thread_id: "thr-ra".into(),
                        rfc_message_id: Some("<ra-1@partner.com>".into()),
                        subject: "Contract".into(),
                        snippet: "Contract discussion".into(),
                        from_addr: "Partner <partner@vendor.com>".into(),
                        reply_to_addr: None,
                        to_addrs: vec![
                            "Hoang Minh <hoangminh+work@googlemail.com>".into(),
                            "ops@partner.org".into(),
                        ],
                        cc_addrs: vec![
                            "hoang.minh@gmail.com".into(),
                            "legal@vendor.com".into(),
                        ],
                        sent_at: now - 200,
                        latest_text: "Please reply all".into(),
                        quoted_text: String::new(),
                        raw_size_bytes: 512,
                        label_ids: vec!["INBOX".into()],
                        attachments: vec![AttachmentMetaInput {
                            gmail_att_id: "att-fwd-1".into(),
                            filename: "contract.pdf".into(),
                            mime_type: "application/pdf".into(),
                            size_bytes: 16,
                            is_inline: false,
                        }],
                    },
                    ParsedTextMessage {
                        gmail_msg_id: "msg-self-only".into(),
                        gmail_thread_id: "thr-self".into(),
                        rfc_message_id: Some("<self@gmail.com>".into()),
                        subject: "Self Note".into(),
                        snippet: "Note".into(),
                        from_addr: "hoang.minh+notes@googlemail.com".into(),
                        reply_to_addr: None,
                        to_addrs: vec!["hoangminh@gmail.com".into()],
                        cc_addrs: vec![],
                        sent_at: now - 100,
                        latest_text: "Only me".into(),
                        quoted_text: String::new(),
                        raw_size_bytes: 128,
                        label_ids: vec!["INBOX".into()],
                        attachments: vec![],
                    },
                ],
                deleted_msg_ids: vec![],
                label_deltas: vec![],
            },
            reply,
        })
        .await
        .unwrap();

    let threads = env.reader.list_threads(&Default::default()).unwrap();
    let thr_ra = threads
        .items
        .iter()
        .find(|t| t.gmail_thread_id == "thr-ra")
        .unwrap()
        .thread_pk;
    let thr_self = threads
        .items
        .iter()
        .find(|t| t.gmail_thread_id == "thr-self")
        .unwrap()
        .thread_pk;
    let det_ra = env.reader.get_thread_detail(thr_ra).unwrap();
    let msg_ra_pk = det_ra.messages[0].message_pk;
    let att_ra_id = det_ra.attachments[0].attachment_id;
    let msg_self_pk = env.reader.get_thread_detail(thr_self).unwrap().messages[0].message_pk;

    let upload_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let up_cap = upload_paths.clone();

    let (base_url, srv_handle) = spawn_loopback_server(move |req| {
        let up_cap = up_cap.clone();
        async move {
            if req.path.contains("/attachments/att-fwd-1") {
                return HttpResponse::json(
                    200,
                    serde_json::json!({ "data": URL_SAFE_NO_PAD.encode(b"CONTRACT_PDF_DATA") }),
                );
            }
            if req.method == "POST" && req.path.contains("/drafts") {
                up_cap.lock().unwrap().push(format!(
                    "{}?uploadType={}",
                    req.path,
                    req.query.get("uploadType").cloned().unwrap_or_default()
                ));
                return HttpResponse::json(
                    200,
                    serde_json::json!({ "id": "gd-v43a", "message": { "id": "gdm-v43a" } }),
                );
            }
            HttpResponse::json(404, serde_json::json!({}))
        }
    })
    .await;

    let transport = Arc::new(GmailHttp2Transport::with_base_url(&base_url).unwrap());
    let oauth = Arc::new(
        OAuthManager::with_clock(
            OAuthConfig::default(),
            env.vault.clone(),
            env.writer.clone(),
            Arc::new(move || now),
        )
        .unwrap(),
    );
    let uploads_store = DraftUploadDiskStore::new(env._dir.path().join(".draft_uploads")).unwrap();
    let engine = DraftApprovalEngine::with_clock(
        transport,
        oauth,
        env.reader.clone(),
        env.writer.clone(),
        env.vault.clone(),
        env.kill_switch_cache.clone(),
        Arc::new(move || now),
    )
    .with_uploads_store(uploads_store);

    // 1. Reply-all strips Gmail dots + `+tag` + `googlemail.com` alias for self.
    let ra_dto = engine
        .create_draft(
            CreateDraftReq {
                account_id: "acc-1".into(),
                thread_pk: Some(thr_ra),
                subject: "Re: Contract".into(),
                to_addrs: vec![],
                cc_addrs: None,
                body_text: "Confirmed".into(),
                body_format: DraftBodyFormat::Plain,
                attachment_upload_ids: vec![],
                draft_kind: DraftKind::ReplyAll,
                source_message_pk: Some(msg_ra_pk),
                forward_attachment_ids: vec![],
                bcc: None,
                bcc_addrs: None,
            },
            "ai_agent",
        )
        .await
        .unwrap();
    assert_eq!(ra_dto.to_addrs, vec!["Partner <partner@vendor.com>", "ops@partner.org"]);
    assert_eq!(ra_dto.cc_addrs, vec!["legal@vendor.com"]);

    // 2. Self-only reply_all yields empty recipients -> 422 Validation.
    let err_self = engine
        .create_draft(
            CreateDraftReq {
                account_id: "acc-1".into(),
                thread_pk: Some(thr_self),
                subject: "Re: Self Note".into(),
                to_addrs: vec![],
                cc_addrs: None,
                body_text: "Loop".into(),
                body_format: DraftBodyFormat::Plain,
                attachment_upload_ids: vec![],
                draft_kind: DraftKind::ReplyAll,
                source_message_pk: Some(msg_self_pk),
                forward_attachment_ids: vec![],
                bcc: None,
                bcc_addrs: None,
            },
            "ai_agent",
        )
        .await
        .unwrap_err();
    assert_eq!(err_self.http_status_code(), 422);

    // 3. Forward attachment ownership mismatch (att_ra_id does not belong to msg_self_pk) -> 422.
    let err_bad_att = engine
        .create_draft(
            CreateDraftReq {
                account_id: "acc-1".into(),
                thread_pk: None,
                subject: "Fwd: Steal".into(),
                to_addrs: vec!["x@y.com".into()],
                cc_addrs: None,
                body_text: "Nope".into(),
                body_format: DraftBodyFormat::Plain,
                attachment_upload_ids: vec![],
                draft_kind: DraftKind::Forward,
                source_message_pk: Some(msg_self_pk),
                forward_attachment_ids: vec![att_ra_id],
                bcc: None,
                bcc_addrs: None,
            },
            "ai_agent",
        )
        .await
        .unwrap_err();
    assert_eq!(err_bad_att.http_status_code(), 422);

    // 4. Valid forward fetches attachment bytes and uploads via `/upload/gmail/v1/users/me/drafts?uploadType=media`.
    let fwd_dto = engine
        .create_draft(
            CreateDraftReq {
                account_id: "acc-1".into(),
                thread_pk: None,
                subject: "Fwd: Contract".into(),
                to_addrs: vec!["auditor@partner.com".into()],
                cc_addrs: None,
                body_text: "**Attached** contract.".into(),
                body_format: DraftBodyFormat::Markdown,
                attachment_upload_ids: vec![],
                draft_kind: DraftKind::Forward,
                source_message_pk: Some(msg_ra_pk),
                forward_attachment_ids: vec![att_ra_id],
                bcc: None,
                bcc_addrs: None,
            },
            "ai_agent",
        )
        .await
        .unwrap();
    assert_eq!(fwd_dto.attachments.len(), 1);
    assert_eq!(fwd_dto.attachments[0].filename, "contract.pdf");
    assert!(fwd_dto.body_html.as_deref().unwrap().contains("<strong>Attached</strong>"));
    assert!(upload_paths
        .lock()
        .unwrap()
        .iter()
        .any(|p| p == "/upload/gmail/v1/users/me/drafts?uploadType=media"));

    srv_handle.abort();
}
