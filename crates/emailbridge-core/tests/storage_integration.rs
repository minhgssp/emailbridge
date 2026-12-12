use emailbridge_core::domain::mime_text::{
    canonical_send_request_sha256_rich, compile_markdown_safe_html,
};
use emailbridge_core::domain::types::{
    validate_no_bcc, AiPriority, AppError, ApprovalError, CeoReviewStatus, DraftAttachmentRef,
    DraftBodyFormat, DraftFinalContent, DraftKind, DraftStatus, DraftUploadDto, FieldKey,
    IdempotencyAcquireReq, KillSwitchMode, NewDraftApproval, NewPendingOp, OAuthMode,
    ParsedTextMessage, PatchDraftReq, PendingOpKind, ProposedAction, SyncChanges, SyncStatus,
    ThreadListQuery, TriageCategory,
};
use emailbridge_core::domain::vault::decrypt_stream_reader_writer;
use emailbridge_core::storage::{
    spawn_single_writer, BackupManager, DbWriteCommand, DraftUploadDiskStore, OAuthTokenBundle,
    StorageReader, VaultData, VaultFileStore,
};
use rusqlite::{Connection, OpenFlags};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn make_message(
    idx: usize,
    thread_id: &str,
    subject: &str,
    latest_text: &str,
    sent_at: i64,
    labels: Vec<&str>,
) -> ParsedTextMessage {
    ParsedTextMessage {
        gmail_msg_id: format!("msg_{idx}"),
        gmail_thread_id: thread_id.to_string(),
        rfc_message_id: Some(format!("<msg_{idx}@example.com>")),
        subject: subject.to_string(),
        snippet: latest_text.chars().take(60).collect(),
        from_addr: format!("sender{idx}@partner.com"),
        reply_to_addr: None,
        to_addrs: vec!["ceo@company.com".to_string()],
        cc_addrs: Vec::new(),
        sent_at,
        latest_text: latest_text.to_string(),
        quoted_text: String::new(),
        raw_size_bytes: 1024,
        label_ids: labels.into_iter().map(str::to_string).collect(),
        attachments: Vec::new(),
    }
}

#[test]
fn tdd_i01_single_writer_two_lanes_8_readers_vault_and_streaming_backup() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("email_vault.db");
    let vault_path = dir.path().join("credential_vault.enc");
    let stage_dir = dir.path().join(".backup_stage");
    let backup_dir = dir.path().join("backups");

    let master_key = [0x5Au8; 32];
    let mut initial_accounts = BTreeMap::new();
    initial_accounts.insert(
        "acc-1".to_string(),
        OAuthTokenBundle {
            access_token: "ya29.initial".to_string(),
            refresh_token: "1//refresh-initial".to_string(),
            expires_at: 2_000_000_000,
            oauth_mode: OAuthMode::WorkspaceInternal,
        },
    );
    let vault_data = VaultData {
        tailscale_allowlist: vec!["ceo@tailscale".to_string()],
        allowed_origin: "https://acer:7840".to_string(),
        trusted_internal_emails: vec!["ops@company.com".to_string()],
        ai_agent_token_sha256: "deadbeef".to_string(),
        ceo_passphrase_argon2: "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".to_string(),
        google_client_id: "client-id".to_string(),
        google_client_secret: "client-secret".to_string(),
        accounts: initial_accounts,
        ..Default::default()
    };

    let vault_store = VaultFileStore::init_new(&vault_path, master_key, vault_data.clone()).unwrap();
    #[cfg(unix)]
    {
        let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "credential_vault.enc must be 0600");
    }
    vault_store
        .upsert_account_tokens(
            "acc-1",
            OAuthTokenBundle {
                access_token: "ya29.refreshed".to_string(),
                refresh_token: "1//refresh-initial".to_string(),
                expires_at: 2_000_003_600,
                oauth_mode: OAuthMode::WorkspaceInternal,
            },
        )
        .unwrap();
    let reopened = VaultFileStore::open(&vault_path, master_key).unwrap();
    assert_eq!(
        reopened.get_account_tokens("acc-1").unwrap().access_token,
        "ya29.refreshed"
    );
    assert!(VaultFileStore::open(&vault_path, [0x11u8; 32]).is_err());

    let (writer, writer_join) = spawn_single_writer(&db_path).unwrap();
    let reader = Arc::new(StorageReader::new(&db_path).unwrap());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Seed account + initial thread + draft approval.
    rt.block_on(async {
        writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: "acc-1".to_string(),
                email: "ceo@company.com".to_string(),
                vault_ref: "acc-1".to_string(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: 1_790_000_000,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();

        writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: "acc-1".to_string(),
                new_history_id: "h-1".to_string(),
                changes: SyncChanges {
                    upsert_messages: vec![make_message(
                        0,
                        "thr-0",
                        "Initial thread",
                        "Hello CEO",
                        1_790_000_000,
                        vec!["INBOX", "UNREAD"],
                    )],
                    deleted_msg_ids: vec![],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();

        // Queue pending Archive op -> protects INBOX absence even if delta still carries INBOX.
        writer
            .call(|reply| DbWriteCommand::QueuePendingOp {
                op: NewPendingOp {
                    account_id: "acc-1".to_string(),
                    thread_pk: 1,
                    field_key: FieldKey::Archived,
                    op_kind: PendingOpKind::Archive,
                    gmail_label_id: None,
                    now_epoch: 1_790_000_010,
                },
                reply,
            })
            .await
            .unwrap();

        writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: "acc-1".to_string(),
                new_history_id: "h-2".to_string(),
                changes: SyncChanges {
                    upsert_messages: vec![make_message(
                        0,
                        "thr-0",
                        "Initial thread",
                        "Hello CEO updated",
                        1_790_000_020,
                        vec!["INBOX", "UNREAD"],
                    )],
                    deleted_msg_ids: vec![],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();
    });

    let detail = reader.get_thread_detail(1).unwrap();
    assert!(
        !detail.thread.labels.iter().any(|l| l.gmail_label_id == "INBOX"),
        "pending archived op must protect INBOX absence across ApplySyncDelta"
    );

    // Verify 600s idempotency window + DraftStatus transitions.
    rt.block_on(async {
        let draft = writer
            .call(|reply| DbWriteCommand::UpsertDraftApproval {
                draft: NewDraftApproval {
                    account_id: "acc-1".to_string(),
                    thread_pk: Some(1),
                    gmail_draft_id: "gd-1".to_string(),
                    gmail_draft_message_id: "gdm-1".to_string(),
                    subject: "Confirm".to_string(),
                    to_addrs: vec!["partner@ext.com".to_string()],
                    cc_addrs: vec![],
                    body_text: "Approved".to_string(),
                    body_format: DraftBodyFormat::Plain,
                    body_html: None,
                    attachments: vec![],
                    draft_kind: DraftKind::NewOrReply,
                    source_message_pk: None,
                    content_sha256: "sha-abc".to_string(),
                    has_external_recipient: true,
                    created_by: "ai_agent".to_string(),
                    now_epoch: 1_790_000_100,
                },
                reply,
            })
            .await
            .unwrap();

        writer
            .call(|reply| DbWriteCommand::AcquireSendIdempotency {
                req: IdempotencyAcquireReq {
                    approval_id: draft.approval_id.clone(),
                    idempotency_key: "idem-1".to_string(),
                    account_id: "acc-1".to_string(),
                    request_sha256: "sha-abc".to_string(),
                    now_epoch: 1_790_000_105,
                },
                reply,
            })
            .await
            .unwrap();

        // PatchDraftApproval must return 409 Conflict when status != pending_ceo.
        let patch_err = writer
            .call(|reply| DbWriteCommand::PatchDraftApproval {
                approval_id: draft.approval_id.clone(),
                patch: PatchDraftReq {
                    subject: Some("Updated".to_string()),
                    ..Default::default()
                },
                has_external: true,
                reply,
            })
            .await
            .unwrap_err();
        assert_eq!(patch_err.http_status_code(), 409);

        writer
            .call(|reply| DbWriteCommand::FinalizeDraftSent {
                approval_id: draft.approval_id.clone(),
                idempotency_key: "idem-1".to_string(),
                gmail_sent_msg_id: Some("sent-1".to_string()),
                sent_at: 1_790_000_110,
                final_content: DraftFinalContent {
                    subject: "Confirm".to_string(),
                    to_addrs: vec!["partner@ext.com".to_string()],
                    cc_addrs: vec![],
                    body_text: "Approved".to_string(),
                    body_format: DraftBodyFormat::Plain,
                    body_html: None,
                    attachments: vec![],
                    content_sha256: "sha-abc".to_string(),
                    has_external_recipient: true,
                },
                reply,
            })
            .await
            .unwrap();

        let finalized = reader.get_draft_approval(&draft.approval_id).unwrap();
        assert_eq!(finalized.status, DraftStatus::Sent);
        assert_eq!(finalized.gmail_sent_msg_id.as_deref(), Some("sent-1"));

        let draft2 = writer
            .call(|reply| DbWriteCommand::UpsertDraftApproval {
                draft: NewDraftApproval {
                    account_id: "acc-1".to_string(),
                    thread_pk: Some(1),
                    gmail_draft_id: "gd-2".to_string(),
                    gmail_draft_message_id: "gdm-2".to_string(),
                    subject: "Confirm".to_string(),
                    to_addrs: vec!["partner@ext.com".to_string()],
                    cc_addrs: vec![],
                    body_text: "Approved".to_string(),
                    body_format: DraftBodyFormat::Plain,
                    body_html: None,
                    attachments: vec![],
                    draft_kind: DraftKind::NewOrReply,
                    source_message_pk: None,
                    content_sha256: "sha-abc".to_string(),
                    has_external_recipient: true,
                    created_by: "ai_agent".to_string(),
                    now_epoch: 1_790_000_120,
                },
                reply,
            })
            .await
            .unwrap();

        let dup_err = writer
            .call(|reply| DbWriteCommand::AcquireSendIdempotency {
                req: IdempotencyAcquireReq {
                    approval_id: draft2.approval_id.clone(),
                    idempotency_key: "idem-2".to_string(),
                    account_id: "acc-1".to_string(),
                    request_sha256: "sha-abc".to_string(),
                    now_epoch: 1_790_000_500,
                },
                reply,
            })
            .await
            .unwrap_err();
        assert_eq!(
            dup_err,
            AppError::Approval(ApprovalError::DuplicateWindow600s)
        );
    });

    // 8 concurrent StorageReader threads against continuous 2-lane writes (0 SQLITE_BUSY).
    let stop = Arc::new(AtomicBool::new(false));
    let mut reader_handles = Vec::new();
    for tid in 0..8 {
        let r = Arc::clone(&reader);
        let stop_flag = Arc::clone(&stop);
        reader_handles.push(std::thread::spawn(move || {
            let mut reads = 0usize;
            while !stop_flag.load(Ordering::Relaxed) {
                let res = r.list_threads(&ThreadListQuery {
                    account_id: Some("all".to_string()),
                    limit: Some(20),
                    ..Default::default()
                });
                assert!(res.is_ok(), "reader thread {tid} failed: {res:?}");
                let health = r.health_snapshot(1_790_000_600, None);
                assert!(health.is_ok(), "health snapshot {tid} failed: {health:?}");
                reads += 1;
            }
            reads
        }));
    }

    // Saturate bulk_tx and verify high_prio_tx preempts it cleanly.
    rt.block_on(async {
        let mut bulk_rxs: Vec<Option<tokio::sync::oneshot::Receiver<Result<(), AppError>>>> =
            Vec::new();
        for batch in 1..=80usize {
            let (tx, rx) = tokio::sync::oneshot::channel();
            writer
                .bulk_tx
                .send(DbWriteCommand::ApplySyncDelta {
                    account_id: "acc-1".to_string(),
                    new_history_id: format!("h-bulk-{batch}"),
                    changes: SyncChanges {
                        upsert_messages: vec![make_message(
                            batch,
                            &format!("thr-bulk-{batch}"),
                            &format!("Subject {batch}"),
                            &format!("Body content {batch}"),
                            1_790_001_000 + batch as i64,
                            vec!["INBOX"],
                        )],
                        deleted_msg_ids: vec![],
                        label_deltas: vec![],
                    },
                    reply: tx,
                })
                .await
                .unwrap();
            bulk_rxs.push(Some(rx));
        }

        let (hp_tx, hp_rx) = tokio::sync::oneshot::channel();
        writer
            .high_prio_tx
            .send(DbWriteCommand::SetKillSwitch {
                mode: KillSwitchMode::ReadOnly,
                reply: hp_tx,
            })
            .await
            .unwrap();

        // High-prio reply must resolve well before all 80 bulk transactions finish.
        hp_rx.await.unwrap().unwrap();
        let mut finished_bulk_at_hp = 0usize;
        for opt_rx in &mut bulk_rxs {
            if let Some(rx) = opt_rx.as_mut() {
                if let Ok(res) = rx.try_recv() {
                    res.unwrap();
                    *opt_rx = None;
                    finished_bulk_at_hp += 1;
                }
            }
        }
        assert!(
            finished_bulk_at_hp < 80,
            "expected high_prio_tx to preempt bulk_tx queue (finished_bulk={finished_bulk_at_hp})"
        );

        for rx in bulk_rxs.into_iter().flatten() {
            rx.await.unwrap().unwrap();
        }
        writer
            .call(|reply| DbWriteCommand::SetKillSwitch {
                mode: KillSwitchMode::Normal,
                reply,
            })
            .await
            .unwrap();
    });

    stop.store(true, Ordering::Relaxed);
    let total_reads: usize = reader_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .sum();
    assert!(total_reads >= 8, "expected concurrent reader throughput");

    // Seed stale *.tmp in stage_dir and verify BackupManager cleans it + produces decryptable .db.enc.
    fs::create_dir_all(&stage_dir).unwrap();
    let stale_tmp = stage_dir.join("stale_crash.db.tmp");
    fs::write(&stale_tmp, b"stale plaintext bytes").unwrap();

    let artifact = BackupManager::run_encrypted_backup(
        &db_path,
        &stage_dir,
        &vault_path,
        &backup_dir,
        &master_key,
        14,
    )
    .unwrap();

    assert!(!stale_tmp.exists(), "stale *.tmp must be purged");
    assert_eq!(
        fs::read_dir(&stage_dir).unwrap().count(),
        0,
        "stage_dir must have 0 leftover files"
    );
    assert!(artifact.db_enc_path.exists());
    assert!(artifact.vault_enc_path.exists());

    #[cfg(unix)]
    {
        let db_mode = fs::metadata(&artifact.db_enc_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let v_mode = fs::metadata(&artifact.vault_enc_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(db_mode, 0o600);
        assert_eq!(v_mode, 0o600);
    }

    // Verify 0 plaintext .db/.tmp/.part files in backup_dir.
    for entry in fs::read_dir(&backup_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            name.ends_with(".enc"),
            "unexpected non-encrypted file in backup_dir: {name}"
        );
    }

    // Decrypt .db.enc back into a temporary SQLite file and verify integrity & row count.
    let decrypted_db_path = dir.path().join("restored.db");
    {
        let enc_file = File::open(&artifact.db_enc_path).unwrap();
        let mut r = BufReader::new(enc_file);
        let dec_file = File::create(&decrypted_db_path).unwrap();
        let mut w = BufWriter::new(dec_file);
        decrypt_stream_reader_writer(&master_key, &mut r, &mut w).unwrap();
    }
    let restored_conn =
        Connection::open_with_flags(&decrypted_db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let msg_count: i64 = restored_conn
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(msg_count, 81);
    let integrity: String = restored_conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");

    drop(writer);
    writer_join.join().unwrap();
}

#[test]
fn tdd_i02_fts5_vietnamese_and_order_id_p95_under_50ms() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("fts_bench.db");
    let (writer, writer_join) = spawn_single_writer(&db_path).unwrap();
    let reader = StorageReader::new(&db_path).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: "acc-vn".to_string(),
                email: "ops@company.vn".to_string(),
                vault_ref: "acc-vn".to_string(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: 1_790_000_000,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();

        let total = 1050usize;
        for chunk_start in (0..total).step_by(50) {
            let mut batch = Vec::with_capacity(50);
            for i in chunk_start..(chunk_start + 50).min(total) {
                let (subj, body) = match i {
                    42 => (
                        "Xác nhận Đơn hàng tháng 12",
                        "Kính gửi CEO, tiến độ giao hàng đã hoàn tất.",
                    ),
                    333 => (
                        "Báo cáo don hang gấp",
                        "Cập nhật tiến độ kho miền Nam.",
                    ),
                    777 => (
                        "Thanh toán hóa đơn INV12345",
                        "Đã chuyển khoản thành công cho INV12345 hôm nay.",
                    ),
                    _ => (
                        "Thông báo vận hành nội bộ hằng ngày",
                        "Báo cáo tổng hợp kho bãi, nhân sự và lịch họp tuần tới.",
                    ),
                };
                batch.push(make_message(
                    i,
                    &format!("thr-{i}"),
                    &format!("{subj} #{i}"),
                    body,
                    1_790_000_000 + i as i64,
                    vec!["INBOX"],
                ));
            }
            writer
                .call(|reply| DbWriteCommand::ApplySyncDelta {
                    account_id: "acc-vn".to_string(),
                    new_history_id: format!("h-{chunk_start}"),
                    changes: SyncChanges {
                        upsert_messages: batch,
                        deleted_msg_ids: vec![],
                        label_deltas: vec![],
                    },
                    reply,
                })
                .await
                .unwrap();
        }
    });

    // Warm up query planner and verify correctness.
    let res_vn = reader
        .list_threads(&ThreadListQuery {
            q: Some("đơn hàng".to_string()),
            limit: Some(20),
            ..Default::default()
        })
        .unwrap();
    assert!(
        res_vn.items.iter().any(|t| t.gmail_thread_id == "thr-42")
            && res_vn.items.iter().any(|t| t.gmail_thread_id == "thr-333"),
        "expected Vietnamese diacritic/unaccented FTS match, got {:?}",
        res_vn.items.iter().map(|t| &t.gmail_thread_id).collect::<Vec<_>>()
    );

    let res_ascii = reader
        .list_threads(&ThreadListQuery {
            q: Some("don hang".to_string()),
            limit: Some(20),
            ..Default::default()
        })
        .unwrap();
    assert!(
        res_ascii.items.iter().any(|t| t.gmail_thread_id == "thr-42")
            && res_ascii.items.iter().any(|t| t.gmail_thread_id == "thr-333")
    );

    let res_inv = reader
        .list_threads(&ThreadListQuery {
            q: Some("INV12345".to_string()),
            limit: Some(20),
            ..Default::default()
        })
        .unwrap();
    assert!(res_inv.items.iter().any(|t| t.gmail_thread_id == "thr-777"));

    // Substring trigram lookup check.
    let res_sub = reader
        .list_threads(&ThreadListQuery {
            q: Some("12345".to_string()),
            limit: Some(20),
            ..Default::default()
        })
        .unwrap();
    assert!(res_sub.items.iter().any(|t| t.gmail_thread_id == "thr-777"));

    let queries = ["đơn hàng", "don hang", "INV12345"];
    let mut latencies_ms = Vec::with_capacity(75);
    for _ in 0..25 {
        for q_str in queries {
            let start = Instant::now();
            let res = reader
                .list_threads(&ThreadListQuery {
                    q: Some(q_str.to_string()),
                    limit: Some(20),
                    ..Default::default()
                })
                .unwrap();
            assert!(!res.items.is_empty());
            latencies_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p95_idx = ((latencies_ms.len() as f64) * 0.95).ceil() as usize - 1;
    let p95_ms = latencies_ms[p95_idx];
    eprintln!("TDD-I02 FTS5 p95 latency on 1,050 threads: {p95_ms:.2} ms");
    assert!(
        p95_ms < 50.0,
        "FTS5 Vietnamese/order-id p95 latency {p95_ms:.2}ms exceeded 50ms budget"
    );

    drop(writer);
    writer_join.join().unwrap();
    let _ = Duration::from_millis(1);
}

#[test]
fn tdd_i03_unified_cursor_and_account_filter() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("cursor_test.db");
    let (writer, writer_join) = spawn_single_writer(&db_path).unwrap();
    let reader = StorageReader::new(&db_path).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        for (acc_id, email) in [("acc-a", "a@company.com"), ("acc-b", "b@company.com")] {
            writer
                .call(|reply| DbWriteCommand::UpsertAccountAuth {
                    account_id: acc_id.to_string(),
                    email: email.to_string(),
                    vault_ref: acc_id.to_string(),
                    oauth_mode: OAuthMode::WorkspaceInternal,
                    token_issued_at: 1_790_000_000,
                    sync_status: SyncStatus::Active,
                    reply,
                })
                .await
                .unwrap();
        }

        // Seed 20 threads in acc-a and 15 in acc-b, deliberately sharing timestamps to test tie-breaking.
        let mut msgs_a = Vec::new();
        for i in 0..20usize {
            let ts = 1_790_000_000 + ((i / 3) as i64) * 100;
            msgs_a.push(make_message(
                i,
                &format!("thr-a-{i}"),
                &format!("A {i}"),
                "Body A",
                ts,
                vec!["INBOX"],
            ));
        }
        writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: "acc-a".to_string(),
                new_history_id: "ha-1".to_string(),
                changes: SyncChanges {
                    upsert_messages: msgs_a,
                    deleted_msg_ids: vec![],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();

        let mut msgs_b = Vec::new();
        for i in 0..15usize {
            let ts = 1_790_000_000 + ((i / 2) as i64) * 100;
            msgs_b.push(make_message(
                100 + i,
                &format!("thr-b-{i}"),
                &format!("B {i}"),
                "Body B",
                ts,
                vec!["INBOX"],
            ));
        }
        writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: "acc-b".to_string(),
                new_history_id: "hb-1".to_string(),
                changes: SyncChanges {
                    upsert_messages: msgs_b,
                    deleted_msg_ids: vec![],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();
    });

    // 1. Unified pagination ("all") across 35 threads, page size 7.
    let unified = collect_all_pages(&reader, Some("all"), 7);
    assert_eq!(unified.len(), 35);
    assert_strict_desc_order(&unified);
    let unified_pks: HashSet<i64> = unified.iter().map(|t| t.thread_pk).collect();
    assert_eq!(unified_pks.len(), 35);

    // 2. Per-account pagination for acc-a (20 threads, page size 6).
    let acc_a = collect_all_pages(&reader, Some("acc-a"), 6);
    assert_eq!(acc_a.len(), 20);
    assert!(acc_a.iter().all(|t| t.account_id == "acc-a"));
    assert_strict_desc_order(&acc_a);
    let pks_a: HashSet<i64> = acc_a.iter().map(|t| t.thread_pk).collect();
    assert_eq!(pks_a.len(), 20);

    // 3. Per-account pagination for acc-b (15 threads, page size 4).
    let acc_b = collect_all_pages(&reader, Some("acc-b"), 4);
    assert_eq!(acc_b.len(), 15);
    assert!(acc_b.iter().all(|t| t.account_id == "acc-b"));
    assert_strict_desc_order(&acc_b);
    let pks_b: HashSet<i64> = acc_b.iter().map(|t| t.thread_pk).collect();
    assert_eq!(pks_b.len(), 15);

    // Union of acc-a and acc-b matches unified set cleanly.
    let mut union_pks = pks_a;
    union_pks.extend(pks_b);
    assert_eq!(union_pks, unified_pks);

    drop(writer);
    writer_join.join().unwrap();
}

#[test]
fn test_note_prefix_filter_and_total_size_bytes() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("note_prefix_size.db");
    let (writer, writer_join) = spawn_single_writer(&db_path).unwrap();
    let reader = StorageReader::new(&db_path).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: "acc-g".to_string(),
                email: "g@company.com".to_string(),
                vault_ref: "acc-g".to_string(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: 1_790_000_000,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();

        let mut m1a = make_message(1, "thr-know-1", "Must Read Subject", "Body 1", 1_790_001_000, vec!["INBOX"]);
        m1a.raw_size_bytes = 2048;
        let mut m1b = make_message(2, "thr-know-1", "Must Read Subject", "Body 2", 1_790_001_100, vec!["INBOX"]);
        m1b.raw_size_bytes = 4096;
        let mut m2 = make_message(3, "thr-know-2", "Newsletter Digest", "Body 3", 1_790_001_200, vec!["INBOX"]);
        m2.raw_size_bytes = 1500;
        let mut m3 = make_message(4, "thr-trash-1", "Black Friday 80% Off", "Promo", 1_790_001_300, vec!["INBOX"]);
        m3.raw_size_bytes = 500;
        let mut m4 = make_message(5, "thr-pct", "Literal Percent", "Body 5", 1_790_001_400, vec!["INBOX"]);
        m4.raw_size_bytes = 700;

        writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: "acc-g".to_string(),
                new_history_id: "hg-1".to_string(),
                changes: SyncChanges {
                    upsert_messages: vec![m1a, m1b, m2, m3, m4],
                    deleted_msg_ids: vec![],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();

        let all = reader
            .list_threads(&ThreadListQuery {
                account_id: Some("acc-g".to_string()),
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.total_approx, 4);
        assert_eq!(all.total_size_bytes, 2048 + 4096 + 1500 + 500 + 700);

        let pk_map: std::collections::HashMap<String, i64> = all
            .items
            .iter()
            .map(|t| (t.gmail_thread_id.clone(), t.thread_pk))
            .collect();

        for (thr, prio, act, note) in [
            ("thr-know-1", Some(AiPriority::P1), ProposedAction::None, "[Tri thức | Must-Read | AI] Deep Dive"),
            ("thr-know-2", Some(AiPriority::P2), ProposedAction::None, "[Tri thức | PM] Weekly Digest"),
            ("thr-trash-1", Some(AiPriority::P3), ProposedAction::Trash, "[Rác an toàn xóa | promo_expired] Expired deal"),
            ("thr-pct", Some(AiPriority::P2), ProposedAction::None, "100%_escaped\\_literal"),
        ] {
            let pk = pk_map[thr];
            writer
                .call(|reply| DbWriteCommand::UpdateThreadAiNote {
                    thread_pk: pk,
                    ai_priority: prio,
                    proposed_action: act,
                    ai_triage_note: Some(note.to_string()),
                    triage_category: None,
                    ai_summary: None,
                    ai_rationale: None,
                    ai_confidence: None,
                    action_due_at: None,
                    reply,
                })
                .await
                .unwrap();
        }
    });

    // 1. Broad prefix matches both knowledge threads and sums their full byte totals.
    let know = reader
        .list_threads(&ThreadListQuery {
            note_prefix: Some("[Tri thức".to_string()),
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(know.total_approx, 2);
    assert_eq!(know.total_size_bytes, 6144 + 1500);
    let t_know1 = know.items.iter().find(|t| t.gmail_thread_id == "thr-know-1").unwrap();
    assert_eq!(t_know1.total_size_bytes, 6144);
    assert_eq!(
        reader.get_thread_detail(t_know1.thread_pk).unwrap().thread.total_size_bytes,
        6144
    );

    // 2. Narrow prefix filters down to Must-Read only.
    let must_read = reader
        .list_threads(&ThreadListQuery {
            note_prefix: Some("[Tri thức | Must-Read".to_string()),
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(must_read.total_approx, 1);
    assert_eq!(must_read.total_size_bytes, 6144);
    assert_eq!(must_read.items[0].gmail_thread_id, "thr-know-1");

    // 3. Trash action total size matches message raw_size_bytes.
    let trash = reader
        .list_threads(&ThreadListQuery {
            proposed_action: Some(ProposedAction::Trash),
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(trash.total_approx, 1);
    assert_eq!(trash.total_size_bytes, 500);

    // 4. LIKE metacharacters %, _, \ are escaped literally.
    let escaped_only = reader
        .list_threads(&ThreadListQuery {
            note_prefix: Some("100%_escaped\\".to_string()),
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(escaped_only.total_approx, 1);
    assert_eq!(escaped_only.items[0].gmail_thread_id, "thr-pct");

    // 5. Persist remote Gmail totals and verify list_accounts() + vault_stats() metrics.
    rt.block_on(async {
        writer
            .call(|reply| DbWriteCommand::UpdateAccountRemoteProfile {
                account_id: "acc-g".to_string(),
                remote_messages_total: Some(120),
                remote_threads_total: Some(80),
                updated_at: 1_790_002_000,
                reply,
            })
            .await
            .unwrap();
    });

    let accounts = reader.list_accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].synced_messages_count, 5);
    assert_eq!(accounts[0].synced_threads_count, 4);
    assert_eq!(accounts[0].synced_raw_size_bytes, 2048 + 4096 + 1500 + 500 + 700);
    assert!(accounts[0].synced_text_size_bytes > 0);
    assert_eq!(accounts[0].remote_messages_total, Some(120));
    assert_eq!(accounts[0].remote_threads_total, Some(80));
    assert_eq!(accounts[0].remote_profile_updated_at, Some(1_790_002_000));

    let stats = reader.vault_stats().unwrap();
    assert_eq!(stats.totals.synced_messages_count, 5);
    assert_eq!(stats.totals.remote_messages_total, Some(120));
    assert_eq!(stats.totals.remote_threads_total, Some(80));
    assert_eq!(stats.totals.remote_accounts_known, 1);
    assert_eq!(stats.totals.trash_proposed_threads, 1);
    assert_eq!(stats.totals.trash_proposed_raw_size_bytes, 500);
    assert_eq!(stats.totals.knowledge_labeled_threads, 2);
    assert!(stats.storage.db_file_bytes > 0);
    assert!(stats.storage.total_sqlite_bytes >= stats.storage.db_file_bytes);
    assert!(stats.storage.sqlite_logical_bytes > 0);

    let basic = reader.list_accounts_basic().unwrap();
    assert_eq!(basic.len(), 1);
    assert_eq!(basic[0].account_id, "acc-g");
    assert_eq!(basic[0].synced_messages_count, 0);

    // Verify soft-deleted messages deduct from threads.total_size_bytes so list_threads/detail/vault_stats agree.
    rt.block_on(async {
        writer
            .call(|reply| DbWriteCommand::ApplySyncDelta {
                account_id: "acc-g".to_string(),
                new_history_id: "hg-2".to_string(),
                changes: SyncChanges {
                    upsert_messages: vec![],
                    deleted_msg_ids: vec!["msg_2".to_string()],
                    label_deltas: vec![],
                },
                reply,
            })
            .await
            .unwrap();
    });
    let after_del = reader
        .list_threads(&ThreadListQuery {
            note_prefix: Some("[Tri thức | Must-Read".to_string()),
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(after_del.total_size_bytes, 2048);
    assert_eq!(after_del.items[0].total_size_bytes, 2048);
    assert_eq!(
        reader.get_thread_detail(t_know1.thread_pk).unwrap().thread.total_size_bytes,
        2048
    );

    drop(writer);
    writer_join.join().unwrap();

    // 6. Verify v1 -> v3 SQLite migration + backfill on an existing user_version=1 database.
    let mig_dir = TempDir::new().unwrap();
    let v1_path = mig_dir.path().join("legacy_v1.db");
    {
        let conn = Connection::open(&v1_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE system_kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                expires_at INTEGER,
                updated_at INTEGER NOT NULL
             );
             CREATE TABLE accounts (
                account_id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                oauth_mode TEXT NOT NULL,
                token_issued_at INTEGER NOT NULL,
                history_id TEXT,
                sync_status TEXT NOT NULL,
                backoff_until INTEGER,
                last_sync_at INTEGER,
                last_error_code TEXT,
                vault_ref TEXT NOT NULL,
                created_at INTEGER NOT NULL
             );
             CREATE TABLE threads (
                thread_pk INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                gmail_thread_id TEXT NOT NULL,
                subject TEXT NOT NULL DEFAULT '',
                snippet TEXT NOT NULL DEFAULT '',
                last_message_at INTEGER NOT NULL,
                message_count INTEGER NOT NULL DEFAULT 0,
                is_unread INTEGER NOT NULL DEFAULT 0,
                is_starred INTEGER NOT NULL DEFAULT 0,
                is_trashed INTEGER NOT NULL DEFAULT 0,
                ai_priority TEXT,
                proposed_action TEXT NOT NULL DEFAULT 'none',
                ai_triage_note TEXT,
                ai_triaged_at INTEGER
             );
             CREATE TABLE messages (
                message_pk INTEGER PRIMARY KEY AUTOINCREMENT,
                thread_pk INTEGER NOT NULL,
                account_id TEXT NOT NULL,
                gmail_msg_id TEXT NOT NULL,
                rfc_message_id TEXT,
                subject TEXT NOT NULL DEFAULT '',
                subject_norm TEXT NOT NULL DEFAULT '',
                from_addr TEXT NOT NULL,
                reply_to_addr TEXT,
                to_addrs_json TEXT NOT NULL DEFAULT '[]',
                cc_addrs_json TEXT NOT NULL DEFAULT '[]',
                sent_at INTEGER NOT NULL,
                latest_text TEXT NOT NULL DEFAULT '',
                latest_text_norm TEXT NOT NULL DEFAULT '',
                quoted_text TEXT NOT NULL DEFAULT '',
                raw_size_bytes INTEGER NOT NULL DEFAULT 0,
                deleted_remotely_at INTEGER
             );
             CREATE TABLE draft_approvals (
                approval_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                thread_pk INTEGER,
                gmail_draft_id TEXT NOT NULL,
                gmail_draft_message_id TEXT NOT NULL,
                active_idempotency_key TEXT,
                subject TEXT NOT NULL,
                to_addrs_json TEXT NOT NULL,
                cc_addrs_json TEXT NOT NULL DEFAULT '[]',
                body_text TEXT NOT NULL,
                has_external_recipient INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                created_by TEXT NOT NULL,
                gmail_sent_msg_id TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );
             INSERT INTO accounts VALUES ('a1', 'a1@x.com', 'testing_7d', 1, NULL, 'active', NULL, NULL, NULL, 'a1', 1);
             INSERT INTO threads (thread_pk, account_id, gmail_thread_id, last_message_at, ai_triage_note, ai_triaged_at) VALUES (10, 'a1', 't10', 100, '[Tri thức | AI] Note', 105);
             INSERT INTO messages (thread_pk, account_id, gmail_msg_id, subject, from_addr, sent_at, latest_text, quoted_text, raw_size_bytes, deleted_remotely_at)
             VALUES (10, 'a1', 'm1', 'Hi', 'Sender Name <f@Vendor.com>', 100, 'Body', '', 1234, NULL);
             INSERT INTO messages (thread_pk, account_id, gmail_msg_id, subject, from_addr, sent_at, latest_text, quoted_text, raw_size_bytes, deleted_remotely_at)
             VALUES (10, 'a1', 'm2', 'Del', 'f@Vendor.com', 101, 'Gone', '', 9999, 102);
             PRAGMA user_version = 1;",
        )
        .unwrap();
        emailbridge_core::storage::run_migrations(&conn).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 5);
        let col_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('accounts')
                 WHERE name IN ('remote_messages_total', 'remote_threads_total', 'remote_profile_updated_at')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(col_cnt, 3);
        let thr_size: i64 = conn
            .query_row("SELECT total_size_bytes FROM threads WHERE thread_pk = 10", [], |r| r.get(0))
            .unwrap();
        assert_eq!(thr_size, 1234);
        let msg_txt_size: i64 = conn
            .query_row("SELECT text_size_bytes FROM messages WHERE gmail_msg_id = 'm1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(msg_txt_size, 6);
    }
}

#[test]
fn tdd_v43a_01_v3_to_v4_migration_preserves_data_and_backfills() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("mig_v3_v4.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE system_kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at INTEGER, updated_at INTEGER NOT NULL);
             CREATE TABLE accounts (
                account_id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, oauth_mode TEXT NOT NULL,
                token_issued_at INTEGER NOT NULL, history_id TEXT, sync_status TEXT NOT NULL,
                backoff_until INTEGER, last_sync_at INTEGER, last_error_code TEXT,
                vault_ref TEXT NOT NULL, created_at INTEGER NOT NULL,
                remote_messages_total INTEGER, remote_threads_total INTEGER, remote_profile_updated_at INTEGER
             );
             CREATE TABLE labels (account_id TEXT NOT NULL, gmail_label_id TEXT NOT NULL, name TEXT NOT NULL, label_type TEXT NOT NULL, PRIMARY KEY (account_id, gmail_label_id));
             CREATE TABLE threads (
                thread_pk INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, gmail_thread_id TEXT NOT NULL,
                subject TEXT NOT NULL DEFAULT '', snippet TEXT NOT NULL DEFAULT '', last_message_at INTEGER NOT NULL,
                message_count INTEGER NOT NULL DEFAULT 0, is_unread INTEGER NOT NULL DEFAULT 0,
                is_starred INTEGER NOT NULL DEFAULT 0, is_trashed INTEGER NOT NULL DEFAULT 0,
                ai_priority TEXT, proposed_action TEXT NOT NULL DEFAULT 'none',
                ai_triage_note TEXT, ai_triaged_at INTEGER, total_size_bytes INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE messages (
                message_pk INTEGER PRIMARY KEY AUTOINCREMENT, thread_pk INTEGER NOT NULL, account_id TEXT NOT NULL,
                gmail_msg_id TEXT NOT NULL, rfc_message_id TEXT, subject TEXT NOT NULL DEFAULT '',
                subject_norm TEXT NOT NULL DEFAULT '', from_addr TEXT NOT NULL, reply_to_addr TEXT,
                to_addrs_json TEXT NOT NULL DEFAULT '[]', cc_addrs_json TEXT NOT NULL DEFAULT '[]',
                sent_at INTEGER NOT NULL, latest_text TEXT NOT NULL DEFAULT '', latest_text_norm TEXT NOT NULL DEFAULT '',
                quoted_text TEXT NOT NULL DEFAULT '', raw_size_bytes INTEGER NOT NULL DEFAULT 0,
                deleted_remotely_at INTEGER, text_size_bytes INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE thread_labels (thread_pk INTEGER NOT NULL, account_id TEXT NOT NULL, gmail_label_id TEXT NOT NULL, PRIMARY KEY (thread_pk, gmail_label_id));
             CREATE TABLE attachments (attachment_id INTEGER PRIMARY KEY AUTOINCREMENT, message_pk INTEGER NOT NULL, account_id TEXT NOT NULL, gmail_att_id TEXT NOT NULL, filename TEXT NOT NULL, mime_type TEXT NOT NULL, size_bytes INTEGER NOT NULL, is_inline INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE pending_operations (op_id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, thread_pk INTEGER NOT NULL, field_key TEXT NOT NULL, op_kind TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL, next_retry_at INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
             CREATE TABLE draft_approvals (
                approval_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, thread_pk INTEGER,
                gmail_draft_id TEXT NOT NULL, gmail_draft_message_id TEXT NOT NULL,
                active_idempotency_key TEXT, subject TEXT NOT NULL, to_addrs_json TEXT NOT NULL,
                cc_addrs_json TEXT NOT NULL DEFAULT '[]', body_text TEXT NOT NULL,
                has_external_recipient INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
                created_by TEXT NOT NULL, gmail_sent_msg_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO accounts VALUES ('acc-1', 'ceo@co.vn', 'workspace_internal', 1, 'h1', 'active', NULL, 100, NULL, 'acc-1', 1, 10, 5, 100);
             INSERT INTO threads (thread_pk, account_id, gmail_thread_id, subject, last_message_at, message_count, ai_priority, ai_triage_note, ai_triaged_at, total_size_bytes)
             VALUES (1, 'acc-1', 't-know', 'AI Report', 500, 1, 'P1', '[Tri thức | AI] Weekly', 510, 2048);
             INSERT INTO threads (thread_pk, account_id, gmail_thread_id, subject, last_message_at, message_count, total_size_bytes)
             VALUES (2, 'acc-1', 't-new', 'New Lead', 600, 1, 1024);
             INSERT INTO messages (message_pk, thread_pk, account_id, gmail_msg_id, subject, from_addr, sent_at, latest_text, raw_size_bytes)
             VALUES (11, 1, 'acc-1', 'm11', 'AI Report', '\"Dr. Alice\" <Alice@DeepMind.com>', 500, 'Read this', 2048);
             INSERT INTO messages (message_pk, thread_pk, account_id, gmail_msg_id, subject, from_addr, sent_at, latest_text, raw_size_bytes)
             VALUES (12, 2, 'acc-1', 'm12', 'New Lead', 'Sales <sales@Partner.VN>', 600, 'Quote', 1024);
             PRAGMA user_version = 3;",
        )
        .unwrap();
        emailbridge_core::storage::run_migrations(&conn).unwrap();
        let ver: i64 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, 5);
    }

    let reader = StorageReader::new(&db_path).unwrap();
    let all = reader
        .list_threads(&ThreadListQuery {
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all.total_approx, 2);

    let t1 = all.items.iter().find(|t| t.thread_pk == 1).unwrap();
    assert_eq!(t1.triage_category, Some(TriageCategory::Knowledge));
    assert_eq!(t1.ai_triaged_msg_at, Some(500));
    assert_eq!(t1.last_sender_email, "alice@deepmind.com");
    assert_eq!(t1.last_sender_domain, "deepmind.com");
    assert_eq!(t1.ceo_review_status, CeoReviewStatus::Unreviewed);

    let t2 = all.items.iter().find(|t| t.thread_pk == 2).unwrap();
    assert_eq!(t2.ai_triaged_msg_at, None);
    assert_eq!(t2.last_sender_email, "sales@partner.vn");
    assert_eq!(t2.last_sender_domain, "partner.vn");

    let needs = reader
        .list_threads(&ThreadListQuery {
            needs_triage: Some(true),
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(needs.total_approx, 1);
    assert_eq!(needs.items[0].thread_pk, 2);

    let stats = reader.vault_stats().unwrap();
    assert_eq!(stats.totals.knowledge_labeled_threads, 1);
}

#[test]
fn tdd_v43a_02_markdown_xss_and_bcc_rejection() {
    let md = "| Item | Qty |\n| --- | --- |\n| Widget | 10 |\n\nVisit [Portal](https://example.com)";
    let (plain, html) = compile_markdown_safe_html(md, DraftBodyFormat::Markdown).unwrap();
    assert_eq!(plain, md);
    let rendered = html.unwrap();
    assert!(rendered.contains("<table>"));
    assert!(rendered.contains("<td>Widget</td>"));
    assert!(rendered.contains("rel=\"noopener noreferrer\""));

    for bad in [
        "<script>alert(1)</script>",
        "Click [bad](javascript:alert(1))",
        "<img src=x onerror=alert(1)>",
        "<iframe src='https://evil.com'></iframe>",
    ] {
        let err = compile_markdown_safe_html(bad, DraftBodyFormat::Markdown).unwrap_err();
        assert_eq!(err.http_status_code(), 422, "expected 422 for {bad}");
        let err_h = compile_markdown_safe_html(bad, DraftBodyFormat::Html).unwrap_err();
        assert_eq!(err_h.http_status_code(), 422, "expected 422 html for {bad}");
    }

    assert_eq!(
        validate_no_bcc(&Some(serde_json::json!(["spy@evil.com"])), &None)
            .unwrap_err()
            .http_status_code(),
        422
    );
    assert_eq!(
        validate_no_bcc(&None, &Some(serde_json::json!(["spy@evil.com"])))
            .unwrap_err()
            .http_status_code(),
        422
    );
    assert!(validate_no_bcc(&None, &Some(serde_json::Value::Null)).is_ok());

    let h_plain = canonical_send_request_sha256_rich(
        "acc-1",
        Some(1),
        "S",
        &["a@x.com".into()],
        &[],
        "Hi",
        DraftBodyFormat::Plain,
        None,
        &[],
    );
    let h_html = canonical_send_request_sha256_rich(
        "acc-1",
        Some(1),
        "S",
        &["a@x.com".into()],
        &[],
        "Hi",
        DraftBodyFormat::Html,
        Some("<p>Hi</p>"),
        &["deadbeef".into()],
    );
    assert_ne!(h_plain, h_html);
}

#[test]
fn tdd_v43a_03_draft_uploads_limits_and_24h_gc_preserves_pending_ceo() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("uploads_gc.db");
    let uploads_dir = dir.path().join(".draft_uploads");
    let disk_store = DraftUploadDiskStore::new(uploads_dir.clone()).unwrap();
    let (writer, writer_join) = spawn_single_writer(&db_path).unwrap();
    let reader = StorageReader::new(&db_path).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    // Exceeding 10 MiB per draft upload must fail cleanly with 422 Validation.
    let too_big = vec![b'A'; 10 * 1024 * 1024 + 1];
    assert_eq!(
        disk_store
            .write_staging_file("up-big", "big.bin", "application/octet-stream", &too_big)
            .unwrap_err()
            .http_status_code(),
        422
    );

    let active_art = disk_store
        .write_staging_file("up-active", "quote.pdf", "application/pdf", b"PDF_ACTIVE")
        .unwrap();
    let orphan_old_art = disk_store
        .write_staging_file("up-orphan-old", "old.txt", "text/plain", b"OLD_ORPHAN")
        .unwrap();
    let orphan_fresh_art = disk_store
        .write_staging_file("up-orphan-fresh", "new.txt", "text/plain", b"NEW_ORPHAN")
        .unwrap();

    let now = 1_790_100_000i64;
    rt.block_on(async {
        writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: "acc-1".into(),
                email: "ceo@co.vn".into(),
                vault_ref: "acc-1".into(),
                oauth_mode: OAuthMode::WorkspaceInternal,
                token_issued_at: now,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await
            .unwrap();

        for (uid, art, created_at) in [
            ("up-active", &active_art, now - 200_000),
            ("up-orphan-old", &orphan_old_art, now - 90_000),
            ("up-orphan-fresh", &orphan_fresh_art, now - 600),
        ] {
            writer
                .call(|reply| DbWriteCommand::RegisterDraftUpload {
                    upload: DraftUploadDto {
                        upload_id: uid.into(),
                        account_id: "acc-1".into(),
                        uploaded_by: "ai_agent".into(),
                        filename: art.filename.clone(),
                        mime_type: art.mime_type.clone(),
                        size_bytes: art.size_bytes,
                        sha256: art.sha256.clone(),
                        storage_relpath: art.storage_relpath.clone(),
                        linked_approval_id: None,
                        created_at,
                    },
                    reply,
                })
                .await
                .unwrap();
        }

        // Link `up-active` to a pending_ceo draft (even though created_at is >24h old!).
        let att_ref = DraftAttachmentRef {
            upload_id: "up-active".into(),
            filename: active_art.filename.clone(),
            mime_type: active_art.mime_type.clone(),
            size_bytes: active_art.size_bytes,
            sha256: active_art.sha256.clone(),
        };
        let draft = writer
            .call(|reply| DbWriteCommand::UpsertDraftApproval {
                draft: NewDraftApproval {
                    account_id: "acc-1".into(),
                    thread_pk: None,
                    gmail_draft_id: "gd-att".into(),
                    gmail_draft_message_id: "gdm-att".into(),
                    subject: "Quote".into(),
                    to_addrs: vec!["client@partner.com".into()],
                    cc_addrs: vec![],
                    body_text: "Attached".into(),
                    body_format: DraftBodyFormat::Plain,
                    body_html: None,
                    attachments: vec![att_ref],
                    draft_kind: DraftKind::NewOrReply,
                    source_message_pk: None,
                    content_sha256: "sha-att".into(),
                    has_external_recipient: true,
                    created_by: "ai_agent".into(),
                    now_epoch: now - 10,
                },
                reply,
            })
            .await
            .unwrap();
        assert_eq!(draft.attachments.len(), 1);

        // Run GC cutoff = now - 86400: must ONLY remove `up-orphan-old`, preserving `up-active` and `up-orphan-fresh`.
        let purged_paths = writer
            .call(|reply| DbWriteCommand::SweepOrphanDraftUploads {
                older_than_epoch: now - 86_400,
                reply,
            })
            .await
            .unwrap();
        assert_eq!(purged_paths, vec![orphan_old_art.storage_relpath.clone()]);
        assert_eq!(disk_store.delete_staging_files(&purged_paths), 1);
    });

    assert!(disk_store.read_staging_file(&active_art.storage_relpath).is_ok());
    assert!(disk_store.read_staging_file(&orphan_fresh_art.storage_relpath).is_ok());
    assert!(disk_store.read_staging_file(&orphan_old_art.storage_relpath).is_err());
    assert_eq!(
        reader
            .get_draft_uploads_by_ids(
                "acc-1",
                &[
                    "up-active".into(),
                    "up-orphan-old".into(),
                    "up-orphan-fresh".into()
                ]
            )
            .unwrap()
            .len(),
        2
    );

    drop(writer);
    writer_join.join().unwrap();
}

fn collect_all_pages(
    reader: &StorageReader,
    account_id: Option<&str>,
    page_size: usize,
) -> Vec<emailbridge_core::domain::types::ThreadSummaryDto> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = reader
            .list_threads(&ThreadListQuery {
                account_id: account_id.map(str::to_string),
                cursor: cursor.clone(),
                limit: Some(page_size),
                ..Default::default()
            })
            .unwrap();
        all.extend(page.items);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    all
}

fn assert_strict_desc_order(items: &[emailbridge_core::domain::types::ThreadSummaryDto]) {
    for win in items.windows(2) {
        let prev = &win[0];
        let curr = &win[1];
        assert!(
            (prev.last_message_at, prev.thread_pk) > (curr.last_message_at, curr.thread_pk),
            "cursor ordering violated: ({}, {}) <= ({}, {})",
            prev.last_message_at,
            prev.thread_pk,
            curr.last_message_at,
            curr.thread_pk
        );
    }
}

#[test]
fn tdd_v43b_01_v4_to_v5_migration_and_policy_schema() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("mig_v4_v5.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE system_kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at INTEGER, updated_at INTEGER NOT NULL);
             CREATE TABLE accounts (
                account_id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, oauth_mode TEXT NOT NULL,
                token_issued_at INTEGER NOT NULL, history_id TEXT, sync_status TEXT NOT NULL,
                backoff_until INTEGER, last_sync_at INTEGER, last_error_code TEXT,
                vault_ref TEXT NOT NULL, created_at INTEGER NOT NULL,
                remote_messages_total INTEGER, remote_threads_total INTEGER, remote_profile_updated_at INTEGER
             );
             CREATE TABLE draft_approvals (
                approval_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, thread_pk INTEGER,
                gmail_draft_id TEXT NOT NULL, gmail_draft_message_id TEXT NOT NULL,
                active_idempotency_key TEXT, subject TEXT NOT NULL, to_addrs_json TEXT NOT NULL,
                cc_addrs_json TEXT NOT NULL DEFAULT '[]', body_text TEXT NOT NULL,
                body_format TEXT NOT NULL DEFAULT 'plain', body_html TEXT,
                draft_attachments_json TEXT NOT NULL DEFAULT '[]', content_sha256 TEXT NOT NULL DEFAULT '',
                has_external_recipient INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
                created_by TEXT NOT NULL, ceo_feedback_note TEXT, gmail_sent_msg_id TEXT,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO accounts VALUES ('acc-1', 'ceo@co.vn', 'workspace_internal', 1, 'h1', 'active', NULL, 100, NULL, 'acc-1', 1, 10, 5, 100);
             PRAGMA user_version = 4;",
        )
        .unwrap();
        emailbridge_core::storage::run_migrations(&conn).unwrap();
        let ver: i64 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, 5);

        let route_col: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('draft_approvals') WHERE name = 'send_policy_route'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(route_col, 1);

        let chat_cfg: String = conn
            .query_row(
                "SELECT value FROM system_kv WHERE key = 'send_policy:chat_confirm_enabled'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(chat_cfg, "false");

        conn.execute(
            "INSERT INTO send_policy_rules (rule_id, account_id, rule_kind, pattern_or_slug, created_by_ceo, created_at, updated_at)
             VALUES ('r1', 'acc-1', 'whitelist_domain', 'partner.vn', 'ceo@tailscale.net', 100, 100)",
            [],
        )
        .unwrap();
        let (max_h, max_d, enabled): (i64, i64, i64) = conn
            .query_row(
                "SELECT max_per_hour, max_per_day, enabled FROM send_policy_rules WHERE rule_id = 'r1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(max_h, 30);
        assert_eq!(max_d, 50);
        assert_eq!(enabled, 1);

        conn.execute(
            "INSERT INTO draft_approvals (approval_id, account_id, gmail_draft_id, gmail_draft_message_id, subject, to_addrs_json, body_text, status, created_by, created_at, updated_at)
             VALUES ('d1', 'acc-1', 'gd1', 'gm1', 'Sub', '[\"a@partner.vn\"]', 'Hi', 'pending_ceo', 'ai_agent', 100, 100),
                    ('d2', 'acc-1', 'gd2', 'gm2', 'Sub', '[\"a@partner.vn\"]', 'Hi', 'pending_ceo', 'ai_agent', 101, 101)",
            [],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO send_policy_audit_log (approval_id, account_id, policy_route, rule_id, cycle_key, content_sha256, execution_context, recipients_json, status, created_at)
             VALUES ('d1', 'acc-1', 'scheduled_profile', 'r1', '2026-W50', 'sha1', 'scheduled_runner', '[\"a@partner.vn\"]', 'uncertain', 100)",
            [],
        )
        .unwrap();
        let dup_res = conn.execute(
            "INSERT INTO send_policy_audit_log (approval_id, account_id, policy_route, rule_id, cycle_key, content_sha256, execution_context, recipients_json, status, created_at)
             VALUES ('d2', 'acc-1', 'scheduled_profile', 'r1', '2026-W50', 'sha2', 'scheduled_runner', '[\"a@partner.vn\"]', 'in_flight', 101)",
            [],
        );
        assert!(dup_res.is_err(), "idx_policy_cycle_dedup must block duplicate (rule_id, cycle_key) on uncertain/sent/in_flight");
    }
}
