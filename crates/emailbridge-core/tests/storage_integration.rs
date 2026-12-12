use emailbridge_core::domain::types::{
    AiPriority, AppError, ApprovalError, DraftFinalContent, DraftStatus, FieldKey,
    IdempotencyAcquireReq, KillSwitchMode, NewDraftApproval, NewPendingOp, OAuthMode,
    ParsedTextMessage, PatchDraftReq, PendingOpKind, ProposedAction, SyncChanges, SyncStatus,
    ThreadListQuery,
};
use emailbridge_core::domain::vault::decrypt_stream_reader_writer;
use emailbridge_core::storage::{
    spawn_single_writer, BackupManager, DbWriteCommand, OAuthTokenBundle, StorageReader, VaultData,
    VaultFileStore,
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
        allowed_origin: "https://mail-host:7840".to_string(),
        trusted_internal_emails: vec!["ops@company.com".to_string()],
        ai_agent_token_sha256: "deadbeef".to_string(),
        ceo_passphrase_argon2: "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".to_string(),
        google_client_id: "client-id".to_string(),
        google_client_secret: "client-secret".to_string(),
        accounts: initial_accounts,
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
            "CREATE TABLE accounts (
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
             INSERT INTO accounts VALUES ('a1', 'a1@x.com', 'testing_7d', 1, NULL, 'active', NULL, NULL, NULL, 'a1', 1);
             INSERT INTO threads (thread_pk, account_id, gmail_thread_id, last_message_at) VALUES (10, 'a1', 't10', 100);
             INSERT INTO messages (thread_pk, account_id, gmail_msg_id, subject, from_addr, sent_at, latest_text, quoted_text, raw_size_bytes, deleted_remotely_at)
             VALUES (10, 'a1', 'm1', 'Hi', 'f@x.com', 100, 'Body', '', 1234, NULL);
             INSERT INTO messages (thread_pk, account_id, gmail_msg_id, subject, from_addr, sent_at, latest_text, quoted_text, raw_size_bytes, deleted_remotely_at)
             VALUES (10, 'a1', 'm2', 'Del', 'f@x.com', 101, 'Gone', '', 9999, 102);
             PRAGMA user_version = 1;",
        )
        .unwrap();
        emailbridge_core::storage::run_migrations(&conn).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 3);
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
