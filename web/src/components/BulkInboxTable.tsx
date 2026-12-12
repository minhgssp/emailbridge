import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import {
  AccountSummaryDto,
  AiPriority,
  ApiError,
  CeoReviewStatus,
  KillSwitchMode,
  ProposedAction,
  ThreadDetailRes,
  ThreadSummaryDto,
  TriageAction,
  TriageCategory,
  TriageItem,
  VaultStatsRes,
  api,
} from '../api';
import { Lang, t } from '../i18n';

interface BulkInboxTableProps {
  accounts: AccountSummaryDto[];
  killSwitchMode: KillSwitchMode;
  onKillSwitchChange: (mode: KillSwitchMode) => Promise<void>;
  onAccountsRefresh: () => Promise<void>;
  lang?: Lang;
}

const PRIORITIES: AiPriority[] = ['P0', 'P1', 'P2', 'P3'];

type GroupPresetKey = 'all' | 'knowledge' | 'must_read' | 'trash' | 'p0';

interface GroupPreset {
  key: GroupPresetKey;
  label: string;
  aiPriority: AiPriority | '';
  proposedAction: ProposedAction | '';
  notePrefix: string;
}

const GROUP_PRESETS: GroupPreset[] = [
  {
    key: 'all',
    label: '📬 Tất cả thư',
    aiPriority: '',
    proposedAction: '',
    notePrefix: '',
  },
  {
    key: 'knowledge',
    label: '📚 Tri thức & Newsletter',
    aiPriority: '',
    proposedAction: '',
    notePrefix: '[Tri thức',
  },
  {
    key: 'must_read',
    label: '⭐ Must-Read',
    aiPriority: '',
    proposedAction: '',
    notePrefix: '[Tri thức | Must-Read',
  },
  {
    key: 'trash',
    label: '🗑️ Rác an toàn xóa',
    aiPriority: '',
    proposedAction: 'trash',
    notePrefix: '',
  },
  {
    key: 'p0',
    label: '🔴 Ưu tiên P0',
    aiPriority: 'P0',
    proposedAction: '',
    notePrefix: '',
  },
];

function formatEpoch(epochSec: number): string {
  if (!epochSec) return '—';
  return new Date(epochSec * 1000).toLocaleString('vi-VN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function formatPct(part: number, total: number | null | undefined): string {
  if (!total || total <= 0) return '—';
  const pct = Math.min(100, (part * 100) / total);
  return `${pct.toFixed(1)}%`;
}

export function BulkInboxTable({
  accounts,
  killSwitchMode,
  onKillSwitchChange,
  onAccountsRefresh,
  lang = 'vi',
}: BulkInboxTableProps) {
  const tr = t(lang);
  const [accountId, setAccountId] = useState<string>('all');
  const [searchInput, setSearchInput] = useState<string>('');
  const [queryText, setQueryText] = useState<string>('');
  const [aiPriority, setAiPriority] = useState<AiPriority | ''>('');
  const [proposedAction, setProposedAction] = useState<ProposedAction | ''>('');
  const [notePrefix, setNotePrefix] = useState<string>('');
  const [triageCategory, setTriageCategory] = useState<TriageCategory | ''>('');
  const [senderDomain, setSenderDomain] = useState<string>('');
  const [reviewStatus, setReviewStatus] = useState<CeoReviewStatus | ''>('');
  const [needsTriageOnly, setNeedsTriageOnly] = useState<boolean>(false);
  const [showFullFilter, setShowFullFilter] = useState<boolean>(false);
  const [reviewNote, setReviewNote] = useState<string>('');

  const [threads, setThreads] = useState<ThreadSummaryDto[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [totalApprox, setTotalApprox] = useState<number>(0);
  const [totalSizeBytes, setTotalSizeBytes] = useState<number>(0);
  const [stats, setStats] = useState<VaultStatsRes | null>(null);
  const [statsRefreshing, setStatsRefreshing] = useState<boolean>(false);
  const [statsExpanded, setStatsExpanded] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(false);
  const [loadingMore, setLoadingMore] = useState<boolean>(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const [selectedPks, setSelectedPks] = useState<Set<number>>(new Set());
  const [previewDetail, setPreviewDetail] = useState<ThreadDetailRes | null>(null);
  const [previewLoading, setPreviewLoading] = useState<boolean>(false);

  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'warn' | 'error'; text: string } | null>(
    null,
  );

  const loadSeqRef = useRef<number>(0);

  const loadThreads = useCallback(
    async (cursor?: string, append = false) => {
      const seq = ++loadSeqRef.current;
      if (append) {
        setLoadingMore(true);
      } else {
        setLoading(true);
      }
      setStatusMsg(null);
      try {
        const res = await api.listThreads({
          account_id: accountId,
          q: queryText || undefined,
          ai_priority: aiPriority || undefined,
          proposed_action: proposedAction || undefined,
          note_prefix: notePrefix || undefined,
          triage_category: triageCategory || undefined,
          sender_domain: senderDomain.trim() || undefined,
          ceo_review_status: reviewStatus || undefined,
          needs_triage: needsTriageOnly || undefined,
          cursor,
          limit: 50,
        });
        if (seq !== loadSeqRef.current) {
          return;
        }
        if (append) {
          setThreads((prev) => {
            const seen = new Set(prev.map((t) => t.thread_pk));
            const merged = [...prev];
            for (const item of res.items) {
              if (!seen.has(item.thread_pk)) {
                merged.push(item);
              }
            }
            return merged;
          });
        } else {
          setThreads(res.items);
          setSelectedPks(new Set());
        }
        setNextCursor(res.next_cursor);
        setTotalApprox(res.total_approx);
        setTotalSizeBytes(res.total_size_bytes ?? 0);
      } catch (err) {
        if (seq !== loadSeqRef.current) {
          return;
        }
        const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
        setStatusMsg({ kind: 'error', text: `Không tải được danh sách thư: ${msg}` });
      } finally {
        if (seq === loadSeqRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [
      accountId,
      queryText,
      aiPriority,
      proposedAction,
      notePrefix,
      triageCategory,
      senderDomain,
      reviewStatus,
      needsTriageOnly,
    ],
  );

  const activeGroupKey = useMemo<GroupPresetKey | null>(() => {
    const matched = GROUP_PRESETS.find(
      (g) =>
        g.aiPriority === aiPriority &&
        g.proposedAction === proposedAction &&
        g.notePrefix === notePrefix,
    );
    return matched ? matched.key : null;
  }, [aiPriority, proposedAction, notePrefix]);

  const applyGroupPreset = (preset: GroupPreset) => {
    setAiPriority(preset.aiPriority);
    setProposedAction(preset.proposedAction);
    setNotePrefix(preset.notePrefix);
  };

  const loadStats = useCallback(
    async (refreshRemote = false) => {
      setStatsRefreshing(true);
      try {
        const res = refreshRemote ? await api.refreshStats() : await api.getStats();
        setStats(res);
        if (refreshRemote) {
          await onAccountsRefresh();
        }
      } catch (err) {
        if (refreshRemote) {
          const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
          setStatusMsg({ kind: 'error', text: `Không làm mới được số liệu từ Gmail: ${msg}` });
        }
      } finally {
        setStatsRefreshing(false);
      }
    },
    [onAccountsRefresh],
  );

  useEffect(() => {
    void loadThreads();
  }, [loadThreads]);

  useEffect(() => {
    void loadStats(false);
  }, [loadStats]);

  const proposedThreads = useMemo(
    () =>
      threads.filter((t) => t.proposed_action === 'archive' || t.proposed_action === 'trash'),
    [threads],
  );

  const selectedProposedItems = useMemo<TriageItem[]>(() => {
    const out: TriageItem[] = [];
    for (const t of threads) {
      if (
        selectedPks.has(t.thread_pk) &&
        (t.proposed_action === 'archive' || t.proposed_action === 'trash')
      ) {
        out.push({ thread_pk: t.thread_pk, action: t.proposed_action });
      }
    }
    return out;
  }, [threads, selectedPks]);

  const toggleRow = (pk: number) => {
    setSelectedPks((prev) => {
      const next = new Set(prev);
      if (next.has(pk)) {
        next.delete(pk);
      } else {
        next.add(pk);
      }
      return next;
    });
  };

  const toggleAllVisible = () => {
    if (threads.length === 0) return;
    const allSelected = threads.every((t) => selectedPks.has(t.thread_pk));
    if (allSelected) {
      setSelectedPks(new Set());
    } else {
      setSelectedPks(new Set(threads.map((t) => t.thread_pk)));
    }
  };

  const selectAllProposed = () => {
    setSelectedPks(new Set(proposedThreads.map((t) => t.thread_pk)));
  };

  const executeBatchTriage = async (items: TriageItem[], label: string) => {
    if (items.length === 0) return;
    if (killSwitchMode !== 'normal') {
      setStatusMsg({
        kind: 'warn',
        text: `KILL_SWITCH đang ở chế độ ${killSwitchMode} — không thể thực thi ghi lô.`,
      });
      return;
    }
    setBusyAction(label);
    setStatusMsg(null);
    try {
      // Backend enforces max 200 items per batch-triage call.
      for (let i = 0; i < items.length; i += 200) {
        const chunk = items.slice(i, i + 200);
        await api.batchTriage(chunk);
      }
      setStatusMsg({
        kind: 'ok',
        text: `Đã thực thi ${label} cho ${items.length} luồng thư.`,
      });
      await Promise.all([loadThreads(), loadStats(false)]);
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Lỗi ${label}: ${msg}` });
    } finally {
      setBusyAction(null);
    }
  };

  const handleBulkExplicitAction = (action: TriageAction, label: string) => {
    const items: TriageItem[] = Array.from(selectedPks).map((thread_pk) => ({
      thread_pk,
      action,
    }));
    void executeBatchTriage(items, label);
  };

  const handleSyncNow = async () => {
    if (killSwitchMode === 'full_freeze') {
      setStatusMsg({
        kind: 'warn',
        text: 'KILL_SWITCH đang full_freeze — không thể kích hoạt đồng bộ.',
      });
      return;
    }
    setBusyAction('sync');
    setStatusMsg(null);
    try {
      const res = await api.triggerSync('all');
      setStatusMsg({
        kind: 'ok',
        text: `Đã kích hoạt đồng bộ (${res.accounts_queued} tài khoản vào hàng đợi).`,
      });
      await Promise.all([onAccountsRefresh(), loadThreads(), loadStats(false)]);
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Lỗi Sync Now: ${msg}` });
    } finally {
      setBusyAction(null);
    }
  };

  const handleKillSwitchSelect = async (mode: KillSwitchMode) => {
    setBusyAction('kill_switch');
    setStatusMsg(null);
    try {
      await onKillSwitchChange(mode);
      setStatusMsg({ kind: 'ok', text: `Đã chuyển KILL_SWITCH sang ${mode}.` });
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Không đổi được KILL_SWITCH: ${msg}` });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCeoReview = async (threadPk: number, status: CeoReviewStatus, customNote?: string) => {
    if (writeBlocked) {
      setStatusMsg({
        kind: 'warn',
        text: `KILL_SWITCH đang ở ${killSwitchMode} — không thể đánh dấu duyệt.`,
      });
      return;
    }
    setBusyAction(`review:${threadPk}`);
    try {
      await api.ceoReviewThread(threadPk, status, customNote ?? reviewNote);
      setThreads((prev) =>
        prev.map((row) =>
          row.thread_pk === threadPk
            ? { ...row, ceo_review_status: status, ceo_feedback_note: customNote ?? reviewNote }
            : row,
        ),
      );
      if (previewDetail && previewDetail.thread.thread_pk === threadPk) {
        setPreviewDetail({
          ...previewDetail,
          thread: {
            ...previewDetail.thread,
            ceo_review_status: status,
            ceo_feedback_note: customNote ?? reviewNote,
          },
        });
      }
      setReviewNote('');
      setStatusMsg({
        kind: 'ok',
        text: `Đã cập nhật review #${threadPk}: ${status}.`,
      });
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Lỗi CEO review: ${msg}` });
    } finally {
      setBusyAction(null);
    }
  };

  const openPreview = async (threadPk: number) => {
    setPreviewLoading(true);
    setStatusMsg(null);
    try {
      const detail = await api.getThreadDetail(threadPk);
      setPreviewDetail(detail);
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Không tải được nội dung thư: ${msg}` });
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleSearchSubmit = (e: Event) => {
    e.preventDefault();
    setQueryText(searchInput.trim());
  };

  const writeBlocked = killSwitchMode !== 'normal';

  return (
    <section>
      {stats && (
        <div class="card stats-card">
          <div class="stats-header">
            <div class="stats-summary-pills">
              <strong>📊 Tiến độ &amp; Dung lượng kho:</strong>{' '}
              <span>
                Đã tải{' '}
                <strong>{stats.totals.synced_messages_count.toLocaleString('vi-VN')}</strong>
                {stats.accounts.length > 0 &&
                stats.totals.remote_accounts_known === stats.accounts.length &&
                stats.totals.remote_messages_total != null
                  ? ` / ${stats.totals.remote_messages_total.toLocaleString('vi-VN')} thư (${formatPct(stats.totals.synced_messages_count, stats.totals.remote_messages_total)})`
                  : stats.totals.remote_accounts_known > 0
                    ? ` thư (${stats.totals.remote_accounts_known}/${stats.accounts.length} hòm có tổng Gmail)`
                    : ' thư (bấm Cập nhật để lấy tổng Gmail)'}
              </span>
              <span>· {stats.totals.synced_threads_count.toLocaleString('vi-VN')} luồng</span>
              <span>
                · Gmail gốc: <strong>{formatBytes(stats.totals.synced_raw_size_bytes)}</strong>
              </span>
              <span>
                · SQLite Acer: <strong>{formatBytes(stats.storage.total_sqlite_bytes)}</strong> (DB{' '}
                {formatBytes(stats.storage.db_file_bytes)})
              </span>
            </div>
            <div class="action-group">
              <button
                type="button"
                class="btn btn-sm"
                disabled={statsRefreshing || killSwitchMode === 'full_freeze'}
                onClick={() => void loadStats(true)}
              >
                {statsRefreshing ? 'Đang quét Gmail...' : '🔄 Cập nhật từ Gmail'}
              </button>
              <button
                type="button"
                class="btn btn-sm"
                onClick={() => setStatsExpanded((prev) => !prev)}
              >
                {statsExpanded ? 'Thu gọn' : 'Chi tiết'}
              </button>
            </div>
          </div>

          {statsExpanded && (
            <div class="stats-grid">
              {stats.accounts.map((acc) => {
                const syncedMsgs = acc.synced_messages_count ?? 0;
                const remoteMsgs = acc.remote_messages_total;
                const pctNum =
                  remoteMsgs && remoteMsgs > 0
                    ? Math.min(100, Math.round((syncedMsgs * 1000) / remoteMsgs) / 10)
                    : 0;
                return (
                  <div key={acc.account_id} class="acc-stat-row">
                    <div class="acc-stat-top">
                      <span style="font-weight:600; font-size:13px;">{acc.email}</span>
                      <div style="display:flex; gap:6px; align-items:center;">
                        {acc.has_reconcile_checkpoint && (
                          <span class="badge badge-p2">Đang tải tiếp</span>
                        )}
                        <span
                          class={`badge ${
                            acc.sync_status === 'active'
                              ? 'badge-ks-normal'
                              : acc.sync_status === 'backoff'
                                ? 'badge-p1'
                                : 'badge-trash'
                          }`}
                        >
                          {acc.sync_status}
                        </span>
                      </div>
                    </div>
                    {remoteMsgs != null && remoteMsgs > 0 && (
                      <div class="progress-track" title={`${pctNum}%`}>
                        <div class="progress-fill" style={`width:${pctNum}%`} />
                      </div>
                    )}
                    <div class="acc-stat-meta muted">
                      <span>
                        Thư: <strong>{syncedMsgs.toLocaleString('vi-VN')}</strong>
                        {remoteMsgs != null
                          ? ` / ${remoteMsgs.toLocaleString('vi-VN')} (${formatPct(syncedMsgs, remoteMsgs)})`
                          : ''}
                      </span>
                      <span>
                        Luồng: {(acc.synced_threads_count ?? 0).toLocaleString('vi-VN')}
                        {acc.remote_threads_total != null
                          ? ` / ${acc.remote_threads_total.toLocaleString('vi-VN')}`
                          : ''}{' '}
                        ({(acc.unread_threads_count ?? 0).toLocaleString('vi-VN')} chưa đọc)
                      </span>
                      <span>
                        Gmail gốc: <strong>{formatBytes(acc.synced_raw_size_bytes ?? 0)}</strong> ·
                        Text cục bộ: {formatBytes(acc.synced_text_size_bytes ?? 0)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div class="card group-tabs-bar" role="tablist" aria-label="Nhóm phân loại thư">
        {GROUP_PRESETS.map((preset) => (
          <button
            key={preset.key}
            type="button"
            role="tab"
            aria-selected={activeGroupKey === preset.key}
            class={`group-tab ${activeGroupKey === preset.key ? 'active' : ''}`}
            disabled={loading}
            onClick={() => applyGroupPreset(preset)}
          >
            {preset.label}
          </button>
        ))}
      </div>

      <div class="card toolbar">
        <div class="action-group">
          <button
            type="button"
            class={`btn btn-sm ${showFullFilter ? 'btn-primary' : ''}`}
            aria-expanded={showFullFilter}
            onClick={() => setShowFullFilter((prev) => !prev)}
          >
            {showFullFilter ? tr.fullInboxToggleHide : tr.fullInboxToggleShow}
          </button>
          {notePrefix && (
            <button
              type="button"
              class="badge badge-p2"
              title="Bấm để gỡ bộ lọc nhóm ghi chú"
              onClick={() => setNotePrefix('')}
            >
              Nhóm: {notePrefix} ✕
            </button>
          )}
          {(queryText ||
            aiPriority ||
            proposedAction ||
            notePrefix ||
            triageCategory ||
            senderDomain ||
            reviewStatus ||
            needsTriageOnly ||
            accountId !== 'all') && (
            <button
              type="button"
              class="btn btn-sm"
              onClick={() => {
                setAccountId('all');
                setSearchInput('');
                setQueryText('');
                setAiPriority('');
                setProposedAction('');
                setNotePrefix('');
                setTriageCategory('');
                setSenderDomain('');
                setReviewStatus('');
                setNeedsTriageOnly(false);
              }}
            >
              Xóa lọc
            </button>
          )}
        </div>

        <div class="action-group">
          <button
            type="button"
            class="btn"
            disabled={busyAction !== null || killSwitchMode === 'full_freeze'}
            onClick={() => void handleSyncNow()}
          >
            {busyAction === 'sync' ? 'Đang Sync...' : 'Sync Now (all)'}
          </button>

          <label class="muted" style="font-size:12px; display:flex; align-items:center; gap:6px;">
            KILL_SWITCH:
            <select
              class="select"
              aria-label="KILL_SWITCH mode"
              value={killSwitchMode}
              disabled={busyAction === 'kill_switch'}
              onChange={(e) =>
                void handleKillSwitchSelect((e.target as HTMLSelectElement).value as KillSwitchMode)
              }
            >
              <option value="normal">NORMAL</option>
              <option value="read_only">READ_ONLY</option>
              <option value="full_freeze">FULL_FREEZE</option>
            </select>
          </label>
        </div>

        {showFullFilter && (
          <form class="filter-group" style="width:100%; padding-top:8px; border-top:1px solid var(--border);" onSubmit={handleSearchSubmit}>
            <select
              class="select"
              aria-label="Lọc theo tài khoản"
              value={accountId}
              onChange={(e) => setAccountId((e.target as HTMLSelectElement).value)}
            >
              <option value="all">Tất cả hòm thư ({accounts.length})</option>
              {accounts.map((acc) => (
                <option key={acc.account_id} value={acc.account_id}>
                  {acc.email} [{acc.sync_status}]
                </option>
              ))}
            </select>

            <input
              type="search"
              class="input"
              placeholder="Tìm FTS5 (tiếng Việt / mã đơn)..."
              value={searchInput}
              onInput={(e) => setSearchInput((e.target as HTMLInputElement).value)}
            />

            <select
              class="select"
              aria-label="Lọc mức ưu tiên AI"
              value={aiPriority}
              onChange={(e) =>
                setAiPriority((e.target as HTMLSelectElement).value as AiPriority | '')
              }
            >
              <option value="">Mọi Priority</option>
              {PRIORITIES.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>

            <select
              class="select"
              aria-label="Lọc đề xuất AI"
              value={proposedAction}
              onChange={(e) =>
                setProposedAction((e.target as HTMLSelectElement).value as ProposedAction | '')
              }
            >
              <option value="">Mọi Đề xuất</option>
              <option value="archive">Đề xuất: archive</option>
              <option value="trash">Đề xuất: trash</option>
              <option value="none">Không đề xuất (none)</option>
            </select>

            <select
              class="select"
              aria-label="Lọc triage_category"
              value={triageCategory}
              onChange={(e) =>
                setTriageCategory((e.target as HTMLSelectElement).value as TriageCategory | '')
              }
            >
              <option value="">Mọi Category</option>
              <option value="action">action</option>
              <option value="knowledge">knowledge</option>
              <option value="newsletter">newsletter</option>
              <option value="archive">archive</option>
              <option value="trash">trash</option>
              <option value="other">other</option>
            </select>

            <select
              class="select"
              aria-label="Lọc trạng thái CEO review"
              value={reviewStatus}
              onChange={(e) =>
                setReviewStatus((e.target as HTMLSelectElement).value as CeoReviewStatus | '')
              }
            >
              <option value="">Mọi CEO Review</option>
              <option value="unreviewed">unreviewed</option>
              <option value="approved">approved</option>
              <option value="rejected">rejected</option>
            </select>

            <input
              type="text"
              class="input"
              placeholder="Miền gửi (domain)..."
              value={senderDomain}
              onInput={(e) => setSenderDomain((e.target as HTMLInputElement).value)}
            />

            <label style="font-size:12px; display:flex; align-items:center; gap:4px;">
              <input
                type="checkbox"
                checked={needsTriageOnly}
                onChange={(e) => setNeedsTriageOnly((e.target as HTMLInputElement).checked)}
              />
              <span>Chưa AI triage</span>
            </label>

            <button type="submit" class="btn btn-primary" disabled={loading}>
              Lọc
            </button>
          </form>
        )}
      </div>

      <div class="card toolbar">
        <div class="action-group">
          <button
            type="button"
            class="btn btn-sm"
            disabled={proposedThreads.length === 0}
            onClick={selectAllProposed}
          >
            Select All Proposed ({proposedThreads.length})
          </button>

          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled={writeBlocked || busyAction !== null || selectedProposedItems.length === 0}
            onClick={() => void executeBatchTriage(selectedProposedItems, 'Duyệt Lô 1 Chạm')}
          >
            Duyệt Lô 1 Chạm ({selectedProposedItems.length})
          </button>

          <button
            type="button"
            class="btn btn-sm"
            disabled={writeBlocked || busyAction !== null || selectedPks.size === 0}
            onClick={() => handleBulkExplicitAction('archive', 'Archive')}
          >
            Archive ({selectedPks.size})
          </button>

          <button
            type="button"
            class="btn btn-danger btn-sm"
            disabled={writeBlocked || busyAction !== null || selectedPks.size === 0}
            onClick={() => handleBulkExplicitAction('trash', 'Trash')}
          >
            Trash ({selectedPks.size})
          </button>

          <button
            type="button"
            class="btn btn-sm"
            disabled={writeBlocked || busyAction !== null || selectedPks.size === 0}
            onClick={() => handleBulkExplicitAction('dismiss_proposal', 'Dismiss Proposal')}
          >
            Dismiss Proposal ({selectedPks.size})
          </button>
        </div>

        <span class="muted" style="font-size:12px;">
          Đang hiển thị {threads.length} / ~{totalApprox} luồng · Dung lượng nhóm:{' '}
          <strong>{formatBytes(totalSizeBytes)}</strong> · Đã chọn {selectedPks.size}
        </span>
      </div>

      {statusMsg && (
        <div
          class={`banner ${
            statusMsg.kind === 'error'
              ? 'banner-error'
              : statusMsg.kind === 'warn'
                ? 'banner-warn'
                : 'banner-ok'
          }`}
        >
          <span>{statusMsg.text}</span>
          <button type="button" class="btn btn-sm" onClick={() => setStatusMsg(null)}>
            Đóng
          </button>
        </div>
      )}

      <div class={`split-layout ${previewDetail || previewLoading ? 'with-drawer' : ''}`}>
        <div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th style="width:36px;">
                    <input
                      type="checkbox"
                      aria-label="Chọn tất cả dòng đang hiển thị"
                      checked={
                        threads.length > 0 && threads.every((t) => selectedPks.has(t.thread_pk))
                      }
                      onChange={toggleAllVisible}
                    />
                  </th>
                  <th>Hòm thư / Thời gian</th>
                  <th>Ưu tiên & Đề xuất AI</th>
                  <th>Chủ đề & Tóm tắt</th>
                  <th style="width:190px;">Hành động</th>
                </tr>
              </thead>
              <tbody>
                {loading && threads.length === 0 ? (
                  <tr>
                    <td colSpan={5} class="muted">
                      Đang tải hòm thư hợp nhất...
                    </td>
                  </tr>
                ) : threads.length === 0 ? (
                  <tr>
                    <td colSpan={5} class="muted">
                      Không có luồng thư nào khớp bộ lọc.
                    </td>
                  </tr>
                ) : (
                  threads.map((t) => {
                    const isSelected = selectedPks.has(t.thread_pk);
                    return (
                      <tr key={t.thread_pk} class={isSelected ? 'selected' : ''}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Chọn luồng ${t.subject || t.thread_pk}`}
                            checked={isSelected}
                            onChange={() => toggleRow(t.thread_pk)}
                          />
                        </td>
                        <td>
                          <div style="font-weight:600; font-size:12px;">{t.email}</div>
                          <div class="muted" style="font-size:12px;">
                            {formatEpoch(t.last_message_at)} · {t.message_count} thư ·{' '}
                            {formatBytes(t.total_size_bytes ?? 0)}
                          </div>
                          {t.is_unread && <span class="badge badge-p2">Unread</span>}
                        </td>
                        <td>
                          <div style="display:flex; gap:4px; flex-wrap:wrap;">
                            {t.ai_priority && (
                              <span class={`badge badge-${t.ai_priority.toLowerCase()}`}>
                                {t.ai_priority}
                              </span>
                            )}
                            {t.triage_category && (
                              <span class="badge badge-category">{t.triage_category}</span>
                            )}
                            <span class={`badge badge-${t.proposed_action}`}>
                              {t.proposed_action}
                            </span>
                            {t.ai_confidence != null && (
                              <span class="badge badge-none">{t.ai_confidence}%</span>
                            )}
                          </div>
                          {t.ceo_review_status && t.ceo_review_status !== 'unreviewed' && (
                            <div style="margin-top:4px;">
                              <span
                                class={`badge ${
                                  t.ceo_review_status === 'approved' ? 'badge-ks-normal' : 'badge-p0'
                                }`}
                              >
                                CEO: {t.ceo_review_status}
                              </span>
                            </div>
                          )}
                        </td>
                        <td>
                          <div class="row-subject">{t.subject || '(Không tiêu đề)'}</div>
                          {t.ai_summary ? (
                            <div class="row-note">
                              <strong>AI:</strong> {t.ai_summary}
                              {t.ai_rationale ? ` — ${t.ai_rationale}` : ''}
                            </div>
                          ) : (
                            <div class="row-snippet">{t.snippet}</div>
                          )}
                          {t.ai_triage_note && !t.ai_summary && (
                            <div class="row-note">AI: {t.ai_triage_note}</div>
                          )}
                          {t.last_sender_email && (
                            <div class="muted" style="font-size:11px; margin-top:2px;">
                              {t.last_sender_email}
                              {t.action_due_at ? ` · Hạn: ${formatEpoch(t.action_due_at)}` : ''}
                            </div>
                          )}
                          {t.labels.length > 0 && (
                            <div>
                              {t.labels.map((lb) => (
                                <span key={lb.gmail_label_id} class="label-chip">
                                  {lb.name}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td>
                          <div style="display:flex; gap:6px; flex-wrap:wrap;">
                            <button
                              type="button"
                              class="btn btn-sm"
                              onClick={() => void openPreview(t.thread_pk)}
                            >
                              Xem nhanh
                            </button>
                            <button
                              type="button"
                              class="btn btn-sm"
                              disabled={writeBlocked || busyAction !== null}
                              title={tr.approveTriage}
                              onClick={() => void handleCeoReview(t.thread_pk, 'approved', '')}
                            >
                              ✓
                            </button>
                            <button
                              type="button"
                              class="btn btn-sm btn-danger"
                              disabled={writeBlocked || busyAction !== null}
                              title={tr.rejectTriage}
                              onClick={() => void handleCeoReview(t.thread_pk, 'rejected', '')}
                            >
                              ✕
                            </button>
                            <a
                              class="btn btn-sm btn-primary"
                              href={t.gmail_web_url}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              Mở trên Gmail ↗
                            </a>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {nextCursor && (
            <div style="margin-top:10px; text-align:center;">
              <button
                type="button"
                class="btn"
                disabled={loadingMore}
                onClick={() => void loadThreads(nextCursor, true)}
              >
                {loadingMore ? 'Đang tải thêm...' : 'Tải thêm luồng cũ hơn'}
              </button>
            </div>
          )}
        </div>

        {(previewLoading || previewDetail) && (
          <aside class="drawer" aria-label="Xem nhanh nội dung sạch">
            {previewLoading ? (
              <div class="muted">Đang tải nội dung văn bản sạch...</div>
            ) : (
              previewDetail && (
                <div>
                  <div class="drawer-header">
                    <div>
                      <div style="font-weight:700; font-size:15px;">
                        {previewDetail.thread.subject || '(Không tiêu đề)'}
                      </div>
                      <div class="muted" style="font-size:12px;">
                        {previewDetail.thread.email} · Thread #{previewDetail.thread.thread_pk}
                      </div>
                    </div>
                    <div style="display:flex; gap:6px;">
                      <a
                        class="btn btn-sm btn-primary"
                        href={previewDetail.thread.gmail_web_url}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Mở trên Gmail ↗
                      </a>
                      <button
                        type="button"
                        class="btn btn-sm"
                        onClick={() => setPreviewDetail(null)}
                      >
                        Đóng
                      </button>
                    </div>
                  </div>

                  {previewDetail.thread.ai_summary && (
                    <div class="ai-rationale-box">
                      <div>
                        <strong>{previewDetail.thread.triage_category || 'triage'}:</strong>{' '}
                        {previewDetail.thread.ai_summary}
                      </div>
                      {previewDetail.thread.ai_rationale && (
                        <div class="muted" style="font-size:12px; margin-top:4px;">
                          {previewDetail.thread.ai_rationale}
                        </div>
                      )}
                      <div style="display:flex; gap:6px; margin-top:8px; flex-wrap:wrap;">
                        <input
                          type="text"
                          class="input"
                          style="flex:1; min-width:160px;"
                          placeholder={tr.feedbackPlaceholder}
                          value={reviewNote}
                          onInput={(e) => setReviewNote((e.target as HTMLInputElement).value)}
                        />
                        <button
                          type="button"
                          class="btn btn-sm btn-primary"
                          disabled={writeBlocked || busyAction !== null}
                          onClick={() => void handleCeoReview(previewDetail.thread.thread_pk, 'approved')}
                        >
                          {tr.approveTriage}
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          disabled={writeBlocked || busyAction !== null}
                          onClick={() => void handleCeoReview(previewDetail.thread.thread_pk, 'rejected')}
                        >
                          {tr.rejectTriage}
                        </button>
                      </div>
                    </div>
                  )}

                  {previewDetail.attachments.length > 0 && (
                    <div style="margin-bottom:12px;">
                      <strong style="font-size:12px;">
                        Tệp đính kèm ({previewDetail.attachments.length} metadata — mở trong Gmail để tải):
                      </strong>
                      <ul class="att-list">
                        {previewDetail.attachments.map((att) => (
                          <li key={att.attachment_id} class="att-item">
                            <span>
                              {att.filename}{' '}
                              <span class="muted">
                                ({att.mime_type}
                                {att.is_inline ? ', inline' : ''})
                              </span>
                            </span>
                            <span class="mono">{formatBytes(att.size_bytes)}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div>
                    {previewDetail.messages.map((m) => (
                      <div key={m.message_pk} class="msg-box">
                        <div class="msg-meta">
                          <div>
                            <strong>Từ:</strong> {m.from_addr} · {formatEpoch(m.sent_at)}
                          </div>
                          {m.reply_to_addr && (
                            <div>
                              <strong>Reply-To:</strong> {m.reply_to_addr}
                            </div>
                          )}
                          <div>
                            <strong>Đến:</strong> {m.to_addrs.join(', ') || '—'}
                            {m.cc_addrs.length > 0 ? ` · CC: ${m.cc_addrs.join(', ')}` : ''}
                          </div>
                        </div>
                        <pre class="plain-body">{m.latest_text || '(Nội dung trống)'}</pre>
                      </div>
                    ))}
                  </div>
                </div>
              )
            )}
          </aside>
        )}
      </div>
    </section>
  );
}
