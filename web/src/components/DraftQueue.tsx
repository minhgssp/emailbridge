import { useCallback, useEffect, useMemo, useState } from 'preact/hooks';
import {
  AccountSummaryDto,
  ApiError,
  DraftApprovalDto,
  DraftStatus,
  KillSwitchMode,
  api,
} from '../api';
import { Lang, t } from '../i18n';

interface DraftQueueProps {
  accounts: AccountSummaryDto[];
  killSwitchMode: KillSwitchMode;
  onPendingCountChange?: (count: number) => void;
  lang?: Lang;
}

function buildIsolatedHtmlSrcDoc(bodyHtml: string): string {
  return (
    '<!DOCTYPE html><html><head><meta charset="utf-8">' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">' +
    '<style>body{font-family:system-ui,-apple-system,sans-serif;font-size:13px;line-height:1.5;color:#142033;margin:10px;}a{color:#1a56db;}table{border-collapse:collapse;}td,th{border:1px solid #d9e1ec;padding:4px 8px;}</style>' +
    `</head><body>${bodyHtml}</body></html>`
  );
}

function formatAttSize(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

interface DraftEditState {
  subject: string;
  toText: string;
  ccText: string;
  bodyText: string;
  confirmExternal: boolean;
}

const STATUS_TABS: Array<{ value: DraftStatus | 'all'; label: string }> = [
  { value: 'pending_ceo', label: 'Chờ CEO duyệt (pending_ceo)' },
  { value: 'approved_sending', label: 'Đang gửi (approved_sending)' },
  { value: 'sent', label: 'Đã gửi (sent)' },
  { value: 'dismissed', label: 'Đã hủy (dismissed)' },
  { value: 'synced_externally', label: 'Đổi ngoài Gmail (synced_externally)' },
  { value: 'all', label: 'Tất cả' },
];

function parseAddrList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function hasHeaderControlChars(value: string): boolean {
  return /[\r\n\0]/.test(value);
}

function formatEpoch(epochSec: number): string {
  if (!epochSec) return '—';
  return new Date(epochSec * 1000).toLocaleString('vi-VN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function DraftQueue({
  accounts,
  killSwitchMode,
  onPendingCountChange,
  lang = 'vi',
}: DraftQueueProps) {
  const [statusFilter, setStatusFilter] = useState<DraftStatus | 'all'>('pending_ceo');
  const [drafts, setDrafts] = useState<DraftApprovalDto[]>([]);
  const [edits, setEdits] = useState<Record<string, DraftEditState>>({});
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState<boolean>(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'warn' | 'error'; text: string } | null>(
    null,
  );
  const [batchFeedback, setBatchFeedback] = useState<string>('');
  const [dismissNotes, setDismissNotes] = useState<Record<string, string>>({});
  const [rawEditIds, setRawEditIds] = useState<Set<string>>(new Set());

  const tr = t(lang);

  const handleDismissSingle = async (d: DraftApprovalDto) => {
    if (killSwitchMode !== 'normal') {
      setStatusMsg({ kind: 'warn', text: `KILL_SWITCH đang ở chế độ ${killSwitchMode}.` });
      return;
    }
    setBusyId(d.approval_id);
    setStatusMsg(null);
    try {
      const note = dismissNotes[d.approval_id] ?? '';
      await api.dismissDraft(d.approval_id, note);
      setStatusMsg({ kind: 'ok', text: `Đã hủy nháp ${d.approval_id}.` });
      await loadDrafts();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusyId(null);
    }
  };

  const toggleRawEdit = (id: string) => {
    setRawEditIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const accountEmailById = useMemo(() => {
    const map = new Map<string, string>();
    for (const acc of accounts) {
      map.set(acc.account_id, acc.email);
    }
    return map;
  }, [accounts]);

  const loadDrafts = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.listDrafts(statusFilter === 'all' ? undefined : statusFilter);
      setDrafts(list);
      setSelectedIds(new Set());
      setEdits((prev) => {
        const next: Record<string, DraftEditState> = {};
        for (const d of list) {
          next[d.approval_id] = {
            subject: d.subject,
            toText: d.to_addrs.join(', '),
            ccText: d.cc_addrs.join(', '),
            bodyText: d.body_text,
            confirmExternal: prev[d.approval_id]?.confirmExternal ?? false,
          };
        }
        return next;
      });
      if (statusFilter === 'pending_ceo') {
        onPendingCountChange?.(list.length);
      }
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Không tải được danh sách nháp: ${msg}` });
    } finally {
      setLoading(false);
    }
  }, [statusFilter, onPendingCountChange]);

  useEffect(() => {
    void loadDrafts();
  }, [loadDrafts]);

  const updateEdit = (id: string, patch: Partial<DraftEditState>) => {
    setEdits((prev) => ({
      ...prev,
      [id]: {
        ...(prev[id] ?? {
          subject: '',
          toText: '',
          ccText: '',
          bodyText: '',
          confirmExternal: false,
        }),
        ...patch,
      },
    }));
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const isDirty = (d: DraftApprovalDto, edit?: DraftEditState): boolean => {
    if (!edit) return false;
    return (
      edit.subject !== d.subject ||
      edit.toText !== d.to_addrs.join(', ') ||
      edit.ccText !== d.cc_addrs.join(', ') ||
      edit.bodyText !== d.body_text
    );
  };

  const validateHeaderInputs = (subject: string, toAddrs: string[], ccAddrs: string[]): string | null => {
    if (
      hasHeaderControlChars(subject) ||
      toAddrs.some(hasHeaderControlChars) ||
      ccAddrs.some(hasHeaderControlChars)
    ) {
      return 'Tiêu đề hoặc địa chỉ email chứa ký tự xuống dòng/điều khiển không hợp lệ (CRLF).';
    }
    if (toAddrs.length === 0) {
      return 'Cần ít nhất 1 địa chỉ người nhận (To).';
    }
    return null;
  };

  const handleSaveLocal = async (d: DraftApprovalDto) => {
    const edit = edits[d.approval_id];
    if (!edit) return;
    if (killSwitchMode !== 'normal') {
      setStatusMsg({
        kind: 'warn',
        text: `KILL_SWITCH đang ở chế độ ${killSwitchMode} — không thể lưu sửa nháp.`,
      });
      return;
    }

    const toAddrs = parseAddrList(edit.toText);
    const ccAddrs = parseAddrList(edit.ccText);
    const validationErr = validateHeaderInputs(edit.subject, toAddrs, ccAddrs);
    if (validationErr) {
      setStatusMsg({ kind: 'error', text: validationErr });
      return;
    }

    setBusyId(d.approval_id);
    setStatusMsg(null);
    try {
      const updated = await api.patchDraft(d.approval_id, {
        subject: edit.subject,
        to_addrs: toAddrs,
        cc_addrs: ccAddrs,
        body_text: edit.bodyText,
      });
      setDrafts((prev) => prev.map((item) => (item.approval_id === updated.approval_id ? updated : item)));
      updateEdit(updated.approval_id, {
        subject: updated.subject,
        toText: updated.to_addrs.join(', '),
        ccText: updated.cc_addrs.join(', '),
        bodyText: updated.body_text,
      });
      setStatusMsg({ kind: 'ok', text: `Đã lưu cục bộ nháp "${updated.subject}".` });
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Lưu nháp thất bại: ${msg}` });
    } finally {
      setBusyId(null);
    }
  };

  const handleApproveSend = async (d: DraftApprovalDto) => {
    const edit = edits[d.approval_id];
    if (!edit) return;
    if (killSwitchMode !== 'normal') {
      setStatusMsg({
        kind: 'warn',
        text: `KILL_SWITCH đang ở chế độ ${killSwitchMode} — khóa gửi thư.`,
      });
      return;
    }

    const toAddrs = parseAddrList(edit.toText);
    const ccAddrs = parseAddrList(edit.ccText);
    const validationErr = validateHeaderInputs(edit.subject, toAddrs, ccAddrs);
    if (validationErr) {
      setStatusMsg({ kind: 'error', text: validationErr });
      return;
    }

    if (d.has_external_recipient && !edit.confirmExternal) {
      setStatusMsg({
        kind: 'error',
        text: 'Thư có người nhận ngoài chuỗi/tổ chức: bắt buộc tick xác nhận trước khi gửi.',
      });
      return;
    }

    const idempotencyKey = crypto.randomUUID();
    setBusyId(d.approval_id);
    setStatusMsg(null);
    try {
      const receipt = await api.approveSendDraft(d.approval_id, {
        idempotency_key: idempotencyKey,
        subject: edit.subject,
        to_addrs: toAddrs,
        cc_addrs: ccAddrs,
        body_text: edit.bodyText,
        confirm_external_recipient: edit.confirmExternal,
      });
      setStatusMsg({
        kind: 'ok',
        text: `Đã gửi thành công nháp ${receipt.approval_id}${
          receipt.gmail_sent_msg_id ? ` (Gmail msg: ${receipt.gmail_sent_msg_id})` : ''
        }.`,
      });
      await loadDrafts();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Duyệt & Gửi thất bại: ${msg}` });
      await loadDrafts();
    } finally {
      setBusyId(null);
    }
  };

  const handleBatchDismiss = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    if (killSwitchMode !== 'normal') {
      setStatusMsg({
        kind: 'warn',
        text: `KILL_SWITCH đang ở chế độ ${killSwitchMode} — không thể hủy nháp.`,
      });
      return;
    }
    setBusyId('batch_dismiss');
    setStatusMsg(null);
    try {
      await api.batchDismissDrafts(ids, batchFeedback);
      setBatchFeedback('');
      setStatusMsg({ kind: 'ok', text: `Đã hủy ${ids.length} nháp.` });
      await loadDrafts();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: `Batch Dismiss thất bại: ${msg}` });
    } finally {
      setBusyId(null);
    }
  };

  const pendingVisible = drafts.filter((d) => d.status === 'pending_ceo');
  const writeBlocked = killSwitchMode !== 'normal';

  return (
    <section>
      <div class="card toolbar">
        <div class="filter-group">
          {STATUS_TABS.map((tab) => (
            <button
              key={tab.value}
              type="button"
              class={`btn btn-sm ${statusFilter === tab.value ? 'btn-primary' : ''}`}
              onClick={() => setStatusFilter(tab.value)}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div class="action-group">
          <input
            type="text"
            class="input"
            placeholder={tr.feedbackPlaceholder}
            value={batchFeedback}
            onInput={(e) => setBatchFeedback((e.target as HTMLInputElement).value)}
          />
          <button
            type="button"
            class="btn btn-sm"
            disabled={loading}
            onClick={() => void loadDrafts()}
          >
            Làm mới
          </button>
          <button
            type="button"
            class="btn btn-danger btn-sm"
            disabled={writeBlocked || busyId !== null || selectedIds.size === 0}
            onClick={() => void handleBatchDismiss()}
          >
            {tr.batchDismissBtn} ({selectedIds.size})
          </button>
        </div>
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

      {loading && drafts.length === 0 ? (
        <div class="card muted">Đang tải hàng đợi nháp...</div>
      ) : drafts.length === 0 ? (
        <div class="card muted">Không có nháp nào ở trạng thái này.</div>
      ) : (
        <div class="draft-list">
          {pendingVisible.length > 0 && (
            <div class="muted" style="font-size:12px;">
              Có {pendingVisible.length} nháp chờ duyệt. Mọi chỉnh sửa cục bộ chỉ đẩy lên Gmail khi bấm{' '}
              <strong>Duyệt &amp; Gửi</strong>.
            </div>
          )}

          {drafts.map((d) => {
            const edit = edits[d.approval_id] ?? {
              subject: d.subject,
              toText: d.to_addrs.join(', '),
              ccText: d.cc_addrs.join(', '),
              bodyText: d.body_text,
              confirmExternal: false,
            };
            const editable = d.status === 'pending_ceo';
            const dirty = isDirty(d, edit);
            const busy = busyId === d.approval_id;
            const accountLabel = accountEmailById.get(d.account_id) ?? d.account_id;

            return (
              <article key={d.approval_id} class="draft-card">
                <div class="draft-header">
                  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                    {editable && (
                      <input
                        type="checkbox"
                        aria-label={`Chọn nháp ${d.subject}`}
                        checked={selectedIds.has(d.approval_id)}
                        onChange={() => toggleSelect(d.approval_id)}
                      />
                    )}
                    <strong>{accountLabel}</strong>
                    <span class="badge badge-p2">{d.created_by}</span>
                    {d.draft_kind && d.draft_kind !== 'new_or_reply' && (
                      <span class="badge badge-p1">{d.draft_kind}</span>
                    )}
                    {d.body_format && (
                      <span class="badge badge-none">{d.body_format}</span>
                    )}
                    <span
                      class={`badge ${
                        d.status === 'pending_ceo'
                          ? 'badge-p1'
                          : d.status === 'sent'
                            ? 'badge-ks-normal'
                            : d.status === 'synced_externally'
                              ? 'badge-p0'
                              : 'badge-none'
                      }`}
                    >
                      {d.status}
                    </span>
                    {d.send_policy_route && (
                      <span class="badge badge-p2">route:{d.send_policy_route}</span>
                    )}
                    {editable && d.policy_eligibility && (
                      <>
                        {d.policy_eligibility.whitelist_eligible && (
                          <span class="badge badge-ks-normal">Whitelist Auto-Send OK</span>
                        )}
                        {d.policy_eligibility.chat_confirm_eligible && (
                          <span class="badge badge-p1">Chat-Confirm OK</span>
                        )}
                      </>
                    )}
                    {dirty && <span class="badge badge-p0">Chưa lưu cục bộ</span>}
                  </div>

                  <div class="muted" style="font-size:12px;">
                    ID: <span class="mono">{d.approval_id}</span> · Cập nhật: {formatEpoch(d.updated_at)} · Draft <span class="mono">{d.gmail_draft_id}</span>
                  </div>
                </div>

                <div class="draft-grid">
                  <div class="field">
                    <label>Tiêu đề (subject)</label>
                    <input
                      type="text"
                      class="input"
                      disabled={!editable || busy}
                      value={edit.subject}
                      onInput={(e) =>
                        updateEdit(d.approval_id, {
                          subject: (e.target as HTMLInputElement).value,
                        })
                      }
                    />
                  </div>
                  <div class="field">
                    <label>Người nhận To (phân tách dấu phẩy)</label>
                    <input
                      type="text"
                      class="input"
                      disabled={!editable || busy}
                      value={edit.toText}
                      onInput={(e) =>
                        updateEdit(d.approval_id, {
                          toText: (e.target as HTMLInputElement).value,
                        })
                      }
                    />
                  </div>
                  <div class="field">
                    <label>CC (phân tách dấu phẩy)</label>
                    <input
                      type="text"
                      class="input"
                      disabled={!editable || busy}
                      value={edit.ccText}
                      onInput={(e) =>
                        updateEdit(d.approval_id, {
                          ccText: (e.target as HTMLInputElement).value,
                        })
                      }
                    />
                  </div>
                </div>

                {d.body_html ? (
                  <div class="field">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                      <label>Xem trước nội dung HTML an toàn (sandboxed iframe)</label>
                      {editable && (
                        <button
                          type="button"
                          class="btn btn-sm"
                          onClick={() => toggleRawEdit(d.approval_id)}
                        >
                          {rawEditIds.has(d.approval_id) ? 'Ẩn khung sửa thô' : 'Sửa nội dung thô'}
                        </button>
                      )}
                    </div>
                    <iframe
                      sandbox=""
                      title={`Draft preview ${d.approval_id}`}
                      class="draft-html-frame"
                      srcDoc={buildIsolatedHtmlSrcDoc(d.body_html)}
                    />
                    {(!editable || rawEditIds.has(d.approval_id)) && (
                      <textarea
                        class="textarea"
                        style="margin-top:8px;"
                        disabled={!editable || busy}
                        value={edit.bodyText}
                        onInput={(e) =>
                          updateEdit(d.approval_id, {
                            bodyText: (e.target as HTMLTextAreaElement).value,
                          })
                        }
                      />
                    )}
                  </div>
                ) : (
                  <div class="field">
                    <label>Nội dung văn bản (body_text)</label>
                    <textarea
                      class="textarea"
                      disabled={!editable || busy}
                      value={edit.bodyText}
                      onInput={(e) =>
                        updateEdit(d.approval_id, {
                          bodyText: (e.target as HTMLTextAreaElement).value,
                        })
                      }
                    />
                  </div>
                )}

                {d.attachments && d.attachments.length > 0 && (
                  <div style="margin:8px 0;">
                    <strong style="font-size:12px;">Đính kèm nháp ({d.attachments.length}):</strong>
                    <ul class="att-list">
                      {d.attachments.map((att, idx) => (
                        <li key={`${d.approval_id}-att-${idx}`} class="att-item">
                          <span>
                            {att.filename} <span class="muted">({att.mime_type})</span>
                          </span>
                          <span class="mono">{formatAttSize(att.size_bytes)}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {d.ceo_feedback_note && (
                  <div class="row-note" style="margin-bottom:8px;">
                    <strong>CEO Feedback:</strong> {d.ceo_feedback_note}
                  </div>
                )}

                {d.has_external_recipient && (
                  <div class="ext-warning" role="alert">
                    <div>
                      <strong>CẢNH BÁO NGƯỜI NHẬN NGOÀI:</strong> Nháp này có địa chỉ ngoài chuỗi
                      hoặc ngoài miền nội bộ. Vui lòng rà kỹ danh sách To/CC trước khi gửi.
                    </div>
                    {editable && (
                      <label>
                        <input
                          type="checkbox"
                          checked={edit.confirmExternal}
                          onChange={(e) =>
                            updateEdit(d.approval_id, {
                              confirmExternal: (e.target as HTMLInputElement).checked,
                            })
                          }
                        />
                        <span>Tôi xác nhận gửi tới người nhận ngoài (confirm_external_recipient)</span>
                      </label>
                    )}
                  </div>
                )}

                {editable && (
                  <div class="action-group" style="justify-content:space-between; margin-top:10px;">
                    <div class="action-group">
                      <input
                        type="text"
                        class="input"
                        placeholder={tr.feedbackPlaceholder}
                        disabled={busy}
                        value={dismissNotes[d.approval_id] ?? ''}
                        onInput={(e) =>
                          setDismissNotes((prev) => ({
                            ...prev,
                            [d.approval_id]: (e.target as HTMLInputElement).value,
                          }))
                        }
                      />
                      <button
                        type="button"
                        class="btn btn-danger btn-sm"
                        disabled={writeBlocked || busy}
                        onClick={() => void handleDismissSingle(d)}
                      >
                        {tr.dismissBtn}
                      </button>
                    </div>
                    <div class="action-group">
                      <button
                        type="button"
                        class="btn"
                        disabled={writeBlocked || busy || !dirty}
                        onClick={() => void handleSaveLocal(d)}
                      >
                        {tr.saveLocalBtn}
                      </button>
                      <button
                        type="button"
                        class="btn btn-primary"
                        disabled={
                          writeBlocked ||
                          busy ||
                          (d.has_external_recipient && !edit.confirmExternal)
                        }
                        onClick={() => void handleApproveSend(d)}
                      >
                        {busy ? 'Đang gửi...' : tr.approveSend}
                      </button>
                    </div>
                  </div>
                )}

                {d.gmail_sent_msg_id && (
                  <div class="muted" style="font-size:12px; margin-top:8px;">
                    Gmail Sent Message ID: <span class="mono">{d.gmail_sent_msg_id}</span>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
