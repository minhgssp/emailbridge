import { useCallback, useEffect, useState } from 'preact/hooks';
import {
  AccountSummaryDto,
  AgentActionLogDto,
  ApiError,
  FeedbackItemDto,
  api,
} from '../api';
import { Lang } from '../i18n';

interface AuditFeedProps {
  accounts: AccountSummaryDto[];
  lang?: Lang;
}

function formatEpoch(sec: number): string {
  if (!sec) return '—';
  return new Date(sec * 1000).toLocaleString('vi-VN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function AuditFeed({ accounts, lang = 'vi' }: AuditFeedProps) {
  const [logs, setLogs] = useState<AgentActionLogDto[]>([]);
  const [feedback, setFeedback] = useState<FeedbackItemDto[]>([]);
  const [actorFilter, setActorFilter] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const accountEmailById = new Map(accounts.map((a) => [a.account_id, a.email]));

  const loadData = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [auditRes, fbRes] = await Promise.all([
        api.getAuditLog({
          actor_role: actorFilter || undefined,
          status: statusFilter.trim() || undefined,
          limit: 60,
        }),
        api.getFeedback(40),
      ]);
      setLogs(auditRes);
      setFeedback(fbRes);
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setErrorMsg(msg);
    } finally {
      setLoading(false);
    }
  }, [actorFilter, statusFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  return (
    <section>
      <div class="card toolbar">
        <div class="filter-group">
          <strong>{lang === 'en' ? 'AI & CEO Audit Trail' : 'Nhật Ký Hoạt Động AI & CEO'}</strong>
          <select
            class="select"
            aria-label={lang === 'en' ? 'Filter by actor' : 'Lọc theo vai trò'}
            value={actorFilter}
            onChange={(e) => setActorFilter((e.target as HTMLSelectElement).value)}
          >
            <option value="">{lang === 'en' ? 'All actors' : 'Mọi vai trò'}</option>
            <option value="ai_agent">ai_agent</option>
            <option value="ceo">ceo</option>
          </select>

          <input
            type="text"
            class="input"
            placeholder={lang === 'en' ? 'Status (ok, error...)' : 'Trạng thái (ok, error...)'}
            value={statusFilter}
            onInput={(e) => setStatusFilter((e.target as HTMLInputElement).value)}
          />
        </div>

        <div class="action-group">
          <button type="button" class="btn btn-sm" disabled={loading} onClick={() => void loadData()}>
            {loading ? (lang === 'en' ? 'Loading...' : 'Đang tải...') : lang === 'en' ? 'Refresh' : 'Làm mới'}
          </button>
        </div>
      </div>

      {errorMsg && (
        <div class="banner banner-error">
          <span>{errorMsg}</span>
          <button type="button" class="btn btn-sm" onClick={() => setErrorMsg(null)}>
            ✕
          </button>
        </div>
      )}

      {feedback.length > 0 && (
        <div class="card" style="margin-bottom:12px;">
          <h3 style="margin:0 0 8px; font-size:14px;">
            {lang === 'en'
              ? `Recent CEO Feedback Notes (${feedback.length})`
              : `Ghi Chú Phản Hồi CEO Cho AI Học (${feedback.length})`}
          </h3>
          <div class="feedback-list">
            {feedback.map((fb, idx) => (
              <div key={`${fb.item_kind}-${fb.id}-${idx}`} class="feedback-item">
                <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                  <span class="badge badge-p1">{fb.item_kind}</span>
                  <span class="badge badge-none">{fb.ceo_review_status}</span>
                  <span class="mono">{fb.id}</span>
                  <span class="muted" style="font-size:12px;">
                    {accountEmailById.get(fb.account_id) ?? fb.account_id} · {formatEpoch(fb.updated_at)}
                  </span>
                </div>
                {fb.title && <div style="margin-top:4px; font-weight:600; font-size:12px;">{fb.title}</div>}
                <div style="margin-top:2px; font-size:13px;">{fb.ceo_feedback_note || '—'}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{lang === 'en' ? 'Time / Actor' : 'Thời gian / Vai trò'}</th>
              <th>{lang === 'en' ? 'Command & Target' : 'Lệnh & Đối tượng'}</th>
              <th>{lang === 'en' ? 'Summary & Rationale' : 'Tóm tắt & Lý do'}</th>
              <th>{lang === 'en' ? 'Status' : 'Trạng thái'}</th>
            </tr>
          </thead>
          <tbody>
            {logs.length === 0 ? (
              <tr>
                <td colSpan={4} class="muted">
                  {loading
                    ? lang === 'en'
                      ? 'Loading audit log...'
                      : 'Đang tải nhật ký...'
                    : lang === 'en'
                      ? 'No audit events recorded yet.'
                      : 'Chưa có nhật ký thao tác nào.'}
                </td>
              </tr>
            ) : (
              logs.map((entry) => (
                <tr key={entry.action_id}>
                  <td>
                    <div style="font-size:12px;">{formatEpoch(entry.created_at)}</div>
                    <span
                      class={`badge ${entry.actor_role === 'ceo' ? 'badge-ks-normal' : 'badge-p2'}`}
                    >
                      {entry.actor_role}
                    </span>
                  </td>
                  <td>
                    <div>
                      <strong>{entry.command}</strong>
                    </div>
                    <div class="muted mono" style="font-size:11px;">
                      {entry.target_type}:{entry.target_id}
                    </div>
                    {entry.account_id && (
                      <div class="muted" style="font-size:11px;">
                        {accountEmailById.get(entry.account_id) ?? entry.account_id}
                      </div>
                    )}
                  </td>
                  <td>
                    <div style="font-size:13px;">{entry.summary || '—'}</div>
                    {entry.rationale && (
                      <div class="muted" style="font-size:12px; margin-top:2px;">
                        {entry.rationale}
                      </div>
                    )}
                  </td>
                  <td>
                    <span class={`badge ${entry.status === 'ok' ? 'badge-ks-normal' : 'badge-p0'}`}>
                      {entry.status}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
