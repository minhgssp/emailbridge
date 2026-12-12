import { useCallback, useEffect, useState } from 'preact/hooks';
import {
  AccountSummaryDto,
  AiPriority,
  ApiError,
  LabelDto,
  ProposedAction,
  SendPolicyRuleDto,
  SendPolicyRuleKind,
  SenderClassification,
  SenderProfileDto,
  TopSenderStatDto,
  api,
} from '../api';
import { Lang } from '../i18n';

interface SenderProfilesPanelProps {
  accounts: AccountSummaryDto[];
  writeBlocked: boolean;
  onOpenConnect: () => void;
  lang?: Lang;
}

const CLASSIFICATIONS: SenderClassification[] = [
  'vip',
  'colleague',
  'vendor',
  'newsletter',
  'promo_spam',
  'automated',
];

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function SenderProfilesPanel({
  accounts,
  writeBlocked,
  onOpenConnect,
  lang = 'vi',
}: SenderProfilesPanelProps) {
  const [selectedAccount, setSelectedAccount] = useState<string>(accounts[0]?.account_id ?? '');
  const [topSenders, setTopSenders] = useState<TopSenderStatDto[]>([]);
  const [profiles, setProfiles] = useState<SenderProfileDto[]>([]);
  const [labels, setLabels] = useState<LabelDto[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const [matchKind, setMatchKind] = useState<'email' | 'domain'>('domain');
  const [matchValue, setMatchValue] = useState<string>('');
  const [classification, setClassification] = useState<SenderClassification>('vip');
  const [defPriority, setDefPriority] = useState<AiPriority | ''>('');
  const [defProposed, setDefProposed] = useState<ProposedAction | ''>('');
  const [notes, setNotes] = useState<string>('');

  const [newLabelName, setNewLabelName] = useState<string>('');
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameText, setRenameText] = useState<string>('');

  const [policyRules, setPolicyRules] = useState<SendPolicyRuleDto[]>([]);
  const [chatConfirmEnabled, setChatConfirmEnabled] = useState<boolean>(false);
  const [policyKind, setPolicyKind] = useState<SendPolicyRuleKind>('whitelist_domain');
  const [policyPattern, setPolicyPattern] = useState<string>('');
  const [policyLockedTo, setPolicyLockedTo] = useState<string>('');
  const [policyMaxHour, setPolicyMaxHour] = useState<number>(30);
  const [policyMaxDay, setPolicyMaxDay] = useState<number>(50);

  useEffect(() => {
    if (!selectedAccount && accounts.length > 0) {
      setSelectedAccount(accounts[0].account_id);
    }
  }, [accounts, selectedAccount]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const accFilter = selectedAccount || undefined;
      const [topRes, profRes, lblRes, polRes] = await Promise.all([
        api.listTopSenders({ account_id: accFilter, limit: 25 }),
        api.listSenderProfiles(accFilter),
        selectedAccount ? api.listLabels(selectedAccount) : Promise.resolve([]),
        api.listSendPolicies(accFilter).catch(() => null),
      ]);
      setTopSenders(topRes);
      setProfiles(profRes);
      setLabels(lblRes);
      if (polRes) {
        setPolicyRules(polRes.rules);
        setChatConfirmEnabled(polRes.chat_confirm_enabled);
      }
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setLoading(false);
    }
  }, [selectedAccount]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveProfile = async (
    kind: 'email' | 'domain',
    val: string,
    cls: SenderClassification,
    prio: AiPriority | '' = defPriority,
    prop: ProposedAction | '' = defProposed,
    noteText = notes,
  ) => {
    const accId = selectedAccount || accounts[0]?.account_id;
    if (!accId || !val.trim()) return;
    setBusy(true);
    setStatusMsg(null);
    try {
      await api.upsertSenderProfile({
        account_id: accId,
        match_kind: kind,
        match_value: val.trim(),
        classification: cls,
        default_priority: prio || undefined,
        default_proposed_action: prop || undefined,
        notes: noteText.trim(),
      });
      setStatusMsg({
        kind: 'ok',
        text: `${lang === 'en' ? 'Saved sender rule' : 'Đã lưu hồ sơ người gửi'}: ${val.trim()} -> ${cls}`,
      });
      setMatchValue('');
      setNotes('');
      await loadAll();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleCreateLabel = async (e: Event) => {
    e.preventDefault();
    if (!selectedAccount || !newLabelName.trim()) return;
    setBusy(true);
    setStatusMsg(null);
    try {
      const created = await api.createLabel(selectedAccount, newLabelName.trim());
      setNewLabelName('');
      setStatusMsg({
        kind: 'ok',
        text: `${lang === 'en' ? 'Created user label' : 'Đã tạo nhãn'}: ${created.name}`,
      });
      await loadAll();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleRenameLabel = async (labelId: string) => {
    if (!selectedAccount || !renameText.trim()) return;
    setBusy(true);
    setStatusMsg(null);
    try {
      const updated = await api.renameLabel(selectedAccount, labelId, renameText.trim());
      setRenamingId(null);
      setRenameText('');
      setStatusMsg({
        kind: 'ok',
        text: `${lang === 'en' ? 'Renamed label to' : 'Đã đổi tên nhãn thành'}: ${updated.name}`,
      });
      await loadAll();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleCreatePolicyRule = async (e: Event) => {
    e.preventDefault();
    const accId = selectedAccount || accounts[0]?.account_id;
    if (!accId || !policyPattern.trim()) return;
    setBusy(true);
    setStatusMsg(null);
    try {
      const locked = policyLockedTo
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      await api.createSendPolicy({
        account_id: accId,
        rule_kind: policyKind,
        pattern_or_slug: policyPattern.trim(),
        locked_to: policyKind === 'scheduled_profile' ? locked : [],
        max_per_hour: policyMaxHour,
        max_per_day: policyMaxDay,
        enabled: true,
      });
      setPolicyPattern('');
      setPolicyLockedTo('');
      setStatusMsg({
        kind: 'ok',
        text: lang === 'en' ? 'Created send policy rule.' : 'Đã tạo quy tắc gửi tự động.',
      });
      await loadAll();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleTogglePolicyRule = async (rule: SendPolicyRuleDto) => {
    setBusy(true);
    setStatusMsg(null);
    try {
      await api.updateSendPolicy(rule.rule_id, { enabled: !rule.enabled });
      await loadAll();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleDeletePolicyRule = async (ruleId: string) => {
    setBusy(true);
    setStatusMsg(null);
    try {
      await api.deleteSendPolicy(ruleId);
      setStatusMsg({
        kind: 'ok',
        text: lang === 'en' ? 'Deleted send policy rule.' : 'Đã xóa quy tắc gửi tự động.',
      });
      await loadAll();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleToggleChatConfirm = async () => {
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await api.setChatConfirmEnabled(!chatConfirmEnabled);
      setChatConfirmEnabled(res.enabled);
      setStatusMsg({
        kind: 'ok',
        text: `chat_confirm_standard = ${res.enabled ? 'ON' : 'OFF'}`,
      });
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setStatusMsg({ kind: 'error', text: msg });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <div class="card toolbar">
        <div class="filter-group">
          <strong>{lang === 'en' ? 'Account Scope' : 'Phạm vi tài khoản'}</strong>
          <select
            class="select"
            aria-label="Account scope"
            value={selectedAccount}
            onChange={(e) => setSelectedAccount((e.target as HTMLSelectElement).value)}
          >
            {accounts.map((acc) => (
              <option key={acc.account_id} value={acc.account_id}>
                {acc.email} [{acc.sync_status}]
              </option>
            ))}
          </select>
        </div>

        <div class="action-group">
          <button type="button" class="btn btn-sm" disabled={loading} onClick={() => void loadAll()}>
            {lang === 'en' ? 'Refresh' : 'Làm mới'}
          </button>
          <button type="button" class="btn btn-primary btn-sm" onClick={onOpenConnect}>
            {lang === 'en' ? '+ Connect Gmail Account' : '+ Kết nối Gmail'}
          </button>
        </div>
      </div>

      {statusMsg && (
        <div class={`banner ${statusMsg.kind === 'error' ? 'banner-error' : 'banner-ok'}`}>
          <span>{statusMsg.text}</span>
          <button type="button" class="btn btn-sm" onClick={() => setStatusMsg(null)}>
            ✕
          </button>
        </div>
      )}

      <div class="card" style="margin-bottom:12px;">
        <h3 style="margin:0 0 10px; font-size:14px;">
          {lang === 'en' ? 'Upsert Sender / Domain Rule' : 'Thiết Lập Hồ Sơ Người Gửi / Miền'}
        </h3>
        <form
          class="filter-group"
          onSubmit={(e) => {
            e.preventDefault();
            void handleSaveProfile(matchKind, matchValue, classification);
          }}
        >
          <select
            class="select"
            value={matchKind}
            onChange={(e) => setMatchKind((e.target as HTMLSelectElement).value as 'email' | 'domain')}
          >
            <option value="domain">domain</option>
            <option value="email">email</option>
          </select>
          <input
            type="text"
            class="input"
            placeholder="partner.com / vip@company.com"
            value={matchValue}
            onInput={(e) => setMatchValue((e.target as HTMLInputElement).value)}
            required
          />
          <select
            class="select"
            value={classification}
            onChange={(e) =>
              setClassification((e.target as HTMLSelectElement).value as SenderClassification)
            }
          >
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
          <select
            class="select"
            value={defPriority}
            onChange={(e) => setDefPriority((e.target as HTMLSelectElement).value as AiPriority | '')}
          >
            <option value="">{lang === 'en' ? 'Default Priority' : 'Priority mặc định'}</option>
            <option value="P0">P0</option>
            <option value="P1">P1</option>
            <option value="P2">P2</option>
            <option value="P3">P3</option>
          </select>
          <select
            class="select"
            value={defProposed}
            onChange={(e) =>
              setDefProposed((e.target as HTMLSelectElement).value as ProposedAction | '')
            }
          >
            <option value="">{lang === 'en' ? 'Default Action' : 'Hành động mặc định'}</option>
            <option value="none">none</option>
            <option value="archive">archive</option>
            <option value="trash">trash</option>
          </select>
          <input
            type="text"
            class="input"
            placeholder={lang === 'en' ? 'Notes...' : 'Ghi chú...'}
            value={notes}
            onInput={(e) => setNotes((e.target as HTMLInputElement).value)}
          />
          <button
            type="submit"
            class="btn btn-primary"
            disabled={writeBlocked || busy || !selectedAccount || !matchValue.trim()}
          >
            {lang === 'en' ? 'Save Profile' : 'Lưu Hồ Sơ'}
          </button>
        </form>

        {profiles.length > 0 && (
          <div class="table-wrap" style="margin-top:12px;">
            <table>
              <thead>
                <tr>
                  <th>{lang === 'en' ? 'Rule' : 'Quy tắc'}</th>
                  <th>{lang === 'en' ? 'Class' : 'Nhóm'}</th>
                  <th>{lang === 'en' ? 'Defaults' : 'Mặc định'}</th>
                  <th>{lang === 'en' ? 'Notes' : 'Ghi chú'}</th>
                </tr>
              </thead>
              <tbody>
                {profiles.map((p) => (
                  <tr key={p.profile_id}>
                    <td class="mono">
                      {p.match_kind}: {p.match_value}
                    </td>
                    <td>
                      <span class="badge badge-p2">{p.classification}</span>
                    </td>
                    <td>
                      {p.default_priority || '-'} / {p.default_proposed_action || '-'}
                    </td>
                    <td class="muted">{p.notes || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div class="card" style="margin-bottom:12px;">
        <h3 style="margin:0 0 10px; font-size:14px;">
          {lang === 'en'
            ? `Top Senders by Volume (${topSenders.length})`
            : `Người Gửi Nhiều Nhất (${topSenders.length})`}
        </h3>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Sender</th>
                <th>Threads (Unread)</th>
                <th>Size</th>
                <th>{lang === 'en' ? 'Quick Rule' : 'Gắn nhanh'}</th>
              </tr>
            </thead>
            <tbody>
              {topSenders.length === 0 ? (
                <tr>
                  <td colSpan={4} class="muted">
                    {lang === 'en' ? 'No sender stats yet.' : 'Chưa có thống kê người gửi.'}
                  </td>
                </tr>
              ) : (
                topSenders.map((s) => (
                  <tr key={`${s.account_id}-${s.sender_email}`}>
                    <td>
                      <div style="font-weight:600; font-size:13px;">{s.sender_email}</div>
                      <div class="muted mono" style="font-size:11px;">
                        @{s.sender_domain}
                      </div>
                    </td>
                    <td>
                      {s.thread_count} threads ({s.message_count} msgs)
                    </td>
                    <td class="mono">{formatBytes(s.total_raw_bytes)}</td>
                    <td>
                      <div style="display:flex; gap:4px; flex-wrap:wrap;">
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={writeBlocked || busy}
                          onClick={() => void handleSaveProfile('domain', s.sender_domain, 'vip', 'P0', 'none', 'VIP')}
                        >
                          VIP
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={writeBlocked || busy}
                          onClick={() =>
                            void handleSaveProfile('domain', s.sender_domain, 'newsletter', 'P3', 'archive', '')
                          }
                        >
                          Newsletter
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          disabled={writeBlocked || busy}
                          onClick={() =>
                            void handleSaveProfile('domain', s.sender_domain, 'promo_spam', 'P3', 'trash', '')
                          }
                        >
                          Promo
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="toolbar" style="margin-bottom:8px;">
          <h3 style="margin:0; font-size:14px;">
            {lang === 'en' ? `User Labels (${labels.length})` : `Quản Lý Nhãn Tài Khoản (${labels.length})`}
          </h3>
          <form class="filter-group" onSubmit={handleCreateLabel}>
            <input
              type="text"
              class="input"
              placeholder={lang === 'en' ? 'New user label name...' : 'Tên nhãn mới...'}
              value={newLabelName}
              onInput={(e) => setNewLabelName((e.target as HTMLInputElement).value)}
            />
            <button
              type="submit"
              class="btn btn-sm btn-primary"
              disabled={writeBlocked || busy || !selectedAccount || !newLabelName.trim()}
            >
              {lang === 'en' ? 'Create Label' : 'Tạo nhãn'}
            </button>
          </form>
        </div>

        <div style="display:flex; flex-wrap:wrap; gap:8px;">
          {labels
            .filter((lb) => lb.label_type === 'user')
            .map((lb) => (
              <div key={lb.gmail_label_id} class="label-manage-chip">
                {renamingId === lb.gmail_label_id ? (
                  <span style="display:inline-flex; gap:4px; align-items:center;">
                    <input
                      type="text"
                      class="input"
                      style="padding:2px 6px; width:140px;"
                      value={renameText}
                      onInput={(e) => setRenameText((e.target as HTMLInputElement).value)}
                    />
                    <button
                      type="button"
                      class="btn btn-sm btn-primary"
                      disabled={writeBlocked || busy}
                      onClick={() => void handleRenameLabel(lb.gmail_label_id)}
                    >
                      OK
                    </button>
                    <button
                      type="button"
                      class="btn btn-sm"
                      onClick={() => setRenamingId(null)}
                    >
                      ✕
                    </button>
                  </span>
                ) : (
                  <span style="display:inline-flex; gap:6px; align-items:center;">
                    <strong>{lb.name}</strong>
                    <span class="muted mono" style="font-size:11px;">
                      {lb.gmail_label_id}
                    </span>
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={writeBlocked || busy}
                      onClick={() => {
                        setRenamingId(lb.gmail_label_id);
                        setRenameText(lb.name);
                      }}
                    >
                      ✎
                    </button>
                  </span>
                )}
              </div>
            ))}
        </div>
      </div>

      <div class="card">
        <div class="toolbar" style="margin-bottom:10px;">
          <h3 style="margin:0; font-size:14px;">
            {lang === 'en'
              ? `CEO Send Policy Rules (${policyRules.length})`
              : `Chính Sách Gửi Tự Động Của CEO (${policyRules.length})`}
          </h3>
          <button
            type="button"
            class={`btn btn-sm ${chatConfirmEnabled ? 'btn-primary' : ''}`}
            disabled={writeBlocked || busy}
            onClick={() => void handleToggleChatConfirm()}
          >
            chat_confirm_standard (5/h): {chatConfirmEnabled ? 'ON' : 'OFF'}
          </button>
        </div>

        <form
          onSubmit={handleCreatePolicyRule}
          style="display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:8px; margin-bottom:12px;"
        >
          <select
            class="select"
            aria-label="Policy rule kind"
            value={policyKind}
            onChange={(e) => setPolicyKind((e.target as HTMLSelectElement).value as SendPolicyRuleKind)}
          >
            <option value="whitelist_domain">whitelist_domain</option>
            <option value="whitelist_email">whitelist_email</option>
            <option value="scheduled_profile">scheduled_profile</option>
          </select>
          <input
            type="text"
            class="input"
            placeholder={policyKind === 'scheduled_profile' ? 'profile slug...' : 'domain or email...'}
            value={policyPattern}
            onInput={(e) => setPolicyPattern((e.target as HTMLInputElement).value)}
          />
          {policyKind === 'scheduled_profile' && (
            <input
              type="text"
              class="input"
              placeholder="locked_to (comma emails)..."
              value={policyLockedTo}
              onInput={(e) => setPolicyLockedTo((e.target as HTMLInputElement).value)}
            />
          )}
          <input
            type="number"
            class="input"
            min={1}
            max={200}
            aria-label="Max per hour"
            value={policyMaxHour}
            onInput={(e) => setPolicyMaxHour(Number((e.target as HTMLInputElement).value) || 30)}
          />
          <input
            type="number"
            class="input"
            min={1}
            max={1000}
            aria-label="Max per day"
            value={policyMaxDay}
            onInput={(e) => setPolicyMaxDay(Number((e.target as HTMLInputElement).value) || 50)}
          />
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            disabled={writeBlocked || busy || !selectedAccount || !policyPattern.trim()}
          >
            {lang === 'en' ? '+ Add Policy Rule' : '+ Thêm Quy Tắc Gửi'}
          </button>
        </form>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Kind</th>
                <th>Pattern / Slug</th>
                <th>Locked To</th>
                <th>Limits (h / d)</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {policyRules.length === 0 ? (
                <tr>
                  <td colSpan={6} class="muted">
                    {lang === 'en'
                      ? 'No send policy rules configured.'
                      : 'Chưa cấu hình quy tắc gửi tự động (mặc định duyệt tay 100%).'}
                  </td>
                </tr>
              ) : (
                policyRules.map((rule) => (
                  <tr key={rule.rule_id}>
                    <td>
                      <span class="badge badge-p2">{rule.rule_kind}</span>
                    </td>
                    <td class="mono">{rule.pattern_or_slug}</td>
                    <td class="mono" style="font-size:12px;">
                      {rule.locked_to.length > 0 ? rule.locked_to.join(', ') : '—'}
                    </td>
                    <td class="mono">
                      {rule.max_per_hour} / {rule.max_per_day}
                    </td>
                    <td>
                      <span class={`badge ${rule.enabled ? 'badge-ks-normal' : 'badge-none'}`}>
                        {rule.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </td>
                    <td>
                      <div style="display:flex; gap:4px;">
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={writeBlocked || busy}
                          onClick={() => void handleTogglePolicyRule(rule)}
                        >
                          {rule.enabled ? 'Pause' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          disabled={writeBlocked || busy}
                          onClick={() => void handleDeletePolicyRule(rule.rule_id)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
