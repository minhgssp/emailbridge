export type KillSwitchMode = 'normal' | 'read_only' | 'full_freeze';
export type OAuthMode = 'workspace_internal' | 'testing_7d';
export type SyncStatus = 'active' | 'backoff' | 'needs_reauth' | 'paused';
export type LabelType = 'system' | 'user';
export type AiPriority = 'P0' | 'P1' | 'P2' | 'P3';
export type ProposedAction = 'none' | 'archive' | 'trash';
export type TriageAction = 'archive' | 'trash' | 'dismiss_proposal';
export type DraftStatus =
  | 'pending_ceo'
  | 'approved_sending'
  | 'sent'
  | 'dismissed'
  | 'synced_externally';

export interface AuthLoginReq {
  passphrase: string;
}

export interface AuthSessionRes {
  authenticated: boolean;
  tailscale_user: string;
  csrf_token: string;
  expires_at: number;
}

export interface HealthDetailRes {
  status: string;
  kill_switch_mode?: KillSwitchMode;
  accounts_total?: number;
  needs_reauth_accounts?: string[];
  oldest_sync_age_secs?: number | null;
  last_backup_age_secs?: number | null;
  pending_ops_count?: number;
}

export interface AccountSummaryDto {
  account_id: string;
  email: string;
  oauth_mode: OAuthMode;
  sync_status: SyncStatus;
  last_sync_at: number | null;
  last_error_code: string | null;
  synced_messages_count?: number;
  synced_threads_count?: number;
  unread_threads_count?: number;
  synced_raw_size_bytes?: number;
  synced_text_size_bytes?: number;
  remote_messages_total?: number | null;
  remote_threads_total?: number | null;
  remote_profile_updated_at?: number | null;
  has_reconcile_checkpoint?: boolean;
}

export interface LocalStorageStatsDto {
  db_file_bytes: number;
  wal_file_bytes: number;
  shm_file_bytes: number;
  total_sqlite_bytes: number;
  sqlite_logical_bytes: number;
  sqlite_freelist_bytes: number;
}

export interface VaultTotalsDto {
  synced_messages_count: number;
  synced_threads_count: number;
  unread_threads_count: number;
  remote_messages_total: number | null;
  remote_threads_total: number | null;
  remote_accounts_known: number;
  synced_raw_size_bytes: number;
  synced_text_size_bytes: number;
  trash_proposed_threads: number;
  trash_proposed_raw_size_bytes: number;
  knowledge_labeled_threads: number;
}

export interface VaultStatsRes {
  accounts: AccountSummaryDto[];
  totals: VaultTotalsDto;
  storage: LocalStorageStatsDto;
}

export interface LabelDto {
  gmail_label_id: string;
  name: string;
  label_type: LabelType;
}

export interface ThreadListQuery {
  account_id?: string;
  label?: string;
  ai_priority?: AiPriority;
  proposed_action?: ProposedAction;
  q?: string;
  since?: number;
  note_prefix?: string;
  cursor?: string;
  limit?: number;
}

export interface ThreadSummaryDto {
  thread_pk: number;
  account_id: string;
  email: string;
  gmail_thread_id: string;
  gmail_web_url: string;
  subject: string;
  snippet: string;
  last_message_at: number;
  message_count: number;
  is_unread: boolean;
  is_starred: boolean;
  is_trashed: boolean;
  ai_priority: AiPriority | null;
  proposed_action: ProposedAction;
  ai_triage_note: string | null;
  total_size_bytes?: number;
  labels: LabelDto[];
}

export interface PagedThreadsRes {
  items: ThreadSummaryDto[];
  next_cursor: string | null;
  total_approx: number;
  total_size_bytes?: number;
}

export interface MessageTextDto {
  message_pk: number;
  gmail_msg_id: string;
  subject: string;
  from_addr: string;
  reply_to_addr: string | null;
  to_addrs: string[];
  cc_addrs: string[];
  sent_at: number;
  latest_text: string;
  quoted_text: string | null;
}

export interface AttachmentMetaDto {
  attachment_id: number;
  message_pk: number;
  filename: string;
  mime_type: string;
  size_bytes: number;
  is_inline: boolean;
}

export interface ThreadDetailRes {
  thread: ThreadSummaryDto;
  messages: MessageTextDto[];
  attachments: AttachmentMetaDto[];
}

export interface TriageItem {
  thread_pk: number;
  action: TriageAction;
}

export interface BatchTriageReq {
  items: TriageItem[];
}

export interface DraftApprovalDto {
  approval_id: string;
  account_id: string;
  thread_pk: number | null;
  gmail_draft_id: string;
  gmail_draft_message_id: string;
  subject: string;
  to_addrs: string[];
  cc_addrs: string[];
  body_text: string;
  has_external_recipient: boolean;
  status: DraftStatus;
  created_by: 'ai_agent' | 'ceo';
  gmail_sent_msg_id: string | null;
  updated_at: number;
}

export interface PatchDraftReq {
  subject?: string;
  to_addrs?: string[];
  cc_addrs?: string[];
  body_text?: string;
}

export interface BatchDismissReq {
  approval_ids: string[];
}

export interface ApproveSendReq {
  idempotency_key: string;
  subject?: string;
  to_addrs?: string[];
  cc_addrs?: string[];
  body_text?: string;
  confirm_external_recipient: boolean;
}

export interface SendReceiptDto {
  approval_id: string;
  gmail_sent_msg_id: string | null;
  sent_at: number;
}

export interface KillSwitchReq {
  mode: KillSwitchMode;
}

export interface SyncTriggerRes {
  started: boolean;
  accounts_queued: number;
}

export interface OAuthStartReq {
  account_id?: string;
  oauth_mode: OAuthMode;
  redirect_uri?: string;
}

export interface OAuthStartRes {
  account_id: string;
  auth_url: string;
  state: string;
  redirect_uri: string;
}

export interface OAuthCompleteReq {
  state: string;
  code: string;
}

export interface OAuthCompleteRes {
  account_id: string;
  email: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

// Strict in-memory CSRF token only (never persisted to localStorage/sessionStorage).
let csrfToken: string | null = null;
let onUnauthorizedHandler: (() => void) | null = null;

export function getCsrfToken(): string | null {
  return csrfToken;
}

export function clearCsrfToken(): void {
  csrfToken = null;
}

export function setOnUnauthorized(handler: (() => void) | null): void {
  onUnauthorizedHandler = handler;
}

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function request<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    skipAuthRedirect?: boolean;
  } = {},
): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (STATE_CHANGING_METHODS.has(method) && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    if (res.status === 401 && !options.skipAuthRedirect) {
      csrfToken = null;
      onUnauthorizedHandler?.();
    }
    const errObj =
      parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
    const msg =
      (errObj && typeof errObj.error === 'string' && errObj.error) ||
      (errObj && typeof errObj.message === 'string' && errObj.message) ||
      text ||
      `HTTP ${res.status}`;
    const code = errObj && typeof errObj.code === 'string' ? errObj.code : undefined;
    throw new ApiError(res.status, msg, code);
  }

  return parsed as T;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val !== undefined && val !== '') {
      sp.set(key, String(val));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

export const api = {
  async getSession(): Promise<AuthSessionRes> {
    const res = await request<AuthSessionRes>('/api/v1/auth/session', {
      method: 'GET',
      skipAuthRedirect: true,
    });
    csrfToken = res.authenticated && res.csrf_token ? res.csrf_token : null;
    return res;
  },

  async login(passphrase: string): Promise<AuthSessionRes> {
    const body: AuthLoginReq = { passphrase };
    const res = await request<AuthSessionRes>('/api/v1/auth/session', {
      method: 'POST',
      body,
      skipAuthRedirect: true,
    });
    csrfToken = res.authenticated && res.csrf_token ? res.csrf_token : null;
    return res;
  },

  async logout(): Promise<void> {
    try {
      await request<void>('/api/v1/auth/session', {
        method: 'DELETE',
        skipAuthRedirect: true,
      });
    } finally {
      csrfToken = null;
    }
  },

  async getHealth(): Promise<HealthDetailRes> {
    return request<HealthDetailRes>('/health', { skipAuthRedirect: true });
  },

  async listAccounts(): Promise<AccountSummaryDto[]> {
    return request<AccountSummaryDto[]>('/api/v1/accounts');
  },

  async startOAuth(payload: OAuthStartReq): Promise<OAuthStartRes> {
    return request<OAuthStartRes>('/api/v1/accounts/oauth/start', {
      method: 'POST',
      body: payload,
    });
  },

  async completeOAuth(
    accountId: string,
    payload: OAuthCompleteReq,
  ): Promise<OAuthCompleteRes> {
    const encoded = encodeURIComponent(accountId);
    return request<OAuthCompleteRes>(`/api/v1/accounts/${encoded}/oauth/complete`, {
      method: 'POST',
      body: payload,
    });
  },

  async triggerSync(accountId: string = 'all'): Promise<SyncTriggerRes> {
    const encoded = encodeURIComponent(accountId);
    return request<SyncTriggerRes>(`/api/v1/accounts/${encoded}/sync`, {
      method: 'POST',
      body: {},
    });
  },

  async setKillSwitch(mode: KillSwitchMode): Promise<{ mode?: KillSwitchMode } | void> {
    const body: KillSwitchReq = { mode };
    return request<{ mode?: KillSwitchMode } | void>('/api/v1/ops/kill-switch', {
      method: 'POST',
      body,
    });
  },

  async getStats(): Promise<VaultStatsRes> {
    return request<VaultStatsRes>('/api/v1/ops/stats');
  },

  async refreshStats(): Promise<VaultStatsRes> {
    return request<VaultStatsRes>('/api/v1/ops/stats/refresh', {
      method: 'POST',
      body: {},
    });
  },

  async listThreads(query: ThreadListQuery = {}): Promise<PagedThreadsRes> {
    const qs = buildQuery({
      account_id: query.account_id,
      label: query.label,
      ai_priority: query.ai_priority,
      proposed_action: query.proposed_action,
      q: query.q,
      since: query.since,
      note_prefix: query.note_prefix,
      needs_triage: query.needs_triage ? 'true' : undefined,
      triage_category: query.triage_category,
      sender_domain: query.sender_domain,
      ceo_review_status: query.ceo_review_status,
      due_before: query.due_before,
      cursor: query.cursor,
      limit: query.limit,
    });
    return request<PagedThreadsRes>(`/api/v1/threads${qs}`);
  },

  async getThreadDetail(threadPk: number): Promise<ThreadDetailRes> {
    return request<ThreadDetailRes>(`/api/v1/threads/${threadPk}`);
  },

  async batchTriage(items: TriageItem[]): Promise<number[] | { updated?: number[] }> {
    const body: BatchTriageReq = { items };
    return request<number[] | { updated?: number[] }>('/api/v1/threads/batch-triage', {
      method: 'POST',
      body,
    });
  },

  async ceoReviewThread(
    threadPk: number,
    status: CeoReviewStatus,
    feedbackNote?: string,
  ): Promise<{ updated: number; thread_pk: number; ceo_review_status: CeoReviewStatus }> {
    const body: CeoReviewReq = {
      status,
      feedback_note: feedbackNote?.trim() ? feedbackNote.trim() : undefined,
    };
    return request(`/api/v1/threads/${threadPk}/ceo-review`, {
      method: 'POST',
      body,
    });
  },

  async getCapabilities(): Promise<CapabilitiesRes> {
    return request<CapabilitiesRes>('/api/v1/ops/capabilities');
  },

  async listLabels(accountId: string): Promise<LabelDto[]> {
    return request<LabelDto[]>(`/api/v1/accounts/${encodeURIComponent(accountId)}/labels`);
  },

  async createLabel(accountId: string, name: string): Promise<LabelDto> {
    return request<LabelDto>(`/api/v1/accounts/${encodeURIComponent(accountId)}/labels`, {
      method: 'POST',
      body: { name },
    });
  },

  async renameLabel(accountId: string, labelId: string, name: string): Promise<LabelDto> {
    return request<LabelDto>(
      `/api/v1/accounts/${encodeURIComponent(accountId)}/labels/${encodeURIComponent(labelId)}`,
      {
        method: 'PATCH',
        body: { name },
      },
    );
  },

  async getAuditLog(params?: {
    actor_role?: string;
    status?: string;
    limit?: number;
  }): Promise<AgentActionLogDto[]> {
    const qs = buildQuery({
      actor_role: params?.actor_role,
      status: params?.status,
      limit: params?.limit,
    });
    return request<AgentActionLogDto[]>(`/api/v1/ops/audit-log${qs}`);
  },

  async getFeedback(limit = 50): Promise<FeedbackItemDto[]> {
    const qs = buildQuery({ limit });
    return request<FeedbackItemDto[]>(`/api/v1/ops/feedback${qs}`);
  },

  async listTopSenders(params?: {
    account_id?: string;
    domain?: string;
    limit?: number;
  }): Promise<TopSenderStatDto[]> {
    const qs = buildQuery({
      account_id: params?.account_id,
      domain: params?.domain,
      limit: params?.limit,
    });
    return request<TopSenderStatDto[]>(`/api/v1/ops/senders/top${qs}`);
  },

  async listSenderProfiles(accountId?: string): Promise<SenderProfileDto[]> {
    const qs = buildQuery({ account_id: accountId });
    return request<SenderProfileDto[]>(`/api/v1/senders/profiles${qs}`);
  },

  async upsertSenderProfile(req: UpsertSenderProfileReq): Promise<SenderProfileDto> {
    return request<SenderProfileDto>('/api/v1/senders/profiles', {
      method: 'PUT',
      body: req,
    });
  },

  async listDrafts(status?: DraftStatus): Promise<DraftApprovalDto[]> {
    const qs = buildQuery({ status });
    return request<DraftApprovalDto[]>(`/api/v1/drafts${qs}`);
  },

  async getDraft(approvalId: string): Promise<DraftApprovalDto> {
    return request<DraftApprovalDto>(`/api/v1/drafts/${encodeURIComponent(approvalId)}`);
  },

  async patchDraft(approvalId: string, patch: PatchDraftReq): Promise<DraftApprovalDto> {
    const encoded = encodeURIComponent(approvalId);
    return request<DraftApprovalDto>(`/api/v1/drafts/${encoded}`, {
      method: 'PATCH',
      body: patch,
    });
  },

  async dismissDraft(approvalId: string, ceoFeedbackNote?: string): Promise<{ dismissed: number }> {
    const encoded = encodeURIComponent(approvalId);
    return request<{ dismissed: number }>(`/api/v1/drafts/${encoded}/dismiss`, {
      method: 'POST',
      body: ceoFeedbackNote?.trim()
        ? { ceo_feedback_note: ceoFeedbackNote.trim() }
        : {},
    });
  },

  async batchDismissDrafts(
    approvalIds: string[],
    ceoFeedbackNote?: string,
  ): Promise<number | { dismissed?: number }> {
    const body: BatchDismissReq = {
      approval_ids: approvalIds,
      ceo_feedback_note: ceoFeedbackNote?.trim() ? ceoFeedbackNote.trim() : undefined,
    };
    return request<number | { dismissed?: number }>('/api/v1/drafts/batch-dismiss', {
      method: 'POST',
      body,
    });
  },

  async approveSendDraft(
    approvalId: string,
    payload: ApproveSendReq,
  ): Promise<SendReceiptDto> {
    const encoded = encodeURIComponent(approvalId);
    return request<SendReceiptDto>(`/api/v1/drafts/${encoded}/approve-send`, {
      method: 'POST',
      body: payload,
    });
  },

  async listSendPolicies(accountId?: string): Promise<ActiveSendPoliciesRes> {
    const qs = buildQuery({ account_id: accountId });
    return request<ActiveSendPoliciesRes>(`/api/v1/ops/send-policies${qs}`, {
      method: 'GET',
    });
  },

  async createSendPolicy(payload: CreateSendPolicyRuleReq): Promise<SendPolicyRuleDto> {
    return request<SendPolicyRuleDto>('/api/v1/ops/send-policies', {
      method: 'POST',
      body: payload,
    });
  },

  async updateSendPolicy(
    ruleId: string,
    payload: UpdateSendPolicyRuleReq,
  ): Promise<SendPolicyRuleDto> {
    const encoded = encodeURIComponent(ruleId);
    return request<SendPolicyRuleDto>(`/api/v1/ops/send-policies/${encoded}`, {
      method: 'PATCH',
      body: payload,
    });
  },

  async deleteSendPolicy(ruleId: string): Promise<{ deleted: boolean; rule_id: string }> {
    const encoded = encodeURIComponent(ruleId);
    return request<{ deleted: boolean; rule_id: string }>(`/api/v1/ops/send-policies/${encoded}`, {
      method: 'DELETE',
    });
  },

  async setChatConfirmEnabled(enabled: boolean): Promise<{ enabled: boolean }> {
    return request<{ enabled: boolean }>('/api/v1/ops/send-policies/chat-confirm', {
      method: 'PUT',
      body: { enabled },
    });
  },
};

export type TriageCategory = 'knowledge' | 'newsletter' | 'action' | 'trash' | 'archive' | 'other';
export type CeoReviewStatus = 'unreviewed' | 'approved' | 'rejected';
export type DraftBodyFormat = 'plain' | 'markdown';
export type DraftKind = 'new_or_reply' | 'reply_all' | 'forward';
export type SenderClassification =
  | 'vip'
  | 'colleague'
  | 'vendor'
  | 'newsletter'
  | 'promo_spam'
  | 'automated';

export interface DraftAttachmentRef {
  upload_id?: string | null;
  filename: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
}

export interface CapabilitiesRes {
  api_version: string;
  schema_version: number;
  phase: string;
  commands: string[];
  limits: Record<string, unknown>;
}

export interface LabelDto {
  gmail_label_id: string;
  name: string;
  label_type: 'system' | 'user';
}

export interface SenderProfileDto {
  profile_id: string;
  account_id: string;
  match_kind: 'email' | 'domain';
  match_value: string;
  classification: SenderClassification;
  default_priority?: AiPriority | null;
  default_proposed_action?: ProposedAction | null;
  notes: string;
  updated_by: string;
  updated_at: number;
}

export interface UpsertSenderProfileReq {
  account_id: string;
  match_kind: 'email' | 'domain';
  match_value: string;
  classification: SenderClassification;
  default_priority?: AiPriority | null;
  default_proposed_action?: ProposedAction | null;
  notes: string;
}

export interface TopSenderStatDto {
  account_id: string;
  sender_email: string;
  sender_domain: string;
  message_count: number;
  thread_count: number;
  total_raw_bytes: number;
  last_sent_at: number;
}

export interface AgentActionLogDto {
  action_id: number;
  actor_role: string;
  command: string;
  account_id?: string | null;
  target_type: string;
  target_id: string;
  summary: string;
  rationale: string;
  diff_json: unknown;
  status: string;
  created_at: number;
}

export interface FeedbackItemDto {
  item_kind: string;
  id: string;
  account_id: string;
  title: string;
  ceo_review_status: string;
  ceo_feedback_note?: string | null;
  updated_at: number;
}

export interface CeoReviewReq {
  status: CeoReviewStatus;
  feedback_note?: string;
}

export interface ThreadSummaryDto {
  triage_category?: TriageCategory | null;
  ai_summary?: string | null;
  ai_rationale?: string | null;
  ai_confidence?: number | null;
  action_due_at?: number | null;
  ai_triaged_msg_at?: number | null;
  last_sender_email?: string | null;
  last_sender_domain?: string | null;
  ceo_review_status?: CeoReviewStatus;
  ceo_feedback_note?: string | null;
}

export interface ThreadListQuery {
  needs_triage?: boolean;
  triage_category?: TriageCategory;
  sender_domain?: string;
  ceo_review_status?: CeoReviewStatus;
  due_before?: number;
}

export type SendPolicyRoute =
  | 'ceo_web'
  | 'scheduled_profile'
  | 'whitelist'
  | 'chat_confirm_standard';

export type SendPolicyRuleKind =
  | 'scheduled_profile'
  | 'whitelist_email'
  | 'whitelist_domain';

export interface PolicyEligibilityDto {
  whitelist_eligible: boolean;
  matching_rule_ids: string[];
  unmatched_recipients: string[];
  chat_confirm_eligible: boolean;
  chat_confirm_blocked_reason?: string | null;
  account_hourly_remaining: number;
  chat_confirm_hourly_remaining: number;
}

export interface SendPolicyRuleDto {
  rule_id: string;
  account_id: string;
  rule_kind: SendPolicyRuleKind;
  pattern_or_slug: string;
  locked_to: string[];
  max_per_hour: number;
  max_per_day: number;
  enabled: boolean;
  created_by_ceo: string;
  created_at: number;
  updated_at: number;
}

export interface ActiveSendPoliciesRes {
  chat_confirm_enabled: boolean;
  account_max_per_hour: number;
  chat_confirm_max_per_hour: number;
  rules: SendPolicyRuleDto[];
}

export interface CreateSendPolicyRuleReq {
  account_id: string;
  rule_kind: SendPolicyRuleKind;
  pattern_or_slug: string;
  locked_to?: string[];
  max_per_hour?: number;
  max_per_day?: number;
  enabled?: boolean;
}

export interface UpdateSendPolicyRuleReq {
  pattern_or_slug?: string;
  locked_to?: string[];
  max_per_hour?: number;
  max_per_day?: number;
  enabled?: boolean;
}

export interface DraftApprovalDto {
  body_format?: DraftBodyFormat;
  body_html?: string | null;
  attachments?: DraftAttachmentRef[];
  draft_kind?: DraftKind;
  source_message_pk?: number | null;
  ceo_feedback_note?: string | null;
  send_policy_route?: SendPolicyRoute | null;
  policy_eligibility?: PolicyEligibilityDto | null;
}

export interface BatchDismissReq {
  ceo_feedback_note?: string | null;
}
