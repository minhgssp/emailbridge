import { useState } from 'preact/hooks';
import {
  AccountSummaryDto,
  ApiError,
  OAuthCompleteRes,
  OAuthMode,
  OAuthStartRes,
  api,
} from '../api';

interface ConnectGmailModalProps {
  accounts: AccountSummaryDto[];
  disabled: boolean;
  onClose: () => void;
  onConnected: () => Promise<void>;
}

function parseCallbackInput(
  raw: string,
  expectedState: string,
): { code: string; stateError: string | null; oauthError: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { code: '', stateError: null, oauthError: null };
  }

  if (trimmed.startsWith('http://') || trimmed.startsWith('https://') || trimmed.includes('code=')) {
    try {
      const normalized = trimmed.startsWith('http')
        ? trimmed
        : `http://127.0.0.1/?${trimmed.replace(/^\?/, '')}`;
      const url = new URL(normalized);
      const errParam = url.searchParams.get('error');
      if (errParam) {
        return {
          code: '',
          stateError: null,
          oauthError: `Google trả về lỗi: ${errParam}`,
        };
      }
      const returnedState = url.searchParams.get('state');
      if (returnedState && returnedState !== expectedState) {
        return {
          code: '',
          stateError: 'Tham số state không khớp với phiên đăng nhập hiện tại. Hãy dán đúng link vừa mở.',
          oauthError: null,
        };
      }
      const extractedCode = (url.searchParams.get('code') ?? '').trim();
      if (extractedCode) {
        return { code: extractedCode, stateError: null, oauthError: null };
      }
    } catch {
      // Fallback to treating raw input as authorization code below
    }
  }

  return { code: trimmed, stateError: null, oauthError: null };
}

export function ConnectGmailModal({
  accounts,
  disabled,
  onClose,
  onConnected,
}: ConnectGmailModalProps) {
  const [oauthMode, setOauthMode] = useState<OAuthMode>('testing_7d');
  const [targetAccountId, setTargetAccountId] = useState<string>('');
  const [startRes, setStartRes] = useState<OAuthStartRes | null>(null);
  const [callbackInput, setCallbackInput] = useState<string>('');
  const [busy, setBusy] = useState<'start' | 'complete' | 'sync' | null>(null);
  const [copiedUrl, setCopiedUrl] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [doneRes, setDoneRes] = useState<OAuthCompleteRes | null>(null);
  const [syncQueuedMsg, setSyncQueuedMsg] = useState<string | null>(null);

  const handleReset = () => {
    setStartRes(null);
    setCallbackInput('');
    setCopiedUrl(false);
    setErrorMsg(null);
    setDoneRes(null);
    setSyncQueuedMsg(null);
  };

  const handleStartOAuth = async () => {
    setBusy('start');
    setErrorMsg(null);
    setDoneRes(null);
    setSyncQueuedMsg(null);
    setCopiedUrl(false);
    try {
      const res = await api.startOAuth({
        oauth_mode: oauthMode,
        account_id: targetAccountId || undefined,
      });
      setStartRes(res);
      setCallbackInput('');
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setErrorMsg(msg);
    } finally {
      setBusy(null);
    }
  };

  const handleCopyAuthUrl = async () => {
    if (!startRes) return;
    try {
      await navigator.clipboard.writeText(startRes.auth_url);
      setCopiedUrl(true);
    } catch {
      setErrorMsg('Không copy tự động được — hãy bấm trực tiếp nút Mở trang cấp quyền Google.');
    }
  };

  const handleCompleteOAuth = async (e: Event) => {
    e.preventDefault();
    if (!startRes) return;

    const { code, stateError, oauthError } = parseCallbackInput(callbackInput, startRes.state);
    if (oauthError) {
      setErrorMsg(oauthError);
      return;
    }
    if (stateError) {
      setErrorMsg(stateError);
      return;
    }
    if (!code) {
      setErrorMsg('Vui lòng dán URL callback hoặc mã code= từ thanh địa chỉ trình duyệt.');
      return;
    }

    setBusy('complete');
    setErrorMsg(null);
    try {
      const res = await api.completeOAuth(startRes.account_id, {
        state: startRes.state,
        code,
      });
      setDoneRes(res);
      await onConnected();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setErrorMsg(msg);
    } finally {
      setBusy(null);
    }
  };

  const handleSyncNewAccount = async () => {
    if (!doneRes) return;
    setBusy('sync');
    setErrorMsg(null);
    try {
      await api.triggerSync(doneRes.account_id);
      setSyncQueuedMsg(`Đã đưa hòm thư ${doneRes.email} vào hàng đợi đồng bộ!`);
      await onConnected();
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setErrorMsg(msg);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="connect-gmail-title">
      <div class="modal-dialog card">
        <div class="modal-header">
          <h2 id="connect-gmail-title">Kết nối hòm Gmail mới (OAuth2 PKCE)</h2>
          <button type="button" class="btn btn-ghost btn-sm" onClick={onClose}>
            Đóng
          </button>
        </div>

        <div class="modal-body">
          {errorMsg && <div class="banner banner-error">{errorMsg}</div>}
          {syncQueuedMsg && <div class="banner banner-ok">{syncQueuedMsg}</div>}

          {doneRes ? (
            <div class="modal-step">
              <div class="banner banner-ok">
                Đã kết nối thành công hòm thư <strong>{doneRes.email}</strong> (ID:{' '}
                <span class="mono">{doneRes.account_id}</span>).
              </div>
              <div class="modal-actions">
                <button
                  type="button"
                  class="btn btn-primary"
                  disabled={disabled || busy !== null}
                  onClick={() => void handleSyncNewAccount()}
                >
                  {busy === 'sync' ? 'Đang kích hoạt đồng bộ...' : 'Đồng bộ hòm thư ngay'}
                </button>
                <button
                  type="button"
                  class="btn"
                  disabled={busy !== null}
                  onClick={handleReset}
                >
                  Kết nối thêm Gmail khác
                </button>
              </div>
            </div>
          ) : (
            <>
              <div class="modal-step">
                <div class="field">
                  <label for="oauth-mode-select">Chế độ OAuth2</label>
                  <select
                    id="oauth-mode-select"
                    class="select"
                    value={oauthMode}
                    disabled={disabled || busy !== null || startRes !== null}
                    onChange={(e) => setOauthMode((e.target as HTMLSelectElement).value as OAuthMode)}
                  >
                    <option value="testing_7d">Gmail cá nhân — Testing (7 ngày)</option>
                    <option value="workspace_internal">Google Workspace — Nội bộ</option>
                  </select>
                </div>

                {accounts.length > 0 && (
                  <div class="field">
                    <label for="oauth-account-select">Mục tiêu kết nối</label>
                    <select
                      id="oauth-account-select"
                      class="select"
                      value={targetAccountId}
                      disabled={disabled || busy !== null || startRes !== null}
                      onChange={(e) => setTargetAccountId((e.target as HTMLSelectElement).value)}
                    >
                      <option value="">Thêm mới hoàn toàn</option>
                      {accounts.map((acc) => (
                        <option key={acc.account_id} value={acc.account_id}>
                          Gia hạn / cấp lại quyền: {acc.email} ({acc.sync_status})
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {!startRes && (
                  <button
                    type="button"
                    class="btn btn-primary"
                    disabled={disabled || busy !== null}
                    onClick={() => void handleStartOAuth()}
                  >
                    {busy === 'start' ? 'Đang tạo liên kết...' : '1. Tạo link đăng nhập Google'}
                  </button>
                )}
              </div>

              {startRes && (
                <form class="modal-step" onSubmit={(e) => void handleCompleteOAuth(e)}>
                  <p class="muted" style="margin:0 0 8px;">
                    Bấm nút dưới đây để chọn Gmail và cấp quyền. Sau khi Google chuyển hướng về{' '}
                    <span class="mono">{startRes.redirect_uri}</span> (trình duyệt báo không truy cập
                    được là bình thường), hãy sao chép toàn bộ URL trên thanh địa chỉ rồi dán vào ô
                    Bước 3.
                  </p>

                  <div class="modal-actions" style="margin-bottom:12px;">
                    <a
                      href={startRes.auth_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      class="btn btn-primary"
                    >
                      2. Mở trang cấp quyền Google ↗
                    </a>
                    <button type="button" class="btn" onClick={() => void handleCopyAuthUrl()}>
                      {copiedUrl ? 'Đã chép link' : 'Chép link'}
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      disabled={busy !== null}
                      onClick={handleReset}
                    >
                      Tạo lại phiên khác
                    </button>
                  </div>

                  <div class="field">
                    <label for="oauth-callback-input">3. Dán URL callback (hoặc mã code=)</label>
                    <input
                      id="oauth-callback-input"
                      type="text"
                      class="input mono"
                      value={callbackInput}
                      disabled={disabled || busy !== null}
                      onInput={(e) => setCallbackInput((e.target as HTMLInputElement).value)}
                      placeholder="http://127.0.0.1:7840/oauth/callback?state=...&code=..."
                    />
                  </div>

                  <div class="modal-actions">
                    <button
                      type="submit"
                      class="btn btn-primary"
                      disabled={disabled || busy !== null || !callbackInput.trim()}
                    >
                      {busy === 'complete' ? 'Đang hoàn tất...' : '3. Hoàn tất kết nối'}
                    </button>
                  </div>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
