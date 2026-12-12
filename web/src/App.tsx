import { useCallback, useEffect, useState } from 'preact/hooks';
import {
  AccountSummaryDto,
  ApiError,
  AuthSessionRes,
  KillSwitchMode,
  api,
  clearCsrfToken,
  setOnUnauthorized,
} from './api';
import { BulkInboxTable } from './components/BulkInboxTable';
import { ConnectGmailModal } from './components/ConnectGmailModal';
import { DraftQueue } from './components/DraftQueue';

type ScreenTab = 'inbox' | 'drafts';

export function App() {
  const [session, setSession] = useState<AuthSessionRes | null>(null);
  const [checkingSession, setCheckingSession] = useState<boolean>(true);
  const [passphrase, setPassphrase] = useState<string>('');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState<boolean>(false);

  const [activeTab, setActiveTab] = useState<ScreenTab>('inbox');
  const [accounts, setAccounts] = useState<AccountSummaryDto[]>([]);
  const [killSwitchMode, setKillSwitchMode] = useState<KillSwitchMode>('normal');
  const [pendingDraftCount, setPendingDraftCount] = useState<number>(0);
  const [showConnectModal, setShowConnectModal] = useState<boolean>(false);

  const resetToLoggedOut = useCallback(() => {
    clearCsrfToken();
    setSession(null);
    setAccounts([]);
  }, []);

  const loadWorkspaceMeta = useCallback(async () => {
    try {
      const [health, accs, pending] = await Promise.all([
        api.getHealth().catch(() => null),
        api.listAccounts(),
        api.listDrafts('pending_ceo').catch(() => []),
      ]);
      if (health?.kill_switch_mode) {
        setKillSwitchMode(health.kill_switch_mode);
      }
      setAccounts(accs);
      setPendingDraftCount(pending.length);
    } catch {
      // Errors on individual screens will surface explicitly
    }
  }, []);

  useEffect(() => {
    setOnUnauthorized(resetToLoggedOut);
    return () => setOnUnauthorized(null);
  }, [resetToLoggedOut]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await api.getSession();
        if (!cancelled && res.authenticated) {
          setSession(res);
          await loadWorkspaceMeta();
        }
      } catch {
        // 401 or unauthenticated -> show login form
      } finally {
        if (!cancelled) {
          setCheckingSession(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [loadWorkspaceMeta]);

  const handleLogin = async (e: Event) => {
    e.preventDefault();
    if (!passphrase.trim()) {
      setLoginError('Vui lòng nhập passphrase.');
      return;
    }
    setLoggingIn(true);
    setLoginError(null);
    try {
      const res = await api.login(passphrase);
      if (res.authenticated) {
        setSession(res);
        setPassphrase('');
        await loadWorkspaceMeta();
      } else {
        setLoginError('Đăng nhập không thành công.');
      }
    } catch (err) {
      const msg = err instanceof ApiError ? `[${err.status}] ${err.message}` : String(err);
      setLoginError(msg);
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = async () => {
    await api.logout();
    resetToLoggedOut();
  };

  const handleKillSwitchChange = async (mode: KillSwitchMode) => {
    await api.setKillSwitch(mode);
    setKillSwitchMode(mode);
  };

  if (checkingSession) {
    return (
      <div class="login-wrap">
        <div class="login-card muted">Đang kiểm tra phiên Tailscale / CEO...</div>
      </div>
    );
  }

  if (!session?.authenticated) {
    return (
      <div class="login-wrap">
        <form class="login-card" onSubmit={handleLogin}>
          <h1>EmailBridge v4.2.0</h1>
          <p>Đăng nhập phiên CEO (Zero-Trust Tailscale + CSRF trong RAM).</p>

          {loginError && <div class="banner banner-error">{loginError}</div>}

          <div class="field">
            <label for="ceo-passphrase">Passphrase</label>
            <input
              id="ceo-passphrase"
              type="password"
              class="input"
              autoFocus
              autocomplete="current-password"
              value={passphrase}
              onInput={(e) => setPassphrase((e.target as HTMLInputElement).value)}
              placeholder="Nhập passphrase quản trị..."
            />
          </div>

          <button
            type="submit"
            class="btn btn-primary"
            style="width:100%;"
            disabled={loggingIn}
          >
            {loggingIn ? 'Đang xác thực...' : 'Mở Phiên CEO'}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div class="app-shell">
      <header class="topbar">
        <div class="topbar-left">
          <span class="brand">EmailBridge v4.2.0</span>
          <nav class="nav-tabs" aria-label="Chuyển màn hình">
            <button
              type="button"
              class={`nav-tab ${activeTab === 'inbox' ? 'active' : ''}`}
              onClick={() => setActiveTab('inbox')}
            >
              1. Hòm Thư Hợp Nhất
            </button>
            <button
              type="button"
              class={`nav-tab ${activeTab === 'drafts' ? 'active' : ''}`}
              onClick={() => setActiveTab('drafts')}
            >
              2. Hàng Đợi Nháp AI ({pendingDraftCount})
            </button>
          </nav>
        </div>

        <div class="topbar-right">
          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled={killSwitchMode !== 'normal'}
            onClick={() => setShowConnectModal(true)}
          >
            + Kết nối Gmail
          </button>
          <span class={`badge badge-ks-${killSwitchMode}`}>KILL_SWITCH: {killSwitchMode}</span>
          <span class="user-pill">{session.tailscale_user}</span>
          <button type="button" class="btn btn-ghost btn-sm" onClick={() => void handleLogout()}>
            Đăng xuất
          </button>
        </div>
      </header>

      <main class="main-content">
        {killSwitchMode !== 'normal' && (
          <div class={`banner ${killSwitchMode === 'full_freeze' ? 'banner-error' : 'banner-warn'}`}>
            <span>
              Hệ thống đang ở trạng thái <strong>{killSwitchMode}</strong>. Các lệnh ghi
              (batch-triage, sửa/duyệt nháp) đang bị khóa 423.
            </span>
          </div>
        )}

        {activeTab === 'inbox' ? (
          <BulkInboxTable
            accounts={accounts}
            killSwitchMode={killSwitchMode}
            onKillSwitchChange={handleKillSwitchChange}
            onAccountsRefresh={loadWorkspaceMeta}
          />
        ) : (
          <DraftQueue
            accounts={accounts}
            killSwitchMode={killSwitchMode}
            onPendingCountChange={setPendingDraftCount}
          />
        )}
      </main>

      {showConnectModal && (
        <ConnectGmailModal
          accounts={accounts}
          disabled={killSwitchMode !== 'normal'}
          onClose={() => setShowConnectModal(false)}
          onConnected={loadWorkspaceMeta}
        />
      )}
    </div>
  );
}
