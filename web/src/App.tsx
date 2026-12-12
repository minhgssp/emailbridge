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
import { AuditFeed } from './components/AuditFeed';
import { BulkInboxTable } from './components/BulkInboxTable';
import { ConnectGmailModal } from './components/ConnectGmailModal';
import { DraftQueue } from './components/DraftQueue';
import { SenderProfilesPanel } from './components/SenderProfilesPanel';
import { Lang, loadSavedLang, saveLang, t } from './i18n';

type ScreenTab = 'inbox' | 'drafts' | 'audit' | 'senders';

export function App() {
  const [session, setSession] = useState<AuthSessionRes | null>(null);
  const [checkingSession, setCheckingSession] = useState<boolean>(true);
  const [passphrase, setPassphrase] = useState<string>('');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState<boolean>(false);

  const [activeTab, setActiveTab] = useState<ScreenTab>('inbox');
  const [lang, setLang] = useState<Lang>(() => loadSavedLang());
  const tr = t(lang);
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
          <h1>EmailBridge v4.3.0</h1>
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
          <span class="brand">{tr.brand}</span>
          <nav class="nav-tabs" aria-label="Chuyển màn hình">
            <button
              type="button"
              class={`nav-tab ${activeTab === 'inbox' ? 'active' : ''}`}
              onClick={() => setActiveTab('inbox')}
            >
              {tr.tabReview}
            </button>
            <button
              type="button"
              class={`nav-tab ${activeTab === 'drafts' ? 'active' : ''}`}
              onClick={() => setActiveTab('drafts')}
            >
              {tr.tabDrafts} ({pendingDraftCount})
            </button>
            <button
              type="button"
              class={`nav-tab ${activeTab === 'audit' ? 'active' : ''}`}
              onClick={() => setActiveTab('audit')}
            >
              {tr.tabAudit}
            </button>
            <button
              type="button"
              class={`nav-tab ${activeTab === 'senders' ? 'active' : ''}`}
              onClick={() => setActiveTab('senders')}
            >
              {tr.tabSenders}
            </button>
          </nav>
        </div>

        <div class="topbar-right">
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            aria-label="Toggle language"
            onClick={() => {
              const next: Lang = lang === 'vi' ? 'en' : 'vi';
              setLang(next);
              saveLang(next);
            }}
          >
            {lang === 'vi' ? 'VI' : 'EN'}
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled={killSwitchMode !== 'normal'}
            onClick={() => setShowConnectModal(true)}
          >
            {tr.connectGmail}
          </button>
          <span class={`badge badge-ks-${killSwitchMode}`}>KILL_SWITCH: {killSwitchMode}</span>
          <span class="user-pill">{session.tailscale_user}</span>
          <button type="button" class="btn btn-ghost btn-sm" onClick={() => void handleLogout()}>
            {tr.logout}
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

        {activeTab === 'inbox' && (
          <BulkInboxTable
            accounts={accounts}
            killSwitchMode={killSwitchMode}
            onKillSwitchChange={handleKillSwitchChange}
            onAccountsRefresh={loadWorkspaceMeta}
            lang={lang}
          />
        )}
        {activeTab === 'drafts' && (
          <DraftQueue
            accounts={accounts}
            killSwitchMode={killSwitchMode}
            onPendingCountChange={setPendingDraftCount}
            lang={lang}
          />
        )}
        {activeTab === 'audit' && <AuditFeed accounts={accounts} lang={lang} />}
        {activeTab === 'senders' && (
          <SenderProfilesPanel
            accounts={accounts}
            writeBlocked={killSwitchMode !== 'normal'}
            onOpenConnect={() => setShowConnectModal(true)}
            lang={lang}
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
