# Google Cloud OAuth2 Setup Guide (`PKCE`)

EmailBridge connects to Gmail via OAuth2 PKCE without embedding third-party secrets in code. Each self-hoster configures their own Google Cloud OAuth Client.

## 1. Create a Google Cloud Project & Enable Gmail API
1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a project (for example, `EmailBridge Vault`).
2. Go to **APIs & Services -> Library**, search for **Gmail API**, and click **Enable**.

## 2. Configure Google Auth Platform (OAuth Consent Screen)
1. Go to **Google Auth Platform -> Audience** (or **OAuth consent screen**):
   - Choose **External** for personal `@gmail.com` accounts (starts in `Testing` mode — `testing_7d`, tokens expire every 7 days unless the app is published or uses Google Workspace **Internal** mode).
   - Add every personal Gmail address you plan to sync under **Test users** (up to 100 test users). Skipping this causes `Error 403: access_denied`.
2. Go to **Data Access -> Add or remove scopes** and add:
   - `https://www.googleapis.com/auth/gmail.modify` (required for reading, labeling, draft creation, archiving, trashing, and sending approved drafts).

## 3. Create OAuth Client Credentials
1. Go to **Clients -> Create Client**:
   - Application type: **Web application** (or **Desktop app**).
   - **Authorized redirect URIs**: add `http://127.0.0.1:7840/oauth/callback`.
2. Copy the generated `Client ID` (`...apps.googleusercontent.com`) and `Client Secret` (`GOCSPX-...`).
3. Pass them interactively into `emailbridge init-vault` on your server (never commit them to git or `.env` files in the repository).

## 4. Connect Accounts in EmailBridge Web UI
1. Sign in to `https://<your-tailscale-host>.ts.net:7840` using your CEO Vault passphrase.
2. Click **`+ Kết nối Gmail`** (`+ Connect Gmail`).
3. Select `testing_7d` (personal `@gmail.com`) or `workspace_internal`, then click **1. Tạo link đăng nhập Google** (*Create Google Login Link*).
4. Click **2. Mở trang cấp quyền Google** (*Open Google Consent Page*), sign in with Gmail, and grant access.
5. Google redirects to `http://127.0.0.1:7840/oauth/callback?state=...&code=...` (an unreachable-page message in the browser tab is expected because nothing listens on workstation loopback `7840`).
6. Copy the entire URL from the browser address bar, paste it back into **Step 3**, and click **3. Hoàn tất kết nối** (*Complete Connection*).
