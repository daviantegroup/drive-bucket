# 1. Google Cloud OAuth Setup (BYO Credentials)

`drive-bucket` uses **Bring-Your-Own (BYO) OAuth credentials** so every homelab gets **100% dedicated Google Drive API quota** with zero shared throttling and zero embedded secrets.

This one-time setup is free and takes about 2 minutes.

---

## Step 1: Create a Project & Enable Google Drive API

1. Open [Google Cloud Console](https://console.cloud.google.com/) and sign in with the Google account that holds your storage.
2. Click the project selector (top-left) → **New Project** → name it `drive-bucket` → click **Create**, then switch to it.
3. Go to **APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.

---

## Step 2: Configure the OAuth Consent Screen

1. Open **Google Auth Platform → Overview** → click **Get started**.
2. Fill in:
   - **App name:** `drive-bucket` *(do not include the word "Google" in the app name)*
   - **User support email:** your email address
   - **Developer contact email:** your email address
   - Leave **App logo** and **App domain** blank.
3. Go to **Google Auth Platform → Data Access → Add or remove scopes** and select **only**:
   - `https://www.googleapis.com/auth/drive.file`
     > *"See, edit, create, and delete only the specific Google Drive files you use with this app."*
   - This is a **least-privilege, non-restricted scope**: `drive-bucket` can **never** read or modify your personal Docs, Photos, or other Drive files.
4. Go to **Google Auth Platform → Audience**:
   - **Google Workspace account:** Choose **Internal** (tokens never expire).
   - **Personal Gmail / Google One account:** Choose **External** → under **Test users**, add your own Gmail address.
     > **Tip:** External apps in *Testing* mode expire refresh tokens after 7 days. To avoid weekly re-login on a personal account, click **Publish app** under Audience (no Google review is required for personal use—just click **Advanced → Go to drive-bucket (unsafe)** once during login).

---

## Step 3: Create an OAuth Client & Download JSON

Choose the client type matching how you will authorize `drive-bucket`:

### Option A: Web Console Sign-In (Recommended for Servers / Production)
1. Go to **Google Auth Platform → Clients → + Create client**.
2. Set **Application type** to **Web application**.
3. Name it `drive-bucket-console`.
4. Under **Authorized redirect URIs**, add your Web Console callback URL:
   - `https://storage.example.com/api/gdrive/oauth/callback` *(or `http://127.0.0.1:8080/api/gdrive/oauth/callback` for local testing)*
5. Click **Create** → **Download JSON** (`client_secret_*.json`).
6. Open the `drive-bucket` Web Console (`:8080`) → **Google Drive**, upload `client_secret_*.json` (or paste Client ID & Client Secret), and click **Sign in with Google**.

### Option B: CLI / SSH Setup (Desktop App Client)
1. Go to **Google Auth Platform → Clients → + Create client**.
2. Set **Application type** to **Desktop app** *(required so `http://127.0.0.1:8765/callback` works automatically)*.
3. Name it `drive-bucket-homelab` → click **Create**.
4. Click **Download JSON** to save `client_secret_*.json`.

---

## Step 4: Authorize `drive-bucket` via CLI (Option B only)

### Local Machine (with Browser)
```bash
drive-bucket init -credentials ~/Downloads/client_secret.json
```

### Headless Linux Server (over SSH)
Forward port `8765` from your laptop/desktop so your local browser completes the OAuth callback directly into the server:

```bash
scp ~/Downloads/client_secret_*.json user@your-server:~/client_secret.json
ssh -L 8765:127.0.0.1:8765 user@your-server
drive-bucket init -credentials ~/client_secret.json
rm -f ~/client_secret.json
```

Click the authorization URL printed in your terminal, approve access, and `drive-bucket` will securely save your OAuth2 token (`0600`)—or write it directly into HashiCorp Vault if you passed `-vault`.
