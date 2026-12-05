# Your own Google client for Drive

The Drive inbox and the cold tier talk to Google Drive through rclone. Out of the box rclone signs in with its
own shared Google client, which rclone says is being retired during 2026. Make your own once (about 5 minutes);
it's free and only you use it.

At <https://console.cloud.google.com>, signed in as the Google account that owns the Drive:

1. **Project.** Project picker (top bar) → **New project** → name it `Dailies` → Create, then select it.
2. **Drive API.** **APIs & Services → Library** → search "Google Drive API" → **Enable**.
3. **Sign-in screen.** **Google Auth Platform** (formerly "OAuth consent screen") → **Get started**:
   app name `Dailies`, your email as support and contact email, Audience **External** → Create.
4. **Drive permission.** **Data Access → Add or remove scopes** → filter for
   `https://www.googleapis.com/auth/drive` → tick it → **Update** → **Save**.
5. **Publish.** **Audience → Publish app → Confirm.** Don't submit for verification.
   In "Testing" mode Google expires sign-ins after 7 days, which would break the mount every week.
   Because the app is unverified, sign-in shows "Google hasn't verified this app": click
   **Advanced → Go to Dailies (unsafe)**. That's expected for a personal client.
6. **Client.** **Clients → Create client** → Application type **Desktop app**, name `Dailies rclone` → Create →
   **Download JSON**.
7. **Save it where dailies-cloud looks** (and keep it private):

   ```bash
   mv ~/Downloads/client_secret_*.json "$HOME/Library/Application Support/Dailies/cloud/google-client.json" && chmod 600 "$HOME/Library/Application Support/Dailies/cloud/google-client.json"
   ```

8. **Sign in** (opens your browser once):

   ```bash
   cd tools/dailies/cloud && uv run dailies-cloud drive-signin
   ```

   This reads the JSON, signs in, checks Drive answers, and only then replaces
   `~/Library/Application Support/Dailies/cloud/gdrive.conf`. The secret never goes on a command line or into shell history.
   Remount the drive afterwards so the mount uses the new sign-in.
