# Secure Remote Desk

Control your home PC from your office PC through a website you host on GitHub Pages.
**No Python and no installation needed on either PC.** GitHub builds the home-PC program as one `.exe`.

```
 OFFICE PC (browser only)                         HOME PC (SecureRemoteDesk-Agent.exe)
 ┌──────────────────────┐   encrypted offer/answer   ┌──────────────────────┐
 │ GitHub Pages website │ ──► public MQTT broker ──► │ checks key + 6-digit │
 │ (passphrase + code)  │   (sees random bytes only) │ code, then streams   │
 └──────────┬───────────┘                            └──────────┬───────────┘
            └──────── direct WebRTC link (DTLS-SRTP encrypted) ─┘
                      screen ──►      ◄── mouse / keyboard
```

## What's in this folder

| File / folder | What it is |
|---|---|
| `index.html`, `app.js`, `styles.css`, `mqtt.min.js` | The website (GitHub Pages serves these) |
| `agent/agent.py` | Source code of the home-PC program |
| `.github/workflows/build-agent.yml` | Tells GitHub to build `agent.py` into `SecureRemoteDesk-Agent.exe` |

---

## Step 1 – Put everything on GitHub

1. On github.com click **+ → New repository**. Give it a name (e.g. `remote-desk`) and click **Create repository**.
2. Click **uploading an existing file**. Drag in **everything inside the unzipped `SecureRemoteDesk` folder**:
   the files plus the `agent` and `.github` folders. Click **Commit changes**.
   - If the `.github` folder doesn't upload: click **Add file → Create new file**, type the name
     `.github/workflows/build-agent.yml`, paste the content of that file and commit.
3. Turn on the website: **Settings → Pages** → Source: *Deploy from a branch* → Branch `main`, folder `/ (root)` → **Save**.
   About a minute later your site is at `https://<your-username>.github.io/<repo-name>/`.

## Step 2 – Download the .exe that GitHub built

1. In your repo open the **Actions** tab. You'll see **Build Windows agent** running (about 5 minutes).
   - If it isn't running: click **Build Windows agent → Run workflow**.
2. When it shows a green tick, click on it. Scroll down to **Artifacts** and download **SecureRemoteDesk-Agent**.
3. On your **home PC**, unzip it and put `SecureRemoteDesk-Agent.exe` in its own folder, e.g. `C:\SecureRemoteDesk\`.
   (Its settings file is saved in the same folder.)

## Step 3 – First run on the home PC

1. Double-click `SecureRemoteDesk-Agent.exe`.
   - **"Windows protected your PC"** pop-up: click **More info → Run anyway**.
     This appears because the file isn't signed by a company. It's your own build from your own repo.
   - **Windows Firewall** pop-up: click **Allow**.
2. The first time, it asks you to choose a **passphrase of at least 16 characters**. Nothing shows while you type.
   4–5 random words work well, e.g. `mango-river-lamp-cloud-73`.
3. Scan the QR code with **Google Authenticator** or **Microsoft Authenticator**.
4. Write down the **Device ID**.
5. It then says **"Online and waiting for connections"**. Leave the window open (minimized is fine).

**Start automatically when Windows starts:** press `Win+R`, type `shell:startup`, press Enter,
and drag a **shortcut** to `SecureRemoteDesk-Agent.exe` into that folder.

**Power settings:** Settings → System → Power → Sleep **Never** (when plugged in).
The PC must be on and signed in. The agent can't see the Windows lock screen or the admin "Yes/No" prompts,
because Windows hides those from all programs.

## Step 4 – Connect from the office

1. Open your GitHub Pages link in Chrome or Edge.
2. Enter the **Device ID**, your **passphrase**, and the current **6-digit code** → **Connect**.
3. Click the screen to type. **Fullscreen** also passes through Alt+Tab and the Windows key (hold `Esc` to exit).
4. Click **Disconnect** when done.

---

## How it is protected

| Threat | Protection |
|---|---|
| Someone finds your website | The page holds no secrets. Without your passphrase they can't even locate your PC. |
| Someone learns the passphrase | They also need the 6-digit code from your phone. 5 wrong codes → locked 15 min. |
| Someone watches the relay | All signalling is AES-256-GCM encrypted with a key derived from your passphrase (PBKDF2, 600,000 rounds). |
| Man-in-the-middle | The WebRTC encryption fingerprints are inside the encrypted message, so nobody can step in between. |
| Replay of an old login | Timestamp + one-time nonce, and each 6-digit code works only once. |
| File theft | There is **no** file transfer, clipboard or command feature. It can only show the screen and send mouse/keyboard input. |
| Forgotten open tab | Auto-disconnect after 30 min without input. |
| Tampered scripts | All scripts come from your own repo. A strict Content-Security-Policy blocks everything else. |

Every connection is logged in `agent.log` next to the .exe.
Keep `config.json` (next to the .exe) private.

**To revoke all access:** close the agent, delete `config.json`, and run the .exe again to set a new passphrase and code.
Delete the old entry from your authenticator app.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| Antivirus deletes/blocks the .exe | Remote-control programs are often flagged. Restore it and add an exclusion for its folder. Only do this for the file you downloaded from **your own** repo's Actions page. |
| "No reply from your PC" | Agent not running, PC asleep/offline, or relay down. Check the agent window. |
| "Request expired" | A PC clock is wrong. Turn on *Set time automatically* on both. |
| "Wrong or already-used code" | Wait for the next code. Each code works once. |
| Stuck on "Establishing encrypted link" / "Connection failed" | The office firewall blocks direct links. Add a TURN server (Advanced on the page, plus `turn_url`, `turn_user`, `turn_pass` in `config.json`). |
| Choppy | Lower `"fps"` or `"max_width"` in `config.json` (e.g. 10 and 1280), then restart the agent. |
| Second monitor | Set `"monitor": 2` in `config.json`. |

### Optional: run from source instead of the .exe
Install Python 3.11+ and run `pip install -r agent/requirements.txt`, then `python agent/agent.py`.
