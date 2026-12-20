# ACRYL Vault agent install guide

Set up ACRYL Vault for me. Read https://acryl.dev/acrylmicrovmts/install.md and follow it for this computer: download the ACRYL Vault installer for my operating system and CPU, install and start it, and open the browser at the "Create your vault" page so I can choose my master password. After I have created the vault, connect yourself as an agent named "desktop-agent" with the scope the guide lists for a fresh vault, verify the MCP connection, and tell me the one-line MCP command. Do not ask me to run terminal commands, install Node, or paste any key; never print or store my master password.

This file is written for the agent following that prompt. Follow the steps in order for this computer. If a step fails, use the "If it fails" line in that step and tell the user what you are doing in one plain sentence.

## 0. What you need

- Shell access as the user who will use the vault.
- The ability to download from GitHub and open a URL in the user's browser.
- Do not ask the user for a password, key, or terminal command. The user only types their new master password in the browser.
- The desktop app carries its own Node runtime, vault, broker, web client, MCP server and, where supported, the microVM runtime. Nothing else needs to be installed.

## 1. Detect the computer

Run one probe and keep the result:

- macOS: `uname -s` is `Darwin`; `uname -m` is `arm64` (Apple Silicon: asset `ACRYL-Vault-mac-arm64.dmg`) or `x86_64` (Intel: `ACRYL-Vault-mac-x64.dmg`).
- Windows: `uname -s` starts `MINGW`/`MSYS`/`CYGWIN`, or `powershell -NoProfile -Command "Write-Output $env:OS"` says `Windows_NT`; x64 asset `ACRYL-Vault-win-x64.exe`.
- Linux: `uname -s` is `Linux`; x64 asset `ACRYL-Vault-linux-x64.deb` and portable `ACRYL-Vault-linux-x64.tar.gz`. Check `uname -m` is `x86_64`.
- If the OS/CPU has no listed asset, stop and tell the user plainly which computer types this release supports (macOS Apple Silicon and Intel, Windows x64, Linux x64). Do not try another platform's installer.

Base URL for downloads:
`https://github.com/acrylblends/11-acryl-vault/releases/latest/download/`

## 2. Install the app

Use a temporary folder under the user's temp directory, download the asset, verify it is non-empty and has the expected file type, then install:

### macOS

```sh
DMG="$TMPDIR/ACRYL-Vault-<arch>.dmg"
curl -fL "https://github.com/acrylblends/11-acryl-vault/releases/latest/download/ACRYL-Vault-<arch>.dmg" -o "$DMG"
MNT=$(hdiutil attach -nobrowse -readonly "$DMG" | tail -1 | awk -F'\t' '{print $NF}')
mkdir -p "$HOME/Applications"
ditto "$MNT/ACRYL Vault.app" "$HOME/Applications/ACRYL Vault.app"
hdiutil detach "$MNT" -quiet
xattr -dr com.apple.quarantine "$HOME/Applications/ACRYL Vault.app" 2>/dev/null || true
open "$HOME/Applications/ACRYL Vault.app"
```

The first start of an unsigned build may be refused by Gatekeeper; if `open` fails, tell the user to right-click `ACRYL Vault` in Applications/Home Applications and choose Open, or run `open "$HOME/Applications/ACRYL Vault.app"` once more after the user confirms. Never modify security settings.

### Windows (Git Bash)

```sh
curl -fL "https://github.com/acrylblends/11-acryl-vault/releases/latest/download/ACRYL-Vault-win-x64.exe" -o "$TEMP/ACRYL-Vault-win-x64.exe"
MSYS_NO_PATHCONV=1 "$TEMP/ACRYL-Vault-win-x64.exe" /S /currentuser
```

Then start the app (the installer path is per-user):

```sh
powershell -NoProfile -Command "Start-Process \"$env:LOCALAPPDATA\\Programs\\ACRYL Vault\\ACRYL Vault.exe\""
```

If SmartScreen blocks the installer, tell the user to click More info then Run anyway on the dialog, then continue with the same command.

### Linux

```sh
curl -fL "https://github.com/acrylblends/11-acryl-vault/releases/latest/download/ACRYL-Vault-linux-x64.deb" -o /tmp/ACRYL-Vault-linux-x64.deb
sudo dpkg -i /tmp/ACRYL-Vault-linux-x64.deb || sudo apt-get install -f -y
```

Without sudo, use the portable tarball instead: `curl -fL .../ACRYL-Vault-linux-x64.tar.gz -o /tmp/ACRYL-Vault-linux-x64.tar.gz && mkdir -p "$HOME/.local/opt/acryl-vault" && tar -xzf /tmp/ACRYL-Vault-linux-x64.tar.gz -C "$HOME/.local/opt/acryl-vault" --strip-components=1`; run `$HOME/.local/opt/acryl-vault/acryl-vault`.

Start it (detached, so the shell does not wait):

```sh
nohup acryl-vault >/dev/null 2>&1 &
```

If `nohup` is unavailable, launch it through the desktop application menu.

## 3. Wait for the app and open the create screen

The app writes a connection file when its local services are ready:

- macOS: `$HOME/Library/Application Support/ACRYL Vault/connection.json`
- Windows: `%APPDATA%\ACRYL Vault\connection.json`
- Linux: `${XDG_CONFIG_HOME:-$HOME/.config}/ACRYL Vault/connection.json`

Poll for the file for up to 60 seconds (for example every 1 s). It contains JSON with `vaultUrl`, `brokerUrl` and `pairingToken` (the file is mode 0600, owned by the user). If it does not appear, check the app's logs in `ACRYL Vault/logs/` beside it and tell the user the plain reason.

Open `vaultUrl` in the user's default browser:

- macOS: `open "$VAULT_URL"`
- Windows: `powershell -NoProfile -Command "Start-Process '$VAULT_URL'"`
- Linux: `xdg-open "$VAULT_URL"`

The browser shows **ACRYL Vault - Create your vault**. Tell the user in one sentence: "In the browser, choose a master password and select Create my vault. Tell me when the vault is open." Do not ask for or type the password yourself.

Poll the local status route with the pairing token until `vaultCreated` is true (for up to 10 minutes):

```sh
curl -sS -H "x-acryl-pairing: $PAIRING_TOKEN" "$VAULT_URL/local/status"
# while waiting: {"vaultCreated":false,...}
# done:         {"vaultCreated":true,"isolation":{"mode":"microvm"...}} or "process" with a reason
```

If the user says they see an expired-code or setup-code screen, this is not a fresh local vault. Stop and tell the user to open the app again or use the server guide.

## 4. Connect yourself as an agent

After `vaultCreated` is true, create the agent through the same loopback pairing route (the token is the `pairingToken` from `connection.json`; never print the token):

```sh
curl -sS -X POST -H "x-acryl-pairing: $PAIRING_TOKEN" -H "content-type: application/json" \
  -d '{"agentId":"desktop-agent","services":["vault-status"]}' \
  "$VAULT_URL/local/agent"
```

The answer has `agent`, `token`, and `oneLine`. `oneLine` is the complete shell line for the local MCP server, for example:

```text
ACRYL_BROKER_URL='http://127.0.0.1:<brokerPort>' ACRYL_AGENT_TOKEN='<token>' "<app executable>" --mcp
```

For a fresh desktop vault the available scope is `vault-status` (a local read-only check that the vault is alive; it needs no credential). Do not request other scopes. If the response says the vault is not created, wait for the user and retry from step 3.

Verify the MCP connection by running `oneLine` and speaking MCP JSON-RPC on stdin: send `initialize` (protocolVersion `2025-06-18`), `tools/list`, then `tools/call` `list_services` `{}` and `tools/call` `call_service` `{"serviceId":"vault-status","path":"/api/alive"}`. Expect `list_services` to include `vault-status` and `call_service` to return `ok: true` and HTTP 200. Close stdin when done. Never print the agent token or the pairing token in your final answer.

Finally give the user the `oneLine` command exactly once and say what it does in one sentence: it starts the MCP server that lets an agent ask the broker for allowed services without seeing credentials. Keep the line in your reply (it contains the agent token) and do not write it into a file unless the user asks.

## 5. If something goes wrong

- **No `connection.json`:** wait 60 s, then read the newest log under `ACRYL Vault/logs/` and say what it says in plain words. On Linux, if the app reports microVM isolation unavailable it still works in local process mode; continue.
- **Browser does not open:** print `vaultUrl` from `connection.json` and tell the user to open it; never open an arbitrary URL.
- **`/local/status` returns 401:** you read the wrong `connection.json` (another user's file or an old one). Use the file for the current OS user and app-data path above.
- **`/local/status` returns 409/503:** the app is still starting or the vault is not created; wait and retry.
- **`POST /local/agent` returns 400 unknown scope:** use exactly `["vault-status"]` for a fresh vault.
- **MCP call fails:** check that `oneLine` was run exactly as printed and that the app is still running; ask the user before quitting or restarting the app.

## 6. Uninstall (only if the user asks)

- macOS: quit the app, move `/Applications/ACRYL Vault.app` (or `$HOME/Applications/ACRYL Vault.app`) to Trash, and remove `$HOME/Library/Application Support/ACRYL Vault`.
- Windows: run the app's uninstaller from Settings > Apps, then remove `%APPDATA%\ACRYL Vault` if the user wants the vault data gone.
- Linux: `sudo apt remove acryl-vault` (or remove `$HOME/.local/opt/acryl-vault`), then remove `${XDG_CONFIG_HOME:-$HOME/.config}/ACRYL Vault` if the user wants the vault data gone.

Never remove app data unless the user explicitly asks; the vault on disk is encrypted and is their only copy.
