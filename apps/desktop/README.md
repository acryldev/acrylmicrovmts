# acrylmicrovmts desktop app

**Your passwords and keys, yours alone.** Download, open, choose a master password. One installer for macOS, Windows and Linux with a Bitwarden-compatible vault, web client and, when you turn it on in Settings, an optional local broker for AI agents that never see raw keys.

## Download

Ready-to-install apps from the latest [GitHub release](https://github.com/acryldev/acrylmicrovmts/releases/latest):

| OS | CPU | Installer |
|---|---|---|
| macOS | Apple Silicon | [acrylmicrovmts-mac-arm64.dmg](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-mac-arm64.dmg) |
| macOS | Intel | [acrylmicrovmts-mac-x64.dmg](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-mac-x64.dmg) |
| Windows | x64 | [acrylmicrovmts-win-x64.exe](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-win-x64.exe) |
| Linux (Debian, Ubuntu) | x64 | [acrylmicrovmts-linux-x64.deb](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-linux-x64.deb) |
| Linux (portable) | x64 | [acrylmicrovmts-linux-x64.tar.gz](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-linux-x64.tar.gz) |

First start of the unsigned build: on macOS right-click the app and choose Open; on Windows click More info, then Run anyway.

No Node, npm, terminal, port number, certificate or flag is needed. Open the app, choose your master password on the **Create your vault** screen, and your vault is running on this computer. The app lives in your tray / menu bar with **Open vault**, **Lock**, **Copy server URL for Bitwarden apps**, **Start at login** and **Quit**. Your data stays in the OS app-data folder (`~/Library/Application Support/acrylmicrovmts`, `%APPDATA%\acrylmicrovmts`, or `~/.config/acrylmicrovmts`).

AI agent access is off by default. With it off, no broker port is open and you have a plain password and key vault. Turn on **Let AI agents use selected keys** in Settings when you want agents to use allowed keys through the local broker.

## Set up with an AI agent

Copy this prompt into Claude Code, DeepSeek or another agent. It installs acrylmicrovmts for you, opens the browser so you choose your master password, and connects itself after you turn on **Let AI agents use selected keys** in Settings.

<!-- agent-setup-prompt:start -->
```text
Set up acrylmicrovmts for me. Read https://acryl.dev/acrylmicrovmts/install.md and follow it for this computer: download the acrylmicrovmts installer for my operating system and CPU, install and start it, and open the browser at the "Create your vault" page so I can choose my master password. After I have created the vault, ask me to turn on "Let AI agents use selected keys" in Settings (it is off by default), then connect yourself as an agent named "desktop-agent" with the scope the guide lists for a fresh vault, verify the MCP connection, and tell me the one-line MCP command. Do not ask me to run terminal commands, install Node, or paste any key; never print or store my master password.
```
<!-- agent-setup-prompt:end -->

The machine-readable install guide is in [docs/install.md](docs/install.md) and [docs/llms.txt](docs/llms.txt), served at <https://acryl.dev/acrylmicrovmts/install.md> and <https://acryl.dev/acrylmicrovmts/llms.txt>.

## What is inside

- Our zero-knowledge web client, sign-in, **Create your vault** on first run with no setup code, Items, Agents, Activity and Settings.
- The vault server as a local child process (or inside one microVM) on `127.0.0.1` only, carried by the app's own Electron Node runtime. The broker starts only when **Let AI agents use selected keys** is turned on in Settings.
- acrylmicrovm isolation where the computer supports it: macOS Apple Silicon and Linux with `/dev/kvm` accessible run the vault (and broker, when enabled) inside one local microVM, with its loopback ports published to this computer only. Native Windows and Intel Macs run the same services as ordinary local processes and say the plain reason in Settings.
- Bitwarden compatibility: the local HTTPS URL works with Bitwarden desktop and the Bitwarden CLI on the same machine; Settings shows the URL, a copy button and the three illustrated steps.
- An MCP server for agents, reachable from the one line shown when an agent is connected; a fresh desktop vault offers the built-in `vault-status` scope.
- Auto-update from this repository's GitHub Latest release, start at login, and a tray menu.

## How it is built

The app lives in `apps/desktop` of [acryldev/acrylmicrovmts](https://github.com/acryldev/acrylmicrovmts) and is packed with `acrylblends pack` on the ACRYL Blends desktop frame. The Electron window security settings, single-instance lock, startup log and GitHub release updater come from the Blends desktop shell (`apps/desktop/plugins/desktop-shell`), extended with the local service supervisor, microVM launch, tray, start-at-login and local CA trust. It is released by `.github/workflows/desktop-release.yml` in this repository.

## Development

The app needs Node 22.19+ and npm. `npm install` fetches the pinned engine tarball in `vendor/`; `npm test` checks the local pieces; `npm run check` runs the repository checks. Packaging on each OS uses `npx @acryldev/blends@1.7.63 pack --from apps/desktop --product "acrylmicrovmts"` (the release workflow does it on GitHub runners for macOS arm64/x64, Windows x64 and Linux x64).

MIT licence. Engine and protocol: [acryldev/acrylmicrovmts](https://github.com/acryldev/acrylmicrovmts).
