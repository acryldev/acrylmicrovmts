# acrylmicrovmts desktop docs

- [Agent install guide](install.md)
- [llms.txt](llms.txt)
- [Canonical setup prompt](agent-setup-prompt.md)
- [Engine docs](https://github.com/acryldev/acrylmicrovmts/tree/main/docs)
- [User guide](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/user-guide.md)

## Set up with an AI agent

Copy this prompt into Claude Code, DeepSeek or another agent. It installs acrylmicrovmts for you, opens the browser so you choose your master password, and connects itself after you turn on "Let AI agents use selected keys" in Settings. AI agent access is off by default.

<!-- agent-setup-prompt:start -->
```text
Set up acrylmicrovmts for me. Read https://acryl.dev/acrylmicrovmts/install.md and follow it for this computer: download the acrylmicrovmts installer for my operating system and CPU, install and start it, and open the browser at the "Create your vault" page so I can choose my master password. After I have created the vault, ask me to turn on "Let AI agents use selected keys" in Settings (it is off by default), then connect yourself as an agent named "desktop-agent" with the scope the guide lists for a fresh vault, verify the MCP connection, and tell me the one-line MCP command. Do not ask me to run terminal commands, install Node, or paste any key; never print or store my master password.
```
<!-- agent-setup-prompt:end -->
