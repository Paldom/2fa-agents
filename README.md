<p align="center">
  <img src="assets/icon.svg" alt="2fa-agents icon" width="112"/>
</p>

# 2FA Agents

**Let your coding agent get past its own two-factor prompts, without the TOTP seed ever entering the chat.**

[Quick start](#quick-start) · [Skills](#skills) · [Which one do I need?](#which-one-do-i-need) · [Limits](#limits) · [Setup prompt](docs/setup-prompt.md)

[![CI](https://github.com/Paldom/2fa-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/Paldom/2fa-agents/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![skills.sh](https://skills.sh/b/Paldom/2fa-agents)](https://skills.sh/Paldom/2fa-agents)

🔑 **seed in your keychain or vault** → 🔢 **one fresh code** → 🔐 **the login step** → 💾 **a saved session, so the next run skips it**

Five [Agent Skills](https://agentskills.io) for developers whose automated logins, end-to-end tests or browser agents stop at "enter the 6-digit code". They are for accounts you own or are authorised to automate.

Hand-rolled TOTP fails in ways that look like a wrong secret: a code that expires while the form posts, a drifting clock, a rejected code sent again until the account locks. These skills carry the fixes, and the code is generated offline by a script that is checked against the RFC 6238 test vectors.

## What you get

- 🔢 **Codes that still work when they arrive.** The generator waits out a dying window, reads digits and period from the `otpauth://` URI, and checks the clock before blaming the secret.
- 🗝️ **Seeds that stay out of the transcript.** They live in the OS keychain or your vault. Commands pipe them; nothing prints them.
- 🧯 **No lockouts.** Saved session first, two attempts at most, never the same digits twice, never a backup code as a retry.
- 🎣 **A check against phishing.** A TOTP code works on any page that asks for it, so the page's origin is verified before the code is typed.
- 🔌 **Works with what you have.** A local seed, 1Password, Bitwarden, HashiCorp Vault, 2FAuth, or an MCP server you host yourself.

## Quick start

```bash
npx skills add Paldom/2fa-agents
```

You need Python 3.10 or newer; the scripts use only its standard library. The MCP server also needs [`uv`](https://docs.astral.sh/uv/). Then ask in plain words:

```text
store my GitHub bot's 2FA seed so you can use it later
what's my 2FA code for github? the seed is in ~/.config/totp/github.txt
finish the 2FA step in auth.setup.ts and save the session
```

The first request gives you a command to run in your own terminal, because a seed pasted into a chat stays in its history.

| Other ways to install | Command |
| --- | --- |
| Specific agents | `npx skills add Paldom/2fa-agents -a codex -a cursor` |
| GitHub CLI 2.90 or newer | `gh skill install Paldom/2fa-agents` |
| Claude Code plugin | `/plugin marketplace add Paldom/2fa-agents`, then `/plugin install 2fa-agents@2fa-agents` |

## Skills

| Skill | Use it when | What you get | Try |
| --- | --- | --- | --- |
| [`totp-generate`](skills/totp-generate/) | You hold the seed and need a code now | An offline RFC 6238 code with its remaining validity, and a diagnosis when codes are rejected | `/totp-generate for ~/.config/totp/github.txt` |
| [`totp-secret-store`](skills/totp-secret-store/) | A seed or backup codes need a safe place | Keychain storage, backup codes that are handed out once, a scan for seeds leaked into the repo | `/totp-secret-store where should the bot's seed live?` |
| [`totp-provider-api`](skills/totp-provider-api/) | The seed lives in a password manager or vault | A code from 1Password, Bitwarden, Vault or 2FAuth that fails fast instead of hanging on an unlock prompt | `/totp-provider-api GitHub item in 1Password` |
| [`totp-mcp-server`](skills/totp-mcp-server/) | Any MCP client should be able to ask for codes | A self-hosted server with two read-only tools, an allowlist, a rate limit and an audit log; no tool can export a seed | `/totp-mcp-server for github and aws` |
| [`login-2fa-flow`](skills/login-2fa-flow/) | A script or browser agent is at the prompt | The challenge step done once, inside its window, with the session saved | `/login-2fa-flow fix our flaky CI login` |

## Which one do I need?

1. **You hold the seed** (a QR code, an `otpauth://` URI): `totp-secret-store`, then `totp-generate`.
2. **A vault holds it**: `totp-provider-api`. The seed never reaches your machine.
3. **Several agents or editors need codes**: `totp-mcp-server`.
4. **The login itself is the problem**: `login-2fa-flow`. It works with any of the three above.

They fit together through one contract: a command that prints one code and nothing else, exits 0, and leaves the code at least five seconds to live. To wire all of it up in one session, paste the [setup prompt](docs/setup-prompt.md).

## Limits

- **TOTP only.** Push approvals, passkeys and security keys cannot be scripted; the skills say so and stop. npm has moved to those and refuses new TOTP enrolments, so publish from CI with trusted publishing instead.
- **A seed next to its password is one factor, not two**, for whoever holds the machine. That is a fair trade for a dedicated bot account and a poor one for your personal account.
- **A code the agent types does pass through its context.** It expires within seconds. A seed would not, which is why no skill prints one.
- **Google Authenticator has no API.** `totp-provider-api` explains how to move accounts out of it.

## Contributing and support

Skill proposals and fixes are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). `make check` is the gate, and [AGENTS.md](AGENTS.md) holds the rules for working on this repo with an agent. Questions: [SUPPORT.md](SUPPORT.md). Security reports: [SECURITY.md](SECURITY.md), never a public issue.

[MIT](LICENSE) © 2026 Paldom

<!-- attribution:start -->
---

[![Built with skillskit](https://img.shields.io/badge/built%20with-skillskit-F5A623)](https://github.com/Paldom/skillskit)

Scaffolded with [skillskit](https://github.com/Paldom/skillskit) — eval-first Agent
Skills tooling. This line is yours to delete; nothing checks for it.
<!-- attribution:end -->
