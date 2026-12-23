# Changelog

All notable changes to this repository's skills are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [SemVer](https://semver.org) on the plugin manifest
(breaking skill-interface change → major, new skill → minor, fix → patch).

## [Unreleased]

## [0.2.1] - 2026-12-23

### Security
- `totp-secret-store`: the enrolment step no longer shows a seed inside a `printf`
  command, which left it in shell history. The user now runs a hidden-input command in
  their own terminal, so the seed reaches neither the history nor the agent's transcript.
  The script's hint and the setup prompt say the same.
- `totp-generate`: no longer suggests `TOTP_SECRET=… python3 …` on a command line, for
  the same reason.
- `login-2fa-flow`: the Playwright and Selenium recipes now contain the origin check the
  skill requires before a code is typed. They were missing it.
- `totp-provider-api`: 2FAuth should be v10.0.0 or newer. Advisories for 9.x include
  high-severity authentication bypasses in reverse-proxy mode.

### Fixed
- `totp-generate`: an `otpauth://` URI with a malformed `digits` or `period` crashed with
  a traceback. It now exits 2 and names the bad parameter; the self-test covers it.
- `login-2fa-flow`: npm is no longer shown as a TOTP target. npm refuses new
  authenticator-app enrolments and is phasing out the existing ones; the recipe points to
  trusted publishing.
- `totp-mcp-server`: an unset `${VAR}` in `.mcp.json` does not stop the file from loading,
  as the skill claimed. The server starts with the literal text as its value.

### Changed
- README rewritten: who it is for, which skill to use, what to type, limits.
- The bundled MCP server was re-tested with a real client on `mcp` 2.4.0.
- One graded quality case per skill, so each can be measured with and without it.
- `totp-generate`: two more routing cases, and the recorded live-eval evidence. A reworded
  description was measured against this one and not adopted: better on every count, but
  not by enough to pass the acceptance rule.
- Adopted the skillskit 0.4 tooling: live evals against a real agent, stricter checks.

## [0.2.0] - 2026-08-31

### Added
- Adopted the current skillskit gate: executed trigger evals scoring every trigger
  prompt against every skill description (rank-1 routing accuracy 74.0%), a security
  scan over skill content and bundled scripts, ruff lint and format, README-shape
  validation, pre-commit hooks and a write-time lint hook.

### Changed
- Skill descriptions sharpened where the eval gate showed a sibling outranking a
  skill on its own trigger prompts, or a stated non-trigger matching better than any
  trigger. Fixes changed the scope boundary, not just the wording.

### Fixed
- Findings the new lint gate surfaced in this repo's own scripts, fixed at the
  source; where a rule was wrong for a line it is suppressed there with its reason.

## [0.1.0] - 2026-08-26

### Added
- `totp-generate` — offline RFC 6238 code generation from a held seed. Ships
  `scripts/totp.py` (standard library only): `otpauth://` parsing, `--min-validity`
  to wait out a dying window, `--window` drift diagnosis, `--check-clock`, Steam
  encoder, and `--selftest` against the RFC 6238 Appendix B vectors.
- `totp-secret-store` — custody of seeds and single-use backup codes across macOS
  Keychain, libsecret, PowerShell SecretStore and mode-600 files, with `--pop` for
  spending a backup code exactly once, plus `scripts/scan_leaks.py` to catch seeds
  that are committed, tracked despite `.gitignore`, or in a world-readable directory.
- `totp-mcp-server` — self-hostable MCP server (stdio, `mcp` SDK v2 pinned via PEP
  723) exposing two read-only tools, with an account allowlist enforced before any
  secret access, per-account rate limiting, and an append-only audit log. No tool can
  store, read or export a secret.
- `totp-provider-api` — codes from 1Password, Bitwarden, HashiCorp Vault's TOTP
  secrets engine and 2FAuth behind one exit-code contract, with credential
  preconditions checked up front so an unattended run fails fast instead of hanging on
  an interactive unlock.
- `login-2fa-flow` — driving the 2FA challenge step of an automated login: session
  reuse first, `scripts/preflight.py` to validate the code source without touching the
  target site, one fresh code per attempt, and a two-attempt cap before lockout.
- `docs/setup-prompt.md` — paste-ready `/goal` that wires the five skills together.
- Repository scaffolded from the skills template.

### Notes

The **code-command contract** shared by all five skills is: print the code and nothing
else on stdout, exit 0, return a code with at least ~5 seconds of life, and be
idempotent. `preflight.py` enforces all four, so a vendor CLI's banner on stdout, a
code fetched at a window boundary, or a backup-code source that consumes a code per
call is caught off-site instead of costing a login attempt or a recovery code.

`login-2fa-flow` requires **origin verification before the code is typed**. A TOTP code
has no origin binding, so no code source can tell where its digits are going — the
check has to happen at the form, and it is the only defence against an agent being
talked into entering a valid code on an attacker's page.

External review (three flagship models plus two independent reviewers) shaped several
decisions worth recording: `get_totp_code` is documented as a **code oracle** rather
than as a boundary the allowlist and audit log do not actually provide;
`secret_store.py describe` exists so nothing ever needs to run `get` alone to inspect
a stored value; and the login attempt cap is stated as per-account-across-runs,
because the issuer's failed-attempt counter is durable and no skill here can read it.
