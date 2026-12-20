# Changelog

All notable changes to Surfski are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Every pull request adds a line under
`[Unreleased]`; a release moves those lines into a version section (see [RELEASING.md](RELEASING.md)).

## [Unreleased]

## [0.2.0] - 2026-12-20

### Added

- **`create_attachment_download`** (opt-in, `ATTACHMENT_DOWNLOADS=true`): a single-use, 2-minute download of
  an attachment's original file, with its size and sha256, for clients that can run `curl`.
- **`include_attachments`** on `search_threads` and `search_all_accounts`: each thread lists its
  attachments (message, filename, type, size, `part_id`). Off by default, since it fetches whole messages;
  with it on, at most 20 threads per mailbox are returned.
- Search results list each thread's `message_ids` and the mailboxes that were searched.

### Changed

- **Empty searches explain themselves** (part of #53): the result says nothing matched, that Spam and
  Trash were left out unless the query names them, and, for `search_threads`, which of your other
  mailboxes were not searched. `search_all_accounts` lists the mailboxes it could not search and says
  when you have none linked.
- A query that names Spam or Trash (`in:spam`, `in:trash`, `in:anywhere`) now searches them; the API
  used to leave them out regardless.

## [0.1.1] - 2026-12-03

### Added

- **Listed in the official MCP Registry** as `io.github.rayhu/surfski`. A new `server.json`
  describes the OCI image and its environment variables, the image carries the
  `io.modelcontextprotocol.server.name` label the Registry uses to verify ownership, and the
  release workflow publishes each tagged version to the Registry with GitHub OIDC (no stored token).

### Changed

- README: a Glama listing badge.
- ROADMAP: a "Phase 2b: from user research" section with six new issues (#53–#58).

## [0.1.0] - 2026-10-21

The first release: a self-hosted remote MCP server that gives Claude access to many Gmail
mailboxes per user, with per-user isolation.

### Added

- **Multi-mailbox Gmail tools:** `link_account` / `relink_account` (Google consent per mailbox,
  PKCE, single-use state), `list_accounts`, `rename_account`, `unlink_account`, `search_threads`,
  `search_all_accounts`, `get_thread`, `get_message`, `list_labels`.
- **Drafts** (#14): `create_draft`, `list_drafts`, `get_draft`, `update_draft`, `delete_draft`.
- **Address aliases and send-from** (#1): `list_addresses`, `set_address_label`, `set_default_from`;
  drafts pick the right From address from the mailbox's verified send-as addresses.
- **`forward_message`** (#15), as a draft or sent per the send policy.
- **Opt-in sending** (#2): `SENDING_ENABLED` plus a per-mailbox `off` / `confirm` / `auto` policy,
  `send_draft` and `send_email`, daily and recipient caps, an optional recipient domain allowlist,
  and confirm links on owner-authenticated `/send` pages. Raising a policy needs a fresh Google
  sign-in by the owner.
- **Confirm via MCP elicitation** (#27): `confirm` sends are approved in the MCP client when it
  supports form elicitation (`CONFIRM_CHANNEL=auto`), with the confirm link as the fallback.
- **`get_attachment`** (#9): text from text/CSV/JSON/XML/HTML, PDF, DOCX, XLSX and PPTX attachments,
  with size, time and zip-bomb limits; never binary.
- **Attachments on drafts** (#16): `create_draft`, `update_draft`, `send_email` and `forward_message`
  attach files from messages in the same mailbox (20 MB total).
- **`delete_my_data` and `export_my_data`** (#3), with `AUDIT_ON_DELETE=delete|pseudonymize`.
- **`find_contact`** (#18): resolve a name to an address from the caller's own mail headers.
- **`unsubscribe`** (#17): `List-Unsubscribe` one-click (RFC 8058), mailto through the send policy,
  plain web links returned, always previewed before acting.
- **Opt-in mailbox triage** (#8): `TRIAGE_ENABLED` plus a per-mailbox `enable_triage` Google
  re-consent for `gmail.modify`; mark read/unread, star, archive, move to Inbox, user labels, Trash
  and untrash, with per-call and daily caps and no permanent delete.
- **`ALLOWED_DOMAINS`** (#6): allow whole Google Workspace domains, matched on the primary domain
  and Google's verified `hd` claim.
- **Admin CLI** (#7): `surfski serve` (default) and local `surfski admin list | unlink |
  purge-owner | rotate-token-key | audit`.
- **Key rotation** (#7): `TOKEN_ENCRYPTION_KEY_OLD` / `TOKEN_ENCRYPTION_KEYS_OLD` and
  `STORAGE_ENCRYPTION_KEY_OLD`, with `rotate-token-key` re-encrypting every token in one transaction.
- **Prometheus metrics** (#10): `/metrics` behind `METRICS_ENABLED` and a Bearer `METRICS_TOKEN`,
  with no personal data in any label.
- **Backups** (#5): `scripts/backup.sh` with a consistent SQLite snapshot, retention and restore.
- **CI and images** (#4): pytest, a Docker smoke test and shellcheck on every PR; multi-arch
  (amd64/arm64) images on GHCR for release tags.
- **In-client confirmation on 2026-07-28 connections** (#33): `confirm` sends (`send_draft`,
  `send_email`, `forward_message` with `send=true`) and draft-policy calendar writes return an
  `InputRequiredResult` (SEP-2322) with the same sanitized form when the client supports form
  elicitation, instead of always falling back to the confirm link. The client's second call is
  completed by a middleware without re-running the tool, with a single-use continuation bound to the
  owner, the tool and its exact arguments, then the shared recheck. Decline keeps the draft; a
  malformed answer gets the link; nothing is ever sent without an explicit `true`.
- **Calendar module** (#19), behind `FEATURES=mail,calendar`: `enable_calendar` / `disable_calendar`
  (per-mailbox Google re-consent adding `calendar.readonly` + `calendar.events`), `list_calendars`,
  `list_events`, `get_event`, cross-account `find_free_time` (merged free/busy, working hours, DST-safe),
  and `create_event`, `update_event`, `respond_to_event`, `delete_event` under a per-mailbox
  `calendar_policy` (`draft` by default: confirmed in the client or on a one-time owner-session link;
  `auto` raised only after owner re-auth via `set_calendar_policy`). Attendees outside the mailbox's
  domain follow the sending safeguards (`SEND_MAX_RECIPIENTS`, `ALLOWED_RECIPIENT_DOMAINS`, new
  `CALENDAR_INVITE_DAILY_CAP`, cancellations included). Patches and deletes send `If-Match`; `delete_event`
  emails nobody by default. Times are ISO 8601 with offsets plus the calendar's IANA zone; naive inputs
  are rejected, and free/busy arithmetic is done in UTC so DST days have their real length.
- Versioned releases: `surfski --version`, the version in the MCP server info and in
  `surfski_build_info`, this changelog, a release workflow that checks the tag against
  `pyproject.toml` and publishes a GitHub Release from the changelog, and `RELEASING.md` (#11).

### Security

- Owner isolation: every `accounts` query a tool makes is scoped to the caller, with tests per data
  path. Only the local admin CLI reads across owners.
- Refresh tokens are Fernet-encrypted at rest (optional per-owner keys); access tokens live only in
  memory. Logs never contain tokens, auth codes, message bodies or email addresses; audit-row details never contain them either (the audit `owner` column is the caller's own email, and is replaced in pseudonymize mode).
- Fail-closed configuration: the server refuses to start with missing or malformed secrets or an
  empty allowlist; public mail providers can't be allowlisted as domains.
- Write features (sending, triage, calendar writes) are off by default: sending and triage need
  an operator switch plus a per-mailbox opt-in confirmed by the owner outside the conversation;
  calendar needs `FEATURES` to include it and per-mailbox consent, and its writes default to the
  `draft` policy (confirm before writing).
- The unsubscribe POST is SSRF-hardened (https, public addresses only, pinned connection, redirect
  and size limits).
- Hardened container: non-root uid 10001, read-only root filesystem, `cap_drop: ALL`,
  `no-new-privileges`, published on `127.0.0.1` only.
- Attachment text extraction runs in a short-lived subprocess with a wall-clock timeout and rlimits
  (address space, CPU, no file writes, no new processes, few open files), at most 2 at a time;
  timeouts, OOM and crashes become a clean tool error. Its environment carries no secrets, its
  output is size-capped and type-checked, and the server is non-dumpable on Linux so a worker can't
  read the server's environment or memory. Configure with `EXTRACT_SANDBOX`, `EXTRACT_TIMEOUT_S`
  and `EXTRACT_MEMORY_MB` (#30).
- The extraction worker confines itself with Landlock before parsing: read-only access to the
  Python installation and system libraries only, so a parser exploit can't read `DATA_DIR` (the
  SQLite database, the OAuth store) or write anywhere, and no TCP with Landlock ABI 4+. A seccomp
  filter blocks `socket()`, `io_uring_setup()` and path `truncate()`. The protection level is logged
  at startup (including any Landlock path rules that couldn't be added, as a warning) and exported as
  `surfski_extract_sandbox_info`. `EXTRACT_SANDBOX_STRICT=true` refuses to read attachments below
  the `full` level (Landlock filesystem confinement plus a kernel network block). CI verifies it in
  the hardened container (#43).
- Confirmation-link data in `action_tokens` (draft ids, PKCE verifiers, proposed calendar events) is
  encrypted with the owner's token key and erased as soon as the link is used or expires; pending
  links stay valid during a token key rotation while the old key is set (#19).
- Send continuations are only resumable when `SENDING_ENABLED` is on (#33).
- The Docker actions in the CI and release workflows are pinned to full commit SHAs (#30).
- Log redaction also hides `Authorization: …` headers and `Bearer <token>` values (#11).

### Changed

- Runtime standardized on Python 3.14 (Docker image and `.python-version`), with Python 3.12 as the
  supported minimum (#25).
- The project was renamed to Surfski.
