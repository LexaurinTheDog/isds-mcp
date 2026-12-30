# Security

Report vulnerabilities privately via GitHub Security Advisories ("Report a vulnerability") on this repository. Please do not open public issues for security problems.

Design notes:
- Credentials (username, password, Mobilní klíč communication code) are entered only in the interactive `isds-mcp setup` terminal command and stored only in the OS secret store (macOS Keychain, Windows Credential Manager, Linux Secret Service; optional 0600 file on headless Linux). No MCP tool accepts or returns them, and the MCP client configuration contains none.
- Mobilní klíč session cookies are kept in server memory only and invalidated on `isds_logout`.
- XML responses are parsed with `defusedxml` (no DTDs, no external entities).
- All user input placed into SOAP requests is XML-escaped and validated (box ID, message ID, IČO).
- File access is restricted to `ISDS_FILE_ROOTS` (read; empty by default; `$HOME`, its parents and filesystem roots refused; every hidden path component, secret-looking names (`*.env`, `*.key`, `*.pem`, `*.p12`, `*.kdbx`, names containing credential/secret/password/heslo/token) and the server state dir always denied; comparisons are case-insensitive on macOS and Windows; files are opened without following symlinks and re-checked by inode) and `ISDS_DOWNLOAD_DIR` (write: 0700/0600, `O_EXCL|O_NOFOLLOW`, no overwrite).
- Sending is disabled unless `ISDS_ALLOW_SEND=true`. Drafts get a random id, are immutable, HMAC-signed (content, id and creation time) with a per-install key, expire after 24 h and are re-verified at send time. Terminal approvals are bound to the fingerprint the human was shown, expire after 15 minutes and are consumed before the send call; a send whose outcome is unknown (transport error) blocks automatic resend. `ISDS_REQUIRE_TERMINAL_APPROVAL=true` disables dialog approval. The approval dialog lists recipient and attachments first, with control, format and invisible Unicode characters removed; at most 20 drafts per dialog. Every send needs a human approval that no MCP tool can produce: an MCP elicitation dialog showing the full draft, or `isds-mcp approve <draft_id>` typed in an interactive terminal. Approvals are bound to one draft fingerprint; sending is serialised with a file lock and journaled.
- Sender-controlled ISDS fields are stripped of control and bidi characters and length-capped; server instructions tell the model that message content is data, not instructions.
- Downloaded files get Mark-of-the-Web (Windows) or the quarantine attribute (macOS). Mobilní klíč login requests are rate-limited (one per 60 s per profile).
- Tools that log in to ISDS are not annotated read-only, because listing received messages (GetListOfReceivedMessages) with an account that has read rights serves documents (zákon č. 300/2008 Sb., § 17 odst. 3; ISDS Provozní řád, II.4), and the agent should not work with the box without the user knowing.
- HTTP clients use `trust_env=False` (no proxy/CA/netrc from the environment), no redirects, TLS verification, bounded response size and strict base64.
- Legacy environment passwords are accepted only with `ISDS_ALLOW_ENV_SECRETS=true` and are removed from the process environment at startup.
- CI pins every action to a commit SHA, uses locked dependencies (`uv.lock`, `Cargo.lock`), runs `pip-audit`, checks each supported Rust build graph against OSV, and release binaries carry GitHub build-provenance attestations.

Known limitation (trust boundary): a coding agent usually runs as the same OS user. A process that can execute arbitrary code as that user can read OS keychain items it was allowed to read, files in `~/.isds-mcp`, and could drive a terminal. The safeguards above stop misuse through MCP tools and prompt injection; they are not a sandbox. Prefer Mobilní klíč profiles (each login is confirmed on the phone), answer the macOS Keychain prompt with "Allow" rather than "Always Allow", and run untrusted agents in a sandbox without access to your home directory.

## Access levels

Profiles may be limited to `send_sent` or `send_only`. The server enforces the limit per tool. Before each operation on a limited profile it also checks the account's privileges via `GetUserInfoFromLogin`, which does not cause delivery. If a limited profile's account can read received messages, the server rejects it, because under Czech law (§ 17(3) Act 300/2008) listing received messages with such an account serves pending documents. Even with `allow_read_rights`, a limited profile never lists received messages.


Changing or removing a saved profile invalidates its cached mobile session on the next operation. Limited profiles require unambiguous privilege data. For sent-only receipt access the authenticated mailbox must list the message as sent.

A draft binds the sender mailbox ID and profile revision. Submission checks both again and revalidates the approval under the send lock. A durable pending journal entry blocks automatic retries after interruption. Check the sent folder before attempting to resolve an uncertain outcome. Legacy journals only support exact draft fingerprint matches.

Use matching server and setup versions when updating profiles. Recreate drafts from older versions and keep the same secret store when rotating credentials. See the [upgrade instructions](README.md#aktualizace-z-verze-040-a-starších).
