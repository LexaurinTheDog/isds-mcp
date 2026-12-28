# Security

Report vulnerabilities privately via GitHub Security Advisories ("Report a vulnerability") on this repository. Please do not open public issues for security problems.

Design notes:
- Credentials (username, password, Mobilní klíč communication code) are entered only in the interactive `isds-mcp setup` terminal command and stored only in the OS secret store (macOS Keychain, Windows Credential Manager, Linux Secret Service; optional 0600 file on headless Linux). No MCP tool accepts or returns them, and the MCP client configuration contains none.
- Mobilní klíč session cookies are kept in server memory only and invalidated on `isds_logout`.
- XML responses are parsed with `defusedxml` (no DTDs, no external entities).
- All user input placed into SOAP requests is XML-escaped and validated (box ID, message ID, IČO).
- File access is restricted to `ISDS_FILE_ROOTS` (read) and `ISDS_DOWNLOAD_DIR` (write).
- Sending is disabled unless `ISDS_ALLOW_SEND=true` and always requires a prepared draft plus its confirmation code. A draft whose files changed after preparation is refused.
