# Security

Report vulnerabilities privately via GitHub Security Advisories ("Report a vulnerability") on this repository. Please do not open public issues for security problems.

Design notes:
- Credentials are read from environment variables or the OS keychain and are never returned in tool output or logs.
- XML responses are parsed with `defusedxml` (no DTDs, no external entities).
- All user input placed into SOAP requests is XML-escaped and validated (box ID, message ID, IČO).
- File access is restricted to `ISDS_FILE_ROOTS` (read) and `ISDS_DOWNLOAD_DIR` (write).
- Sending is disabled unless `ISDS_ALLOW_SEND=true` and always requires a prepared draft plus its confirmation code. A draft whose files changed after preparation is refused.
