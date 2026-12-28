# Zásady ochrany soukromí / Privacy policy

Platné od 27. 12. 2026. Autor a správce kódu: Vojtěch Říha.

## Česky
- isds-mcp je místní program. Běží na počítači uživatele a komunikuje pouze s Informačním systémem datových schránek (ws1.mojedatovaschranka.cz, resp. testovací ws1.czebox.cz).
- Autor neprovozuje žádný server, nesbírá telemetrii a nemá přístup k přihlašovacím údajům, zprávám ani přílohám.
- Přihlašovací údaje (jméno, heslo, komunikační kód Mobilního klíče) zadává uživatel jen v terminálu a ukládají se jen do úložiště operačního systému (Klíčenka macOS, Správce pověření Windows, Secret Service na Linuxu). Jazykovému modelu se nikdy nepředávají. Relace Mobilního klíče se drží jen v paměti.
- Lokálně se ukládají: koncepty zpráv a deník odeslání (`~/.isds-mcp/`), stažené zprávy a přílohy (`ISDS_DOWNLOAD_DIR`). Uživatel je může kdykoli smazat.
- Data, která nástroje vrátí, předává MCP klient jazykovému modelu, který uživatel zvolil. Jejich zpracování se řídí podmínkami daného poskytovatele modelu. Obsah příloh se modelu nevrací, nástroje vrací jen cesty k souborům.
- Program není určen osobám mladším 18 let.
- Kontakt: GitHub Issues tohoto repozitáře.

## English
isds-mcp runs locally and talks only to the official ISDS endpoints. The author operates no server, collects no telemetry and never receives credentials, messages or attachments. Drafts, a send journal and downloads are stored locally and can be deleted at any time. Tool output is passed by your MCP client to the model provider you chose and is governed by that provider's terms. Attachment contents are not returned to the model, only file paths. Not intended for users under 18. Contact: GitHub Issues.
