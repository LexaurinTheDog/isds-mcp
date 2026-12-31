# Připojení isds-mcp ke Claude Desktop (verze 0.5.0)

Ověřeno 28. 12. 2026 na čistém macOS a Windows (GitHub Actions): instalace uv, `isds-mcp setup`, konfigurace a spuštění serveru se stejným prostředím, jaké má Claude Desktop. Samotná aplikace Claude Desktop se v testu nespouštěla.

## 1. Nainstalujte uv

- macOS (Terminál): `curl -LsSf https://astral.sh/uv/install.sh | sh`
- Windows (PowerShell): `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`

Potom terminál zavřete a otevřete nový, jinak příkaz `uvx` nenajde.

## 2. Uložte přihlašovací údaje do klíčenky (jednou)

```
uvx isds-mcp@0.5.0 setup
```

Nebo otevřete grafický průvodce `isds-setup` z [vydání v0.5.0](https://github.com/LexaurinTheDog/isds-mcp/releases/tag/v0.5.0). Doporučený způsob přihlášení je Mobilní klíč eGovernmentu. Komunikační kód vygenerujete v portálu datové schránky: Nastavení › Možnosti přihlášení › Přihlášení Mobilním klíčem › Vygenerovat přístupové údaje. Údaje se uloží jen do Klíčenky (macOS) nebo Správce pověření (Windows).

## 3. Zjistěte cestu k uvx

- macOS: `which uvx` → typicky `/Users/jmeno/.local/bin/uvx`
- Windows: `where uvx` → typicky `C:\Users\jmeno\.local\bin\uvx.exe`

Na macOS je úplná cesta nutná: Claude Desktop jako grafická aplikace nevidí složku `~/.local/bin` a samotné `"uvx"` skončí chybou „spawn uvx ENOENT“ (server se nepřipojí). Na Windows funguje i samotné `"uvx"`, úplná cesta ale nevadí.

## 4. Přidejte server do Claude Desktop

V horní liště systému otevřete menu **Claude › Settings…** (ne nastavení uvnitř okna chatu), vlevo **Developer** a klikněte na **Edit Config**. Otevře se `claude_desktop_config.json` (macOS `~/Library/Application Support/Claude/`, Windows `%APPDATA%\Claude\`). Vložte:

macOS:
```json
{
  "mcpServers": {
    "isds": {
      "command": "/Users/jmeno/.local/bin/uvx",
      "args": ["isds-mcp@0.5.0"],
      "env": { "ISDS_FILE_ROOTS": "/Users/jmeno/Podani" }
    }
  }
}
```

Windows:
```json
{
  "mcpServers": {
    "isds": {
      "command": "C:\\Users\\jmeno\\.local\\bin\\uvx.exe",
      "args": ["isds-mcp@0.5.0"],
      "env": { "ISDS_FILE_ROOTS": "C:\\Users\\jmeno\\Podani" }
    }
  }
}
```

- `jmeno` nahraďte svým uživatelským jménem; v JSON na Windows se každé `\` píše dvakrát.
- `ISDS_FILE_ROOTS` je složka s podáními, ze které smí server přikládat soubory (nesmí to být celá domovská složka).
- Pro odesílání přidejte do `env` řádek `"ISDS_ALLOW_SEND": "true"`.
- Heslo do souboru nikdy nepište.

## 5. Restartujte a zkontrolujte

Claude Desktop úplně ukončete (macOS Cmd+Q, Windows ikona v oznamovací oblasti › Quit) a spusťte znovu. V poli pro zprávu klikněte na **+** (vlevo dole) › **Connectors** › **Manage connectors** a ověřte, že je tam `isds`.

Zkouška: „Přihlas mě do datové schránky a vypiš posledních 5 přijatých zpráv.“ U Mobilního klíče potvrďte přihlášení v telefonu.

## Důležité

- Výpis přijatých zpráv účtem s právem čtení doručí dodané dokumenty a může spustit lhůty. Ostatní úkony (odeslání, odeslané zprávy, vyhledání schránky) nedoručují.
- Odeslání vždy schvalujete v dialogu aplikace; pokud se dialog neobjeví, v terminálu: `uvx isds-mcp@0.5.0 approve <draft_id>`.
- Na dotaz Klíčenky (macOS) zvolte „Povolit“, ne „Vždy povolit“.
- Server se nepřipojil: zkontrolujte cestu v `command` a log v Claude › Settings › Developer (macOS `~/Library/Logs/Claude/mcp-server-isds.log`, Windows `%APPDATA%\Claude\logs\`).
