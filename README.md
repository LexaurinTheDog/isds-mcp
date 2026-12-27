# isds-mcp

[![PyPI](https://img.shields.io/pypi/v/isds-mcp)](https://pypi.org/project/isds-mcp/)

MCP server a Python knihovna pro **české datové schránky (ISDS)**. Funguje s Claude Code, Claude Desktop, Codex CLI, Cursorem, Gemini CLI, VS Code a dalšími MCP klienty.

> Neoficiální projekt. Není spojen s Ministerstvem vnitra ani s Digitální a informační agenturou.

## Co umí

| Nástroj | Typ | Popis |
|---|---|---|
| `isds_list_profiles` | čtení | nakonfigurované schránky a stav odesílání |
| `isds_get_box_info` | čtení | údaje o vlastní schránce |
| `isds_list_messages` | čtení | přijaté a odeslané zprávy, stránkování, filtr data |
| `isds_get_delivery_info` | čtení | události doručení, volitelně podepsaná doručenka ZFO |
| `isds_find_databox` | čtení | vyhledání schránky podle názvu, IČO nebo ID |
| `isds_download_message` | zápis | uloží zprávu, přílohy a ZFO na disk, vrátí cesty |
| `isds_mark_as_read` | zápis | označí zprávu jako stáhnutou |
| `isds_prepare_message` | zápis (lokální) | ověří adresáta a soubory, uloží koncept, nic neodesílá |
| `isds_send_message` | **nevratné** | odešle koncept |
| `isds_send_batch` | **nevratné** | hromadné odeslání konceptů s limitem a prodlevou |

Každý nástroj má `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint` a `openWorldHint`.

## Bezpečnostní model

1. **Výchozí režim jen pro čtení.** Odesílání se zapíná proměnnou `ISDS_ALLOW_SEND=true`.
2. **Odeslání ve dvou krocích.** `isds_prepare_message` vrátí `draft_id` a `confirmation_code`. Odeslat jde jen s oběma. Klient, který se před nevratnými nástroji ptá člověka, ukáže přesný koncept.
3. **Žádné duplicity.** Každé odeslání se zapíše do deníku `~/.isds-mcp/journal.jsonl`. Shodný koncept se podruhé neodešle.
4. **Kontrola souborů.** Soubory se čtou jen z `ISDS_FILE_ROOTS`. Pokud se soubor po přípravě konceptu změní (SHA-256), odeslání se odmítne.
5. **Hromadné odeslání má limit.** `ISDS_MAX_BATCH` (výchozí 25 zpráv na volání), `ISDS_BATCH_DELAY` (výchozí 1 s).
6. **Úspora tokenů.** Obsah příloh se modelu nevrací, jen cesty k souborům.
7. **Bezpečné XML.** `defusedxml`, escapování všech vstupů, validace ID.

### Právní upozornění

Odeslání datové zprávy je právní úkon. Server se při každém volání přihlašuje do schránky a přihlášení oprávněné osoby doručuje dodané dokumenty orgánů veřejné moci (zákon č. 300/2008 Sb., § 17 odst. 3, znění od 1. 1. 2026, ověřeno v e-Sbírce 27. 12. 2026). I výpis zpráv tak může spustit lhůty. Pro vývoj používejte testovací prostředí czebox.cz.

## Instalace

Je potřeba Python 3.11+ a [uv](https://docs.astral.sh/uv/).

```bash
uvx isds-mcp --help
# heslo do systémové klíčenky (macOS Keychain, Windows Credential Manager, Secret Service)
uvx --from 'isds-mcp[keyring]' isds-mcp set-password <uzivatel>
```

### Claude Code
```bash
claude mcp add isds -e ISDS_USERNAME=<uzivatel> -e ISDS_ENV=test -- \
  uvx isds-mcp
```
Skill pro Claude (plugin s instrukcemi, bez kódu) je ve složce `plugin/`:
```
/plugin install isds-mcp --marketplace LexaurinTheDog/isds-mcp
```
Plugin obsahuje jen skill `datove-schranky`. Server se připojuje zvlášť podle návodů výše.

### Codex CLI (`~/.codex/config.toml`)
```toml
[mcp_servers.isds]
command = "uvx"
args = ["isds-mcp"]
env = { ISDS_USERNAME = "<uzivatel>", ISDS_ENV = "test" }
```

### Cursor, Claude Desktop, Gemini CLI, VS Code
```json
{ "mcpServers": { "isds": {
  "command": "uvx",
  "args": ["isds-mcp"],
  "env": { "ISDS_USERNAME": "<uzivatel>", "ISDS_ENV": "test" } } } }
```

## Konfigurace

| Proměnná | Výchozí | Význam |
|---|---|---|
| `ISDS_USERNAME` / `ISDS_PASSWORD` | – | jeden profil `default`; heslo raději v klíčence |
| `ISDS_ENV` | `test` | `test` (czebox.cz) nebo `prod` |
| `ISDS_PROFILES` | – | více schránek, např. `advokat,firma` → `ISDS_ADVOKAT_USERNAME`, `ISDS_ADVOKAT_PASSWORD`, `ISDS_ADVOKAT_ENV` |
| `ISDS_DEFAULT_PROFILE` | první profil | výchozí schránka |
| `ISDS_ALLOW_SEND` | `false` | povolí odesílání |
| `ISDS_FILE_ROOTS` | aktuální složka | složky pro přílohy (oddělovač `:`) |
| `ISDS_DOWNLOAD_DIR` | `~/.isds-mcp/downloads` | kam se ukládají zprávy |
| `ISDS_MAX_BATCH` / `ISDS_BATCH_DELAY` | `25` / `1.0` | limity hromadného odeslání |

Testovací schránku zřizuje správce ISDS na `czebox.cz`.

## Ukázkové pokyny

- „Vypiš nepřečtené přijaté zprávy za poslední týden v profilu advokat.“
- „Najdi datovou schránku Městského soudu v Praze a připrav podání s přílohou žaloba.pdf, zatím ho neodesílej.“
- „Stáhni doručenku ke zprávě 123456789 a řekni mi, kdy byla doručena.“

## Knihovna

```python
from isds_core import IsdsClient
with IsdsClient("uzivatel", "heslo", "test") as c:
    for m in c.list_messages("received", from_time="2026-12-01"):
        print(m.dm_id, m.sender, m.subject, m.status_text)
```

## Vývoj

```bash
uv venv && uv pip install -e '.[dev]' && pytest -q && ruff check src tests
```

## Původ

SOAP klient vychází z autorových interních nástrojů (`ds-isds`). Pro inspiraci posloužily open-source projekty [agentovka](https://github.com/matuspavliscak/agentovka), [mcp-server-datovka](https://github.com/VitexSoftware/mcp-server-datovka) a [mcp-datovka](https://github.com/Sensio-cz/mcp-datovka). Jejich kód zde použit není.

Licence MIT. Zásady ochrany soukromí: [PRIVACY.md](PRIVACY.md). Bezpečnost: [SECURITY.md](SECURITY.md).

## Ověření

27. 12. 2026 ověřeno proti produkčnímu ISDS (schránka FO): čtení obálek, doručenky, vyhledání schránky, příprava konceptu, odeslání zprávy (dmID přiděleno, dodáno do schránky příjemce) a ochrana proti opakovanému odeslání.
