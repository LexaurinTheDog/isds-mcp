# isds-mcp

[![PyPI](https://img.shields.io/pypi/v/isds-mcp)](https://pypi.org/project/isds-mcp/)

MCP server a Python knihovna pro **české datové schránky (ISDS)**. Funguje s Claude Code, Claude Desktop, Codex CLI, Cursorem, Gemini CLI, VS Code a dalšími MCP klienty.

> Neoficiální projekt. Není spojen s Ministerstvem vnitra ani s Digitální a informační agenturou.

## Co umí

| Nástroj | Typ | Popis |
|---|---|---|
| `isds_list_profiles` | správa relací | vypíše profily a stav přihlášení, ukončí relace změněných nebo smazaných profilů |
| `isds_login` / `isds_logout` | přihlášení | Mobilní klíč: notifikace do telefonu, relace jen v paměti |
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
2. **Odeslání schvaluje člověk.** `isds_prepare_message` uloží podepsaný koncept (HMAC, platnost 24 hodin) a vrátí jen `draft_id`. `isds_send_message` si pak vyžádá souhlas přímo od člověka: v dialogu MCP klienta (elicitation) s úplným přehledem adresáta, věci a příloh, nebo, pokud klient dialog neumí, příkazem `isds-mcp approve <draft_id>` v terminálu, kde uživatel napíše `ODESLAT`. Agent souhlas sám vytvořit nemůže přes žádný nástroj. Koncept upravený po přípravě se odmítne. Schválení v terminálu platí 15 minut, jen pro zobrazený koncept a jen na jeden pokus. Proměnná `ISDS_REQUIRE_TERMINAL_APPROVAL=true` vypne schvalování dialogem a vyžaduje vždy terminál.
3. **Ochrana proti duplicitám.** Před odesláním server ověří ID schránky odesílatele a uloží pokus do deníku `~/.isds-mcp/journal.jsonl`. Při výpadku nebo neúplném potvrzení zablokuje opakování. Nejdříve zkontrolujte odeslané zprávy v ISDS. Při porovnávání nových záznamů se nebere v úvahu umístění souborů ani změna údajů o adresátovi ve vyhledávači. U starších záznamů lze zjistit pouze shodu celého původního konceptu.
4. **Přihlašovací údaje mimo agenta.** Zadávají se jen v terminálu (`isds-mcp setup`) a ukládají do úložiště operačního systému. Žádný nástroj je nepřijímá ani nevrací.
5. **Kontrola souborů.** Přílohy se čtou jen ze složek v `ISDS_FILE_ROOTS`; bez nastavení nelze přikládat nic. Domovská složka ani kořen disku jako povolená složka nejdou, skryté soubory a složky (začínající tečkou), soubory jako `*.env`, `*.key`, `*.pem` nebo s „heslo“, „token“, „secret“ v názvu a soubory ve složce serveru se nikdy nepřiloží (bez ohledu na velká a malá písmena). Pokud se soubor po přípravě konceptu změní (SHA-256), odeslání se odmítne. Stažené soubory se ukládají s právy 0600, bez přepisu, bez následování symbolických odkazů a s příznakem „staženo z internetu“ (Windows Mark-of-the-Web, macOS karanténa), takže Office u nich blokuje makra.
6. **Obsah zpráv je nedůvěryhodný.** Předmět, odesílatel a názvy příloh pocházejí od třetích stran; server z nich odstraní řídicí a obousměrné znaky (např. U+202E) a agentovi výslovně říká, že jde o data, ne pokyny.
7. **Nástroje, které pracují se schránkou, nejsou označeny jako jen pro čtení.** Výpis přijatých zpráv účtem s právem čtení doručuje dokumenty a ani ostatní nástroje nemají agentovi stačit bez vědomí uživatele. Klient se proto může před jejich spuštěním zeptat.
8. **Hromadné odeslání má limit.** `ISDS_MAX_BATCH` (výchozí 25 zpráv na volání), `ISDS_BATCH_DELAY` (výchozí 1 s). U smíšené dávky se v dialogu zobrazí všechny zprávy včetně dříve schválených.
9. **Úspora tokenů.** Obsah příloh se modelu nevrací, jen cesty k souborům.
10. **Bezpečné XML.** `defusedxml`, escapování všech vstupů, validace ID.

### Právní upozornění

Odeslání datové zprávy je právní úkon. Dodaný dokument je doručen přihlášením osoby, která má s ohledem na rozsah svého oprávnění přístup k dodanému dokumentu (zákon č. 300/2008 Sb., § 17 odst. 3, znění od 1. 1. 2026, ověřeno v e-Sbírce 29. 12. 2026). U aplikací třetích stran, tedy i u isds-mcp, se za takové přihlášení považuje „výhradně stažení seznamu došlých zpráv – GetListOfReceivedMessages“ ([Provozní řád ISDS k 26. 6. 2026](https://datovka.gov.cz/info/files/2245_Provozni_rad_ISDS_26_06_2026.pdf), kap. II.4 a II.8). Výpis přijatých zpráv (`isds_list_messages`, `direction="received"`) účtem s právem čtení proto doručí dodané dokumenty a může spustit lhůty. Ostatní nástroje dokumenty nedoručují. Pro vývoj používejte testovací prostředí czebox.cz.

## Instalace

Je potřeba Python 3.11+ a [uv](https://docs.astral.sh/uv/).

### 1. Profil schránky (jednou, v terminálu)

Nejjednodušší je průvodce **isds-setup**: jeden malý program bez instalace Pythonu. Stáhněte ho pro svůj systém z [posledního vydání](https://github.com/LexaurinTheDog/isds-mcp/releases/latest) a spusťte:

| Systém | Soubor | Spuštění |
|---|---|---|
| macOS (Apple Silicon) | `isds-setup-aarch64-apple-darwin.app.zip` | rozbalit, dvojklik na `isds-setup.app` (do podepsání viz níže) |
| macOS (Intel) | `isds-setup-x86_64-apple-darwin.app.zip` | rozbalit, dvojklik na `isds-setup.app` |
| Windows | `isds-setup-x86_64-pc-windows-msvc.zip` | rozbalit, dvojklik na `isds-setup.exe` |
| Linux | `isds-setup-x86_64-unknown-linux-gnu.tar.gz` | rozbalit, `./nainstalovat.sh` (přidá průvodce do nabídky aplikací), nebo rovnou `./isds-setup --gui` |

Pro terminál jsou pro macOS k dispozici i samotné programy `isds-setup-<cíl>.tar.gz` (`./isds-setup --cli`), na Linuxu bez klíčenky `./isds-setup --soubor`.

Aplikace pro macOS je zatím podepsaná jen lokálně (ad hoc), ne certifikátem Apple Developer ID a bez notarizace. macOS ji proto při prvním spuštění zablokuje: otevřete **Nastavení systému › Soukromí a zabezpečení** a u hlášky o `isds-setup` zvolte **Přesto otevřít**. Podepsaná a notarizovaná verze bude následovat. Windows SmartScreen může u nepodepsaného `isds-setup.exe` zobrazit varování: **Další informace › Přesto spustit**.

Kontrolní součty jsou v souboru `SHA256SUMS` u vydání. Průvodce má pět kroků, údaje se zadávají bez zobrazení, ověří se zpětným čtením a v paměti se po uložení přepíší nulami. Zdrojový kód je ve složce [`setup-tool/`](setup-tool/).

**Grafický průvodce.** Spuštěný dvojklikem (nebo s volbou `--gui`) otevře `isds-setup` okno se třemi kroky: přidat schránku, ověřit přihlášení a připojit aplikaci. Z terminálu se spustí textový průvodce, vynutit ho lze volbou `--cli`. Okno:

- ověří přihlášení heslem i Mobilním klíčem přímo, bez Pythonu, a to jen operacemi `GetOwnerInfoFromLogin` a `GetUserInfoFromLogin`, které nezpůsobují doručení; profil uloží až po úspěšném ověření (nebo na výslovnou volbu „Uložit bez ověření“);
- ukáže práva účtu a omezený profil s účtem, který smí číst přijaté zprávy, neuloží;
- zapíše nastavení serveru do Claude Desktop, Cursoru nebo Codexu, se zálohou původního souboru, včetně složky s podáními a povolení odesílání;
- vykresluje se procesorem bez grafické karty, takže funguje i přes vzdálenou plochu a ve virtuálních strojích.

Na macOS se při spuštění serveru objeví dialog Klíčenky „python chce použít důvěrné informace…“. Zvolte **Povolit**, ne „Vždy povolit“: Klíčenka povoluje přístup programu `python`, ne konkrétnímu serveru, takže „Vždy povolit“ by bez dotazu pustil k heslu i jiný skript spuštěný stejným Pythonem (například agentem). Na Windows a Linuxu může položku číst každý proces přihlášeného uživatele.

**Doporučení: přihlašujte se Mobilním klíčem.** Každé přihlášení potvrzujete v telefonu, takže samotný komunikační kód k přístupu nestačí. U přihlášení heslem je hranicí bezpečnosti váš uživatelský účet: agent, který smí spouštět libovolné příkazy, by se k heslu dostat mohl.

Stejného výsledku dosáhnete i bez průvodce příkazem:

```bash
uvx isds-mcp setup
```

Průvodce se zeptá na název profilu, prostředí (`prod` nebo `test`), způsob přihlášení, přihlašovací jméno a heslo nebo komunikační kód. **Tajné údaje se zadávají jen zde a ukládají se jen do úložiště operačního systému.** Žádný MCP nástroj je nepřijímá ani nevrací, agent je tedy nikdy nevidí. Konfigurace MCP klienta neobsahuje žádné přihlašovací údaje.

Další příkazy: `isds-mcp profiles`, `isds-mcp login <profil>` (test přihlášení), `isds-mcp approve <draft_id>` (schválení odeslání), `isds-mcp remove <profil>`, `isds-mcp doctor` (které úložiště se používá). Příkazy `setup`, `login`, `approve` a `remove` fungují jen v interaktivním terminálu.

### 2. Připojení k agentovi

#### Claude Code
```bash
claude mcp add isds -- uvx isds-mcp@0.5.0
```
Skill pro Claude (plugin s instrukcemi, bez kódu) je ve složce `plugin/`:
```
/plugin install isds-mcp --marketplace LexaurinTheDog/isds-mcp
```

#### Codex CLI (`~/.codex/config.toml`)
```toml
[mcp_servers.isds]
command = "uvx"
args = ["isds-mcp@0.5.0"]
```

#### Claude Desktop
Podrobný ověřený návod: [docs/claude-desktop.md](docs/claude-desktop.md). Na macOS je v `command` nutná úplná cesta k `uvx` (zjistíte ji `which uvx`), protože Claude Desktop nevidí `~/.local/bin`.

#### Cursor, Gemini CLI, VS Code
```json
{ "mcpServers": { "isds": { "command": "uvx", "args": ["isds-mcp@0.5.0"] } } }
```

## Přihlášení

| Metoda | Podpora | Poznámka |
|---|---|---|
| **Mobilní klíč eGovernmentu** | ano, doporučeno | uživatelské jméno + komunikační kód, každé přihlášení potvrdíte v telefonu |
| Jméno a heslo | ano | ISDS vyžaduje změnu hesla každých 90 dní |
| Jméno, heslo a OTP, SMS nebo klientský certifikát | ne | ISDS je v API ruší (nejdříve březen 2027), nově je nelze zaregistrovat ([ISDS, prosinec 2026](https://datovka.gov.cz/info/files/2259_Info_pro_vyvojare_2026_12.pdf)) |
| Identita občana (Bankovní identita, eObčanka, NIA ID) | ne | funguje jen v klientském portálu, ISDS ji pro webové služby nenabízí |
| Systémový certifikát spisové služby | zatím ne | pro registrované spisové služby, plánováno |

### Mobilní klíč

1. V portálu datové schránky aktivujte Mobilní klíč: Nastavení › Možnosti přihlášení › Přihlášení Mobilním klíčem.
2. Na stejné stránce v části „Přihlašování ostatních aplikací“ stiskněte **Vygenerovat přístupové údaje** a získáte komunikační kód.
3. Spusťte `isds-mcp setup`, zvolte Mobilní klíč a zadejte jméno a komunikační kód.
4. V agentovi požádejte o přihlášení. Nástroj `isds_login` pošle notifikaci do aplikace Mobilní klíč eGovernmentu. Po potvrzení platí relace do 30 minut nečinnosti, `isds_logout` ji ukončí.

Přihlašovací cookie se drží jen v paměti běžícího serveru, na disk se nezapisuje.

## Úroveň přístupu

Každý profil má jednu ze tří úrovní přístupu (`access` v `profiles.json`, volba v `isds-mcp setup` i `isds-setup`, případně proměnná `ISDS_<PROFIL>_ACCESS` nebo `ISDS_ACCESS`):

| Úroveň | Agent smí | Agent nesmí |
|---|---|---|
| `full` (výchozí) | odesílat, číst a stahovat přijaté i odeslané zprávy, doručenky, označit jako přečtené | – |
| `send_sent` | odesílat, vyhledávat v seznamu schránek, vidět a stahovat všechny dostupné odeslané zprávy s přílohami a doručenkami, vidět obálky nepřevzatých přijatých zpráv (stav 4 „dodána“) | otevřít nebo stáhnout přijatou zprávu, vidět obálky už doručených zpráv, označit zprávu jako přečtenou |
| `send_only` | odesílat, vyhledat adresáta, informace o schránce | číst seznamy i zprávy |

U uloženého profilu smí `ISDS_<PROFIL>_ACCESS` oprávnění pouze zúžit. Například `ISDS_FIRMA_ACCESS=send_only` omezí profil `firma` pro daný proces. Nastavení `full` nerozšíří oprávnění uložená v profilu. Samostatná proměnná `ISDS_ACCESS` nastavuje výchozí profil přihlašovaný přes `ISDS_USERNAME` a `ISDS_PASSWORD`.

U profilů `send_sent` a `send_only` server před každou operací ve schránce ověřuje oprávnění účtu přes `GetUserInfoFromLogin`. Změnu uloženého profilu načte při dalším volání a ukončí původní relaci Mobilního klíče.

Pokud účet smí číst přijaté zprávy, server ho u omezeného profilu ve výchozím nastavení odmítne. Výjimku lze povolit volbou `"allow_read_rights": true` v profilu. I s touto výjimkou server od verze 0.4.3 u takového účtu odmítne výpis přijatých zpráv ještě před voláním ISDS. U profilu `send_sent` lze vypsat obálky ve stavu 4 pouze s účtem bez práva čtení. Profil `send_only` neumožňuje žádný výpis zpráv.

U profilu `send_sent` server před vrácením doručenky porovná ID odesílatele z `GetDeliveryInfo` s ID přihlášené schránky. Pokud se neshodují nebo odesílatele nelze ověřit, doručenku neposkytne.

### Co umí pověřená osoba bez práva čtení

Ověřeno 28. 12. 2026 na ostré schránce s pověřenou osobou s právy „Posílat zprávy a číst odeslané“, „Zobrazovat seznamy a doručenky“ a „Vyhledávat schránky“ (userPrivils 28):

| Operace ISDS | Výsledek | Nástroj isds-mcp |
|---|---|---|
| GetOwnerInfoFromLogin, GetUserInfoFromLogin, GetPasswordInfo | povoleno | `isds_get_box_info`, `isds_get_sending_options` |
| FindDataBox, CheckDataBox, ISDSSearch2 | povoleno | `isds_find_databox` |
| FindPersonalDataBox, GetDataBoxActivityStatus | odmítnuto (1004) | – |
| CreateMessage | povoleno | `isds_send_message`, `isds_send_batch` |
| DataBoxCreditInfo, PDZInfo | povoleno | `isds_get_sending_options` |
| GetListOfSentMessages, GetMessageStateChanges | povoleno | `isds_list_messages` (sent) |
| SignedSentMessageDownload | povoleno | `isds_download_message` (sent) |
| GetDeliveryInfo, GetSignedDeliveryInfo, GetMessageAuthor | povoleno | `isds_get_delivery_info` |
| MessageEnvelopeDownload, MessageDownload | odmítnuto (1207 „Nemáte oprávnění číst žádné datové zprávy“) | – |
| GetListOfReceivedMessages | povoleno, vrací obálky přijatých zpráv | `isds_list_messages` (received): u `send_sent` jen stav 4 (nepřevzaté), u `send_only` blokováno |
| ISDSSearch2 | povoleno | `isds_search_databoxes` (fulltext) |

Právo „Zobrazovat seznamy a doručenky“ tedy v ISDS zpřístupní i seznam přijatých zpráv (odesílatel, věc). Zprávu tím neotevře ani nedoručí, ale pro úroveň `send_only` je lepší ho pověřené osobě nedávat.

Jak připravit účet jen pro odesílání: oprávněná osoba nebo administrátor schránky v portálu ISDS (Nastavení › Uživatelé) založí pověřenou osobu s právy „Posílat zprávy a číst odeslané“ a „Vyhledávat schránky“, u `send_sent` i „Zobrazovat seznamy a doručenky“ (bez něj nejsou dostupné doručenky ani obálky nepřevzatých zpráv; u `send_only` ho nedávejte). Nesmí mít „Číst všechny zprávy“ ani „Číst zprávy kromě do vlastních rukou“. `isds-mcp login <profil>` vypíše oprávnění účtu.

## Uložení přihlašovacích údajů

| Systém | Úložiště | Poznámka |
|---|---|---|
| macOS | Klíčenka (Keychain) | bez další instalace |
| Windows | Správce pověření (Windows Credential Manager) | šifrováno přihlášením do Windows (DPAPI) |
| Linux s grafickým prostředím | Secret Service: GNOME Keyring, KWallet nebo KeePassXC | klíčenka musí být odemčená v rámci přihlášení |
| Linux bez grafického prostředí (server, WSL, kontejner) | `ISDS_SECRET_BACKEND=file` → `~/.isds-mcp/secrets.json` | chráněno jen právy souboru 0600; server odmítne soubor čitelný pro ostatní |

Výchozí volba `ISDS_SECRET_BACKEND=auto` použije systémovou klíčenku. Když na Linuxu žádná není, server skončí srozumitelnou chybou a do souboru nic tiše neuloží. Souborové úložiště je potřeba zvolit výslovně a na Windows není dostupné.

Na Linuxu bez grafického prostředí doporučujeme nejprve zkusit Secret Service, například `gnome-keyring-daemon` v uživatelské relaci. Návod najdete v [dokumentaci knihovny keyring](https://github.com/jaraco/keyring#using-keyring-on-headless-linux-systems).

## Konfigurace

Proměnné prostředí obsahují jen netajná nastavení.

| Proměnná | Výchozí | Význam |
|---|---|---|
| `ISDS_DEFAULT_PROFILE` | z `isds-mcp setup` | výchozí profil |
| `ISDS_ALLOW_SEND` | `false` | povolí odesílání |
| `ISDS_FILE_ROOTS` | nenastaveno (přikládání vypnuto) | složky pro přílohy (oddělovač `:`, na Windows `;`); ne domovská složka ani kořen disku |
| `ISDS_DOWNLOAD_DIR` | `~/.isds-mcp/downloads` | kam se ukládají zprávy |
| `ISDS_MAX_BATCH` / `ISDS_BATCH_DELAY` | `25` / `1.0` | limity hromadného odeslání |
| `ISDS_MOBILE_KEY_TIMEOUT` | `120` | kolik sekund čekat na potvrzení v telefonu |
| `ISDS_SECRET_BACKEND` | `auto` | `auto`, `keyring` nebo `file` |
| `ISDS_STATE_DIR` | `~/.isds-mcp` | profily, koncepty, deník odeslání |

Starší způsob přes `ISDS_USERNAME` a `ISDS_PASSWORD` (případně `ISDS_PROFILES`) funguje jen s `ISDS_ALLOW_ENV_SECRETS=true` a nedoporučuje se: heslo v konfiguraci MCP klienta si může přečíst každý agent s přístupem k souborům. Server ho po spuštění odstraní z proměnných prostředí, aby ho nezdědily podřízené procesy.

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

## Aktualizace

**Používáte-li verzi 0.4.2, aktualizujte server i průvodce na 0.4.3 nebo novější.** Verze 0.4.2 u profilu `send_sent` s výjimkou `allow_read_rights` nezablokovala výpis přijatých zpráv, když měl účet právo čtení.

1. Ukončete starší server. V konfiguraci klienta změňte verzi v argumentu `uvx` na `isds-mcp@0.5.0` a klienta restartujte.
2. Pokud používáte samostatný [průvodce](https://github.com/LexaurinTheDog/isds-mcp/releases/tag/v0.4.3), zvolte stejnou verzi jako u serveru. Při změně nebo odstranění profilu použijte původní úložiště přihlašovacích údajů. Změna úložiště nesmaže údaje z původního úložiště.
3. Při přechodu z verze 0.4.0 nebo starší připravte a schvalte původní koncepty znovu. Uložené profily lze načíst, ale po jejich novém uložení už server verze 0.4.0 nenajde přihlašovací údaje.

Složky v `ISDS_FILE_ROOTS` musí při spuštění existovat. Používejte skutečné cesty bez odkazů, na Windows místní disk. Soubory s více pevnými odkazy nelze přikládat.

## Vývoj

```bash
uv venv && uv pip install -e '.[dev]' && pytest -q && ruff check src tests
```

### Vydání

1. Aktualizujte čísla verzí serveru, průvodce a příkladů v dokumentaci. Změny slučte přes pull request do `main`.
2. Správce označí sloučený commit tagem `vX.Y.Z` a odešle tag na GitHub. Po kontrolách vznikne koncept vydání se čtyřmi archivy a souborem `SHA256SUMS`.
3. Zkontrolujte tag, obsah archivů a kontrolní součty. Doplňte poznámky a zveřejněte koncept v rozhraní GitHubu. Zveřejnění spustí publikaci na PyPI. U neměnných vydání nelze později doplnit ani nahradit soubory.

## Původ

SOAP klient vychází z autorových interních nástrojů (`ds-isds`). Pro inspiraci posloužily open-source projekty [agentovka](https://github.com/matuspavliscak/agentovka), [mcp-server-datovka](https://github.com/VitexSoftware/mcp-server-datovka) a [mcp-datovka](https://github.com/Sensio-cz/mcp-datovka). Jejich kód zde použit není.

Licence MIT. Zásady ochrany soukromí: [PRIVACY.md](PRIVACY.md). Bezpečnost: [SECURITY.md](SECURITY.md).

## Ověření

27. 12. 2026 ověřeno proti produkčnímu ISDS (schránka FO): čtení obálek, doručenky, vyhledání schránky, příprava konceptu, odeslání zprávy (dmID přiděleno, dodáno do schránky příjemce) a ochrana proti opakovanému odeslání.
