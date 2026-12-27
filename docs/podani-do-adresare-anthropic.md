# Podání isds-mcp do adresáře Anthropic: podklady

Připraveno 27. 12. 2026. Plugin prošel `claude plugin validate` bez nálezu (commit `7ec5eff`).

Portál: https://claude.ai/directory/manage → **Submit new** → **Plugin bundle**.
Podávat z placeného účtu Claude; u Team/Enterprise musí podat Owner. Listing patří organizaci, ze které se podává.

## Předpoklad: GitHub na claude.ai

V organizaci Claude, ze které podáváte, propojte GitHub účet `LexaurinTheDog` (portál ověřuje právo push do repozitáře). Repozitář je veřejný, Claude GitHub App není potřeba.

## 1. Source

| Pole | Hodnota |
|---|---|
| Repository | `LexaurinTheDog/isds-mcp` |
| Plugin path | nechat prázdné (plugin je v kořeni) |
| Branch or tag | nechat prázdné (`main`) |

Pak **Validate**.

## 2. Listing details

Načte se z `plugin.json` a README. Kontrola: název `isds-mcp`, popis „Czech data boxes (ISDS, datové schránky): list, download, search and safely send data messages.“, ikona `.claude-plugin/icon.png` (ikona se převezme jen při prvním uložení).

Ukázkové pokyny (pokud je formulář chce):
1. „List my received data box messages from the last 7 days.“
2. „Find the data box of Městský soud v Praze and prepare a submission with žaloba.pdf, but do not send it yet.“
3. „Show the delivery events for message 1818330043.“

## 3. Data handling

| Otázka | Odpověď |
|---|---|
| Reads or stores personal data? | **Ano.** Čte datové zprávy, obálky a přílohy ze schránky uživatele (mohou obsahovat osobní údaje). Lokálně ukládá koncepty, deník odeslání (`~/.isds-mcp/`) a stažené zprávy (`ISDS_DOWNLOAD_DIR`). Vše na počítači uživatele. |
| Sends data to services other than declared connectors? | **Jen do oficiálního ISDS** (`ws1.mojedatovaschranka.cz`, testovací `ws1.czebox.cz`), které provozuje česká státní správa. Žádná telemetrie, žádný server autora. |
| How long does it keep data? | Dokud je uživatel nesmaže. Plugin nic automaticky nemaže a nic nikam neodesílá. |
| Intended for people under 18? | **Ne.** |

Privacy policy URL: https://github.com/LexaurinTheDog/isds-mcp/blob/main/PRIVACY.md
Documentation URL: https://github.com/LexaurinTheDog/isds-mcp#readme
Support: https://github.com/LexaurinTheDog/isds-mcp/issues
Security: https://github.com/LexaurinTheDog/isds-mcp/security

## 4. Compliance

- Kontaktní e-mail: adresa, kterou skutečně čtete (doporučeno firemní adresa RIHA legal).
- Zaškrtnout všechna čtyři prohlášení. Tím potvrzujete [Directory Terms](https://support.claude.com/en/articles/13145338-anthropic-software-directory-terms) a [Directory Policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy).

## 5. Review and submit

- How new versions reach the directory: **GitHub push webhook** (výchozí). Webhook nastavíte z obrazovky po odeslání (**Set up push updates**), máte admin práva k repozitáři.
- **Submit for review**.

## Možné výhrady recenzenta a odpovědi

| Výhrada | Odpověď |
|---|---|
| API ownership (server volá cizí API) | ISDS je veřejné rozhraní státu určené pro přístup vlastníků schránek vlastními aplikacemi. Server volá API jménem uživatele, s jeho přihlašovacími údaji, k jeho vlastní schránce. Neprovozujeme proxy ani nesbíráme údaje. |
| Nevratné akce | Výchozí režim jen pro čtení; odeslání vyžaduje `ISDS_ALLOW_SEND=true`, koncept a potvrzovací kód; `destructiveHint: true`; deník proti duplicitám; limit dávky. |
| Uložení hesla | Proměnná prostředí nebo systémová klíčenka; heslo se nikdy nevrací v odpovědích nástrojů. |
| Velké odpovědi | Přílohy se modelu nevrací, jen cesty k souborům; seznamy mají `limit` (max 200). |

## Po podání

Stav sledujte v portálu (**Submissions**). Když verze neprojde, oprava se pushne do `main` a v portálu se zvolí **Check for new commits**.
