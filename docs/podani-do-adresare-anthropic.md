# Podání isds-mcp do adresáře Anthropic: podklady

Aktualizováno 27. 12. 2026 (varianta C: plugin jen se skillem, bez kódu). Složka `plugin/` prošla `claude plugin validate` bez nálezu.

Portál: https://claude.ai/directory/manage → **Submit new** → **Plugin bundle**.
Podává Vojtěch Říha za sebe, z osobního placeného účtu Claude. Listing bude patřit této osobní organizaci.

## Předpoklad: GitHub na claude.ai

V osobním účtu Claude propojte GitHub účet `LexaurinTheDog` (portál ověřuje právo push do repozitáře). Repozitář je veřejný, Claude GitHub App není potřeba.

## 1. Source

| Pole | Hodnota |
|---|---|
| Repository | `LexaurinTheDog/isds-mcp` |
| Plugin path | `plugin` |
| Branch or tag | nechat prázdné (`main`) |

Pak **Validate**.

## 2. Listing details

Načte se z `plugin.json` a README. Kontrola: název `isds-mcp`, popis ze `plugin/.claude-plugin/plugin.json`, ikona `plugin/.claude-plugin/icon.png` (převezme se jen při prvním uložení).

Ukázkové pokyny (pokud je formulář chce):
1. „List my received data box messages from the last 7 days.“
2. „Find the data box of Městský soud v Praze and prepare a submission with žaloba.pdf, but do not send it yet.“
3. „Show the delivery events for message 1818330043.“

## 3. Data handling

| Otázka | Odpověď |
|---|---|
| Reads or stores personal data? | **Ne.** Plugin obsahuje jen instrukce (skill). Sám nic nečte ani neukládá. |
| Sends data to services other than declared connectors? | **Ne.** Plugin nemá žádný kód ani konektor. |
| How long does it keep data? | Neuchovává žádná data. |
| Intended for people under 18? | **Ne.** |

Privacy policy URL: https://github.com/LexaurinTheDog/isds-mcp/blob/main/PRIVACY.md
Documentation URL: https://github.com/LexaurinTheDog/isds-mcp#readme
Support: https://github.com/LexaurinTheDog/isds-mcp/issues
Security: https://github.com/LexaurinTheDog/isds-mcp/security

## 4. Compliance

- Kontaktní e-mail: **riha.vojtech@gmail.com** (zadává se jen do formuláře, v repozitáři zveřejněn není).
- Zaškrtnout všechna čtyři prohlášení. Tím potvrzujete [Directory Terms](https://support.claude.com/en/articles/13145338-anthropic-software-directory-terms) a [Directory Policy](https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy).

## 5. Review and submit

- How new versions reach the directory: **GitHub push webhook** (výchozí). Webhook nastavíte z obrazovky po odeslání (**Set up push updates**), máte admin práva k repozitáři.
- **Submit for review**.

## Možné výhrady recenzenta a odpovědi

| Výhrada | Odpověď |
|---|---|
| Skill odkazuje na server, který není součástí pluginu | Skill funguje jen s nástroji `isds_*`. Když chybí, odkáže uživatele na veřejný návod a nic nespouští. |
| Nevratné akce | Skill vyžaduje výslovný souhlas uživatele před každým odesláním a před první prací se schránkou (výpis přijatých zpráv doručuje dokumenty). |

## Po podání

Stav sledujte v portálu (**Submissions**). Když verze neprojde, oprava se pushne do `main` a v portálu se zvolí **Check for new commits**.
