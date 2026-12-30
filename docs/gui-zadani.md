# Zadání: grafický průvodce nastavením `isds-setup`

Stav: návrh po přezkumu rady modelů (30. 12. 2026). Hlavní požadavky jsou dva: co nejmenší nároky na výpočetní výkon a co nejmenší námaha pro koncového uživatele. Ten je typicky advokát bez technického zázemí.

## Neměnná pravidla

- Heslo ani komunikační kód Mobilního klíče se nikdy nepředávají agentovi, v argumentech příkazu (argv), v proměnných prostředí ani v logu. Ukládají se jen do systémové klíčenky: Keychain na macOS, Credential Manager na Windows, Secret Service na Linuxu. Do souboru se nikdy neuloží, ani náhradou při výpadku klíčenky.
- Podporované platformy: macOS (ARM i Intel), Windows a Linux (X11 i Wayland).
- Rust binárka `isds-setup` zůstává jediným průvodcem. Terminálový režim je sestavitelný i bez grafiky (Cargo feature `gui`).
- Průvodce nikdy neodesílá zprávy a nevypisuje jejich obsah.

## 1. Ověření přihlášení přímo v Rustu

- Nový modul `setup-tool/src/verify.rs` (ureq, rustls, rustls-platform-verifier kvůli firemním proxy s inspekcí TLS). Ověřuje heslem i Mobilním klíčem a zjišťuje práva přes `GetUserInfoFromLogin` a `GetOwnerInfoFromLogin`.
- Průvodce nespouští `uvx` ani jiný podproces. Zachovává se bezpečnostní rozhodnutí v `main.rs` (nebezpečí podvrženého `uvx` ze složky Stažené soubory).
- Příkaz `isds-mcp login --json` nevznikne. Python `login` zůstává jen pro terminál (`_require_tty`).
- Shodu Rustu s Pythonem hlídá rozšířený `interop_check.py` proti czebox.cz v CI.

## 2. Ukládání: nejdřív ověřit, pak uložit

- Ověření proběhne s údaji v paměti, ještě před zápisem do klíčenky. Stávající profil se do té doby nemění.
- Teprve po úspěšném ověření se nová revize uloží (`save_profile`: zámek, kontrola souběžné změny, atomický zápis) a staré údaje se smažou.
- Chyby se rozlišují:
  - odmítnuté údaje → oprava tlačítkem Zpět;
  - síť, odstávka ISDS, chyba TLS nebo vypršený časový limit Mobilního klíče → „Zkusit znovu“, nic se nemaže.
- Přihlášení se nikdy automaticky neopakuje, opakované pokusy mohou účet zablokovat.

## 3. Ochrana podle § 17 odst. 3 zák. č. 300/2008 Sb.

- Úroveň přístupu se volí před ověřením. Pořadí se nemění.
- Ověření volá jen `GetOwnerInfoFromLogin` a `GetUserInfoFromLogin`. Podle dokumentace webových služeb ISDS tyto operace nezpůsobují doručení. U aplikací třetích stran ho způsobí až stažení seznamu došlých zpráv (Provozní řád ISDS, kap. II.4). Proto okno jen informuje a nevyžaduje zvláštní potvrzení; průvodce seznam zpráv nikdy nestahuje.
- U omezených profilů (`send_sent`, `send_only`) okno vysvětlí, proč je potřeba pověřená osoba bez práva číst. Když ověření ukáže, že účet toto právo má, profil se neuloží (stejně jako to odmítne server), pokud uživatel výslovně nepovolil `allow_read_rights`.
- Vedle ověření je tlačítko „Uložit bez ověření“.
- Výsledek ukazuje práva účtu v ISDS. Odesílání musí být navíc povolené v kroku 3 (`ISDS_ALLOW_SEND`), hláška „přihlášeno“ tedy neznamená „smí odesílat“.

## 4. Tři kroky místo sedmi obrazovek

1. **Přidat schránku:** způsob přihlášení, úroveň přístupu s vysvětlením, údaje. Prostředí `test` je schované pod „Pokročilé“, výchozí je `prod`. Technický název profilu se vygeneruje sám (`[a-z0-9_]{1,32}`) a jde upravit.
2. **Ověřit:** přihlášení, u Mobilního klíče obrazovka „Potvrďte v telefonu“ s odpočtem od skutečné výzvy a tlačítkem Zrušit. Následuje přehled práv.
3. **Připojit aplikaci:** viz bod 5.

Správa profilů (seznam, úprava, smazání) je samostatná a otevírá se z úvodní obrazovky.

## 5. Přímé připojení klienta

- Průvodce najde nainstalované klienty (Claude Desktop, Cursor, Codex), ukáže přehled změn a po souhlasu konfiguraci zapíše sám:
  - mění jen vlastní položku a zachová neznámé klíče a komentáře (`toml_edit` pro `~/.codex/config.toml`);
  - před zápisem vytvoří zálohu, zapisuje atomicky, kontroluje souběžnou změnu a umožní změnu vrátit;
  - Claude Desktop na Windows: projde všechny známé cesty včetně verzí MSIX/Store a vyžaduje zavřenou aplikaci;
  - Cursor: jen globální `~/.cursor/mcp.json`, nikdy automaticky do repozitáře.
- Nativní dialog (`rfd`) pro výběr složky příloh `ISDS_FILE_ROOTS` s kontrolou, že nejde o domovský adresář ani kořen disku. Zvlášť potvrzovaný přepínač `ISDS_ALLOW_SEND`.
- Kopírování do schránky zůstává jen jako záloha. Na Linuxu se drží obsah i po zavření okna (`arboard` `wait_until`).
- Kontrola zapsaného příkazu: MCP `initialize` a `tools/list`, nic se zprávami. Výsledek rozlišuje „server funguje“ a „klient načetl změnu (restartujte aplikaci)“.
- Prostředí Pythonu: uv se hledá na známých absolutních cestách. Když chybí, průvodce po potvrzení nainstaluje oficiální archiv z GitHub Release s otiskem SHA-256 zapečeným v binárce. Nikdy nespouští `curl | sh`.
- Doplněk pro Claude Desktop: balíček `isds-mcp.mcpb` (`server.type: "uv"`) bez citlivého `user_config`. Hesla dál čte z klíčenky.
- Na macOS průvodce předem upozorní, že při prvním spuštění agenta se systém zeptá na přístup ke klíčence; volit „Povolit“, ne „Vždy povolit“ (viz README).

## 6. Grafika a výkon

- Knihovna: **Slint s `renderer-software`** podle spiku (`docs/gui-spike.md`). egui s OpenGL na VM bez GPU nenaběhlo a egui s wgpu bralo při odpočtu asi 5 % CPU. Atribuce Slint v okně „O aplikaci“.
- Povinné:
  - okno se vykreslí i bez grafické karty, na vzdálené ploše (RDP) a ve virtuálním stroji;
  - když žádné vykreslování nefunguje, zobrazí se nativní dialog s nabídkou terminálového režimu;
  - okno se překresluje jen při změně, odpočet nejvýš jednou za sekundu, žádné animace;
  - síť a klíčenka běží mimo vlákno uživatelského rozhraní.
- Přejímací cíle:

| Ukazatel | Cíl |
|---|---|
| Studený start okna | do 2 s |
| CPU v nečinnosti | pod 1 % jednoho jádra |
| Rezidentní proces po zavření okna | žádný |

## 7. Hesla v uživatelském rozhraní

- Vlastní textový buffer nad `Zeroizing<String>`, bez historie Zpět. Po uložení nebo zavření se vymaže stav widgetu v paměti knihovny.
- Heslo je ve výchozím stavu skryté. Odkrývá se jen podržením tlačítka a role pole pro čtečku obrazovky se nemění.
- Tajemství se nikdy neořezává ani nenormalizuje. Funguje vložení ze správce hesel.
- Varování na Caps Lock je jen doplněk tam, kde ho platforma spolehlivě umožní.

## 8. Spouštění a balení

- Bez terminálu se spustí okno, z terminálu textový režim. Volby `--gui` a `--cli` mají přednost.
- Windows: dvě binárky, `isds-setup.exe` (okno) a `isds-setup-cli.exe`. Druhou možností je jedna binárka s `FreeConsole` při dvojkliku.
- Linux: `tar.gz` se souborem `.desktop`, případně AppImage. Flatpak ne.
- Podepisování:
  - macOS: Apple Developer ID a notarizace. Účet si autor pořizuje. Cask pro Homebrew až po notarizaci.
  - Windows: SignPath Foundation nebo Azure Artifact Signing na RIHA legal s.r.o., případně Microsoft Store (MSIX). Distribuce přes winget, MSI jen na vyžádání IT.

## 9. Testy a přejímka

- `egui_kittest` nebo testy Slint nad stromem přístupnosti v CI, bez povinných snímků obrazovky.
- Ruční kontrolní seznam před vydáním:
  - NVDA, VoiceOver a Orca;
  - Tab a Shift+Tab, zvětšení na 200 %;
  - česká klávesnice s AltGr (`@ # { } \`) a mrtvými klávesami;
  - heslo s diakritikou;
  - Windows přes RDP a ve virtuálním stroji bez 3D;
  - Wayland i X11;
  - zamčená nebo chybějící klíčenka;
  - čistý Mac.
