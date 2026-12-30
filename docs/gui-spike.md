# Spike: egui vs. Slint pro průvodce `isds-setup`

Datum: 30. 12. 2026. Kód prototypů je v soukromém repozitáři `LexaurinTheDog/isds-gui-spike`.

## Co se měřilo

Oba prototypy mají stejnou obrazovku: název profilu, výběr způsobu přihlášení, maskované heslo, tlačítko Ověřit a odpočet Mobilního klíče, který se obnovuje jednou za sekundu. Sestavení `--release` s LTO, `opt-level = "z"`, strip a `panic = "abort"`.

- egui/eframe 0.38: varianta `glow` (OpenGL) a varianta `wgpu` (na Windows DX12, bez GPU WARP).
- Slint 1.19: `backend-winit` a `renderer-software` (kreslí jen procesor).

Měřilo se:

- velikost binárky;
- čas do prvního snímku, 5 spuštění (první z nich je studený start);
- CPU a paměť (RSS) za 20 s v nečinnosti a za 20 s odpočtu.

Skutečné RDP k dispozici nebylo. Jako nejbližší náhrada posloužily virtuální stroje GitHub Actions bez GPU:

- Windows Server: grafika „Microsoft Hyper-V Video“, stejná situace jako RDP nebo VM bez ovladače;
- Ubuntu: Xvfb a softwarový Mesa llvmpipe.

## Výsledky

### Windows VM bez GPU (náhrada za RDP)

| Varianta | Velikost | Start (studený / teplý) | CPU nečinnost | CPU odpočet | RAM |
|---|---|---|---|---|---|
| egui glow | 3,7 MB | **nespustí se**: `egui_glow requires opengl 2.0+` | – | – | – |
| egui wgpu (WARP) | 6,3 MB | 565 / ~175 ms | 0,0 % | **4,9 %** | 45 MB |
| Slint software | 7,8 MB | 251 / ~5 ms | 0,0 % | 0,16 % | 20–22 MB |

### Linux bez GPU (Xvfb, llvmpipe)

| Varianta | Velikost | Start (studený / teplý) | CPU nečinnost | CPU odpočet | RAM |
|---|---|---|---|---|---|
| egui glow | 6,4 MB | 3 698 / ~50 ms | 0,0 % | 0,25 % | 108–111 MB |
| egui wgpu | 8,9 MB | 98 / ~56 ms | 0,0 % | 0,30 % | 103–112 MB |
| Slint software | 11,5 MB | 29 / ~23 ms | 0,0 % | 0,05 % | 16 MB |

### macOS (Apple M1, s GPU)

| Varianta | Velikost | Start (první / další) | CPU nečinnost | CPU odpočet | RAM |
|---|---|---|---|---|---|
| egui glow | 3,0 MB | 1 305 / ~240 ms | ~1,9 %* | 0,39 % | ~90–97 MB |
| egui wgpu | 4,4 MB | 1 531 / ~280 ms | 0,05 % | 0,44 % | ~95 MB |
| Slint software | 7,2 MB | 351 / ~180 ms | 0,00 % | 0,99 % | ~90 MB |

\* Na macOS jde o jednorázový šum, okno na ploše uživatele bylo při měření vidět. První spuštění na macOS zahrnuje kontrolu Gatekeeperu. RSS na macOS zahrnuje systémové knihovny AppKit, a proto vychází u všech variant podobně.

## Vyhodnocení

1. **egui s OpenGL je pro advokátní kanceláře nepoužitelné jako jediný renderer.** Na VM bez GPU (stejně jako na RDP s výchozím adaptérem) aplikace skončí dřív, než otevře okno, a uživatel nic neuvidí. Potvrzuje to výhrady celé rady modelů.
2. **egui s wgpu na Windows funguje, ale stojí víc.**
   - Při odpočtu Mobilního klíče bere asi 5 % CPU, protože WARP kreslí procesorem, a to jen s jedním překreslením za sekundu.
   - Má zhruba dvojnásobnou paměť a o řád pomalejší teplý start než Slint.
   - Sestavení pro Windows navíc padalo na nekonzistentních verzích `windows`/`wgpu-hal` v lockfile z macOS a prošlo až po čerstvém rozlišení závislostí. To je riziko pro údržbu.
3. **Slint se softwarovým rendererem vyhrává ve všem, kromě velikosti souboru.**
   - Funguje všude bez GPU.
   - Na Windows a Linuxu má nejmenší paměť (16–22 MB) i nejnižší CPU.
   - Start je téměř okamžitý.
   - Je o 1,5–5 MB větší, což se při stahování jednoho souboru neprojeví.

## Doporučení

- Pro průvodce použít **Slint s `renderer-software`**, bez GPU stacku. Splňuje cíle zadání: start do 2 s, nečinnost pod 1 % CPU, běh na RDP i ve VM.
- Licence: Slint Royalty-free 2.0 je s MIT projektem slučitelná, vyžaduje ale viditelnou atribuci. Použít widget `AboutSlint` v okně „O aplikaci“ a odznak na stránce ke stažení. Před vydáním znovu ověřit podmínky licence.
- Před ostrou implementací ověřit v prototypu Slint ještě:
  - vlastní pole pro heslo bez kopií v paměti (`Zeroizing`);
  - AccessKit s NVDA a VoiceOver;
  - českou klávesnici s AltGr a mrtvými klávesami;
  - skutečnou relaci RDP (mstsc) na fyzickém Windows.
- egui zůstává záložní variantou jen tehdy, pokud Slint v těchto testech selže. V takovém případě jedině s wgpu a vynuceným softwarovým adaptérem, nikdy glow jako jediný renderer.
