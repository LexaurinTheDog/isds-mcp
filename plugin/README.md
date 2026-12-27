# isds-mcp plugin

Skill pro Claude, který učí bezpečnou práci s českými datovými schránkami (ISDS): čtení zpráv, doručenky, vyhledání adresáta a odeslání zpráv ve dvou krocích, včetně hromadného odeslání. Upozorňuje na právní účinky doručení podle zákona č. 300/2008 Sb.

Plugin obsahuje jen instrukce (skill `datove-schranky`). Samotné napojení na ISDS zajišťuje samostatný MCP server isds-mcp, který si uživatel připojí sám podle návodu v [hlavním README](https://github.com/LexaurinTheDog/isds-mcp#readme). Balík serveru je na [PyPI](https://pypi.org/project/isds-mcp/).

## Instalace pluginu

```
/plugin install isds-mcp --marketplace LexaurinTheDog/isds-mcp
```

## Ukázkové pokyny

- „Vypiš přijaté datové zprávy za poslední týden.“
- „Najdi datovou schránku Městského soudu v Praze a připrav podání s přílohou žaloba.pdf, zatím ho neodesílej.“
- „Kdy byla doručena zpráva 1818330043?“

## Soukromí

Plugin sám nic nesbírá, neukládá ani neodesílá. Zásady serveru: [PRIVACY.md](https://github.com/LexaurinTheDog/isds-mcp/blob/main/PRIVACY.md).

Licence MIT. Autor: Vojtěch Říha. Neoficiální projekt, není spojen s Ministerstvem vnitra ani s Digitální a informační agenturou.
