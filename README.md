# Adressen

Kleine persoonlijke adressenlijst als statische site (GitHub Pages).

- **Versleuteld**: `data.enc.json` bevat de lijst, versleuteld met AES-GCM-256; de sleutel wordt
  met PBKDF2-SHA256 (600 000 rondes) afgeleid van een wachtwoord. Zonder wachtwoord is de inhoud onleesbaar,
  ook al is de repo publiek.
- **Zoeken**: fuzzy zoeken op naam (en gemeente/adres), tolerant voor tikfouten. `/` focust de zoekbalk, `Esc` wist.
- **Navigeren**: tik op een adres om het als bestemming in Google Maps te openen.
- **Bewerken**: ＋ om toe te voegen, ✎ om te wijzigen of te verwijderen. Opslaan gebeurt via de GitHub API,
  waarvoor de site een token nodig heeft (⚙ Instellingen).

## GitHub-token aanmaken (eenmalig per toestel)

1. GitHub → Settings → Developer settings → Personal access tokens → **Fine-grained tokens** → *Generate new token*.
2. Repository access: **Only select repositories** → deze repo.
3. Permissions → Repository permissions → **Contents: Read and write**.
4. Plak het token in ⚙ Instellingen op de site. Het blijft enkel in de browser van dat toestel.

## Lijst opnieuw versleutelen vanuit een lokaal bestand

```
node tools/encrypt.mjs seed.json data.enc.json
```

`seed.json` (`{"entries":[{"naam":"…","adres":"…"}]}`) staat in `.gitignore` en mag nooit gecommit worden.

## Na een wijziging aan de code

Verhoog het versienummer in `index.html` (`style.css?v=…` en `app.js?v=…`), anders blijven browsers
tot 10 minuten de oude versie gebruiken.
