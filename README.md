# Circle

Je mensen op één plek: adressen, gsm-nummers, verjaardagen en ritten. (Vroeger "Adressen".)

Kleine persoonlijke adressenlijst als statische site (GitHub Pages).

- **Versleuteld**: `data.enc.json` bevat de lijst, versleuteld met AES-GCM-256; de sleutel wordt
  met PBKDF2-SHA256 (600 000 rondes) afgeleid van een wachtwoord. Zonder wachtwoord is de inhoud onleesbaar,
  ook al is de repo publiek.
- **Zoeken**: fuzzy zoeken op naam (en gemeente/adres), tolerant voor tikfouten. `/` focust de zoekbalk, `Esc` wist.
- **Navigeren**: tik op een adres om het als bestemming in Google Maps te openen.
- **Bewerken**: ＋ om toe te voegen, ✎ om te wijzigen of te verwijderen. Opslaan gebeurt via de GitHub API,
  Het GitHub-token daarvoor plak je één keer bij ⚙ Instellingen; het wordt versleuteld met het wachtwoord
  in de lijst zelf bewaard, dus daarna volstaat het wachtwoord op elk toestel.

## GitHub-token aanmaken (eenmalig)

1. GitHub → Settings → Developer settings → Personal access tokens → **Fine-grained tokens** → *Generate new token*.
2. Repository access: **Only select repositories** → deze repo.
3. Permissions → Repository permissions → **Contents: Read and write**.
4. Expiration: kies de langste termijn die GitHub toelaat. Is het verlopen, dan meldt de site dat bij opslaan
   en plak je een nieuw token in ⚙ Instellingen.
5. Plak het token in ⚙ Instellingen op de site. Wie het wachtwoord kent, kan dus ook bewerken.

## Lijst opnieuw versleutelen vanuit een lokaal bestand

```
node tools/encrypt.mjs seed.json data.enc.json
```

`seed.json` (`{"entries":[{"naam":"…","adres":"…"}]}`) staat in `.gitignore` en mag nooit gecommit worden.
Let op: dit maakt een lijst zonder GitHub-token; plak het token daarna opnieuw in ⚙ Instellingen.

## Na een wijziging aan de code

Verhoog het versienummer in `index.html` (`style.css?v=…` en `app.js?v=…`), anders blijven browsers
tot 10 minuten de oude versie gebruiken.
