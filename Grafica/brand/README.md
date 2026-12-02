# Kripta — standard grafico

Fonte unica: `Grafica/Gemini_Generated_Image_pcbs8opcbs8opcbs copia.psd`.
Del brand sheet sono ammessi **solo** gli elementi lasciati visibili nel PSD:

| Elemento | File | Uso |
|---|---|---|
| Emblema Kripta | `emblem.png` (originale, trasparente) · `emblem-1024.png` (ingrandito) | Icona nella barra di sistema, testata, dialoghi, elenchi delle unità, manuali |
| Wordmark | `wordmark.png` (blu inchiostro) · `wordmark-white.png` (bianco, per fondi scuri) | Testata dell'app, copertina dei manuali |
| Banner illustrato | `banner.png` | Riquadro principale della schermata iniziale, copertina dei manuali |
| Icona applicazione | `app-icon-1024.png` | Emblema su tessera bianca arrotondata: sorgente di tutte le icone in `app/src-tauri/icons/` |
| Interfaccia mobile | (solo riferimento di stile) | Testata blu notte con emblema e wordmark bianco, card bianche arrotondate |

**Non usare** le icone alternative del brand sheet (scudo blu, “K” con lucchetto, cassaforte, chiave
monocromatica, emblema su fondo blu) né le icone delle funzioni: sono state rimosse dal PSD.
Dove servirebbe un'icona si usa l'emblema oppure solo testo con una barra colorata della palette.

## Palette

| Nome | Valore | Uso |
|---|---|---|
| Inchiostro | `#0d3b4f` | Testi, wordmark |
| Blu notte | `#0b1f3a` | Testata, banner, copertine |
| Teal | `#15898a` | Azioni principali, prima partizione |
| Arancio | `#f0703a` | Azione principale nel banner, seconda partizione |
| Blu | `#1f5fbf` | Accento |
| Sfondo | `#eef5f8` | Fondo delle pagine |

## Rigenerare le icone
```bash
cd app/src-tauri && npx @tauri-apps/cli@2 icon ../../Grafica/brand/app-icon-1024.png && rm -rf icons/android icons/ios
sips -Z 64 ../../Grafica/brand/emblem-1024.png --out icons/tray.png
```

> Nota: nel brand sheet l'emblema misura circa 130×146 px. Le versioni grandi (icona 1024 px) sono
> ingrandimenti e risultano leggermente morbide. Per la produzione conviene ottenere l'emblema in
> formato vettoriale (SVG/AI) o ad alta risoluzione e rigenerare i file con gli stessi comandi.
