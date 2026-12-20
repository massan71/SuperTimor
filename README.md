# macscan

Antimalware gratuito per macOS, scritto in Swift, senza dipendenze esterne.
Scansiona, valuta con un motore euristico, confronta con firme e IOC pubblici, può chiedere un parere a Claude,
mette in quarantena (ripristinabile) e sorveglia il Mac in tempo reale.

## Installazione

Con Homebrew (app nella barra dei menu + comando `macscan`):

```bash
brew install --cask massan71/tap/macscan
```

Aggiornamento con `brew upgrade --cask macscan`, rimozione con `brew uninstall --cask macscan`
(`--zap` cancella anche cache, configurazione, baseline e servizio di monitoraggio).

MacScan ha una firma ad-hoc e non è notarizzato da Apple: la cask rimuove l'attributo di quarantena dopo l'installazione.
Requisiti: macOS 14 o successivo, Apple silicon o Intel.

## App nella barra dei menu

MacScan.app mostra uno scudo nella barra dei menu: spunta se è tutto a posto, punto esclamativo per rischi medi,
scudo pieno per rischi alti, una linea di scansione mentre lavora. Dal menu: scansione rapida o completa,
aggiornamento delle fonti, protezione in tempo reale e la finestra dei risultati (dettagli, VirusTotal,
quarantena e ripristino, analisi AI).

**Impostazioni** (dal menu): provider e modello AI, chiave di Claude o indirizzo di Ollama, fonti attive e chiavi
API (abuse.ch, VirusTotal, OTX, NVD). Si salvano da sole in `~/.config/macscan/config.json`, lo stesso file
usato dal comando `macscan`, leggibile solo dal tuo utente.

## Compilazione

```bash
./scripts/build-app.sh        # crea build/MacScan.app (universale) e lo zip di release
```

Nuova versione (release GitHub + aggiornamento della cask nel tap): `./scripts/release.sh 1.2.0 "note"`.
L'icona si rigenera con `swift scripts/make-icon.swift`.

Solo il comando: `swift build -c release` e poi `.build/release/macscan`.

## Uso rapido

```bash
macscan config          # crea ~/.config/macscan/config.json (più comodo: app → Impostazioni)
macscan update          # scarica firme, IOC, regole YARA e vulnerabilità nella cache locale
macscan scan            # scansione completa
macscan scan --ai       # + analisi AI dei risultati sospetti (chiede conferma prima di inviare)
macscan remove F12 F15  # ferma, scarica e mette in quarantena gli elementi indicati
macscan quarantine      # elenco della quarantena
macscan restore Q…      # ripristina
macscan watch --install # monitoraggio in tempo reale a ogni accesso
```

Per vedere tutto (elementi di login, profili di sistema, LaunchDaemon) esegui `sudo macscan scan`.
Per leggere i permessi della privacy (TCC) dai al Terminale l'Accesso completo al disco.

## Cosa controlla

| Area | Dettagli |
|---|---|
| Protezioni | SIP, Gatekeeper, FileVault, firewall, versione XProtect, macOS aggiornato (fonte Apple) |
| Persistenza | LaunchAgents/Daemons, login/logout hook, cron, profili della shell, plugin di autorizzazione, ScriptingAdditions, emond, elementi di login (`sfltool dumpbtm`, con sudo) |
| Processi | eseguibili in posizioni sospette, non firmati o cancellati dal disco, interpreti avviati da genitori insoliti, catena dei processi |
| Rete | connessioni attive verso IP malevoli noti, proxy di sistema, DNS, `/etc/hosts`, certificati radice aggiunti |
| Privacy | database TCC: accesso completo al disco, accessibilità, registrazione schermo, tastiera, fotocamera, microfono |
| Estensioni | estensioni kernel e di sistema di terze parti, profili di configurazione, estensioni Chromium con permessi ampi |
| App | firma non valida, ad-hoc o mancante; CVE note (NVD) e sfruttate attivamente (CISA KEV) |
| File | hash noti, regole euristiche per script (stealer, reverse shell, download-and-execute), analisi Mach-O (entropia, UPX, stringhe sospette), quarantena rimossa, YARA |

**Motore euristico.** Ogni elemento riceve un punteggio dai segnali che presenta (ALTO ≥ 70, MEDIO ≥ 40, BASSO ≥ 20).
**Correlazione.** Se lo stesso programma compare in più aree (avvio automatico + processo + rete + privacy…) i punteggi si sommano in una «minaccia correlata».
**Baseline.** Ogni scansione completa salva lo stato: alla successiva gli elementi nuovi sono marcati `NUOVO`.

## Fonti (`macscan update`)

| Fonte | Contenuto | Chiave |
|---|---|---|
| CISA KEV | vulnerabilità sfruttate attivamente | no |
| Apple (gdmf / note di sicurezza) | ultima versione di macOS | no |
| NVD | CVE degli ultimi 120 giorni per macOS e ~35 app comuni, confrontate con la versione installata | facoltativa (più veloce) |
| OSV | vulnerabilità dei pacchetti pip/npm globali | no |
| MalwareBazaar, ThreatFox, URLhaus (abuse.ch) | hash di malware macOS, domini e IP di C2 e distribuzione | sì, gratuita: auth.abuse.ch |
| Elastic protections-artifacts + XProtect di Apple | regole YARA per macOS (serve `brew install yara`) | no |
| VirusTotal, AlienVault OTX | ricerca degli hash dei soli file segnalati (`scan --online`) | sì, gratuite |

Tutto viene salvato in `~/Library/Caches/macscan/intel`: la scansione funziona anche offline.

## Analisi AI (facoltativa)

`macscan scan --ai` invia a Claude (`claude-opus-5-5`, modificabile con `--ai-model`) **solo le voci già segnalate**:
metadati, segnali euristici ed estratti di massimo 1500 caratteri, con nome utente, email e segreti oscurati.
Mostra un'anteprima e chiede conferma. Per ogni voce restituisce verdetto, rischio 0-100, spiegazione e azioni consigliate.

Credenziali: `ant auth login` (accesso alla Claude Console, nessuna chiave da creare) oppure la variabile `ANTHROPIC_API_KEY`.
L'uso dell'API è a pagamento sull'account della Console.

**In alternativa, Ollama (locale):** `macscan scan --ai --ai-provider ollama --ai-model qwen2.5`.
Usa l'API di Ollama su `http://localhost:11434` (modificabile con `ollama_host` nella configurazione o con `OLLAMA_HOST`).
I dati non escono dal Mac, quindi non viene chiesta conferma. Se `--ai-model` manca usa il primo modello installato.
Per risultati affidabili conviene un modello da almeno 7-8 miliardi di parametri (es. `qwen2.5`, `llama3.1`).
Per renderlo predefinito: app → Impostazioni → Analisi AI, oppure `"ai_provider": "ollama"` in `~/.config/macscan/config.json`.

## Rimozione

`macscan remove` agisce sull'ultima scansione: termina i processi (verificando che il PID sia ancora lo stesso programma),
esegue `launchctl bootout` e **sposta** i file in `~/Library/Application Support/macscan/Quarantine` togliendo i permessi di esecuzione.
Non cancella nulla, chiede conferma per ogni elemento e rifiuta file di sistema o firmati da Apple.
Certificati, profili e permessi privacy vanno rimossi a mano: il comando spiega dove.

## Monitoraggio in tempo reale

`macscan watch` usa FSEvents su LaunchAgents/Daemons, Download, Scrivania, /tmp, /Users/Shared, Application Support e TCC,
e ogni 2 minuti ricontrolla processi e connessioni. Notifica con il Centro notifiche.

**Limite:** senza l'entitlement Endpoint Security di Apple (`com.apple.developer.endpoint-security.client`) macscan
rileva e segnala subito, ma non può bloccare un programma prima che parta.

## Codici di uscita

`0` nessun rischio, `1` rischio medio, `2` rischio alto: utile in script e automazioni.
