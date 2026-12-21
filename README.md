# SuperTimor

Antimalware gratuito per macOS, scritto in Swift, senza dipendenze esterne.
Scansiona, valuta con un motore euristico, confronta con firme e IOC pubblici, può chiedere un parere a Claude,
mette in quarantena (ripristinabile) e sorveglia il Mac in tempo reale.

## Installazione

Con Homebrew (app nella barra dei menu + comando `supertimor`):

```bash
brew install --cask massan71/tap/supertimor
```

Aggiornamento con `brew upgrade --cask supertimor`, rimozione con `brew uninstall --cask supertimor`
(`--zap` cancella anche cache, configurazione, baseline e servizio di monitoraggio).

SuperTimor ha una firma ad-hoc e non è notarizzato da Apple: la cask rimuove l'attributo di quarantena dopo l'installazione.
Requisiti: macOS 14 o successivo, Apple silicon o Intel.

Prima si chiamava **MacScan**: chi l'aveva installato con brew passa a SuperTimor con
`brew update && brew install --cask massan71/tap/supertimor` (brew sostituisce MacScan; serve nominare il tap
perché Homebrew chiede di autorizzare per nome le cask dei tap esterni). Impostazioni, cache, quarantena e monitoraggio vengono spostati da soli
(`~/.config/macscan` → `~/.config/supertimor` e così via).

## File scaricati

Ogni file appena scaricato in Download o sulla Scrivania viene analizzato prima che tu lo apra
(con la protezione in tempo reale attiva) e a ogni scansione completa:

- **provenienza**: sito di origine e app che l'ha scaricato (attributo di quarantena e kMDItemWhereFroms),
  confrontati con gli elenchi di siti malevoli; programmi ricevuti in chat e nomi da software craccato pesano di più;
- **immagini disco** (.dmg, .iso): montate in sola lettura e senza aprirle, se ne analizza il contenuto;
- **archivi** (.zip, .tar, .7z…): estratti in una cartella temporanea;
- **pacchetti** (.pkg): firma e notarizzazione, contenuto e script `preinstall`/`postinstall` (girano come amministratore);
- **app**: firma e notarizzazione, eseguibile principale che è in realtà uno script, app AppleScript
  (decompilate con `osadecompile` o segnalate se rese illeggibili), stringhe sospette;
- **esche**: script `.command` da aprire a mano ed eseguibili nascosti nell'immagine disco, la tecnica con cui
  gli stealer chiedono di aggirare Gatekeeper.

Per controllare subito un file: `supertimor check ~/Downloads/file.dmg`.

### Quarantena automatica (facoltativa)

In Impostazioni → Generale puoi attivare «Metti in quarantena i download ad alto rischio» (`"auto_quarantine": true`
in `config.json`). Con la protezione in tempo reale attiva, un file in Download o sulla Scrivania che risulta a
rischio ALTO viene spostato in quarantena pochi secondi dopo il suo arrivo. Vale per immagini disco, archivi,
pacchetti e app, e per script e programmi che macOS ha segnato come scaricati da internet.

Nulla viene cancellato: il file si ripristina dal pulsante della notifica, dalla scheda Quarantena o con
`supertimor restore ID`. Da quel momento è consentito (`~/.config/supertimor/allowed.json`, riconosciuto dal
contenuto): un file diverso con lo stesso nome viene controllato di nuovo. Non ferma un programma già in esecuzione.

## Regole YARA integrate

Oltre a quelle di Apple (XProtect) e di Elastic, SuperTimor ha regole proprie
([Sources/supertimor/Rules.swift](Sources/supertimor/Rules.swift)) che descrivono il comportamento degli stealer
per macOS (AMOS/Atomic, Banshee, Poseidon, Cthulhu, MacSync, Odyssey e simili) invece di firme di singoli campioni:
finta richiesta della password verificata con `dscl`, raccolta di dati di browser, portachiavi e wallet,
invio a Telegram o Discord, loader che tolgono la quarantena, AppleScript in base64, `curl | bash` offuscato,
istruzioni «ClickFix» per incollare comandi nel Terminale, reverse shell e LaunchAgent nascosti.
Ogni regola richiede più indizi insieme; provate su tutte le app di /Applications, Homebrew e Application Support
senza falsi positivi. Servono `yara` (`brew install yara`).

Le regole si aggiornano con `supertimor update` (fonte `rules`): scarica [rules/supertimor.yar](rules/supertimor.yar)
da questo repository, lo verifica con `yarac` e lo usa solo se ha un numero di versione più alto di quelle incluse.

## Rilevamenti avanzati

- **Comandi incollati nel Terminale (ClickFix)**: legge la cronologia di zsh, bash e fish e segnala `curl | sh`
  da siti sconosciuti, comandi nascosti in base64, finte richieste di password con `osascript`, verifica della
  password con `dscl`, reverse shell, programmi scaricati in cartelle temporanee, Gatekeeper o SIP disattivati.
  Gli installer noti (Homebrew, rustup, nvm…) e i comandi verso la rete locale sono ignorati. Con la protezione
  in tempo reale i comandi nuovi sono controllati ogni 2 minuti.
- **Cronologia e catene di infezione**: ogni evento sospetto (download, quarantena rimossa, nuovo programma,
  avvio automatico, comando, contatti di rete) finisce in una cronologia. Se in poche ore si susseguono più fasi
  (entrata → esecuzione → persistenza → comando e controllo), SuperTimor lo segnala come una sola minaccia «catena».
- **Rete**: programmi senza firma affidabile collegati a internet; contatti ripetuti verso lo stesso server
  (beaconing, nel monitoraggio in tempo reale); siti di provenienza dei download registrati da pochi giorni,
  tramite RDAP (fonte `rdap`, invia a rdap.org solo il nome del dominio).
- **Integrità**: un'impronta di ogni app (hash del codice firmato, sviluppatore, versione) e dei file importanti
  (`/etc/hosts`, profili della shell, `authorized_keys`, PAM, sudoers, SSH). Segnala un'app con codice diverso
  ma stessa versione, un cambio di sviluppatore o un file modificato dall'ultima scansione.
- **Storico**: ogni scansione completa viene conservata (le ultime 60). Nell'app, la scheda «Storico» mostra il
  grafico del rischio nel tempo, cosa è comparso o è stato risolto dall'ultima scansione e la cronologia degli
  eventi. Il report si esporta in HTML o PDF dall'app, o con `supertimor report --html report.html`.

## App nella barra dei menu

SuperTimor.app mostra uno scudo nella barra dei menu: spunta se è tutto a posto, punto esclamativo per rischi medi,
scudo pieno per rischi alti, una linea di scansione mentre lavora. Dal menu: scansione rapida o completa,
aggiornamento delle fonti, protezione in tempo reale e la finestra dei risultati (dettagli, VirusTotal,
quarantena e ripristino, analisi AI, storico ed esportazione). Le notifiche della protezione in tempo reale
arrivano dall'app, con la sua icona: la prima volta macOS chiede il permesso di mostrarle.

**Impostazioni** (dal menu): provider e modello AI, chiave di Claude o indirizzo di Ollama, fonti attive e chiavi
API (abuse.ch, VirusTotal, OTX, NVD). Si salvano da sole in `~/.config/supertimor/config.json`, lo stesso file
usato dal comando `supertimor`, leggibile solo dal tuo utente.

## Compilazione

```bash
./scripts/build-app.sh        # crea build/SuperTimor.app (universale) e lo zip di release
```

Nuova versione (release GitHub + aggiornamento della cask nel tap): `./scripts/release.sh 1.2.0 "note"`.
L'icona si rigenera con `swift scripts/make-icon.swift`.

Solo il comando: `swift build -c release` e poi `.build/release/supertimor`.

## Uso rapido

```bash
supertimor config          # crea ~/.config/supertimor/config.json (più comodo: app → Impostazioni)
supertimor update          # scarica firme, IOC, regole YARA e vulnerabilità nella cache locale
supertimor scan            # scansione completa
supertimor scan --ai       # + analisi AI dei risultati sospetti (chiede conferma prima di inviare)
supertimor remove F12 F15  # ferma, scarica e mette in quarantena gli elementi indicati
supertimor quarantine      # elenco della quarantena
supertimor restore Q…      # ripristina
supertimor watch --install # monitoraggio in tempo reale a ogni accesso
```

Per vedere tutto (elementi di login, profili di sistema, LaunchDaemon) esegui `sudo supertimor scan`.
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

## Fonti (`supertimor update`)

| Fonte | Contenuto | Chiave |
|---|---|---|
| CISA KEV | vulnerabilità sfruttate attivamente | no |
| Apple (gdmf / note di sicurezza) | ultima versione di macOS | no |
| NVD | CVE degli ultimi 120 giorni per macOS e ~35 app comuni, confrontate con la versione installata | facoltativa (più veloce) |
| OSV | vulnerabilità dei pacchetti pip/npm globali | no |
| MalwareBazaar, ThreatFox, URLhaus (abuse.ch) | hash di malware macOS, domini e IP di C2 e distribuzione | sì, gratuita: auth.abuse.ch |
| Elastic protections-artifacts + XProtect di Apple | regole YARA per macOS (serve `brew install yara`) | no |
| VirusTotal, AlienVault OTX | ricerca degli hash dei soli file segnalati (`scan --online`) | sì, gratuite |

Tutto viene salvato in `~/Library/Caches/supertimor/intel`: la scansione funziona anche offline.

## Analisi AI (facoltativa)

`supertimor scan --ai` invia a Claude (`claude-opus-5-5`, modificabile con `--ai-model`) **solo le voci già segnalate**:
metadati, segnali euristici ed estratti di massimo 1500 caratteri, con nome utente, email e segreti oscurati.
Mostra un'anteprima e chiede conferma. Per ogni voce restituisce verdetto, rischio 0-100, spiegazione e azioni consigliate.

Credenziali: `ant auth login` (accesso alla Claude Console, nessuna chiave da creare) oppure la variabile `ANTHROPIC_API_KEY`.
L'uso dell'API è a pagamento sull'account della Console.

**In alternativa, Ollama (locale):** `supertimor scan --ai --ai-provider ollama --ai-model qwen2.5`.
Usa l'API di Ollama su `http://localhost:11434` (modificabile con `ollama_host` nella configurazione o con `OLLAMA_HOST`).
I dati non escono dal Mac, quindi non viene chiesta conferma. Se `--ai-model` manca usa il primo modello installato.
Per risultati affidabili conviene un modello da almeno 7-8 miliardi di parametri (es. `qwen2.5`, `llama3.1`).
Per renderlo predefinito: app → Impostazioni → Analisi AI, oppure `"ai_provider": "ollama"` in `~/.config/supertimor/config.json`.

## Rimozione

`supertimor remove` agisce sull'ultima scansione: termina i processi (verificando che il PID sia ancora lo stesso programma),
esegue `launchctl bootout` e **sposta** i file in `~/Library/Application Support/supertimor/Quarantine` togliendo i permessi di esecuzione.
Non cancella nulla, chiede conferma per ogni elemento e rifiuta file di sistema o firmati da Apple.
Certificati, profili e permessi privacy vanno rimossi a mano: il comando spiega dove.

## Monitoraggio in tempo reale

`supertimor watch` usa FSEvents su LaunchAgents/Daemons, Download, Scrivania, /tmp, /Users/Shared, Application Support e TCC,
e ogni 2 minuti ricontrolla processi e connessioni. Notifica con il Centro notifiche.

**Limite:** senza l'entitlement Endpoint Security di Apple (`com.apple.developer.endpoint-security.client`) supertimor
rileva e segnala subito, ma non può bloccare un programma prima che parta.

## Codici di uscita

`0` nessun rischio, `1` rischio medio, `2` rischio alto: utile in script e automazioni.
