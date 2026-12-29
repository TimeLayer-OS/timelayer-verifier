# TimeLayer Verifier

[English](README.md) · [Русский](README.ru.md)

## Verificare un archivio ZIP nel browser

1. [Apri l’esempio](https://timelayer-os.com/downloads/verify.html?lang=it#example) e scegli **Verifica l’esempio**. Le firme devono risultare valide e il file deve corrispondere all’originale.
2. Scegli **Aggiungi una nuova riga e confronta**. La copia in memoria cambia di un byte (LF). Il confronto deve segnalare la differenza anche se le firme della ricevuta restano valide.
3. Scegli **Salva per l’uso offline**. Apri il file HTML salvato in un browser che supporti JavaScript, WebAssembly e ZIP. Puoi anche scaricare [web/verify.html](web/verify.html) da questo repository e scegliere IT.
4. Seleziona lo ZIP di una ricevuta o di un intero incarico e scegli **Verifica**. Per confrontare un documento originale separato, seleziona anche quel file. Se il file non è stato controllato, la corrispondenza resta da verificare. I file rimangono sul dispositivo.

Su Android apri **File → Download → TimeLayer-Verify.html** e scegli Chrome. Lo ZIP di esempio e il file originale sono inclusi nella pagina salvata. Se il browser chiede di usare la fotocamera, puoi rifiutare e scegliere il file scaricato. Su iPhone avvia l’esempio in Safari prima di disconnetterti e lascia aperta la scheda. L’anteprima nell’app File potrebbe non eseguire il verificatore.

Per aggiornare la copia offline, salva di nuovo la pagina. Lo strumento Rust verifica le singole risposte della rete. Per lo ZIP di un intero incarico usa il verificatore HTML.

## Riga di comando Rust

`tl-net-verify` verifica una ricevuta salvata usando i byte esatti dell’azione e i dati di fiducia forniti. La verifica funziona offline.

Nell’esempio, `expected.bin` contiene le impronte SHA-256 dei quattro [file di audit](example/audit). Il destinatario ha salvato un solo rapporto. Dopo la perdita della risposta, una verifica con lo stesso identificativo della richiesta ha restituito APPLIED. Confronta `request_id`, `sha256` e le impronte dei file. Le firme attestano i byte della registrazione. Per accertare l’esito dell’azione serve una conferma indipendente del destinatario.

### Verificare l’esempio

Installa Rust e Cargo. Esegui i due comandi dalla radice del repository. Per compilare offline, la cache locale di Cargo deve contenere tutte le dipendenze indicate in Cargo.lock.

```sh
cargo build --release --locked -p tl-net-verify
sh verify-example.sh
```

Lo script usa `--wire` per confrontare `example/receipt/response.txt` con `expected.bin` e rispetta `CARGO_TARGET_DIR`. Il risultato previsto è `TL_NETWORK_VERIFIED` con codice di uscita 0. Se compare `TL_NETWORK_REJECTED` con codice 1, la ricevuta non è confermata.

Tre processi locali hanno generato questo esempio sintetico. I file in `example/trust/` servono solo per la dimostrazione. L’esempio non dimostra l’indipendenza degli operatori.

### Verificare la propria ricevuta

Ottieni l’identificativo della rete e le due impronte di riferimento da un canale fidato indipendente. Non usare quelli del pacchetto della ricevuta. Ogni valore è composto da 64 caratteri esadecimali. Prepara due file con i byte originali dell’azione e la risposta su una sola riga, senza modifiche.

```text
tl-net-verify --wire GENESIS NETWORK_HEX GENESIS_PIN ROSTER ROSTER_PIN ACTION RESPONSE [UPDATE ...]
```

Usa il programma in `target/release/` o nella cartella di compilazione configurata. Fornisci come file la politica iniziale, l’elenco pubblico dei firmatari e gli eventuali aggiornamenti autorizzati. Elenca gli aggiornamenti in ordine dopo la risposta.
