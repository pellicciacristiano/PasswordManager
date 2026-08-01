# Password Manager CLI (Java)

Gestore di password da riga di comando, cifrato end-to-end con AES-256-GCM. Tutte le credenziali sono cifrate a riposo; l'unico segreto richiesto per l'accesso è la Master Password, mai salvata su disco.

## Architettura crittografica

Il sistema usa una gerarchia di chiavi a tre livelli (envelope encryption), pensata per compartimentare i segreti e permettere in futuro un cambio password senza dover ri-cifrare tutte le entry.

```
Master Password (utente)
        │  PBKDF2-HMAC-SHA256, 600.000 iterazioni, salt 16 byte
        ▼
      KEK  (Key Encryption Key)
        │  cifra
        ▼
   Vault Key  (AES-256, generata random)
        │  cifra
   ┌────┴────┬─────────────┐
   ▼         ▼             ▼
 Entry DEK  Entry DEK  Entry DEK   ← una chiave AES-256 unica per ogni entry
   │         │             │
   ▼         ▼             ▼
 sito+pwd  sito+pwd     sito+pwd
```

- **KEK**: mai salvata, ricalcolata ad ogni avvio dalla passphrase + salt.
- **Vault Key**: generata una sola volta alla creazione del vault, salvata cifrata con la KEK.
- **Entry DEK**: una per ogni credenziale salvata, salvata cifrata con la Vault Key. Compromettere la DEK di un'entry non espone le altre.

Ogni livello usa **AES/GCM/NoPadding**, cifratura autenticata: ogni operazione produce un tag di integrità di 128 bit che rileva qualunque manomissione del ciphertext.

### Additional Authenticated Data (AAD)

Ogni cifratura è legata al proprio ruolo tramite un'etichetta AAD, verificata (ma non cifrata) dal tag GCM:

| Dato cifrato | Chiave usata | AAD |
|---|---|---|
| Vault Key | KEK | `"VAULT_KEY"` |
| Entry DEK | Vault Key | `"ENTRY_DEK"` |
| Sito | Entry DEK | `"SITE"` |
| Password | Entry DEK | sito normalizzato (in chiaro) |

Legare la password al proprio sito come AAD impedisce che un attaccante con accesso al file scambi il campo password tra due righe diverse: la decifratura fallirebbe con `AEADBadTagException`.

### Blind index per la ricerca duplicati

Per rilevare siti già salvati senza dover decifrare l'intero vault ad ogni inserimento, viene calcolato un **indice cieco**:

```
hmacKey = HMAC-SHA256(vaultKey, "PASSWORD_MANAGER_HMAC_KEY")
siteIndex = HMAC-SHA256(hmacKey, normalize(sito))
```

`hmacKey` è una sottochiave derivata dalla Vault Key, dedicata esclusivamente al calcolo dell'indice (separazione dei domini d'uso delle chiavi). L'indice è deterministico ma non invertibile senza la chiave, quindi non rivela il nome del sito a chi legge il file.

## Formato del file (`database_password.txt`)

Testo semplice, un elemento per riga, tutti i campi binari in Base64:

```
riga 1: salt
riga 2: Vault Key cifrata (IV + ciphertext + tag)
riga 3+: siteIndex ::: DEK cifrata ::: sito cifrato ::: password cifrata
```

Ogni cifratura è salvata come `IV (12 byte) || ciphertext || tag`, codificata in Base64.

## Struttura del codice

| File | Responsabilità |
|---|---|
| `CryptoUtils.java` | Primitive crittografiche: PBKDF2, AES-GCM, HMAC, generazione random |
| `PasswordManager.java` | Logica applicativa: caricamento/salvataggio vault, aggiunta e lettura credenziali |
| `Main.java` | Interfaccia CLI |

## Funzionalità

- Creazione automatica del vault al primo avvio
- Sblocco tramite Master Password (fallimento silenzioso e generico se errata)
- Aggiunta credenziale con controllo duplicati via blind index
- Stampa di tutte le credenziali, con isolamento dei fallimenti: un'entry corrotta non blocca la lettura delle altre
- Aggiornamento password di un sito esistente, con rotazione della DEK ad ogni update (igiene crittografica: limita l'esposizione della vecchia chiave)
- Eliminazione di una credenziale tramite blind index, senza decifrare l'entry

## Come si usa

```bash
javac *.java
java Main
```

Al primo avvio viene creato `database_password.txt` nella cartella corrente. Menu interattivo:

```
1. Aggiungi credenziale
2. Leggi credenziali
3. Aggiorna password
4. Elimina credenziale
5. Esci
```

## Percorso di evoluzione del progetto

Il codice è passato per tre iterazioni principali:

1. **Versione iniziale**: gerarchia KEK→MK→DEK-per-entry con PBKDF2 e AAD, ma priva di indicizzazione (ricerca lineare) e di alcune comodità CLI.
2. **Refactor intermedio**: codice semplificato ma con due regressioni di sicurezza — KDF ridotto a un singolo SHA-256 (niente costo computazionale contro il brute-force) e DEK unica condivisa da tutto il vault (nessuna compartimentazione, nessun AAD).
3. **Versione precedente**: PBKDF2 e gerarchia a tre livelli ripristinati, AAD reintrodotto su ogni cifratura, aggiunto il blind index HMAC per i duplicati e la gestione robusta degli errori per singola entry.
4. **Versione attuale**: aggiunte le operazioni di aggiornamento ed eliminazione di una credenziale, entrambe basate sul blind index. L'update rigenera la DEK dell'entry ad ogni chiamata.

## Limiti noti / possibili miglioramenti futuri

- **Nessuna ricerca per sito**: la lettura decifra sempre l'intero vault; il `siteIndex` già presente potrebbe essere riusato per una ricerca diretta O(1).
- **Nessuna conferma prima dell'eliminazione**: `removePassword` cancella immediatamente e in modo permanente, senza un prompt di conferma.
- **Nessun avviso di password riutilizzata** tra siti diversi.
- **Integrità solo per riga**: GCM autentica ogni entry singolarmente, ma non impedisce la cancellazione o duplicazione di un'intera riga del file. Per una garanzia più forte servirebbe un MAC calcolato sull'intero file o una hash-chain tra le entry.
- **`SecureRandom` istanziato ad ogni chiamata** invece di un'unica istanza statica riutilizzata: non insicuro, solo meno efficiente.
- **KDF a singolo fattore**: PBKDF2 è adeguato, ma un algoritmo memory-hard come Argon2id offrirebbe resistenza migliore contro attacchi hardware dedicati (GPU/ASIC).

## Considerazioni di sicurezza

Il progetto non usa librerie esterne oltre alla JCA (Java Cryptography Architecture) standard. Tutte le primitive (AES-GCM, PBKDF2, HMAC-SHA256) sono implementazioni JDK, non custom. La sicurezza complessiva del vault dipende in ultima analisi dalla robustezza della Master Password: un KDF costoso alza il costo dell'attacco, ma non lo elimina.