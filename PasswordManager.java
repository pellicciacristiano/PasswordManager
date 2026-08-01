import javax.crypto.*;
import javax.crypto.spec.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class PasswordManager {
    private static final String FILE_NAME = "database_password.txt";
    private byte[] salt;
    private SecretKey kek;           // KEK (Key Encryption Key) - Derivata dalla password
    private SecretKey vaultKey;
    private SecretKey hmacKey; 

    // Costanti per AAD (Assicurano che il ciphertext sia usato solo nel suo ruolo legittimo)
    private static final byte[] AAD_VAULT = "VAULT_KEY".getBytes(StandardCharsets.UTF_8);
    private static final byte[] AAD_DEK = "ENTRY_DEK".getBytes(StandardCharsets.UTF_8);
    private static final byte[] AAD_SITE = "SITE".getBytes(StandardCharsets.UTF_8);

    // Classe interna privata per mappare le entry in memoria
    private static class Entry {
        String siteIndex;
        String dekCifrata;
        String sitoCifrato;
        String passwordCifrata;

        Entry(String siteIndex, String dekCifrata, String sitoCifrato, String passwordCifrata) {
            this.siteIndex = siteIndex;
            this.dekCifrata = dekCifrata;
            this.sitoCifrato = sitoCifrato;
            this.passwordCifrata = passwordCifrata;
        }
    }

    private List<Entry> database = new ArrayList<>();

    // Avvia il gestore
    public PasswordManager(String masterPassword) throws Exception {
        File file = new File(FILE_NAME);
        if (file.exists()) {
            loadDatabase(masterPassword);
        } else {
            createNewDatabase(masterPassword);
        }
    }

    // Creazione nuovo database
    private void createNewDatabase(String masterPassword) throws Exception {
        System.out.println("Nessun vault trovato. Creazione nuovo database in corso...");
        this.salt = CryptoUtils.generateSalt();
        this.kek = CryptoUtils.getKeyFromPassphrase(masterPassword, this.salt);
        this.vaultKey = CryptoUtils.generateAESKey();
        this.hmacKey = CryptoUtils.deriveHmacKey(this.vaultKey);
        saveDatabase();
    }

    private void loadDatabase(String masterPassword) throws Exception {
        try (BufferedReader reader = new BufferedReader(new FileReader(FILE_NAME))) {
            this.salt = Base64.getDecoder().decode(reader.readLine());
            this.kek = CryptoUtils.getKeyFromPassphrase(masterPassword, this.salt);

            // Decifra la Vault Key con la KEK
            String vaultKeyCifrata = reader.readLine();
            byte[] vaultKeyBytes = CryptoUtils.decryptFromBase64(vaultKeyCifrata, this.kek, AAD_VAULT);
            this.vaultKey = new SecretKeySpec(vaultKeyBytes, "AES");
            this.hmacKey = CryptoUtils.deriveHmacKey(this.vaultKey);

            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(":::");
                if (parts.length == 4) {
                    database.add(new Entry(parts[0], parts[1], parts[2], parts[3]));
                }
            }
            System.out.println("Vault sbloccato con successo!");
        } catch (Exception e) {
            throw new Exception("Accesso Negato: Master Password errata o Vault corrotto!");
        }
    }

    private void saveDatabase() throws Exception {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(FILE_NAME))) {
            writer.write(Base64.getEncoder().encodeToString(this.salt));
            writer.newLine();
            
            // Salva la Vault Key cifrata
            String vaultKeyCifrata = CryptoUtils.encryptToBase64(this.vaultKey.getEncoded(), this.kek, AAD_VAULT);
            writer.write(vaultKeyCifrata);
            writer.newLine();
            
            for (Entry c : database) {
                writer.write(c.siteIndex + ":::" + c.dekCifrata + ":::" + c.sitoCifrato + ":::" + c.passwordCifrata);
                writer.newLine();
            }
        }
    }

    // Aggiunge un sito e una password al database e usa la DEK per cifrare
    public void addPassword(String sito, String password) throws Exception {
        String siteIndex = CryptoUtils.computeSiteIndex(hmacKey, sito);
        for (Entry c : database) {
            // Controllo duplicati tramite indice HMAC
            if(c.siteIndex.equals(siteIndex)) {
                System.out.println("Esiste già una credenziale per questo sito: '" + sito + "'.");
                return;
            }
        }
        // Genera una DEK univoca e compartimentata per questa specifica entry
        SecretKey entryDek = CryptoUtils.generateAESKey();
        // Cifra la DEK della entry con la Vault Key
        String dekCifrata = CryptoUtils.encryptToBase64(entryDek.getEncoded(), this.vaultKey, AAD_DEK);
        // Cifra Sito e Password
        String sCifrato = CryptoUtils.encryptToBase64(sito, entryDek, AAD_SITE);
        // Il nome del sito agisce come AAD per la password: se si sposta la password su un'altra riga, fallirà
        String pCifrata = CryptoUtils.encryptToBase64(password, entryDek, CryptoUtils.normalizeSite(sito).getBytes(StandardCharsets.UTF_8));
        
        database.add(new Entry(siteIndex, dekCifrata, sCifrato, pCifrata));
        saveDatabase();
        System.out.println("Entry aggiunta in modo sicuro.");
    }

    // Stampa a video tutte le credenziali in chiaro decifrandole al volo
    public void stampaCredenziali() throws Exception {
        if (database.isEmpty()) {
            System.out.println("\nIl Vault e' vuoto.");
            return;
        }

        System.out.println("\n--- LE TUE CREDENZIALI ---");
        for (Entry c : database) {
            try {
                // Decifra la DEK univoca della entry
                byte[] dekBytes = CryptoUtils.decryptFromBase64(c.dekCifrata, this.vaultKey, AAD_DEK);
                SecretKey entryDek = new SecretKeySpec(dekBytes, "AES");
                
                // Decifra Sito e Password usando i rispettivi AAD
                String sitoChiaro = CryptoUtils.decryptAsStringFromBase64(c.sitoCifrato, entryDek, AAD_SITE);
                String passChiaro = CryptoUtils.decryptAsStringFromBase64(c.passwordCifrata, entryDek, CryptoUtils.normalizeSite(sitoChiaro).getBytes(StandardCharsets.UTF_8));
                
                System.out.println("Sito: " + sitoChiaro + " | Password: " + passChiaro);
            } catch (Exception e) {
                System.out.println("Sito: [DATI CORROTTI O MANOMESSI] | Password: [NON DISPONIBILE]");
            }
        }
        System.out.println("--------------------------\n");
    }

    // Elimina una credenziale dal database
    public void removePassword(String sito) throws Exception {
        String siteIndex = CryptoUtils.computeSiteIndex(this.hmacKey, sito);
        
        // Rimuove l'entry se l'indice HMAC corrisponde
        boolean rimosso = database.removeIf(c -> c.siteIndex.equals(siteIndex));

        if (rimosso) {
            saveDatabase();
            System.out.println("Credenziale eliminata in modo permanente.");
        } else {
            System.out.println("Errore: Nessuna credenziale trovata per il sito '" + sito + "'.");
        }
    }

    // Aggiorna la password di un sito esistente
    public void updatePassword(String sito, String nuovaPassword) throws Exception {
        String siteIndex = CryptoUtils.computeSiteIndex(this.hmacKey, sito);

        for (int i = 0; i < database.size(); i++) {
            if (database.get(i).siteIndex.equals(siteIndex)) {
                // Genera una nuova DEK per garantire massima freschezza crittografica
                SecretKey entryDek = CryptoUtils.generateAESKey();
                
                String dekCifrata = CryptoUtils.encryptToBase64(entryDek.getEncoded(), this.vaultKey, AAD_DEK);
                String sCifrato = CryptoUtils.encryptToBase64(sito, entryDek, AAD_SITE);
                String pCifrata = CryptoUtils.encryptToBase64(nuovaPassword, entryDek, CryptoUtils.normalizeSite(sito).getBytes(StandardCharsets.UTF_8));
                
                // Sostituisce la vecchia entry con quella nuova e aggiornata
                database.set(i, new Entry(siteIndex, dekCifrata, sCifrato, pCifrata));
                
                saveDatabase();
                System.out.println("Password aggiornata con successo.");
                return;
            }
        }
        System.out.println("Errore: Nessuna credenziale trovata per il sito '" + sito + "'.");
    }
}