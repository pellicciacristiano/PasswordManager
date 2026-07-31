import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.KeySpec;
import java.util.*;

public class CryptoUtils {
    // AES con modalità GCM e nessun padding aggiuntivo
    private static final String ENCRYPT_ALGO = "AES/GCM/NoPadding";
    private static final int PBKDF2_ITERATIONS = 600_000;   // serve per rallentare l'attacco brute force
    private static final int KEY_LENGTH_BIT = 256;              // dimensione chiave
    private static final int TAG_LENGTH_BIT = 128;          // dimensione raccomandata tag
    private static final int IV_LENGTH_BYTE = 12;           // dimensione IV

    // Generazione IV casuale e sicuro
    public static byte[] getRandomNonce() {
        byte[] nonce = new byte[IV_LENGTH_BYTE];
        // SecureRandom produce numeri casuali e sicuri a livello crittografico
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    // Generazione salt casuale (16 byte)
    public static byte[] generateSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    // Generazione Data Encryption Key casuale
    public static SecretKey generateAESKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256, new SecureRandom());
        return keyGen.generateKey();
    }

    // Deriva una chiave AES da una passphrase usando una funzione di hash (PBE)
    public static SecretKey getKeyFromPassphrase(String passphrase, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(passphrase.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH_BIT);
        SecretKey secret = factory.generateSecret(spec);
        return new SecretKeySpec(secret.getEncoded(), "AES");
    }

    // Deriva una chiave che servirà per l'HMAC
    public static SecretKey deriveHmacKey(SecretKey vaultKey) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(vaultKey.getEncoded(), "HmacSHA256"));
        byte[] keyBytes = mac.doFinal("PASSWORD_MANAGER_HMAC_KEY".getBytes(StandardCharsets.UTF_8));
        
        return new SecretKeySpec(keyBytes, "HmacSHA256");
    }

    // Normalizza i siti
    public static String normalizeSite(String site) {
        return site.trim().toLowerCase(Locale.ROOT);
    }

    // Produzione indice per HMAC
    public static String computeSiteIndex(SecretKey hmacKey, String site) throws Exception {
        site = normalizeSite(site);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(hmacKey);
        byte[] digest = mac.doFinal(site.getBytes(StandardCharsets.UTF_8));

        return Base64.getEncoder().encodeToString(digest);
    }

    // Funzione di cifratura
    // Cifra il testo, genera il MAC internamente con GCM, concatena l'IV e restituisce una stringa Base64
    public static String encryptToBase64(byte[] plainText, SecretKey secret, byte[] aad) throws Exception {
        // Genera IV casuale
        byte[] iv = getRandomNonce();
        // Inizializza il cifrario
        Cipher cipher = Cipher.getInstance(ENCRYPT_ALGO);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secret, spec);
        
        if (aad != null) {
            cipher.updateAAD(aad);
        }
        
        // Esegue la cifratura (include automaticamente l'autenticazione/MAC)
        byte[] encryptedData = cipher.doFinal(plainText);
        // Concatena IV e dati cifrati (IV + Ciphertext)
        ByteBuffer byteBuffer = ByteBuffer.allocate(iv.length + encryptedData.length);
        byteBuffer.put(iv);
        byteBuffer.put(encryptedData);
        
        // Restituisce la stringa in Base64
        return Base64.getEncoder().encodeToString(byteBuffer.array());
    }

    // Overload per le stringhe in chiaro
    public static String encryptToBase64(String plainText, SecretKey secret, byte[] aad) throws Exception {
        return encryptToBase64(plainText.getBytes(StandardCharsets.UTF_8), secret, aad);
    }

    // Funzione di decifratura
    // Prende la stringa Base64, separa l'IV, verifica l'integrità del MAC e restituisce il testo in chiaro
    public static byte[] decryptFromBase64(String encryptedBase64, SecretKey secret, byte[] aad) throws Exception {
        // Decodifica la stringa Base64
        byte[] cipherMessage = Base64.getDecoder().decode(encryptedBase64);
        ByteBuffer byteBuffer = ByteBuffer.wrap(cipherMessage);
        // Estrae i primi 12 byte (che sappiamo essere l'IV)
        byte[] iv = new byte[IV_LENGTH_BYTE];
        byteBuffer.get(iv);
        // Estrae i byte rimanenti (il testo cifrato + il tag MAC)
        byte[] encryptedData = new byte[byteBuffer.remaining()];
        byteBuffer.get(encryptedData);
        // Inizializza il Cipher per la decifratura
        Cipher cipher = Cipher.getInstance(ENCRYPT_ALGO);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);
        cipher.init(Cipher.DECRYPT_MODE, secret, spec);
        
        if (aad != null) {
            cipher.updateAAD(aad);
        }
        
        return cipher.doFinal(encryptedData); // Lancia AEADBadTagException se manomesso o scambiato
    }

    // Overload per restituire direttamente la stringa decifrata
    public static String decryptAsStringFromBase64(String encryptedBase64, SecretKey secret, byte[] aad) throws Exception {
        byte[] decryptedData = decryptFromBase64(encryptedBase64, secret, aad);
        return new String(decryptedData, StandardCharsets.UTF_8);
    }
}