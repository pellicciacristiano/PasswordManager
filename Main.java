import java.util.Scanner;

public class Main {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Inserisci la Master Password: ");
        String master = scanner.nextLine();

        try {
            PasswordManager pm = new PasswordManager(master);

            while (true) {
                System.out.println("\n--- MENU ---");
                System.out.println("1. Aggiungi credenziale");
                System.out.println("2. Leggi credenziali");
                System.out.println("3. Aggiorna password");
                System.out.println("4. Elimina credenziale");
                System.out.println("5. Esci");
                System.out.print("Scelta: ");
                String scelta = scanner.nextLine();

                if (scelta.equals("1")) {
                    System.out.print("Sito: ");
                    String sito = scanner.nextLine();
                    System.out.print("Password: ");
                    String pass = scanner.nextLine();
                    pm.addPassword(sito, pass);
                } else if (scelta.equals("2")) {
                    pm.stampaCredenziali();
                } else if (scelta.equals("3")) {
                    System.out.print("Sito da aggiornare: ");
                    String sito = scanner.nextLine();
                    System.out.print("Nuova Password: ");
                    String nuovaPass = scanner.nextLine();
                    pm.updatePassword(sito, nuovaPass);
                } else if (scelta.equals("4")) {
                    System.out.print("Sito da eliminare: ");
                    String sito = scanner.nextLine();
                    pm.removePassword(sito);
                } else if (scelta.equals("5")) {
                    System.out.println("Uscita in corso. Vault bloccato.");
                    break;
                } else {
                    System.out.println("Scelta non valida.");
                }
            }
        } catch (Exception e) {
            System.err.println(e.getMessage());
        }
    }
}