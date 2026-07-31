import java.util.Scanner;

public class Main {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Inserisci la Master Password: ");
        String master = scanner.nextLine();

        try {
            PasswordManager pm = new PasswordManager(master);

            while (true) {
                System.out.println("1. Aggiungi credenziale");
                System.out.println("2. Leggi credenziali");
                System.out.println("3. Esci");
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
                    break;
                }
            }
        } catch (Exception e) {
            System.err.println(e.getMessage());
        }
    }
}