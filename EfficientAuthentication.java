import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Educational console prototype for:
 * Efficient Authentication for Mobile and Pervasive Computing.
 *
 * This is a single-process simulation of a mobile client and authentication
 * server. It is intended for academic demonstration, not production use.
 */
public class EfficientAuthentication {

    private static final int SALT_LENGTH = 16;
    private static final int NONCE_LENGTH = 32;
    private static final int TOKEN_LENGTH = 32;
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int DERIVED_KEY_BITS = 256;
    private static final long SESSION_LIFETIME_MS = 15 * 60 * 1000L;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<String, UserAccount> USERS = new HashMap<>();
    private static final Map<String, Long> ACTIVE_SESSIONS = new HashMap<>();

    private static class UserAccount {
        final String deviceId;
        final byte[] salt;
        final byte[] passwordVerifier;

        UserAccount(String deviceId, byte[] salt, byte[] passwordVerifier) {
            this.deviceId = deviceId;
            this.salt = salt;
            this.passwordVerifier = passwordVerifier;
        }
    }

    public static void main(String[] args) {
        try (Scanner scanner = new Scanner(System.in)) {
            System.out.println("==============================================");
            System.out.println(" EFFICIENT AUTHENTICATION FOR MOBILE COMPUTING");
            System.out.println("       Java Academic Demonstration");
            System.out.println("==============================================");

            while (true) {
                System.out.println("\n1. Register");
                System.out.println("2. Login");
                System.out.println("3. Exit");
                System.out.print("Choose an option: ");
                String choice = scanner.nextLine().trim();

                switch (choice) {
                    case "1" -> register(scanner);
                    case "2" -> login(scanner);
                    case "3" -> {
                        System.out.println("Thank you. Application closed.");
                        return;
                    }
                    default -> System.out.println("Invalid option. Please choose 1, 2 or 3.");
                }
            }
        }
    }

    private static void register(Scanner scanner) {
        System.out.println("\n--- USER REGISTRATION ---");
        System.out.print("Enter username: ");
        String username = scanner.nextLine().trim();

        if (username.isEmpty()) {
            System.out.println("Username cannot be empty.");
            return;
        }
        if (USERS.containsKey(username)) {
            System.out.println("This username is already registered.");
            return;
        }

        System.out.print("Enter a device ID (example: PHONE-001): ");
        String deviceId = scanner.nextLine().trim();
        if (deviceId.isEmpty()) {
            System.out.println("Device ID cannot be empty.");
            return;
        }

        System.out.print("Create password: ");
        char[] password = scanner.nextLine().toCharArray();
        if (password.length < 8) {
            System.out.println("Use a password with at least 8 characters.");
            Arrays.fill(password, '\0');
            return;
        }

        byte[] salt = randomBytes(SALT_LENGTH);
        byte[] verifier = derivePasswordKey(password, salt);
        Arrays.fill(password, '\0');

        USERS.put(username, new UserAccount(deviceId, salt, verifier));
        System.out.println("\nRegistration successful!");
        System.out.println("Username and device ID have been registered.");
        System.out.println("A salted password verifier was stored (not the plain password).");
    }

    private static void login(Scanner scanner) {
        System.out.println("\n--- USER LOGIN ---");
        System.out.print("Enter username: ");
        String username = scanner.nextLine().trim();

        UserAccount account = USERS.get(username);
        if (account == null) {
            System.out.println("Authentication failed: account not found.");
            return;
        }

        System.out.print("Enter registered device ID: ");
        String deviceId = scanner.nextLine().trim();

        if (!account.deviceId.equals(deviceId)) {
            System.out.println("Authentication failed: device ID does not match.");
            return;
        }

        System.out.print("Enter password: ");
        char[] password = scanner.nextLine().toCharArray();

        // Simulated client derives the key using the registration salt.
        byte[] clientKey = derivePasswordKey(password, account.salt);
        Arrays.fill(password, '\0');

        // Server creates a fresh challenge (nonce) for this login attempt.
        byte[] nonce = randomBytes(NONCE_LENGTH);
        System.out.println("\n[Server] Fresh challenge generated.");
        System.out.println("[Client] Computing challenge response...");

        byte[] clientResponse = hmacSha256(
                clientKey,
                join("LOGIN:".getBytes(StandardCharsets.UTF_8),
                     username.getBytes(StandardCharsets.UTF_8),
                     "|".getBytes(StandardCharsets.UTF_8),
                     deviceId.getBytes(StandardCharsets.UTF_8),
                     "|".getBytes(StandardCharsets.UTF_8),
                     nonce)
        );

        // Server independently computes the expected response.
        byte[] expectedResponse = hmacSha256(
                account.passwordVerifier,
                join("LOGIN:".getBytes(StandardCharsets.UTF_8),
                     username.getBytes(StandardCharsets.UTF_8),
                     "|".getBytes(StandardCharsets.UTF_8),
                     deviceId.getBytes(StandardCharsets.UTF_8),
                     "|".getBytes(StandardCharsets.UTF_8),
                     nonce)
        );

        if (!MessageDigest.isEqual(clientResponse, expectedResponse)) {
            System.out.println("Authentication failed: invalid challenge response.");
            return;
        }

        System.out.println("[Server] Client response verified.");

        // Server proves its identity to the client using a separate HMAC label.
        byte[] serverProof = hmacSha256(
                account.passwordVerifier,
                join("SERVER:".getBytes(StandardCharsets.UTF_8), nonce)
        );
        byte[] expectedServerProof = hmacSha256(
                clientKey,
                join("SERVER:".getBytes(StandardCharsets.UTF_8), nonce)
        );

        if (!MessageDigest.isEqual(serverProof, expectedServerProof)) {
            System.out.println("Authentication failed: server verification failed.");
            return;
        }

        System.out.println("[Client] Server identity verified.");
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(
                randomBytes(TOKEN_LENGTH)
        );
        long expiry = System.currentTimeMillis() + SESSION_LIFETIME_MS;
        ACTIVE_SESSIONS.put(token, expiry);

        System.out.println("\n*** AUTHENTICATION SUCCESSFUL ***");
        System.out.println("Mutual authentication: successful");
        System.out.println("Session token (demo only): " + token);
        System.out.println("Session validity: 15 minutes");
        System.out.println("Session expires at: " + new java.util.Date(expiry));
        System.out.println("=================================");
    }

    private static byte[] derivePasswordKey(char[] password, byte[] salt) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, DERIVED_KEY_BITS);
        try {
            SecretKeyFactory factory =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("Password key derivation failed.", e);
        } finally {
            spec.clearPassword();
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(message);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC operation failed.", e);
        }
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static byte[] join(byte[]... arrays) {
        int totalLength = 0;
        for (byte[] array : arrays) totalLength += array.length;
        byte[] result = new byte[totalLength];
        int position = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, position, array.length);
            position += array.length;
        }
        return result;
    }
}
