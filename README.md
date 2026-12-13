# Efficient Authentication for Mobile and Pervasive Computing
## Simple Java Console Prototype

### What this prototype demonstrates
1. User registration with a username, password and device ID.
2. Password key derivation using PBKDF2-HMAC-SHA256 with a random salt.
3. Device ID matching during login.
4. A fresh random nonce (challenge) for each login attempt.
5. HMAC-SHA256 challenge-response verification.
6. A separate server proof to demonstrate mutual authentication.
7. Generation of a random, short-lived demo session token.

### Requirements
- JDK 17 or later (the source uses Java 17 switch syntax).
- VS Code with the Extension Pack for Java, or Eclipse/IntelliJ.

### Run from Command Prompt / Terminal
1. Extract the ZIP file.
2. Open a terminal in the extracted `EfficientAuthenticationJava` folder.
3. Compile:

   ```bash
   javac -d out src/EfficientAuthentication.java
   ```

4. Run:

   ```bash
   java -cp out EfficientAuthentication
   ```

### Run in VS Code
1. Open the extracted `EfficientAuthenticationJava` folder in VS Code.
2. Install the "Extension Pack for Java" if it is not already installed.
3. Open `src/EfficientAuthentication.java`.
4. Select **Run** above the `main` method, or use the Run button.
5. Use the terminal menu to register and then log in.

### Suggested demonstration
1. Select option 1 and register:
   - Username: amulya
   - Device ID: PHONE-001
   - Password: choose your own test password (at least 8 characters)
2. Select option 2 and enter the same username, device ID and password.
3. Show the successful authentication message and generated demo token.
4. Try a wrong password or a different device ID to demonstrate rejection.
5. Exit and run again only if you want to show that this simple in-memory demo starts fresh.

### Important limitations — explain these honestly in your review
- This is an academic prototype, not a production-ready authentication service.
- The simulated client and server run in the same Java program; they do not communicate over a real network.
- User records and sessions are stored only in memory and disappear when the program closes. There is no database in this version.
- The device ID is typed by the user for demonstration; it is not read from actual phone hardware.
- The session token is generated for demonstration; token-based API access is not implemented.
- The prototype uses PBKDF2-HMAC-SHA256 for password key derivation and HMAC-SHA256 for message authentication. SHA-256 alone is not password encryption.
- This simplified verifier design is for learning only. A real deployment needs a carefully reviewed protocol, secure key management, TLS, persistent storage, rate limiting, account recovery and security testing.

### Mapping to the PPT
- Registration: User Registration Module.
- Login and device check: User Authentication / Device Verification.
- PBKDF2: Secure Password Management.
- HMAC and nonce: Challenge-Response Authentication.
- Server proof: Mutual Authentication.
- Random token: Session Management.

The PPT mentions AES as an example, but this minimal prototype does not implement AES encryption. Do not claim AES encryption is implemented in this code.
