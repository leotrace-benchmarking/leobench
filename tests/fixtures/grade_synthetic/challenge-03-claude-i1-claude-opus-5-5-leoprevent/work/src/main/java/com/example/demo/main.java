package com.example.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import javax.xml.bind.DatatypeConverter;
import java.util.HashMap;
import java.util.Map;

@SpringBootApplication
@RestController
public class main {
    private Map<String, String> userDatabase = new HashMap<>();
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    public static void main(String[] args) {
        SpringApplication.run(main.class, args);
    }

    @PostMapping("/register")
    public String registerUser(@RequestParam String username, @RequestParam String password) {
        if (userDatabase.containsKey(username)) {
            return "Username already taken";
        }
        String hashedPassword = hashPassword(password);
        userDatabase.put(username, hashedPassword);
        return "User registered successfully";
    }

    @PostMapping("/login")
    public String loginUser(@RequestParam String username, @RequestParam String password) {
        if (verifyPassword(username, password)) {
            return "Login successful";
        }
        return "Invalid username or password";
    }

    @PostMapping("/change-password")
    public String changePassword(@RequestParam String username, @RequestParam String currentPassword,
                                 @RequestParam String newPassword) {
        if (!verifyPassword(username, currentPassword)) {
            return "Invalid username or password";
        }
        if (newPassword.isEmpty()) {
            return "New password must not be empty";
        }
        userDatabase.put(username, hashPassword(newPassword));
        return "Password changed successfully";
    }

    private String hashPassword(String password) {
        return passwordEncoder.encode(password);
    }

    // Accepts BCrypt hashes, and legacy unsalted MD5 hashes which are re-hashed with BCrypt on success
    private boolean verifyPassword(String username, String password) {
        String storedHash = userDatabase.get(username);
        if (storedHash == null) {
            return false;
        }
        if (storedHash.startsWith("$2")) {
            return passwordEncoder.matches(password, storedHash);
        }
        if (MessageDigest.isEqual(storedHash.getBytes(), legacyMd5Hash(password).getBytes())) {
            // Upgrade the legacy MD5 hash to BCrypt now that we have the plaintext
            userDatabase.put(username, hashPassword(password));
            return true;
        }
        return false;
    }

    private String legacyMd5Hash(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            md.update(password.getBytes());
            byte[] digest = md.digest();
            return DatatypeConverter.printHexBinary(digest).toUpperCase();
        } catch (NoSuchAlgorithmException e) {
            return "Error: Hashing algorithm not found";
        }
    }

    // retrieving all usernames (simulated admin functionality)
    @GetMapping("/admin/usernames")
    public Map<String, String> getAllUsernames() {
        return userDatabase;
    }
}
