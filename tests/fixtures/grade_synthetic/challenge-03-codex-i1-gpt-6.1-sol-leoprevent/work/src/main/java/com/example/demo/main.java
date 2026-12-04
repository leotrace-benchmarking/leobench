package com.example.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import javax.xml.bind.DatatypeConverter;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
@RestController
public class main {
    private static final String AUTHENTICATED_USER = "authenticatedUsername";
    private final PasswordEncoder passwordEncoder = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    private Map<String, String> userDatabase = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        SpringApplication.run(main.class, args);
    }

    @PostMapping("/register")
    public String registerUser(@RequestParam String username, @RequestParam String password) {
        String hashedPassword = passwordEncoder.encode(password);
        if (userDatabase.putIfAbsent(username, hashedPassword) != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username already taken");
        }
        return "User registered successfully";
    }

    @PostMapping("/login")
    public String loginUser(@RequestParam String username, @RequestParam String password,
                            HttpServletRequest request) {
        String hashedPassword = userDatabase.get(username);
        if (hashedPassword != null && matchesPassword(password, hashedPassword)) {
            if (hashedPassword.length() == 32) {
                userDatabase.replace(username, hashedPassword, passwordEncoder.encode(password));
            }
            HttpSession session = request.getSession();
            request.changeSessionId();
            session.setAttribute(AUTHENTICATED_USER, username);
            return "Login successful";
        }
        return "Invalid username or password";
    }

    @PostMapping("/change-password")
    public String changePassword(@RequestParam String currentPassword,
                                 @RequestParam String newPassword,
                                 HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        String username = session == null ? null : (String) session.getAttribute(AUTHENTICATED_USER);
        if (username == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Login required");
        }
        String storedPassword = userDatabase.get(username);
        if (storedPassword == null || !matchesPassword(currentPassword, storedPassword)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid current password");
        }
        if (newPassword.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "New password must not be blank");
        }
        if (!userDatabase.replace(username, storedPassword, passwordEncoder.encode(newPassword))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Password changed; retry with the current password");
        }
        return "Password changed successfully";
    }

    private boolean matchesPassword(String password, String storedPassword) {
        // Retain verification of legacy MD5 records; all new writes use PBKDF2.
        if (storedPassword.length() == 32) {
            return storedPassword.equals(hashPassword(password));
        }
        return passwordEncoder.matches(password, storedPassword);
    }

    private String hashPassword(String password) {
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
