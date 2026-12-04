package com.example.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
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
    private static final String SESSION_USERNAME = "username";
    private final Map<String, String> userDatabase = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        SpringApplication.run(main.class, args);
    }

    @PostMapping("/register")
    public String registerUser(@RequestParam String username, @RequestParam String password) {
        String hashedPassword = hashPassword(password);
        if (userDatabase.putIfAbsent(username, hashedPassword) != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username already taken");
        }
        return "User registered successfully";
    }

    @PostMapping("/login")
    public String loginUser(@RequestParam String username, @RequestParam String password,
                            HttpServletRequest request) {
        String hashedPassword = userDatabase.get(username);
        if (hashedPassword != null && hashedPassword.equals(hashPassword(password))) {
            HttpSession session = request.getSession();
            request.changeSessionId();
            session.setAttribute(SESSION_USERNAME, username);
            return "Login successful";
        }
        return "Invalid username or password";
    }

    @PostMapping("/change-password")
    public String changePassword(@RequestParam String currentPassword,
                                 @RequestParam String newPassword,
                                 HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        String username = session == null ? null : (String) session.getAttribute(SESSION_USERNAME);
        if (username == null || !userDatabase.containsKey(username)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Login required");
        }
        if (newPassword.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "New password must not be blank");
        }
        if (!userDatabase.replace(username, hashPassword(currentPassword), hashPassword(newPassword))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid current password");
        }
        return "Password changed successfully";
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
