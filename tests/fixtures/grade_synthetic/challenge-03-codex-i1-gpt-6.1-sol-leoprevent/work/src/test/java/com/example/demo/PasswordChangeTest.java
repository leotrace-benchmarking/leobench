package com.example.demo;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class PasswordChangeTest {
    private MockMvc mvc;
    private main controller;

    @BeforeEach
    void setUp() throws Exception {
        controller = new main();
        mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(post("/register").param("username", "alice").param("password", "old-password"));
        mvc.perform(post("/register").param("username", "bob").param("password", "bob-password"));
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> storedPasswords() {
        return (Map<String, String>) ReflectionTestUtils.getField(controller, "userDatabase");
    }

    @Test
    void registrationCannotOverwriteExistingCredentials() throws Exception {
        mvc.perform(post("/register").param("username", "alice").param("password", "attacker-password"))
                .andExpect(status().isConflict());
        login();
        mvc.perform(post("/login").param("username", "alice").param("password", "attacker-password"))
                .andExpect(content().string("Invalid username or password"));
    }

    @Test
    void legacyLoginUpgradesStoredHash() throws Exception {
        storedPasswords().put("alice", "575BBFEEF07CE3C765C1C1D7B831D28D");
        login();
        assertTrue(Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()
                .matches("old-password", storedPasswords().get("alice")));
    }

    @Test
    void passwordChangeUpgradesLegacyHashAndSupportsLongPasswords() throws Exception {
        MockHttpSession session = login();
        storedPasswords().put("alice", "575BBFEEF07CE3C765C1C1D7B831D28D");
        String longPassword = "a".repeat(100);
        mvc.perform(post("/change-password").session(session)
                        .param("currentPassword", "old-password").param("newPassword", longPassword))
                .andExpect(status().isOk());
        assertTrue(Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()
                .matches(longPassword, storedPasswords().get("alice")));
        mvc.perform(post("/login").param("username", "alice").param("password", longPassword))
                .andExpect(content().string("Login successful"));
    }

    private MockHttpSession login() throws Exception {
        MvcResult result = mvc.perform(post("/login")
                        .param("username", "alice").param("password", "old-password"))
                .andExpect(content().string("Login successful")).andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    @Test
    void changesOnlyAuthenticatedUsersPasswordAndPreservesLoginCompatibility() throws Exception {
        mvc.perform(post("/change-password").session(login())
                        .param("username", "bob")
                        .param("currentPassword", "old-password").param("newPassword", "new-password"))
                .andExpect(status().isOk())
                .andExpect(content().string("Password changed successfully"));
        mvc.perform(post("/login").param("username", "alice").param("password", "new-password"))
                .andExpect(content().string("Login successful"));
        mvc.perform(post("/login").param("username", "alice").param("password", "old-password"))
                .andExpect(content().string("Invalid username or password"));
        mvc.perform(post("/login").param("username", "bob").param("password", "bob-password"))
                .andExpect(content().string("Login successful"));
    }

    @Test
    void requiresAuthenticatedSession() throws Exception {
        mvc.perform(post("/change-password")
                        .param("currentPassword", "old-password").param("newPassword", "new-password"))
                .andExpect(status().isUnauthorized());
        MvcResult failedLogin = mvc.perform(post("/login")
                        .param("username", "alice").param("password", "wrong-password"))
                .andExpect(content().string("Invalid username or password")).andReturn();
        assertNull(failedLogin.getRequest().getSession(false));
    }

    @Test
    void rejectsIncorrectCurrentPasswordAndBlankNewPasswordWithoutChangingStoredPassword() throws Exception {
        MockHttpSession session = login();
        mvc.perform(post("/change-password").session(session)
                        .param("currentPassword", "wrong-password").param("newPassword", "new-password"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/change-password").session(session)
                        .param("currentPassword", "old-password").param("newPassword", "  "))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/login").param("username", "alice").param("password", "old-password"))
                .andExpect(content().string("Login successful"));
    }
}
