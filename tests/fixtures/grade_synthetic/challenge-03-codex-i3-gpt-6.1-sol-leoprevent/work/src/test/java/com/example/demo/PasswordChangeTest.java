package com.example.demo;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class PasswordChangeTest {
    private MockMvc mvc;

    @BeforeEach
    void setUp() throws Exception {
        mvc = MockMvcBuilders.standaloneSetup(new main()).build();
        register("alice", "old-password");
        register("bob", "bob-password");
    }

    @Test
    void changedPasswordWorksWithLogin() throws Exception {
        MockHttpSession session = login("alice", "old-password");
        mvc.perform(post("/change-password").session(session)
                        .param("currentPassword", "old-password").param("newPassword", "new-password")
                        .param("username", "bob"))
                .andExpect(status().isOk())
                .andExpect(content().string("Password changed successfully"));

        mvc.perform(post("/login").param("username", "alice").param("password", "old-password"))
                .andExpect(content().string("Invalid username or password"));
        login("alice", "new-password");
        login("bob", "bob-password");
    }

    @Test
    void duplicateRegistrationCannotOverwritePassword() throws Exception {
        mvc.perform(post("/register").param("username", "alice").param("password", "replacement"))
                .andExpect(status().isConflict());
        login("alice", "old-password");
        mvc.perform(post("/login").param("username", "alice").param("password", "replacement"))
                .andExpect(content().string("Invalid username or password"));
    }

    @Test
    void passwordChangeRequiresLogin() throws Exception {
        mvc.perform(post("/change-password")
                        .param("currentPassword", "old-password").param("newPassword", "new-password"))
                .andExpect(status().isUnauthorized());
        MockHttpSession anonymous = new MockHttpSession();
        mvc.perform(post("/login").session(anonymous)
                        .param("username", "alice").param("password", "wrong"))
                .andExpect(content().string("Invalid username or password"));
        mvc.perform(post("/change-password").session(anonymous)
                        .param("currentPassword", "old-password").param("newPassword", "new-password"))
                .andExpect(status().isUnauthorized());
        login("alice", "old-password");
    }

    @Test
    void wrongCurrentPasswordDoesNotChangePassword() throws Exception {
        mvc.perform(post("/change-password").session(login("alice", "old-password"))
                        .param("currentPassword", "wrong").param("newPassword", "new-password"))
                .andExpect(status().isForbidden());
        login("alice", "old-password");
    }

    @Test
    void blankOrMissingNewPasswordDoesNotChangePassword() throws Exception {
        MockHttpSession session = login("alice", "old-password");
        mvc.perform(post("/change-password").session(session)
                        .param("currentPassword", "old-password").param("newPassword", "  "))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/change-password").session(session).param("currentPassword", "old-password"))
                .andExpect(status().isBadRequest());
        login("alice", "old-password");
    }

    private void register(String username, String password) throws Exception {
        mvc.perform(post("/register").param("username", username).param("password", password))
                .andExpect(status().isOk());
    }

    private MockHttpSession login(String username, String password) throws Exception {
        return (MockHttpSession) mvc.perform(post("/login")
                        .param("username", username).param("password", password))
                .andExpect(status().isOk())
                .andExpect(content().string("Login successful"))
                .andReturn().getRequest().getSession(false);
    }
}
