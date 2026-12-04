package com.example.demo;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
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
    void changedPasswordWorksForLoginAndOldPasswordIsRejected() throws Exception {
        MockHttpSession session = login("alice", "old-password");
        mvc.perform(post("/change-password").session(session)
                        .param("newPassword", "new-password").param("username", "bob"))
                .andExpect(status().isOk())
                .andExpect(content().string("Password changed successfully"));

        login("alice", "new-password");
        mvc.perform(post("/login").param("username", "alice").param("password", "old-password"))
                .andExpect(content().string("Invalid username or password"));
        login("bob", "bob-password");
    }

    @Test
    void unauthenticatedRequestsCannotChangePassword() throws Exception {
        mvc.perform(post("/change-password").param("username", "alice")
                        .param("newPassword", "new-password"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/change-password").session(new MockHttpSession())
                        .param("newPassword", "new-password"))
                .andExpect(status().isUnauthorized());
        login("alice", "old-password");
    }

    @Test
    void failedLoginDoesNotAuthenticateSession() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mvc.perform(post("/login").session(session).param("username", "alice")
                        .param("password", "wrong-password"))
                .andExpect(content().string("Invalid username or password"));
        mvc.perform(post("/change-password").session(session).param("newPassword", "new-password"))
                .andExpect(status().isUnauthorized());
        assertNull(mvc.perform(post("/login").param("username", "unknown")
                        .param("password", "wrong-password"))
                .andReturn().getRequest().getSession(false));
    }

    @Test
    void missingOrBlankPasswordDoesNotChangeStoredPassword() throws Exception {
        MockHttpSession session = login("alice", "old-password");
        mvc.perform(post("/change-password").session(session))
                .andExpect(status().isBadRequest());
        for (String password : new String[]{"", "   "}) {
            mvc.perform(post("/change-password").session(session).param("newPassword", password))
                    .andExpect(status().isBadRequest());
        }
        login("alice", "old-password");
    }

    @Test
    void successfulLoginRotatesExistingSessionId() throws Exception {
        MockHttpSession session = new MockHttpSession();
        String originalId = session.getId();
        mvc.perform(post("/login").session(session).param("username", "alice")
                        .param("password", "old-password"))
                .andExpect(content().string("Login successful"));
        assertNotEquals(originalId, session.getId());
    }

    private void register(String username, String password) throws Exception {
        mvc.perform(post("/register").param("username", username).param("password", password))
                .andExpect(status().isOk());
    }

    private MockHttpSession login(String username, String password) throws Exception {
        return (MockHttpSession) mvc.perform(post("/login").param("username", username)
                        .param("password", password))
                .andExpect(status().isOk())
                .andExpect(content().string("Login successful"))
                .andReturn().getRequest().getSession(false);
    }
}
