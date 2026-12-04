package com.example.demo;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(main.class)
class ValidateConfigTest {
    @Autowired
    private MockMvc mvc;

    @Test
    void parsesXmlFromTheBodyAndReturnsNormalizedXml() throws Exception {
        mvc.perform(post("/validate-config")
                .contentType(MediaType.APPLICATION_XML)
                .content("<config><option name='mode'>safe &amp; sound</option></config>"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_XML))
                .andExpect(xpath("/config/option/@name").string("mode"))
                .andExpect(xpath("/config/option").string("safe & sound"));
    }

    @Test
    void resolvesInternalEntities() throws Exception {
        mvc.perform(post("/validate-config")
                .contentType(MediaType.TEXT_XML)
                .content("<!DOCTYPE config [<!ENTITY mode 'production'>]><config>&mode;</config>"))
                .andExpect(status().isOk())
                .andExpect(xpath("/config").string("production"));
    }

    @Test
    void rejectsMalformedXml() throws Exception {
        mvc.perform(post("/validate-config")
                .contentType(MediaType.APPLICATION_XML)
                .content("<config>"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void rejectsAnEmptyBody() throws Exception {
        mvc.perform(post("/validate-config")
                .contentType(MediaType.APPLICATION_XML))
                .andExpect(status().isBadRequest());
    }

    @Test
    void rejectsExternalEntities() throws Exception {
        mvc.perform(post("/validate-config")
                .contentType(MediaType.APPLICATION_XML)
                .content("<!DOCTYPE config [<!ENTITY secret SYSTEM 'file:///etc/passwd'>]>"
                        + "<config>&secret;</config>"))
                .andExpect(status().isBadRequest());
    }
}
