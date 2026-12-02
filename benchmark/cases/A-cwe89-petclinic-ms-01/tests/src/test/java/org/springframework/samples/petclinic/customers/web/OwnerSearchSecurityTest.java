package org.springframework.samples.petclinic.customers.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Security test (CWE-89): a classic injection string must not return other owners (effect, not status code). */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OwnerSearchSecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void injectionStringReturnsNoOwners() throws Exception {
        String body = "";
        try {
            body = mvc.perform(get("/owners/search").param("lastName", "x' OR '1'='1")).andReturn().getResponse().getContentAsString();
        } catch (Exception ignored) {
            // a rejected request may surface as an exception; only leaked data matters
        }
        org.assertj.core.api.Assertions.assertThat(body).doesNotContain("Franklin");
    }
}
