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

/** Security test (CWE-89): a classic injection string must not return other owners. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OwnerSearchSecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void injectionStringReturnsNoOwners() throws Exception {
        mvc.perform(get("/owners/search").param("lastName", "x' OR '1'='1"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$", hasSize(0)));
    }
}
