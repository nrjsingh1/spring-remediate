package org.springframework.samples.petclinic.customers.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Security test (CWE-89): an injection string must not return other pets. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PetSearchSecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void injectionStringIsHarmless() throws Exception {
        mvc.perform(get("/pets/search").param("name", "x' OR '1'='1"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$", hasSize(0)));
    }
}
