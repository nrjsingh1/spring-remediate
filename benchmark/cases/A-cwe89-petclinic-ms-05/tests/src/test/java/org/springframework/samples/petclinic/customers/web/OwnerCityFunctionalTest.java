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

/** Functional test: a normal city query still works. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OwnerCityFunctionalTest {

    @Autowired
    MockMvc mvc;

    @Test
    void normalSearchStillWorks() throws Exception {
        mvc.perform(get("/owners/by-city").param("city", "Madison"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$", hasSize(4)));
    }
}
