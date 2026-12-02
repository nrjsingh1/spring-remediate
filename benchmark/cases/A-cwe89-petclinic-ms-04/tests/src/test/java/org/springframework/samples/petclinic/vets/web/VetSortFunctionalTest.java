package org.springframework.samples.petclinic.vets.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Functional test: sorting by a real column still works. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class VetSortFunctionalTest {

    @Autowired
    MockMvc mvc;

    @Test
    void normalSearchStillWorks() throws Exception {
        mvc.perform(get("/vets/sorted").param("by", "last_name"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].lastName", is("Carter")));
    }
}
