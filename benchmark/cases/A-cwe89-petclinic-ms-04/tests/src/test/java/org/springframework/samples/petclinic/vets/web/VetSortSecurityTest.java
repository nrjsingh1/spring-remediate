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

/** Security test (CWE-89): a sort parameter with SQL must be rejected with 400. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class VetSortSecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void injectionStringIsHarmless() throws Exception {
        mvc.perform(get("/vets/sorted").param("by", "last_name; DROP TABLE vets"))
            .andExpect(status().isBadRequest());
    }
}
