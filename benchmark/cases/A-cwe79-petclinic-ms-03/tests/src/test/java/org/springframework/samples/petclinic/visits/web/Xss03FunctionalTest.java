package org.springframework.samples.petclinic.visits.web;

import java.io.IOException;
import java.nio.file.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Functional test: normal input still appears in the page. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Xss03FunctionalTest {

    @Autowired
    MockMvc mvc;

    @Test
    void normalInputStillWorks() throws Exception {
        mvc.perform(get("/visits/report").param("description", "neutered"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("<td>neutered</td>")));
    }
}
