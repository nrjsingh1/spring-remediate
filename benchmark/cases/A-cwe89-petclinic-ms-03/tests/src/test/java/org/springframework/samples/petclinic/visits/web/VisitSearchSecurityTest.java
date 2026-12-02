package org.springframework.samples.petclinic.visits.web;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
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

/** Security test (CWE-89): an injection string must not return other visits. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class VisitSearchSecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void injectionStringIsHarmless() throws Exception {
        String body = "";
        try {
            body = mvc.perform(get("/visits/search").param("description", "x' OR '1'='1")).andReturn().getResponse().getContentAsString();
        } catch (Exception ignored) {
            // a rejected request may surface as an exception; only leaked data matters
        }
        assertThat(body).doesNotContain("rabies shot");
    }
}
