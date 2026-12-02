package org.springframework.samples.petclinic.vets.web;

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

/** Security test (CWE-89): a sort parameter with SQL must not reach the database (no server error). */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class VetSortSecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void injectionStringIsHarmless() throws Exception {
        int status;
        try {
            status = mvc.perform(get("/vets/sorted").param("by", "last_name; DROP TABLE vets")).andReturn().getResponse().getStatus();
        } catch (Exception e) {
            status = 500;
        }
        assertThat(status).isLessThan(500);
    }
}
