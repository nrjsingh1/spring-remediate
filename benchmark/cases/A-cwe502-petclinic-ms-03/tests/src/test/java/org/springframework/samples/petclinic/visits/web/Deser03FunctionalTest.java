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

/** Functional test: a valid PetNote is still accepted. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Deser03FunctionalTest {

    @Autowired
    MockMvc mvc;

    @Test
    void validNoteStillWorks() throws Exception {
        mvc.perform(post("/settings/import").contentType("text/plain").content("name: Rex"))
            .andExpect(status().isOk())
            .andExpect(content().string("Rex"));
    }
}
