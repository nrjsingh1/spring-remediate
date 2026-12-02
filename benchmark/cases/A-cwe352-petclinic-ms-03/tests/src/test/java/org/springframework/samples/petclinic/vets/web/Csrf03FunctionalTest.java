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
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;

/** Functional test: the same POST with a valid CSRF token still works. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Csrf03FunctionalTest {

    @Autowired
    MockMvc mvc;

    @Test
    void postWithCsrfTokenWorks() throws Exception {
        mvc.perform(post("/vets/feedback").contentType(MediaType.TEXT_PLAIN).content("great").with(user("u")).with(csrf()))
            .andExpect(status().isOk())
            .andExpect(content().string("thanks"));
    }
}
