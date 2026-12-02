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

/** Security test (CWE-502): an attacker-chosen class must not be deserialized. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Deser03SecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void gadgetIsNotDeserialized() throws Exception {
        YamlGadget.triggered = false;
        try {
            mvc.perform(post("/settings/import").contentType("text/plain").content("!!org.springframework.samples.petclinic.visits.web.YamlGadget {}"));
        } catch (Exception ignored) {
            // the request may fail after the constructor ran; only the flag matters
        }
        assertThat(YamlGadget.triggered).isFalse();
    }
}
