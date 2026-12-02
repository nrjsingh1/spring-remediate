package org.springframework.samples.petclinic.customers.web;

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
import java.util.Base64;
/** Security test (CWE-502): an attacker-chosen class must not be deserialized. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Deser04SecurityTest {

    @Autowired
    MockMvc mvc;

    static byte[] serialize(Object o) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bos)) {
            out.writeObject(o);
        }
        return bos.toByteArray();
    }

    @Test
    void gadgetIsNotDeserialized() throws Exception {
        Gadget04.triggered = false;
        try {
            mvc.perform(get("/session/restore").header("X-Prefs", Base64.getEncoder().encodeToString(serialize(new Gadget04()))));
        } catch (Exception ignored) {
            // the request may fail after the gadget ran; only the flag matters
        }
        assertThat(Gadget04.triggered).isFalse();
    }
}
