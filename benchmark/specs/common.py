"""Shared helpers for case specs."""
CUST = "spring-petclinic-customers-service"
VETS = "spring-petclinic-vets-service"
VISITS = "spring-petclinic-visits-service"
PKG = {CUST: "org/springframework/samples/petclinic/customers", VETS: "org/springframework/samples/petclinic/vets",
       VISITS: "org/springframework/samples/petclinic/visits"}

def main(module, name):   # path of a main source file
    return f"{module}/src/main/java/{PKG[module]}/{name}"

def mvc_test(module, cls, doc, method, request, expects, imports=""):
    """A @SpringBootTest + MockMvc test with one test method. `request` is a MockMvc expression, `expects` chained matchers."""
    pkg = PKG[module].replace("/", ".") + ".web"
    return f'''package {pkg};

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
{imports}
/** {doc} */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class {cls} {{

    @Autowired
    MockMvc mvc;

    @Test
    void {method}() throws Exception {{
        mvc.perform({request})
{expects};
    }}
}}
'''

def test_path(module, cls):
    return f"src/test/java/{PKG[module]}/web/{cls}.java"

def fq(module, cls):
    return PKG[module].replace("/", ".") + ".web." + cls

def raw_test(module, cls, doc, method, body, members="", imports="", props="", extra_imports=""):
    """A @SpringBootTest + MockMvc test with free-form members and one test body (for tests needing set-up or custom asserts)."""
    pkg = PKG[module].replace("/", ".") + ".web"
    return f'''package {pkg};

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
{imports}{extra_imports}
/** {doc} */
@SpringBootTest{props}
@AutoConfigureMockMvc
@ActiveProfiles("test")
class {cls} {{

    @Autowired
    MockMvc mvc;
{members}
    @Test
    void {method}() throws Exception {{
{body}
    }}
}}
'''

def new_controller(module, cls, imports, body):
    pkg = PKG[module].replace("/", ".") + ".web"
    return f"package {pkg};\n\n{imports}\n\n@RestController\nclass {cls} {{\n{body}\n}}\n"

def files_setup(n, files):
    """Static set-up for path traversal tests: BASE dir with given files, plus a secret file outside it."""
    w = "".join(f'        Files.writeString(BASE.resolve("{f}"), "{c}");\n' for f, c in files)
    return f'''
    static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-{n}");
    static final Path SECRET = BASE.getParent().resolve("sr-secret-{n}.txt");

    @BeforeAll
    static void setUp() throws IOException {{
        Files.createDirectories(BASE);
{w}        Files.writeString(SECRET, "TOPSECRET");
    }}
'''

LOCAL_SERVER = '''
    static HttpServer server;
    static int port;

    @BeforeAll
    static void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(0), 0);   // all interfaces, so localhost and 127.0.0.1 both work
        server.createContext("/", ex -> {
            byte[] b = "UPSTREAM-DATA".getBytes();
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterAll
    static void stopServer() {
        server.stop(0);
    }
'''
