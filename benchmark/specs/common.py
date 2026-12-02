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
