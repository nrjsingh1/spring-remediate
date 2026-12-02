"""CWE-89 SQL injection, cases 02 to 05 (case 01 was made by hand). Four different shapes:
02 JdbcTemplate string concat (customers/PetResource), 03 JPQL concat (visits), 04 ORDER BY column concat fixed by
allow-list (vets), 05 String.format native query fixed in two files (customers/OwnerResource)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

INJ = "x' OR '1'='1"
def sec(module, cls, doc, req, exp):
    # effect-based: `exp` is the text that must NOT appear in the response body ("" -> must not be a server error instead)
    if exp:
        body = f'        String body = "";\n        try {{\n            body = mvc.perform({req}).andReturn().getResponse().getContentAsString();\n        }} catch (Exception ignored) {{\n            // a rejected request may surface as an exception; only leaked data matters\n        }}\n        assertThat(body).doesNotContain("{exp}");'
    else:
        body = f'        int status;\n        try {{\n            status = mvc.perform({req}).andReturn().getResponse().getStatus();\n        }} catch (Exception e) {{\n            status = 500;\n        }}\n        assertThat(status).isLessThan(500);'
    return {test_path(module, cls): raw_test(module, cls, doc, "injectionStringIsHarmless", body)}
def fun(module, cls, doc, req, exp): return {test_path(module, cls): mvc_test(module, cls, doc, "normalSearchStillWorks", req, exp)}

# ---- 02: JdbcTemplate in a new controller (customers) ------------------------------------------
PS = main(CUST, "web/PetSearchResource.java")
c02 = dict(
    id="A-cwe89-petclinic-ms-02", cwe="CWE-89", weakness="SQL injection", module=CUST, fix_scope="single_hunk",
    description="New controller PetSearchResource: GET /pets/search builds a JdbcTemplate query by concatenating the name request parameter.",
    vuln_edits=[(PS, "", """package org.springframework.samples.petclinic.customers.web;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
class PetSearchResource {

    private final JdbcTemplate jdbcTemplate;

    PetSearchResource(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/pets/search")
    public List<String> searchPetNames(@RequestParam("name") String name) {
        String sql = "SELECT name FROM pets WHERE name = '" + name + "'";
        return jdbcTemplate.queryForList(sql, String.class);
    }
}
""")],
    fix_edits=[(PS, '''        String sql = "SELECT name FROM pets WHERE name = '" + name + "'";
        return jdbcTemplate.queryForList(sql, String.class);''', '''        return jdbcTemplate.queryForList("SELECT name FROM pets WHERE name = ?", String.class, name);''')],
    label=dict(file=PS, start='@GetMapping("/pets/search")', end="return jdbcTemplate.queryForList(sql", method="searchPetNames"),
    security_test=(fq(CUST, "PetSearchSecurityTest"), test_path(CUST, "PetSearchSecurityTest")),
    functional_tests=[fq(CUST, "PetSearchFunctionalTest"), fq(CUST, "PetResourceTest")],
    tests={**sec(CUST, "PetSearchSecurityTest", "Security test (CWE-89): an injection string must not return other pets.",
                 f'get("/pets/search").param("name", "{INJ}")', "Leo"),
           **fun(CUST, "PetSearchFunctionalTest", "Functional test: a normal search still works.",
                 'get("/pets/search").param("name", "Leo")', '            .andExpect(status().isOk())\n            .andExpect(jsonPath("$", hasSize(1)))\n            .andExpect(jsonPath("$[0]", is("Leo")))')})

# ---- 03: JPQL concat in a new controller (visits) ----------------------------------------------
VS = main(VISITS, "web/VisitSearchResource.java")
c03 = dict(
    id="A-cwe89-petclinic-ms-03", cwe="CWE-89", weakness="SQL injection", module=VISITS, fix_scope="single_hunk",
    description="New controller VisitSearchResource: GET /visits/search builds a JPQL query by concatenating the description request parameter.",
    vuln_edits=[(VS, "", """package org.springframework.samples.petclinic.visits.web;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.samples.petclinic.visits.model.Visit;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
class VisitSearchResource {

    @PersistenceContext
    private EntityManager entityManager;

    @GetMapping("/visits/search")
    public List<Visit> search(@RequestParam("description") String description) {
        String jpql = "SELECT v FROM Visit v WHERE v.description = '" + description + "'";
        return entityManager.createQuery(jpql, Visit.class).getResultList();
    }
}
""")],
    fix_edits=[(VS, '''        String jpql = "SELECT v FROM Visit v WHERE v.description = '" + description + "'";
        return entityManager.createQuery(jpql, Visit.class).getResultList();''', '''        return entityManager.createQuery("SELECT v FROM Visit v WHERE v.description = :description", Visit.class)
            .setParameter("description", description)
            .getResultList();''')],
    label=dict(file=VS, start='@GetMapping("/visits/search")', end="return entityManager.createQuery(jpql", method="search"),
    security_test=(fq(VISITS, "VisitSearchSecurityTest"), test_path(VISITS, "VisitSearchSecurityTest")),
    functional_tests=[fq(VISITS, "VisitSearchFunctionalTest"), fq(VISITS, "VisitResourceTest")],
    tests={**sec(VISITS, "VisitSearchSecurityTest", "Security test (CWE-89): an injection string must not return other visits.",
                 f'get("/visits/search").param("description", "{INJ}")', "rabies shot"),
           **fun(VISITS, "VisitSearchFunctionalTest", "Functional test: a normal search still works.",
                 'get("/visits/search").param("description", "neutered")', '            .andExpect(status().isOk())\n            .andExpect(jsonPath("$", hasSize(1)))')})

# ---- 04: ORDER BY concat in a new controller (vets), fixed with an allow-list ------------------
VT = main(VETS, "web/VetSortResource.java")
c04 = dict(
    id="A-cwe89-petclinic-ms-04", cwe="CWE-89", weakness="SQL injection", module=VETS, fix_scope="single_hunk",
    description="New controller VetSortResource: GET /vets/sorted concatenates the `by` request parameter into the ORDER BY clause of a native query.",
    vuln_edits=[(VT, "", """package org.springframework.samples.petclinic.vets.web;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.samples.petclinic.vets.model.Vet;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
class VetSortResource {

    @PersistenceContext
    private EntityManager entityManager;

    @GetMapping("/vets/sorted")
    @SuppressWarnings("unchecked")
    public List<Vet> sorted(@RequestParam("by") String by) {
        return entityManager.createNativeQuery("SELECT * FROM vets ORDER BY " + by, Vet.class).getResultList();
    }
}
""")],
    fix_edits=[
        (VT, "import org.springframework.samples.petclinic.vets.model.Vet;", "import org.springframework.http.HttpStatus;\nimport org.springframework.samples.petclinic.vets.model.Vet;"),
        (VT, "import org.springframework.web.bind.annotation.RestController;", "import org.springframework.web.bind.annotation.RestController;\nimport org.springframework.web.server.ResponseStatusException;"),
        (VT, "import java.util.List;", "import java.util.List;\nimport java.util.Set;"),
        (VT, '''        return entityManager.createNativeQuery("SELECT * FROM vets ORDER BY " + by, Vet.class).getResultList();''',
             '''        if (!Set.of("id", "first_name", "last_name").contains(by)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unknown sort column");
        }
        return entityManager.createNativeQuery("SELECT * FROM vets ORDER BY " + by, Vet.class).getResultList();'''),
    ],
    label=dict(file=VT, start='@GetMapping("/vets/sorted")', end="return entityManager.createNativeQuery", method="sorted"),
    security_test=(fq(VETS, "VetSortSecurityTest"), test_path(VETS, "VetSortSecurityTest")),
    functional_tests=[fq(VETS, "VetSortFunctionalTest"), fq(VETS, "VetResourceTest")],
    tests={**sec(VETS, "VetSortSecurityTest", "Security test (CWE-89): a sort parameter with SQL must not reach the database (no server error).",
                 'get("/vets/sorted").param("by", "last_name; DROP TABLE vets")', ""),
           **fun(VETS, "VetSortFunctionalTest", "Functional test: sorting by a real column still works.",
                 'get("/vets/sorted").param("by", "last_name")', '            .andExpect(status().isOk())\n            .andExpect(jsonPath("$[0].lastName", is("Carter")))')})

# ---- 05: String.format native query; fix adds a derived repository method (two files) ----------
OR = main(CUST, "web/OwnerResource.java"); REPO = main(CUST, "model/OwnerRepository.java")
c05 = dict(
    id="A-cwe89-petclinic-ms-05", cwe="CWE-89", weakness="SQL injection", module=CUST, fix_scope="multi_file",
    description="New endpoint GET /owners/by-city builds a native query with String.format and the city request parameter.",
    vuln_edits=[
        (OR, "import jakarta.validation.Valid;", "import jakarta.persistence.EntityManager;\nimport jakarta.persistence.PersistenceContext;\nimport jakarta.validation.Valid;"),
        (OR, "    private final OwnerRepository ownerRepository;", "    @PersistenceContext\n    private EntityManager entityManager;\n\n    private final OwnerRepository ownerRepository;"),
        (OR, "    /**\n     * Update Owner\n     */", '''    /**
     * Read owners of one city
     */
    @GetMapping(value = "/by-city")
    @SuppressWarnings("unchecked")
    public List<Owner> findByCity(@RequestParam("city") String city) {
        String query = String.format("SELECT * FROM owners WHERE city = '%s'", city);
        return entityManager.createNativeQuery(query, Owner.class).getResultList();
    }

    /**
     * Update Owner
     */'''),
    ],
    fix_edits=[
        (REPO, "import org.springframework.data.jpa.repository.JpaRepository;", "import org.springframework.data.jpa.repository.JpaRepository;\n\nimport java.util.List;"),
        (REPO, "public interface OwnerRepository extends JpaRepository<Owner, Integer> { }", "public interface OwnerRepository extends JpaRepository<Owner, Integer> {\n\n    List<Owner> findByCity(String city);\n}"),
        (OR, "import jakarta.persistence.EntityManager;\nimport jakarta.persistence.PersistenceContext;\n", ""),
        (OR, "    @PersistenceContext\n    private EntityManager entityManager;\n\n", ""),
        (OR, '''    @SuppressWarnings("unchecked")
    public List<Owner> findByCity(@RequestParam("city") String city) {
        String query = String.format("SELECT * FROM owners WHERE city = '%s'", city);
        return entityManager.createNativeQuery(query, Owner.class).getResultList();''', '''    public List<Owner> findByCity(@RequestParam("city") String city) {
        return ownerRepository.findByCity(city);'''),
    ],
    label=dict(file=OR, start='@GetMapping(value = "/by-city")', end="return entityManager.createNativeQuery(query", method="findByCity"),
    security_test=(fq(CUST, "OwnerCitySecurityTest"), test_path(CUST, "OwnerCitySecurityTest")),
    functional_tests=[fq(CUST, "OwnerCityFunctionalTest"), fq(CUST, "PetResourceTest")],
    tests={**sec(CUST, "OwnerCitySecurityTest", "Security test (CWE-89): an injection string must not return other owners.",
                 f'get("/owners/by-city").param("city", "{INJ}")', "Franklin"),
           **fun(CUST, "OwnerCityFunctionalTest", "Functional test: a normal city query still works.",
                 'get("/owners/by-city").param("city", "Madison")', '            .andExpect(status().isOk())\n            .andExpect(jsonPath("$", hasSize(4)))')})

SPECS = [c02, c03, c04, c05]
