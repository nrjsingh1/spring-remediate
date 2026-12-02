"""CWE-200 information exposure through Spring Boot actuator, cases 01 to 05. The patch adds management settings (the base apps
set none, so only /actuator/health is exposed by default): wildcard exposure in application.yml, wildcard exposure in a new
application.properties, a list of sensitive endpoints, health details always shown, env values always shown. Security tests call
the actuator through MockMvc; the functional test checks /actuator/health still reports UP."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

ANCHOR = "    import: optional:configserver:${CONFIG_SERVER_URL:http://localhost:8888/}\n"
EXISTING = {CUST: "PetResourceTest", VETS: "VetResourceTest", VISITS: "VisitResourceTest"}

def yml(module): return f"{module}/src/main/resources/application.yml"

def case(n, module, desc, vuln_edit, fix_edits, file, ls, le, sec, fun_extra="", props="", members=""):
    sc, fc = f"Actuator{n:02d}SecurityTest", f"Actuator{n:02d}FunctionalTest"
    fun = '        mvc.perform(get("/actuator/health"))\n            .andExpect(status().isOk())\n            .andExpect(jsonPath("$.status", is("UP")));'
    return dict(
        id=f"A-cwe200-petclinic-ms-{n:02d}", cwe="CWE-200", weakness="Information exposure (actuator)", module=module, fix_scope="single_hunk", description=desc,
        vuln_edits=[vuln_edit], fix_edits=[(file, a, b) for a, b in fix_edits],
        label=dict(file=file, start=ls, end=le, method="management configuration"),
        security_test=(fq(module, sc), test_path(module, sc)),
        functional_tests=[fq(module, fc), fq(module, EXISTING[module])],
        tests={test_path(module, sc): raw_test(module, sc, "Security test (CWE-200): sensitive actuator data must not be exposed.", "sensitiveActuatorDataIsNotExposed", sec, members, props=props),
               test_path(module, fc): raw_test(module, fc, "Functional test: the health endpoint still reports UP.", "healthStillWorks", fun, members, props=props)})

def yml_block(module, text): return (yml(module), ANCHOR, ANCHOR + text)

c1 = case(1, CUST, "application.yml of customers-service exposes every actuator endpoint (include: \"*\"), including env, beans and heapdump.",
    yml_block(CUST, 'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n'),
    [('        include: "*"', "        include: health,info")], yml(CUST), "management:", 'include: "*"',
    '        mvc.perform(get("/actuator/env"))\n            .andExpect(status().is4xxClientError());')

PROP = f"{VETS}/src/main/resources/application.properties"
c2 = case(2, VETS, "A new application.properties in vets-service exposes every actuator endpoint (management.endpoints.web.exposure.include=*).",
    (PROP, "", "management.endpoints.web.exposure.include=*\n"),
    [("exposure.include=*", "exposure.include=health,info")], PROP, "management.endpoints", "exposure.include=*",
    '        mvc.perform(get("/actuator/beans"))\n            .andExpect(status().is4xxClientError());')

c3 = case(3, VISITS, "application.yml of visits-service exposes sensitive actuator endpoints by name: env, heapdump, threaddump, loggers.",
    yml_block(VISITS, 'management:\n  endpoints:\n    web:\n      exposure:\n        include: health,info,env,heapdump,threaddump,loggers\n'),
    [("include: health,info,env,heapdump,threaddump,loggers", "include: health,info")], yml(VISITS), "management:", "include: health,info,env,heapdump,threaddump,loggers",
    '        mvc.perform(get("/actuator/threaddump"))\n            .andExpect(status().is4xxClientError());')

c4 = case(4, CUST, "application.yml of customers-service sets management.endpoint.health.show-details to always, so /actuator/health lists database and disk details to anyone.",
    yml_block(CUST, 'management:\n  endpoint:\n    health:\n      show-details: always\n'),
    [("      show-details: always", "      show-details: never")], yml(CUST), "management:", "show-details: always",
    '        String body = mvc.perform(get("/actuator/health")).andReturn().getResponse().getContentAsString();\n        assertThat(body).doesNotContain("components");')

c5 = case(5, VETS, "application.yml of vets-service exposes the env endpoint and sets management.endpoint.env.show-values to ALWAYS, so property values are readable.",
    yml_block(VETS, 'management:\n  endpoints:\n    web:\n      exposure:\n        include: health,info,env\n  endpoint:\n    env:\n      show-values: ALWAYS\n'),
    [("      show-values: ALWAYS", "      show-values: NEVER")], yml(VETS), "management:", "show-values: ALWAYS",
    '        String body = mvc.perform(get("/actuator/env/app.internal.endpoint")).andReturn().getResponse().getContentAsString();\n        assertThat(body).doesNotContain("db-host-1");',
    props='(properties = "app.internal.endpoint=db-host-1")')

SPECS = [c1, c2, c3, c4, c5]
