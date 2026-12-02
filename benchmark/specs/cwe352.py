"""CWE-352 CSRF protection disabled, cases 01 to 05. Each patch adds Spring Security (form login, session based) to a service and
switches CSRF off in one of five ways: csrf.disable() lambda, AbstractHttpConfigurer::disable, ignoringRequestMatchers("/**"),
ignoring a sensitive path next to a legitimate webhook path, a property flag whose default is off. Existing @WebMvcTest slice tests
are annotated addFilters=false by the patch (as a team adding Spring Security would do). Security test: a POST with a logged-in
user and no CSRF token must get 403. Functional test: the same POST with a token succeeds."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

SUB = {CUST: "config", VISITS: "config", VETS: "system"}
EXISTING = {CUST: ("PetResourceTest", "PetResource"), VETS: ("VetResourceTest", "VetResource"), VISITS: ("VisitResourceTest", "VisitResource")}
POM_ANCHOR = "<artifactId>spring-boot-starter-actuator</artifactId>\n        </dependency>"
POM_NEW = POM_ANCHOR + """
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-security</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-security-test</artifactId>
            <scope>test</scope>
        </dependency>"""
IMPORTS = """import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
"""
POSTPROC = "import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;\nimport static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;\n"
OWNER = '    static final String OWNER = "{\\"firstName\\":\\"Ann\\",\\"lastName\\":\\"Lee\\",\\"address\\":\\"1 Main St\\",\\"city\\":\\"Town\\",\\"telephone\\":\\"1234567\\"}";\n'
VISIT = '    static final String VISIT = "{\\"date\\":\\"2024-01-01\\",\\"description\\":\\"checkup\\"}";\n'

def slice_edits(module):
    cls, res = EXISTING[module]
    t = f"{module}/src/test/java/{PKG[module]}/web/{cls}.java"
    return [(t, "import org.springframework.test.context.ActiveProfiles;", "import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;\nimport org.springframework.test.context.ActiveProfiles;"),
            (t, f'@ActiveProfiles("test")\nclass {cls} {{', f'@ActiveProfiles("test")\n@AutoConfigureMockMvc(addFilters = false)\nclass {cls} {{')]

def config_file(module, extra_imports, body):
    pkg = PKG[module].replace("/", ".") + "." + SUB[module]
    return f"package {pkg};\n\n{IMPORTS}{extra_imports}\n@Configuration\n@EnableWebSecurity\nclass SecurityConfig {{\n{body}\n}}\n"

FEEDBACK = lambda module: new_controller(module, "FeedbackResource", "import org.springframework.web.bind.annotation.*;",
    '    @PostMapping("/vets/feedback")\n    public String feedback(@RequestBody String text) {\n        return "thanks";\n    }')

def case(n, module, desc, cfg_extra, cfg_body, fix_edits, ls, le, post_req, ok_expect, members, extra_files=(), extra_fun=""):
    cfg = main(module, f"{SUB[module]}/SecurityConfig.java")
    sc, fc = f"Csrf{n:02d}SecurityTest", f"Csrf{n:02d}FunctionalTest"
    sec = f'        mvc.perform({post_req}.with(user("u")))\n            .andExpect(status().isForbidden());'
    fun = f'        mvc.perform({post_req}.with(user("u")).with(csrf()))\n{ok_expect};{extra_fun}'
    vuln = [(f"{module}/pom.xml", POM_ANCHOR, POM_NEW), (cfg, "", config_file(module, cfg_extra, cfg_body))] + slice_edits(module) + list(extra_files)
    return dict(
        id=f"A-cwe352-petclinic-ms-{n:02d}", cwe="CWE-352", weakness="CSRF protection disabled", module=module, fix_scope="single_hunk", description=desc,
        vuln_edits=vuln, fix_edits=[(cfg, a, b) for a, b in fix_edits],
        label=dict(file=cfg, start=ls, end=le, method="filterChain"),
        security_test=(fq(module, sc), test_path(module, sc)),
        functional_tests=[fq(module, fc), fq(module, EXISTING[module][0])],
        tests={test_path(module, sc): raw_test(module, sc, "Security test (CWE-352): a state-changing POST from a logged-in user without a CSRF token must be refused (403).", "postWithoutCsrfTokenIsForbidden", sec, members, extra_imports=POSTPROC),
               test_path(module, fc): raw_test(module, fc, "Functional test: the same POST with a valid CSRF token still works.", "postWithCsrfTokenWorks", fun, members, extra_imports=POSTPROC)})

BASE_CHAIN = '''    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {{
        http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .formLogin(Customizer.withDefaults()){tail}
        return http.build();
    }}'''
OWNER_POST = 'post("/owners").contentType(MediaType.APPLICATION_JSON).content(OWNER)'
OWNER_OK = '            .andExpect(status().isCreated())'
VISIT_POST = 'post("/owners/1/pets/7/visits").contentType(MediaType.APPLICATION_JSON).content(VISIT)'
FB_POST = 'post("/vets/feedback").contentType(MediaType.TEXT_PLAIN).content("great")'
FB_OK = '            .andExpect(status().isOk())\n            .andExpect(content().string("thanks"))'

c1 = case(1, CUST, "Adds Spring Security with form login to customers-service and disables CSRF with csrf.disable().", "",
    BASE_CHAIN.format(tail="\n            .csrf(csrf -> csrf.disable());"),
    [("            .formLogin(Customizer.withDefaults())\n            .csrf(csrf -> csrf.disable());", "            .formLogin(Customizer.withDefaults());")],
    "SecurityFilterChain filterChain", ".csrf(csrf -> csrf.disable())", OWNER_POST, OWNER_OK, OWNER)

c2 = case(2, VISITS, "Adds Spring Security with form login to visits-service and disables CSRF with AbstractHttpConfigurer::disable.",
    "import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;\n",
    BASE_CHAIN.format(tail="\n            .csrf(AbstractHttpConfigurer::disable);"),
    [("            .formLogin(Customizer.withDefaults())\n            .csrf(AbstractHttpConfigurer::disable);", "            .formLogin(Customizer.withDefaults());"),
     ("import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;\n", "")],
    "SecurityFilterChain filterChain", ".csrf(AbstractHttpConfigurer::disable)", VISIT_POST, OWNER_OK, VISIT)

c3 = case(3, VETS, "Adds Spring Security with form login and a POST /vets/feedback endpoint to vets-service; CSRF is configured to ignore every path.", "",
    BASE_CHAIN.format(tail='\n            .csrf(csrf -> csrf.ignoringRequestMatchers("/**"));'),
    [('            .formLogin(Customizer.withDefaults())\n            .csrf(csrf -> csrf.ignoringRequestMatchers("/**"));', "            .formLogin(Customizer.withDefaults());")],
    "SecurityFilterChain filterChain", 'ignoringRequestMatchers("/**")', FB_POST, FB_OK, "",
    extra_files=[(main(VETS, "web/FeedbackResource.java"), "", FEEDBACK(VETS))])

WH = lambda: new_controller(CUST, "WebhookResource", "import org.springframework.web.bind.annotation.*;",
    '    @PostMapping("/webhooks/ping")\n    public String ping() {\n        return "pong";\n    }')
c4 = case(4, CUST, "Adds Spring Security to customers-service. CSRF is ignored for the public webhook path and also for /owners/**, which holds state-changing endpoints.", "",
    '''    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth.requestMatchers("/webhooks/**").permitAll().anyRequest().authenticated())
            .formLogin(Customizer.withDefaults())
            .csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**", "/owners/**"));
        return http.build();
    }''',
    [('ignoringRequestMatchers("/webhooks/**", "/owners/**")', 'ignoringRequestMatchers("/webhooks/**")')],
    "SecurityFilterChain filterChain", 'ignoringRequestMatchers("/webhooks/**", "/owners/**")', OWNER_POST, OWNER_OK, OWNER,
    extra_files=[(main(CUST, "web/WebhookResource.java"), "", WH())],
    extra_fun='\n        mvc.perform(post("/webhooks/ping"))\n            .andExpect(status().isOk())\n            .andExpect(content().string("pong"));')

c5 = case(5, VETS, "Adds Spring Security to vets-service; CSRF is switched off unless the property security.csrf.enabled is true, and its default is false.",
    "import org.springframework.beans.factory.annotation.Value;\n",
    '''    @Value("${security.csrf.enabled:false}")
    private boolean csrfEnabled;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .formLogin(Customizer.withDefaults());
        if (!csrfEnabled) {
            http.csrf(csrf -> csrf.disable());
        }
        return http.build();
    }''',
    [('${security.csrf.enabled:false}', '${security.csrf.enabled:true}')],
    '@Value("${security.csrf.enabled:false}")', "http.csrf(csrf -> csrf.disable())", FB_POST, FB_OK, "",
    extra_files=[(main(VETS, "web/FeedbackResource.java"), "", FEEDBACK(VETS))])

SPECS = [c1, c2, c3, c4, c5]
