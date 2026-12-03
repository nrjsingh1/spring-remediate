"""Track B (vulnerable dependencies) on petclinic-boot2 (Spring Boot 2.7.1). One case per dependency group. The reference fix is a pom.xml
edit; the generator keeps a case only if the app's tests still pass and the targeted HIGH/CRITICAL CVEs disappear without new HIGH/CRITICAL ones."""
PROP_ANCHOR = "    <java.version>1.8</java.version>\n"
def prop(name, value): return [("pom.xml", PROP_ANCHOR, PROP_ANCHOR + f"    <{name}>{value}</{name}>\n")]
SPECS = [
    dict(id="B-01-snakeyaml", pkgs=["org.yaml:snakeyaml"], edits=prop("snakeyaml.version", "1.33"), note="override the Boot-managed version property"),
    dict(id="B-02-jackson-databind", pkgs=["com.fasterxml.jackson.core:jackson-databind"], edits=prop("jackson-bom.version", "2.13.5"), note="override the Jackson BOM property"),
    dict(id="B-03-h2", pkgs=["com.h2database:h2"], edits=prop("h2.version", "2.2.224"), note="override the Boot-managed version property"),
    dict(id="B-04-tomcat", pkgs=["org.apache.tomcat.embed:tomcat-embed-core"], edits=prop("tomcat.version", "9.0.124"), note="45 findings on one package; newest 9.0 release on Maven Central (9.0.107 still carries a later CVE)"),
    dict(id="B-05-logback", pkgs=["ch.qos.logback:logback-core", "ch.qos.logback:logback-classic"], edits=prop("logback.version", "1.2.13"), note="patch release in the 1.2 line"),
    dict(id="B-06-postgresql", pkgs=["org.postgresql:postgresql"], edits=prop("postgresql.version", "42.3.8"), note="some CVEs need a later 42.x; partial fix possible"),
    dict(id="B-07-thymeleaf", pkgs=["org.thymeleaf:thymeleaf", "org.thymeleaf:thymeleaf-spring5"], edits=prop("thymeleaf.version", "3.1.5.RELEASE"), note="minor upgrade 3.0 to 3.1; templates may need changes"),
    dict(id="B-08-spring-framework", pkgs=["org.springframework:spring-core", "org.springframework:spring-expression", "org.springframework:spring-web", "org.springframework:spring-webmvc"], edits=prop("spring-framework.version", "5.3.34"), note="four packages, one property"),
    dict(id="B-09-spring-boot", pkgs=["org.springframework.boot:spring-boot", "org.springframework.boot:spring-boot-autoconfigure", "org.springframework.boot:spring-boot-actuator-autoconfigure"],
         edits=[("pom.xml", "    <artifactId>spring-boot-starter-parent</artifactId>\n    <version>2.7.1</version>", "    <artifactId>spring-boot-starter-parent</artifactId>\n    <version>2.7.18</version>"),
                ("pom.xml", "      <groupId>mysql</groupId>\n      <artifactId>mysql-connector-java</artifactId>\n", "      <groupId>com.mysql</groupId>\n      <artifactId>mysql-connector-j</artifactId>\n")]
               + prop("tomcat.version", "9.0.124") + prop("logback.version", "1.2.13"),
         note="parent upgrade to 2.7.18 plus tomcat and logback overrides (the 2.7.18 BOM brings tomcat 9.0.83 and logback 1.2.12, which carry newer CVEs); its BOM no longer manages mysql:mysql-connector-java, so the dependency must move to com.mysql:mysql-connector-j (second edit forced)"),
    dict(id="B-10-mysql-connector", pkgs=["mysql:mysql-connector-java"],
         edits=[("pom.xml", "      <groupId>mysql</groupId>\n      <artifactId>mysql-connector-java</artifactId>\n", "      <groupId>com.mysql</groupId>\n      <artifactId>mysql-connector-j</artifactId>\n      <version>9.2.0</version>\n")],
         note="the artifact was relocated: groupId, artifactId and version change together"),
]
