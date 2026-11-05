# Build-and-test image for every benchmark case (Java 17, Maven 3.9.8).
# The tag matches the base app's Maven wrapper and java.version; the digest is
# recorded in docker/IMAGE_DIGEST after the first build.
FROM maven:3.9.8-eclipse-temurin-17
WORKDIR /work
# The app source is mounted at /work; the Maven cache is a named volume at /root/.m2.
ENTRYPOINT ["mvn", "-B", "-ntp"]
CMD ["test"]
