# Build-and-test image for every benchmark case (Java 17, Maven 3.9.8).
# The tag matches the base app's Maven wrapper and java.version; the digest is
# pinned by digest below (also in docker/IMAGE_DIGEST).
FROM maven:3.9.8-eclipse-temurin-17@sha256:d62e34e458c64b13e7a38ec055264082b4235a1ea2c3b3d881ad04d6ca20311e
WORKDIR /work
# The app source is mounted at /work; the Maven cache is a named volume at /root/.m2.
ENTRYPOINT ["mvn", "-B", "-ntp"]
CMD ["test"]
