# java-runner — sandbox base image for Java harnesses (deferred; listed for completeness)
FROM eclipse-temurin:17-jdk-jammy

WORKDIR /sandbox
RUN apt-get update && apt-get install -y --no-install-recommends maven \
    && rm -rf /var/lib/apt/lists/*
