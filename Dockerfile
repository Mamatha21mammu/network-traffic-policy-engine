# syntax=docker/dockerfile:1

# ---------- Stage 1: build + run unit tests ----------
FROM eclipse-temurin:23-jdk AS build
WORKDIR /workspace

# Copy only what Maven needs first so dependency layers are cached
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
# Fix Windows line endings / lost executable bit on mvnw
RUN sed -i 's/\r$//' mvnw && chmod +x mvnw
RUN ./mvnw -B -q dependency:go-offline

COPY src/ src/
# Compiles the code and runs the tests
RUN ./mvnw -B package
# Collect runtime jars so the DPI tools can run with a plain classpath
RUN ./mvnw -B -q dependency:copy-dependencies -DoutputDirectory=target/libs -DincludeScope=runtime

# ---------- Stage 2: small runtime image ----------
FROM eclipse-temurin:23-jre
# pcap4j needs the native libpcap library
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /workspace/target/classes /app/classes
COPY --from=build /workspace/target/libs /app/libs
COPY rules.example.txt /app/rules.example.txt
COPY testdata/ /app/testdata/

# Helper commands:  dpi <command>        -> dip.fsd.engine.DpiMain
#                   benchmark <command>  -> dip.fsd.engine.BenchmarkMain
RUN printf '#!/bin/sh\nexec java -cp "/app/classes:/app/libs/*" dip.fsd.engine.DpiMain "$@"\n' > /usr/local/bin/dpi \
 && printf '#!/bin/sh\nexec java -cp "/app/classes:/app/libs/*" dip.fsd.engine.BenchmarkMain "$@"\n' > /usr/local/bin/benchmark \
 && chmod +x /usr/local/bin/dpi /usr/local/bin/benchmark

# Default: run the built-in self-test. Pass other DpiMain commands after the image name, e.g.
#   docker run --rm fsd analyze /app/testdata/leetcode-test.pcap --rules /app/rules.example.txt
ENTRYPOINT ["dpi"]
CMD ["selftest"]