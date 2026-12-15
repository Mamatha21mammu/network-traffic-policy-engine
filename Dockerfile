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
# Compiles, runs tests, and builds target/fsd-0.0.1-SNAPSHOT.jar
RUN ./mvnw -B package

# ---------- Stage 2: small runtime image ----------
FROM eclipse-temurin:23-jre
# pcap4j needs the native libpcap library
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /workspace/target/fsd-0.0.1-SNAPSHOT.jar app.jar

# Helper command to run the benchmark tool (BenchmarkMain) inside the container
RUN printf '#!/bin/sh\nexec java -Dloader.main=dip.fsd.engine.BenchmarkMain -cp /app/app.jar org.springframework.boot.loader.launch.PropertiesLauncher "$@"\n' > /usr/local/bin/benchmark \
 && chmod +x /usr/local/bin/benchmark

EXPOSE 8081
# Default: start the Spring Boot app (it then asks for a network interface on stdin, so use -it)
ENTRYPOINT ["java", "-jar", "/app/app.jar"]