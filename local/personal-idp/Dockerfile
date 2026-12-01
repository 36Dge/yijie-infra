FROM quay.io/keycloak/keycloak@sha256:0f198be292568439d700cdbfb893e69a6009bb43a94a06a945b1d3d506c76b13 AS keycloak
FROM eclipse-temurin:21-jdk@sha256:8ad118b146aa92da815b576441acd6b42b38236797ad0b6edc8c200b85bb0734 AS compiler
COPY --from=keycloak /opt/keycloak/lib/lib/main /compile/jars/
WORKDIR /compile
COPY src/ src/
COPY resources/ resources/
RUN mkdir classes && javac --release 21 -cp 'jars/*' -d classes src/ai/yijie/identity/*.java && jar --create --file personal-sms.jar -C classes . -C resources .
FROM compiler AS feedback-test
COPY tests/ tests/
RUN javac --release 21 -cp 'classes:jars/*' -d classes tests/SmsFeedbackTest.java && java -cp 'classes:jars/*' ai.yijie.identity.SmsFeedbackTest
FROM keycloak
COPY --from=compiler --chown=keycloak:keycloak /compile/personal-sms.jar /opt/keycloak/providers/personal-sms.jar
COPY --chown=keycloak:keycloak theme/ /opt/keycloak/themes/yijie-personal/
RUN /opt/keycloak/bin/kc.sh build --db=postgres
