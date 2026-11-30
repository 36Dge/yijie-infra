package ai.yijie.identity;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.InputStream;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import javax.net.ssl.*;
import org.keycloak.util.JsonSerialization;

final class SmsBridge {
    private static volatile HttpClient transport;

    private static synchronized HttpClient client() throws Exception {
        if (transport != null) return transport;
        var dir = Path.of("/run/personal-idp");
        char[] password = Files.readString(dir.resolve("idp-store-password")).strip().toCharArray();
        var keys = KeyStore.getInstance("PKCS12");
        var kms = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        try (InputStream input = Files.newInputStream(dir.resolve("idp-client.p12"))) {
            keys.load(input,password);
            kms.init(keys,password);
        } finally { Arrays.fill(password,'\0'); }
        var trust = KeyStore.getInstance("PKCS12");
        trust.load(null,null);
        try (InputStream input = Files.newInputStream(dir.resolve("ca.pem"))) {
            trust.setCertificateEntry("personal-ca",CertificateFactory.getInstance("X.509").generateCertificate(input));
        }
        var tms=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tms.init(trust);
        SSLContext ssl=SSLContext.getInstance("TLSv1.3");
        ssl.init(kms.getKeyManagers(),tms.getTrustManagers(),null);
        transport=HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(4))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        return transport;
    }

    record Reply(int status, JsonNode json) {}
    static Reply post(String path, Map<String,String> fields) throws Exception {
        URI uri=URI.create("https://host.docker.internal:19445/internal/v1/sms/challenges"+path);
        var request=HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(15))
                .header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(JsonSerialization.writeValueAsBytes(fields))).build();
        var response=client().send(request,HttpResponse.BodyHandlers.ofInputStream());
        try(InputStream stream=response.body()){
            byte[] bytes=stream.readNBytes(4097);
            if(bytes.length>4096) throw new IllegalStateException("invalid SMS response");
            return new Reply(response.statusCode(),JsonSerialization.mapper.readTree(bytes));
        }
    }
    private SmsBridge() {}
}
