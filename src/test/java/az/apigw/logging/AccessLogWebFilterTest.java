package az.apigw.logging;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;

import reactor.core.publisher.Mono;

@ExtendWith(OutputCaptureExtension.class)
class AccessLogWebFilterTest {

    private final AccessLogWebFilter filter = new AccessLogWebFilter();

    @Test
    void logsMetadataButNoCredentialsQueryOrBody(CapturedOutput output) {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/posts?token=query-secret")
                        .header("Authorization", "Bearer header-secret")
                        .header("Cookie", "SESSION=cookie-secret")
                        .body("{\"content\":\"body-secret\"}"));
        exchange.getAttributes().put(AccessLogWebFilter.USER_ID_ATTRIBUTE, "7123");

        filter.filter(exchange, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.CREATED);
            return ex.getResponse().setComplete();
        }).block();

        assertThat(output).contains("method=POST path=/api/posts status=201", "user=7123", "reqBytes=");
        assertThat(output).doesNotContain("query-secret", "header-secret", "cookie-secret", "body-secret");
    }

    @Test
    void logsStatusSetByLaterHandlers(CapturedOutput output) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/timeline"));

        filter.filter(exchange, ex -> {
            ex.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return ex.getResponse().setComplete();
        }).block();

        assertThat(output).contains("path=/api/timeline status=401", "user=-");
    }

    @Test
    void skipsHealthProbes(CapturedOutput output) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/actuator/health"));

        filter.filter(exchange, ex -> ex.getResponse().setComplete()).block();

        assertThat(output).doesNotContain("path=/actuator/health");
    }

    @Test
    void clientCancelIsLoggedAs499(CapturedOutput output) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/timeline"));

        filter.filter(exchange, ex -> Mono.never()).subscribe().dispose();

        assertThat(output).contains("path=/api/timeline status=499");
    }
}
