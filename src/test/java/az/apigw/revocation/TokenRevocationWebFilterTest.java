package az.apigw.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.WebFilterChain;

import reactor.core.publisher.Mono;

class TokenRevocationWebFilterTest {

    private final TokenRevocationService revocations = mock(TokenRevocationService.class);
    private final TokenRevocationWebFilter filter = new TokenRevocationWebFilter(revocations,
            new RevocationProperties(Duration.ofMillis(100), Duration.ofMinutes(15), List.of("/api/admin/**")));

    @Test
    void revokedTokenGets401() {
        when(revocations.isRevoked(any())).thenReturn(Mono.just(true));

        Result result = run("/api/timeline");

        assertThat(result.forwarded()).isFalse();
        assertThat(result.exchange().getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void validTokenIsForwarded() {
        when(revocations.isRevoked(any())).thenReturn(Mono.just(false));

        assertThat(run("/api/timeline").forwarded()).isTrue();
    }

    @Test
    void storeDownOnNormalPathFailsOpen() {
        when(revocations.isRevoked(any())).thenReturn(Mono.error(new TimeoutException()));

        assertThat(run("/api/timeline").forwarded()).isTrue();
    }

    @Test
    void storeDownOnAdminPathFailsClosed() {
        when(revocations.isRevoked(any())).thenReturn(Mono.error(new TimeoutException()));

        Result result = run("/api/admin/users/1/revoke-tokens");

        assertThat(result.forwarded()).isFalse();
        assertThat(result.exchange().getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }

    private Result run(String path) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get(path));
        AtomicBoolean forwarded = new AtomicBoolean();
        WebFilterChain chain = ex -> {
            forwarded.set(true);
            return Mono.empty();
        };
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("s").claim("user_id", "7").build();

        filter.filter(exchange, chain)
                .contextWrite(ReactiveSecurityContextHolder.withAuthentication(new JwtAuthenticationToken(jwt)))
                .block();
        return new Result(exchange, forwarded.get());
    }

    private record Result(MockServerWebExchange exchange, boolean forwarded) {
    }
}
