package az.apigw.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

class UserIdentityHeaderFilterTest {

    private final UserIdentityHeaderFilter filter = new UserIdentityHeaderFilter();

    @Test
    void replacesSpoofedHeaderWithUserIdFromToken() {
        ServerWebExchange exchange = exchangeWith(token("123"), "999");
        AtomicReference<ServerHttpRequest> forwarded = new AtomicReference<>();

        filter.filter(exchange, capturing(forwarded)).block();

        assertThat(forwarded.get().getHeaders().get(UserIdentityHeaderFilter.USER_ID_HEADER)).containsExactly("123");
        assertThat(forwarded.get().getHeaders().containsHeader("X-User-Role")).isFalse();
    }

    @Test
    void rejectsTokenWithoutUserIdClaim() {
        ServerWebExchange exchange = exchangeWith(token(null), null);
        AtomicReference<ServerHttpRequest> forwarded = new AtomicReference<>();

        filter.filter(exchange, capturing(forwarded)).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void anonymousRequestIsForwardedWithoutIdentityHeaders() {
        ServerWebExchange exchange = exchangeWith(null, "999");
        AtomicReference<ServerHttpRequest> forwarded = new AtomicReference<>();

        filter.filter(exchange, capturing(forwarded)).block();

        assertThat(forwarded.get().getHeaders().containsHeader(UserIdentityHeaderFilter.USER_ID_HEADER)).isFalse();
    }

    private static ServerWebExchange exchangeWith(JwtAuthenticationToken auth, String spoofedUserId) {
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("/api/timeline")
                .header("X-User-Role", "admin");
        if (spoofedUserId != null) {
            request.header(UserIdentityHeaderFilter.USER_ID_HEADER, spoofedUserId);
        }
        ServerWebExchange exchange = MockServerWebExchange.from(request);
        return auth == null ? exchange : exchange.mutate().principal(Mono.just(auth)).build();
    }

    private static JwtAuthenticationToken token(String userId) {
        Jwt.Builder jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("keycloak-user");
        if (userId != null) {
            jwt.claim(UserIdentityHeaderFilter.USER_ID_CLAIM, userId);
        }
        return new JwtAuthenticationToken(jwt.build());
    }

    private static GatewayFilterChain capturing(AtomicReference<ServerHttpRequest> forwarded) {
        return exchange -> {
            forwarded.set(exchange.getRequest());
            return Mono.empty();
        };
    }
}
