package az.apigw.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;

import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

class UserKeyResolverTest {

    private final UserKeyResolver resolver = new UserKeyResolver();

    @Test
    void authenticatedRequestIsCountedPerRouteAndUser() {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("s").claim("user_id", "7123").build();
        ServerWebExchange exchange = exchange("twitter-write", "X-User-Id", "1")
                .mutate().principal(Mono.just(new JwtAuthenticationToken(jwt))).build();

        // The spoofed X-User-Id header is ignored: only the verified claim counts.
        assertThat(resolver.resolve(exchange).block()).isEqualTo("twitter-write:user:7123");
    }

    @Test
    void anonymousRequestIsCountedPerRouteAndAddress() {
        ServerWebExchange exchange = exchange("twitter", "X-Forwarded-For", "1.2.3.4");

        assertThat(resolver.resolve(exchange).block()).isEqualTo("twitter:ip:10.0.0.5");
    }

    private static ServerWebExchange exchange(String routeId, String header, String value) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/timeline")
                .remoteAddress(new InetSocketAddress("10.0.0.5", 50000))
                .header(header, value));
        Route route = Route.async().id(routeId).uri("http://localhost:8080").predicate(ex -> true).build();
        exchange.getAttributes().put(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR, route);
        return exchange;
    }
}
