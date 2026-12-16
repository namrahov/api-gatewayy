package az.apigw.security;

import java.security.Principal;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

/**
 * Turns the verified JWT into the identity header the backends read ({@value #USER_ID_HEADER}).
 * <p>
 * Every client-supplied {@code X-User-*} header is removed first: otherwise a caller could send
 * {@code X-User-Id: <someone else's id>} and act as that user (design reference Q19).
 * Runs after Spring Security's WebFilter, so the principal here has already been verified (Q2).
 */
@Component
public class UserIdentityHeaderFilter implements GlobalFilter, Ordered {

    public static final String USER_ID_HEADER = "X-User-Id";
    public static final String USER_ID_CLAIM = "user_id";
    private static final String IDENTITY_HEADER_PREFIX = "x-user-";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        return exchange.<Principal>getPrincipal()
                .map(principal -> principal instanceof JwtAuthenticationToken token
                        ? Optional.of(token.getToken())
                        : Optional.<Jwt>empty())
                // No principal (a public route): still strip spoofed headers, just add none.
                .defaultIfEmpty(Optional.empty())
                .flatMap(jwt -> {
                    if (jwt.isEmpty()) {
                        return chain.filter(withIdentity(exchange, null));
                    }
                    String userId = jwt.get().getClaimAsString(USER_ID_CLAIM);
                    if (!isValidUserId(userId)) {
                        // Valid token, but not linked to a twitter user: the backends could not act on it.
                        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                        return exchange.getResponse().setComplete();
                    }
                    return chain.filter(withIdentity(exchange, userId));
                });
    }

    private static ServerWebExchange withIdentity(ServerWebExchange exchange, String userId) {
        ServerHttpRequest request = exchange.getRequest().mutate()
                .headers(headers -> {
                    // Copy the names first: removing while iterating the live set would fail.
                    List<String> clientIdentityHeaders = headers.headerNames().stream()
                            .filter(name -> name.toLowerCase(Locale.ROOT).startsWith(IDENTITY_HEADER_PREFIX))
                            .toList();
                    clientIdentityHeaders.forEach(headers::remove);
                    if (userId != null) {
                        headers.set(USER_ID_HEADER, userId);
                    }
                })
                .build();
        return exchange.mutate().request(request).build();
    }

    private static boolean isValidUserId(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        try {
            return Long.parseLong(value) > 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    @Override
    public int getOrder() {
        // Before the routing filters (NettyRoutingFilter has the lowest precedence), so they forward the cleaned request.
        return 0;
    }
}
