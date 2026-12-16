package az.apigw.revocation;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.PathContainer;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import reactor.core.publisher.Mono;

/**
 * Rejects tokens that are valid by signature and {@code exp} but have been revoked (Q3).
 * <p>
 * Part of the security filter chain, right after JWT authentication, so it protects gateway routes and the
 * gateway's own endpoints alike. Deliberately not a Spring bean: a WebFilter bean would be registered a second
 * time as a global filter, outside the security chain.
 * <p>
 * If Redis cannot be asked (Q4): paths in {@code fail-closed-paths} get 503, everything else is let through.
 */
public class TokenRevocationWebFilter implements WebFilter {

    private static final Logger log = LoggerFactory.getLogger(TokenRevocationWebFilter.class);

    private enum Decision { ALLOW, REVOKED, STORE_UNAVAILABLE }

    private final TokenRevocationService revocations;
    private final List<PathPattern> failClosedPaths;

    public TokenRevocationWebFilter(TokenRevocationService revocations, RevocationProperties properties) {
        this.revocations = revocations;
        this.failClosedPaths = properties.failClosedPaths().stream()
                .map(PathPatternParser.defaultInstance::parse)
                .toList();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        return ReactiveSecurityContextHolder.getContext()
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .flatMap(auth -> revocations.isRevoked(auth.getToken())
                        .map(revoked -> revoked ? Decision.REVOKED : Decision.ALLOW)
                        .onErrorResume(error -> Mono.just(onStoreFailure(exchange, error))))
                // No JWT (anonymous request): nothing to check; authorization decides later.
                .defaultIfEmpty(Decision.ALLOW)
                .flatMap(decision -> switch (decision) {
                    case ALLOW -> chain.filter(exchange);
                    case REVOKED -> reject(exchange, HttpStatus.UNAUTHORIZED);
                    case STORE_UNAVAILABLE -> reject(exchange, HttpStatus.SERVICE_UNAVAILABLE);
                });
    }

    private Decision onStoreFailure(ServerWebExchange exchange, Throwable error) {
        PathContainer path = exchange.getRequest().getPath().pathWithinApplication();
        boolean failClosed = failClosedPaths.stream().anyMatch(pattern -> pattern.matches(path));
        log.warn("Revocation store unavailable ({}); {} {}", error.toString(),
                failClosed ? "rejecting (fail closed)" : "allowing (fail open)", path.value());
        return failClosed ? Decision.STORE_UNAVAILABLE : Decision.ALLOW;
    }

    private static Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        if (status == HttpStatus.UNAUTHORIZED) {
            response.getHeaders().set(HttpHeaders.WWW_AUTHENTICATE,
                    "Bearer error=\"invalid_token\", error_description=\"Token has been revoked\"");
        }
        return response.setComplete();
    }
}
