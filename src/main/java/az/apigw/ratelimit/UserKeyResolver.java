package az.apigw.ratelimit;

import java.net.InetSocketAddress;
import java.security.Principal;

import org.springframework.cloud.gateway.filter.ratelimit.KeyResolver;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import az.apigw.security.UserIdentityHeaderFilter;
import reactor.core.publisher.Mono;

/**
 * Whose bucket a request is counted against (Q15): {@code <routeId>:user:<user_id>}, or
 * {@code <routeId>:ip:<address>} for a request without a verified token.
 * <p>
 * The route id is part of the key because RedisRateLimiter builds its Redis keys from this value only: without it,
 * the read and the write route would share one bucket and each spend it with its own rate.
 * The user id comes from the verified JWT, never from a header the client could set.
 */
@Component("userKeyResolver")
public class UserKeyResolver implements KeyResolver {

    @Override
    public Mono<String> resolve(ServerWebExchange exchange) {
        Route route = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        String routeId = route == null ? "unknown" : route.getId();
        return exchange.<Principal>getPrincipal()
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .mapNotNull(auth -> auth.getToken().getClaimAsString(UserIdentityHeaderFilter.USER_ID_CLAIM))
                .map(userId -> routeId + ":user:" + userId)
                .switchIfEmpty(Mono.fromSupplier(() -> routeId + ":ip:" + clientAddress(exchange)));
    }

    /** The TCP peer; X-Forwarded-For is client-controlled and would let anyone pick a fresh bucket per request. */
    private static String clientAddress(ServerWebExchange exchange) {
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        return remote == null || remote.getAddress() == null ? "unknown" : remote.getAddress().getHostAddress();
    }
}
