package az.apigw.security;

import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import az.apigw.logging.AccessLogWebFilter;
import reactor.core.publisher.Mono;

/**
 * Copies the verified user id into an exchange attribute, so filters that run outside Spring Security (the access
 * log) can see who made the request. The security context itself is only visible downstream of the security chain;
 * exchange attributes are shared by the whole exchange.
 * <p>
 * Not a Spring bean: added to the security chain in SecurityConfig, right after authentication.
 */
public class AuthenticatedUserAttributeWebFilter implements WebFilter {

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        return ReactiveSecurityContextHolder.getContext()
                .mapNotNull(SecurityContext::getAuthentication)
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .mapNotNull(auth -> auth.getToken().getClaimAsString(UserIdentityHeaderFilter.USER_ID_CLAIM))
                .doOnNext(userId -> exchange.getAttributes().put(AccessLogWebFilter.USER_ID_ATTRIBUTE, userId))
                .then(Mono.defer(() -> chain.filter(exchange)));
    }
}
