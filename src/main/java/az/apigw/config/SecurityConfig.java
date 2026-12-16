package az.apigw.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;

import az.apigw.revocation.RevocationProperties;
import az.apigw.revocation.TokenRevocationService;
import az.apigw.revocation.TokenRevocationWebFilter;
import az.apigw.security.AuthenticatedUserAttributeWebFilter;
import az.apigw.security.KeycloakRealmRoleConverter;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Bean
    SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http,
                                                  TokenRevocationService revocations,
                                                  RevocationProperties revocationProperties) {
        return http
                // Stateless API: every request carries its own token, no session and no cookies (so no CSRF).
                .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)
                .authorizeExchange(exchanges -> exchanges
                        .pathMatchers("/actuator/health/**", "/actuator/info").permitAll()
                        // Route inspection, local learning only; must be closed (or on a separate port) in production.
                        .pathMatchers("/actuator/gateway/**").permitAll()
                        .pathMatchers("/api/admin/**").hasRole("ADMIN")
                        .pathMatchers("/api/**").authenticated()
                        // Anything not listed above is closed by default.
                        .anyExchange().denyAll())
                // Verifies signature, exp, iss and aud of the Bearer token; failure -> 401.
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(keycloakRoles())))
                // Who made the request, for the access log (which runs outside this chain).
                .addFilterAfter(new AuthenticatedUserAttributeWebFilter(), SecurityWebFiltersOrder.AUTHENTICATION)
                // A token that passed the checks above may still have been revoked (logout, blocked user).
                .addFilterAfter(new TokenRevocationWebFilter(revocations, revocationProperties),
                        SecurityWebFiltersOrder.AUTHENTICATION)
                .build();
    }

    private static ReactiveJwtAuthenticationConverterAdapter keycloakRoles() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new KeycloakRealmRoleConverter());
        return new ReactiveJwtAuthenticationConverterAdapter(converter);
    }
}
