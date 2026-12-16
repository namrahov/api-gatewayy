package az.apigw.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class KeycloakRealmRoleConverterTest {

    private final KeycloakRealmRoleConverter converter = new KeycloakRealmRoleConverter();

    @Test
    void mapsRealmRolesToSpringRoles() {
        Jwt jwt = jwt(Map.of("roles", List.of("ADMIN", "offline_access")));

        assertThat(converter.convert(jwt)).extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN", "ROLE_offline_access");
    }

    @Test
    void noRealmAccessMeansNoRoles() {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("s").build();

        assertThat(converter.convert(jwt)).isEmpty();
    }

    private static Jwt jwt(Map<String, Object> realmAccess) {
        return Jwt.withTokenValue("t").header("alg", "RS256").subject("s").claim("realm_access", realmAccess).build();
    }
}
