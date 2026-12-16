package az.apigw.revocation;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import az.apigw.security.UserIdentityHeaderFilter;
import reactor.core.publisher.Mono;

/**
 * Gateway's own endpoints for revoking tokens. Served by the gateway itself, not routed to twitter.
 * Writes fail with 503 when Redis is unavailable: a logout that silently did nothing would be worse.
 */
@RestController
public class RevocationController {

    private final TokenRevocationService revocations;

    public RevocationController(TokenRevocationService revocations) {
        this.revocations = revocations;
    }

    /** Logout from this device: only the token in this request stops working. */
    @PostMapping("/api/auth/logout")
    public Mono<ResponseEntity<Void>> logout(@AuthenticationPrincipal Jwt jwt) {
        return noContent(revocations.revokeToken(jwt));
    }

    /** Logout from all devices: every token of the caller issued until now stops working. */
    @PostMapping("/api/auth/logout-all")
    public Mono<ResponseEntity<Void>> logoutAll(@AuthenticationPrincipal Jwt jwt) {
        String userId = jwt.getClaimAsString(UserIdentityHeaderFilter.USER_ID_CLAIM);
        if (userId == null) {
            return Mono.error(new ResponseStatusException(HttpStatus.FORBIDDEN, "Token has no user_id"));
        }
        return noContent(revocations.revokeAllTokensOfUser(userId));
    }

    /** Admin (realm role ADMIN): revoke every current token of a user, e.g. a stolen account. */
    @PostMapping("/api/admin/users/{userId}/revoke-tokens")
    public Mono<ResponseEntity<Void>> revokeUser(@PathVariable long userId) {
        if (userId <= 0) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid user id"));
        }
        return noContent(revocations.revokeAllTokensOfUser(Long.toString(userId)));
    }

    private static Mono<ResponseEntity<Void>> noContent(Mono<Void> write) {
        return write
                .onErrorMap(error -> !(error instanceof ResponseStatusException),
                        error -> new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                                "Revocation store unavailable", error))
                .then(Mono.just(ResponseEntity.noContent().<Void>build()));
    }
}
