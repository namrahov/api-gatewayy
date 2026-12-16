package az.apigw.revocation;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

import az.apigw.security.UserIdentityHeaderFilter;
import reactor.core.publisher.Mono;

/**
 * Revocation state shared by all gateway instances, kept in Redis (design reference Q3).
 * <ul>
 *   <li>{@code revoked:jti:<jti>} - one token is revoked (logout). Lives as long as the token could still be accepted.</li>
 *   <li>{@code revoked-before:user:<userId> = <epoch second>} - every token of that user issued at or before this
 *       moment is revoked ("log out everywhere", admin block). Lives as long as the longest token lifetime.</li>
 * </ul>
 * Entries expire by TTL on their own: once a token is past {@code exp} the signature check rejects it anyway,
 * so its revocation entry is no longer needed. No cleanup job.
 */
@Service
public class TokenRevocationService {

    static final String TOKEN_KEY_PREFIX = "revoked:jti:";
    static final String USER_KEY_PREFIX = "revoked-before:user:";

    /**
     * Spring Security accepts a token up to 60 s after {@code exp} (default clock skew of JwtTimestampValidator),
     * so an entry must outlive {@code exp} by at least that much.
     */
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(60);

    private final ReactiveStringRedisTemplate redis;
    private final RevocationProperties properties;

    public TokenRevocationService(ReactiveStringRedisTemplate redis, RevocationProperties properties) {
        this.redis = redis;
        this.properties = properties;
    }

    /** One Redis round trip (MGET) for both checks. Errors and timeouts are passed on; the caller decides. */
    public Mono<Boolean> isRevoked(Jwt jwt) {
        String tokenKey = jwt.getId() == null ? null : TOKEN_KEY_PREFIX + jwt.getId();
        String userId = jwt.getClaimAsString(UserIdentityHeaderFilter.USER_ID_CLAIM);
        String userKey = userId == null ? null : USER_KEY_PREFIX + userId;

        List<String> keys = new ArrayList<>(2);
        if (tokenKey != null) {
            keys.add(tokenKey);
        }
        if (userKey != null) {
            keys.add(userKey);
        }
        if (keys.isEmpty()) {
            return Mono.just(false);
        }

        return redis.opsForValue().multiGet(keys)
                .timeout(properties.redisTimeout())
                .map(values -> {
                    for (int i = 0; i < keys.size(); i++) {
                        String value = values.get(i);
                        if (value == null) {
                            continue;
                        }
                        if (keys.get(i).equals(tokenKey)) {
                            return true;
                        }
                        if (issuedNotAfter(jwt, value)) {
                            return true;
                        }
                    }
                    return false;
                });
    }

    /** Logout: revokes exactly this token until it would have expired anyway. */
    public Mono<Void> revokeToken(Jwt jwt) {
        if (jwt.getId() == null || jwt.getExpiresAt() == null) {
            return Mono.empty();
        }
        Duration remaining = Duration.between(Instant.now(), jwt.getExpiresAt()).plus(CLOCK_SKEW);
        if (remaining.isNegative() || remaining.isZero()) {
            return Mono.empty();
        }
        return redis.opsForValue().set(TOKEN_KEY_PREFIX + jwt.getId(), "1", remaining)
                .timeout(properties.redisTimeout())
                .then();
    }

    /** Revokes every token of the user issued up to now (all devices). New logins after this moment work. */
    public Mono<Void> revokeAllTokensOfUser(String userId) {
        String now = Long.toString(Instant.now().getEpochSecond());
        return redis.opsForValue().set(USER_KEY_PREFIX + userId, now, properties.maxTokenLifetime().plus(CLOCK_SKEW))
                .timeout(properties.redisTimeout())
                .then();
    }

    /**
     * {@code iat} has second precision, so "at or before" is used: a token issued in the same second as the
     * revocation is rejected too (safe side; the user simply logs in again a second later).
     */
    private static boolean issuedNotAfter(Jwt jwt, String revokedBeforeEpochSecond) {
        Instant issuedAt = jwt.getIssuedAt();
        if (issuedAt == null) {
            return true; // cannot prove the token is newer than the revocation
        }
        return issuedAt.getEpochSecond() <= Long.parseLong(revokedBeforeEpochSecond);
    }
}
