package az.apigw.revocation;

import java.time.Duration;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Settings of the token revocation check ({@code gateway.revocation.*} in application.yml).
 *
 * @param redisTimeout      upper bound for one revocation lookup
 * @param maxTokenLifetime  longest access-token lifetime the identity provider issues
 * @param failClosedPaths   path patterns rejected with 503 while the revocation store is unavailable
 */
@ConfigurationProperties("gateway.revocation")
public record RevocationProperties(Duration redisTimeout, Duration maxTokenLifetime, List<String> failClosedPaths) {

    public RevocationProperties {
        redisTimeout = redisTimeout == null ? Duration.ofMillis(100) : redisTimeout;
        maxTokenLifetime = maxTokenLifetime == null ? Duration.ofMinutes(15) : maxTokenLifetime;
        failClosedPaths = failClosedPaths == null ? List.of() : List.copyOf(failClosedPaths);
    }
}
