package az.apigw.logging;

import java.net.InetSocketAddress;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import reactor.core.publisher.Mono;
import reactor.core.publisher.SignalType;

/**
 * One access-log line per request, metadata only (design reference Q9):
 * {@code method path status duration request-size user client}.
 * <p>
 * What is deliberately NOT logged:
 * <ul>
 *   <li>The body. Reading it here would buffer whole uploads in memory, and the stream can be read only once,
 *       so twitter would receive an empty body unless it is replayed. Size comes from Content-Length instead.</li>
 *   <li>Headers (Authorization, Cookie hold credentials) and the query string ({@code ?token=...} happens).</li>
 * </ul>
 * Runs first, outside Spring Security, so requests rejected there (401, 403, 503) are logged too. The line is
 * written when the response is committed, i.e. with the final status, including statuses set by error handlers.
 * Logger name {@value #LOGGER_NAME}: can be routed to its own appender or level.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AccessLogWebFilter implements WebFilter {

    public static final String LOGGER_NAME = "access";
    /** Exchange attribute with the authenticated twitter user id; set inside the security chain. */
    public static final String USER_ID_ATTRIBUTE = AccessLogWebFilter.class.getName() + ".userId";
    /** nginx convention: the client went away before a response was sent. */
    static final int CLIENT_CLOSED_REQUEST = 499;

    private static final Logger log = LoggerFactory.getLogger(LOGGER_NAME);

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (isHealthProbe(exchange.getRequest())) {
            // Kubernetes probes every few seconds would drown the real traffic.
            return chain.filter(exchange);
        }
        long start = System.nanoTime();
        AtomicBoolean logged = new AtomicBoolean();

        exchange.getResponse().beforeCommit(() -> {
            HttpStatusCode status = exchange.getResponse().getStatusCode();
            write(exchange, status == null ? 200 : status.value(), start, logged);
            return Mono.empty();
        });
        return chain.filter(exchange)
                .doFinally(signal -> {
                    if (signal == SignalType.CANCEL) {
                        write(exchange, CLIENT_CLOSED_REQUEST, start, logged);
                    }
                });
    }

    private static void write(ServerWebExchange exchange, int status, long start, AtomicBoolean logged) {
        if (!logged.compareAndSet(false, true) || !log.isInfoEnabled()) {
            return;
        }
        ServerHttpRequest request = exchange.getRequest();
        long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        long size = request.getHeaders().getContentLength();
        Object userId = exchange.getAttribute(USER_ID_ATTRIBUTE);
        log.info("method={} path={} status={} ms={} reqBytes={} user={} client={}",
                request.getMethod().name(),
                request.getPath().pathWithinApplication().value(),
                status,
                millis,
                size < 0 ? "-" : size,
                userId == null ? "-" : userId,
                clientAddress(request));
    }

    /**
     * The TCP peer, i.e. the load balancer when there is one. X-Forwarded-For is not used: the client can write
     * anything into it; trusting it needs the LB to overwrite it (forward-headers-strategy).
     */
    private static String clientAddress(ServerHttpRequest request) {
        InetSocketAddress remote = request.getRemoteAddress();
        return remote == null || remote.getAddress() == null ? "-" : remote.getAddress().getHostAddress();
    }

    private static boolean isHealthProbe(ServerHttpRequest request) {
        return request.getPath().pathWithinApplication().value().startsWith("/actuator/health");
    }
}
