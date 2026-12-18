# api-gw

API Gateway learning project, placed in front of the `twitter` app.
Design reference: `docs/reference/` (10/30 — Design API Gateway, 22 questions).

## What is implemented
| Ref | Topic | Where |
|---|---|---|
| Q1 | Path-based routing to twitter (`/api/**` -> twitter, `/admin/**` not exposed). Load balancing is left to the platform (K8s Service) | `application.yml` |
| Q2 | JWT verification at the gateway: signature (cached JWKS), `exp`, `iss`, `aud`; unknown key -> 401 | `SecurityConfig`, `application.yml` |
| Q3 | Token revocation shared by all instances (Redis): logout one token (`jti`), logout everywhere / admin block (`revoked-before` per user); entries expire by TTL | `revocation/*` |
| Q4 | Redis down: fail open by default, fail closed (503) for `fail-closed-paths` (`/api/admin/**`) | `TokenRevocationWebFilter`, `application.yml` |
| Q5 | Safe retries: GET only, only connection failures (not timeouts, not 5xx), 2 retries, exponential backoff + jitter, overall deadline; per-attempt connect/response timeouts | `application.yml` (twitter route) |
| Q6 | No duplicate tweets on retry: `Idempotency-Key` is handled by twitter (TWITTER-23), the gateway only forwards the header | twitter `PostService#create` |
| Q9 | Safe access log: one metadata line per request (method, path, status, ms, size, user, client); no body, no headers, no query string; also logs 401/403 from security and 499 on client cancel; health probes skipped | `logging/AccessLogWebFilter` |
| Q15 | Distributed rate limit: token bucket in Redis shared by all instances, per user (`user_id` from the JWT, IP if anonymous) and per route; reads 10/s (burst 20), `POST /api/posts` 1/s (burst 5); 429 when exhausted | `application.yml`, `ratelimit/UserKeyResolver` |
| Q19 | Client `X-User-*` headers are stripped; `X-User-Id` is set only from the verified `user_id` claim | `UserIdentityHeaderFilter` |

## Request flow
```
client --(Bearer JWT)--> api-gw :8000 --(X-User-Id)--> twitter :8080
                          |  verifies JWT locally with cached public keys
                          '-- downloads keys once from Keycloak :8180 (JWKS)
```

## Local setup
1. Keycloak + Redis: copy `docker/.env.example` to `docker/.env`, set an admin password, then
   `docker compose -f docker/docker-compose.yml up -d`.
   Realm `twitter`, client `twitter-web` and test users `ali`, `veli`, `nigar` (password `test`, local test data only)
   are imported on first start.
2. Start twitter (port 8080) and create a user directly on it: `POST http://localhost:8080/users`. Note the returned `id`.
3. Link the Keycloak user to it: admin console `http://localhost:8180` -> realm `twitter` -> Users -> `ali`
   -> field **Twitter user id** = that id -> Save. (Only an admin can set it; users cannot edit their own id.)
4. Start this app (port 8000): `./gradlew bootRun`.
5. Get a token (password grant: test-only, deprecated in OAuth 2.1; real clients use Authorization Code + PKCE):
   ```
   curl -s -X POST http://localhost:8180/realms/twitter/protocol/openid-connect/token \
     -d grant_type=password -d client_id=twitter-web -d username=ali -d password=test
   ```
6. Call through the gateway: `GET http://localhost:8000/api/timeline` with `Authorization: Bearer <access_token>`.

## Expected results
| Request | Result |
|---|---|
| no token | 401 (from gateway) |
| expired / tampered token, or token for another audience | 401 (from gateway) |
| valid token, user has no Twitter user id | 403 (from gateway) |
| valid token + fake `X-User-Id: 1` header | header is replaced by the id from the token |
| Keycloak stopped, token still valid | 200 (keys are cached) |

## Token revocation (Q3/Q4)
| Endpoint (gateway itself) | Who | Effect |
|---|---|---|
| `POST /api/auth/logout` | any user | only the calling token stops working |
| `POST /api/auth/logout-all` | any user | every token of the caller issued until now stops working |
| `POST /api/admin/users/{userId}/revoke-tokens` | realm role `ADMIN` | every current token of that twitter user stops working |

The role `ADMIN` is in the realm import; on an existing Keycloak create it once: Realm roles -> Create role `ADMIN`,
then Users -> (user) -> Role mapping -> Assign role.

Look into Redis: `docker exec -it api-gw-redis redis-cli --scan --pattern 'revoked*'` and `TTL <key>`.

Redis stopped (`docker stop api-gw-redis`): `/api/timeline` still works (fail open, warning in the log),
`/api/admin/**` returns 503 (fail closed).

## Retries and idempotency (Q5/Q6)
- The gateway retries a `GET` only if twitter was not reached at all (connection refused / closed early).
  Slow responses (timeout -> 504) and 5xx are not retried: extra attempts would add load to a struggling backend.
- A 504 does **not** mean the request was undone: twitter may still have created the tweet. So `POST /api/posts`
  is never retried by the gateway; the client retries it itself with the same `Idempotency-Key`:
  ```
  curl -i -X POST http://localhost:8000/api/posts -H "Authorization: Bearer <token>" \
    -H "Content-Type: application/json" -H "Idempotency-Key: 6f1c0e3a-1b7e-4a39-9d55-2f0f5c3e9a11" \
    -d '{"content":"hello"}'
  ```
  Send it twice: the second response is the same tweet with `Idempotent-Replayed: true`, and only one tweet exists.
  Same key with different content -> 422.
- Not built in: a retry budget (retries as a share of all traffic). Limited attempts + no retry on timeouts keep
  the multiplication small; the circuit breaker (Q17) will stop calls to a backend that keeps failing.

## Access log (Q9)
```
INFO access : method=POST path=/api/posts status=201 ms=14 reqBytes=31 user=7123 client=127.0.0.1
INFO access : method=GET path=/api/timeline status=401 ms=1 reqBytes=- user=- client=127.0.0.1
```
The body is never read (it would buffer large uploads in memory, and a stream read here is gone for twitter).
Authorization/Cookie headers and the query string are never written. Logger name `access`.

## Rate limiting (Q15)
- One token bucket per user and route, stored in Redis and updated atomically by a Lua script, so 50 gateway
  instances enforce one shared limit (separate in-memory counters would allow 50x the limit).
- Every response carries `X-RateLimit-Remaining`, `X-RateLimit-Replenish-Rate`, `X-RateLimit-Burst-Capacity`.
  Over the limit: `429 Too Many Requests`.
- Try it (PowerShell): 
  ```
  1..8 | % { (Invoke-WebRequest -Method Post http://localhost:8000/api/posts -SkipHttpErrorCheck `
      -Headers @{Authorization="Bearer $token"; "Idempotency-Key"=[guid]::NewGuid()} `
      -ContentType application/json -Body '{"content":"hi"}').StatusCode }
  ```
  -> five `201`, then `429`.
- Redis down: requests are let through (fail open) - a rate limiter must not take the whole API down.
- Look into Redis: `docker exec -it api-gw-redis redis-cli --scan --pattern 'request_rate_limiter*'`.
