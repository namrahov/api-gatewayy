# api-gw

API Gateway learning project, placed in front of the `twitter` app.
Design reference: `docs/reference/` (10/30 — Design API Gateway, 22 questions).

## What is implemented
| Ref | Topic | Where |
|---|---|---|
| Q1 | Path-based routing to twitter (`/api/**` -> twitter, `/admin/**` not exposed). Load balancing is left to the platform (K8s Service) | `application.yml` |
| Q2 | JWT verification at the gateway: signature (cached JWKS), `exp`, `iss`, `aud`; unknown key -> 401 | `SecurityConfig`, `application.yml` |
| Q19 | Client `X-User-*` headers are stripped; `X-User-Id` is set only from the verified `user_id` claim | `UserIdentityHeaderFilter` |

## Request flow
```
client --(Bearer JWT)--> api-gw :8000 --(X-User-Id)--> twitter :8080
                          |  verifies JWT locally with cached public keys
                          '-- downloads keys once from Keycloak :8180 (JWKS)
```

## Local setup
1. Keycloak: copy `docker/.env.example` to `docker/.env`, set an admin password, then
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
