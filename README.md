# api-gw

API Gateway learning project, placed in front of the `twitter` app.
Design reference: `docs/reference/` (10/30 — Design API Gateway, 22 questions).

## Run
1. Start twitter (port 8080).
2. Start this app (port 8000): `./gradlew bootRun`
3. Call through the gateway: `GET http://localhost:8000/api/timeline` with header `X-User-Id: 1`
4. Loaded routes: `GET http://localhost:8000/actuator/gateway/routes`
