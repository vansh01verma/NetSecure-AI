# NetSecure-AI: Serverpod migration

This branch contains the Dart service layer and Serverpod endpoint adapter for migrating the existing FastAPI implementation.

## Current state

- The original Python/Render implementation remains untouched on `main`.
- This branch is isolated as `serverpod-migration`.
- Dart service modules port the existing RFC1918-only target validation, bounded TCP reachability checks, deterministic risk scoring, JSON/CSV report rendering, and deterministic chat fallback.
- The Serverpod endpoint adapter exposes `health`, `scan`, `analyze`, `report`, and `chat`.

## Important: scaffold and verification still required

These source files are the migration foundation, not a deployed Serverpod service. Generate a fresh Serverpod project with the current stable Serverpod CLI, then copy `serverpod_migration/lib/src` into the generated server package's `lib/src`. Register `NetSecureEndpoint` in the generated server's `server.dart` endpoint registry using the syntax produced by that CLI version, then run code generation, analyzer, and tests.

Do not guess a Serverpod version or generated configuration: use the current CLI template so the server, client, configuration, migrations, and generated protocol remain version-compatible.

## Endpoint contract

All methods return JSON text to keep the initial migration independent of generated custom protocol classes:

- `health()`
- `scan(target, authorized, ports)`
- `analyze(target, authorized, ports)`
- `report(target, authorized, ports, format)`
- `chat(message)`

The initial adapter preserves the existing API's core behavior. The report method returns report text; the caller can wrap it in a download response in the client or a dedicated HTTP layer.

## Security and limitations

- Scans require an explicit `authorized=true` flag.
- Targets are restricted to RFC1918 private IPv4 addresses.
- Port lists are limited to 20 unique ports in the valid TCP range.
- This is a basic TCP reachability check, not vulnerability exploitation or CVE verification.
- A reachable port does not prove a vulnerability.
- Authentication, persistent assessment/report history, NVD enrichment, PDF reports, and a live LLM integration are not yet migrated or implemented.
- Before production use, add authenticated user authorization, rate limiting, audit logging, bounded concurrent jobs, and tests.

## Next steps

1. Create a Serverpod Cloud account and project.
2. Install the current Serverpod CLI and generate a fresh project.
3. Integrate these Dart sources and register the endpoint.
4. Run `dart format`, `dart analyze`, generated code, and tests.
5. Configure Serverpod Cloud secrets and database.
6. Deploy to a staging environment and verify each endpoint.
7. Migrate the client/dashboard and stored data, then switch traffic.
8. Keep Render available for rollback until acceptance tests pass.
