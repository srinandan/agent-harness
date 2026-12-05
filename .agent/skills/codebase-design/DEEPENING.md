# Deepening

This guide explains how to merge a cluster of shallow modules into one deep module safely. It uses the terms from [SKILL.md](SKILL.md): module, interface, seam, and adapter.

## Dependency categories

Classify a candidate module's dependencies before merging anything. The category decides how you test the deepened module across its seam.

### 1. In-process

Pure computation and in-memory state with no I/O are straightforward to deepen. Merge the modules and test them directly through the new interface without introducing an adapter.

### 2. Local-substitutable

Dependencies with local stand-ins, such as an in-memory filesystem or an embedded database, can still be deepened. Run the stand-in inside the test suite and keep the seam internal rather than exposing a port on the module's public interface.

### 3. Remote but owned (Ports and Adapters)

Services you control across a network boundary need a port (Go interface) at the seam. The deep module owns the business logic while the transport enters as an adapter: HTTP or gRPC in production, and an in-memory implementation in tests.

### 4. True external (Mock)

Third-party services you do not control should be passed in behind a narrow port so unit tests can inject a mock or `httptest` adapter.

## Seam discipline

One adapter points to a hypothetical seam; two adapters prove a real one. Hold off on adding a port until at least two concrete implementations justify it, typically production plus a local or test double.

Distinguish internal seams from external ones. A deep module can keep private seams for its own tests without leaking them through its exported API.

## Testing strategy

When you deepen a group of shallow modules, replace the old tests rather than layering new ones on top:

- Delete unit tests that only exercised the old shallow wrappers once tests at the deepened interface exist.
- Treat the exported interface as the test surface and assert on observable outcomes rather than internal state.
- Keep tests resilient to internal refactors. If a test breaks whenever you reshape private helpers without changing behavior, it is reaching past the interface.
