# Use Cocogitto for Versioning & Commit Workflow

**Status:** Accepted

## Context

The project needs consistent commit, versioning, and release automation aligned with its Rust toolchain.

## Decision

Adopt cog (Cocogitto) for commit checks and release tooling.

## Alternatives Considered

Relying only on GitHub Actions or non-Rust release tools.

## Consequences

Cocogitto stays natively inside the Rust ecosystem with richer local and automated tooling than standalone CI actions.
