# ADR 0031 — Quantum-Safe Cryptography (v5)

## Status
Accepted

## Context
v5 adds post-quantum cryptography. Options: PQC only, classical only, or hybrid classical+PQC.

## Decision
Hybrid classical (ECDH) + PQC (CRYSTALS-Kyber-768, Dilithium-3) for TLS 1.3. NIST Level 3 security.

## Consequences
- Positive: Future-proof against quantum attacks, hybrid approach maintains backward compatibility.
- Negative: Larger handshake sizes, PQC algorithms are newer and less battle-tested.
- Trade-off: Chose hybrid over PQC-only for backward compatibility with existing clients.
