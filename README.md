# encrypted-chat

Minimal end-to-end encrypted terminal chat.

**Language:** Go · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- X25519 key exchange + XChaCha20-Poly1305, Noise-style handshake
- Two peers over TCP, fingerprint verification on first contact
- No server-side plaintext, no accounts

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
