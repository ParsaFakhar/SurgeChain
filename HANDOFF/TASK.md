=== MY TASK  ===
  
 I have attached my complete surgechain.︃py Python script.‭  (not really attached,︄ i have the project in [https://github.com/ParsaFakhar/SurgeChain/])
I want you to port it to Rust, but I do NOT want a blind, line-by-line translation. I want you to inspect the original implementation, understand its architecture, identify its weaknesses, and produce a reliable Rust replacement.
There are several important requirements.
1. Audit the original Python implementation first
Before writing Rust, inspect the entire Python source code.
Understand every component, including:
* WireGuard cryptographic implementation and handshake.
* X25519 key generation.
* ChaCha20-Poly1305, Poly1305, BLAKE2s and WireGuard KDF.
* Mullvad API integration and device management.
* Mullvad relay selection and endpoint configuration.
* NodeMaven SOCKS5 authentication and username construction.
* UDP-over-TCP shim and its framing protocol.
* Surge configuration generation and modification.
* DNS configuration and routing.
* macOS LaunchAgent installation and service management.
* State persistence, credentials and private-key handling.
* Connectivity verification and error handling.
Produce an audit table identifying:
1. Confirmed bugs in the actual Python code.
2. Protocol or API compatibility problems.
3. Security weaknesses.
4. Performance and reliability problems.
5. Optional architectural improvements.
For every finding, identify the relevant function or source-code location and explain why it is a problem.
Do not invent defects. Distinguish confirmed problems from suspicions and recommendations.
2. Reconsider the previous research findings
Some potentially relevant issues identified in earlier research should be investigated against the actual implementation.
UDP-over-TCP shim:
* Examine TCP framing and partial reads/writes.
* Inspect connection management and reconnection behavior.
* Check concurrency, buffering, timeouts and shutdown handling.
* Identify actual performance bottlenecks before proposing optimizations.
WireGuard:
* Audit the existing cryptographic implementation.
* Verify the Noise IKpsk2 handshake against the official WireGuard protocol.
* Prefer established, maintained Rust cryptographic crates over handwritten cryptography.
* Add known-answer tests and protocol-level tests.
DNS and networking:
* Investigate the use of 10.64.0.1.
* Establish exactly how Surge resolves destinations and handles DNS routing.
* Identify genuine DNS leakage or routing inconsistencies.
* Preserve privacy and correct routing without making unsupported assumptions about resolver geography.
Surge configuration:
* Verify the actual WireGuard, SOCKS5 and underlying-proxy configuration syntax against official documentation.
* Check UDP relay configuration.
* Investigate whether the configured MTU is appropriate.
* Prevent routing loops between the local shim, Mullvad relay and Surge.
* Ensure configuration updates are repeatable and do not duplicate entries or destroy unrelated user settings.
Mullvad API:
* Check whether the API endpoints used by the original script are still valid.
* Verify authentication, device registration, device removal and relay-list retrieval against current official documentation.
* Handle API errors and device-slot exhaustion safely.
Device management:
* Review the automatic device-eviction behavior.
* Never silently delete an existing active device.
* Make destructive device removal explicit and require confirmation.
Security:
* Protect private keys and credentials in persistent storage.
* Use restrictive file permissions.
* Never expose secrets in logs or error messages.
* Make state updates atomic where appropriate.
3. Preserve the existing functionality
The Rust replacement must preserve the original program's intended functionality and user-facing CLI wherever practical.
This includes:
* setup
* rotate
* relay
* verify
* devices
* locations
* service
* bridge
Do not arbitrarily remove existing features or change command semantics.
Do not assume that the original implementation is correct merely because it exists. Equally, do not rewrite working components without a technical reason.
4. Rust implementation requirements
Use a modular architecture with clear separation of responsibilities.
Prefer established libraries for cryptography, networking and API communication.
Implement proper error handling, input validation, logging and resource management.
The application targets macOS and must integrate correctly with macOS LaunchAgents and Surge.
Avoid introducing unnecessary dependencies, but do not sacrifice correctness to maintain the original Python script's standard-library-only approach.
5. Testing and verification
Do not consider the port complete merely because it compiles.
Include:
* Unit tests for cryptographic primitives.
* WireGuard protocol and packet-format tests.
* TCP framing tests.
* UDP-over-TCP shim integration tests.
* SOCKS5 protocol tests.
* Mullvad API response parsing tests.
* Surge configuration rewriting tests.
* State persistence and permission tests.
* Error-handling tests.
Test the program on the available environment and clearly distinguish tested functionality from functionality requiring validation on macOS or against live services.
6. Deliverables
Produce a complete, buildable Rust project.
Include:
* Cargo.toml
* Complete Rust source files.
* Tests.
* README with installation and usage instructions.
* A changelog explaining every modification relative to the Python implementation.
Most importantly, include a final audit report with three categories:
1. Bugs actually found and fixed.
2. Improvements made without an existing demonstrable bug.
3. Known limitations and outstanding issues.
Do not silently reconstruct missing functionality or pretend untested functionality works.
I want a technically correct replacement, not merely Python code rewritten in Rust syntax.

=== END OF TASK ===

SOURCE: https://github.com/ParsaFakhar/SurgeChain/
