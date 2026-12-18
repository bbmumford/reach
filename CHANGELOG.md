# Changelog

## [0.5.2](https://github.com/bbmumford/reach/compare/v0.5.1...v0.5.2) (2026-12-18)


### Bug Fixes

* reach requires pion/dtls v3.1.14, which refuses signature-scheme confusion and premature session caching, bounds its handshake cache, and limits the CPU an oversized peer RSA key or repeated client certificate verification costs ([3208651](https://github.com/bbmumford/reach/commit/32086519a4439bef9817af03ce5ca60436f6c99d))

## [0.5.1](https://github.com/bbmumford/reach/compare/v0.5.0...v0.5.1) (2026-12-16)


### Bug Fixes

* NewPerNodeRateLimiter registers its budget without a Mode, so reach builds against a ratelimit that has no such field ([02def77](https://github.com/bbmumford/reach/commit/02def77d632b62f9a331663b7d7c039b7debd226))

## [0.5.0](https://github.com/bbmumford/reach/compare/v0.4.0...v0.5.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* Address.Proto values "udp" and "wss" are no longer written or read; "noise" and "ws" replace them.

### Features

* discoverers name each address's transport by its aether protocol, and readers parse it ([73b7f29](https://github.com/bbmumford/reach/commit/73b7f293455ede40af7de5eb10406c187d716762))


### Bug Fixes

* reach requires aether v0.5.0 and ledger v0.3.0, which name and dial the TLS and WebSocket addresses it publishes ([1f43286](https://github.com/bbmumford/reach/commit/1f43286ff2f221f87f384a4f609150edd2b8b71a))

## [0.4.0](https://github.com/bbmumford/reach/compare/v0.3.0...v0.4.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* the discoverer's NATType and ReachRecord's NATType and NATObserved are removed; read LastNATBehaviour and NATMapping/NATFiltering.

### Bug Fixes

* reach requires aether v0.4.0 and ledger v0.2.0, whose NAT mapping and filtering pair its STUN discoverer and ReachRecord use ([990936e](https://github.com/bbmumford/reach/commit/990936eb3d8601d0b5b9de38d8e8b8f34d533708))
* reach requires golang.org/x/net v0.64.0, whose idna package checks each DNS label's length before converting a hostname, so a long invalid hostname no longer costs unbounded CPU ([308efe8](https://github.com/bbmumford/reach/commit/308efe8ea0ba7971907805947423addc1ed0d2a2))


### Code Refactoring

* the STUN discoverer classifies the mapping with aether.MappingFromBindings, and a reach record carries natMapping and natFiltering ([70fea84](https://github.com/bbmumford/reach/commit/70fea8471145f01523ca1269aa81483d51fa020d))

## [0.3.0](https://github.com/bbmumford/reach/compare/v0.2.0...v0.3.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* ReachRecord.AddressSet and DeltaSchemaFlag are removed; Digest, DigestShort, ApplyDelta and DeltaEntry.Addr take or carry ledger.ReachAddress; DeltaUpdate is removed.

### Bug Fixes

* a reach record publishes one address list, and its deltas, digest and signature are over that list ([77e01ab](https://github.com/bbmumford/reach/commit/77e01ab935e8d0a94730faa8e5c5359d8692b73e))

## [0.2.0](https://github.com/bbmumford/reach/compare/v0.1.0...v0.2.0) (2026-11-30)


### Features

* mDNS discovery runs over the IPv4 multicast group, and a discoverer names its own service type ([e7c51ea](https://github.com/bbmumford/reach/commit/e7c51ea11e7778470ea169eb3756510225a5bb7b))

## [0.1.0](https://github.com/bbmumford/reach/compare/v0.0.14...v0.1.0) (2026-11-28)


### ⚠ BREAKING CHANGES

* ServeVerifyHTTP takes a fourth argument, the authorize function.
* CacheHookConfig.RequireValidSig is removed. A hook verifies by default; set SkipSignatureCheck to apply records that fail verification.
* key the record on its partition and seal private addresses to a group
* JSON field names of the reach records are lowerCamelCase

### Features

* discovery finds candidate dial addresses for mesh peers ([3298a0d](https://github.com/bbmumford/reach/commit/3298a0d48528690796f83fee272dc95a95623d43))


### Bug Fixes

* a NodeID flood leaves a tracked node's budget in place, and PerNodeRateLimiter refuses an untracked NodeID while its map is full ([d76ef45](https://github.com/bbmumford/reach/commit/d76ef45b5825763122bc3b3beae1be77f17e8c39))
* CacheApplyHook's replay guard keeps per-node state for the ReplayWindow its config states ([2f4e836](https://github.com/bbmumford/reach/commit/2f4e836a852a57337eb5c7dad971ec7aa3c5d264))
* Clock stamps records from swarm's HLC, so a remote stamp far ahead no longer drags this node's records ahead of real time ([fa981a3](https://github.com/bbmumford/reach/commit/fa981a3b3d84e6eca86330f997b2636531a085b3))
* go.mod requires aether v0.0.118, ledger v0.1.0, ratelimit v0.1.0, swarm v0.2.0 and whisper v0.0.20, and Go 1.27.4 ([2a85429](https://github.com/bbmumford/reach/commit/2a854297a8f49b314700a8a53210bd32a344555b))
* ICE candidate lines are built with pion/ice/v4, and pion/stun/v3 is raised to v3.1.5 ([77b1a4f](https://github.com/bbmumford/reach/commit/77b1a4fba68e30408b31a1f418851f1162c152ce))
* LadCacheDeltaApplier applies a delta only when the base's own node signed it ([c17b5f2](https://github.com/bbmumford/reach/commit/c17b5f263a5f53542d5b0b72715798c8df483cc5))
* OpenGroup refuses a section whose nonce is not the cipher's length ([9670c09](https://github.com/bbmumford/reach/commit/9670c09982483978529105f4ce0a89a627ca1583))
* PerNodeRateLimiter holds a budget for a bounded number of NodeIDs ([a21f829](https://github.com/bbmumford/reach/commit/a21f82930e3454da1965c32dd5223dafc59535dd))
* publish the record partition under the key ledger reads ([716dc54](https://github.com/bbmumford/reach/commit/716dc543fe596bb53bb2f06551cf3853d00847c2))
* the cache hook verifies a record before charging it and charges rate and replay state to the NodeID the record's key proves, so a forged record can neither spend nor advance another node's budget ([94491ae](https://github.com/bbmumford/reach/commit/94491aef1eadcccb847bb7e7aad956e3eb8760a5))
* the cache hook verifies every record unless SkipSignatureCheck is set, replacing RequireValidSig, whose zero value skipped every check ([91a6fa0](https://github.com/bbmumford/reach/commit/91a6fa00ccecd23ae975ccb21fc3d47a11ce4f6f))
* the CacheApplyHook ledger forwards StreamWithEnd, so a consumer handed the wrapper reads why its stream ended ([a05ddef](https://github.com/bbmumford/reach/commit/a05ddef0bbbd843e11254a636f9c7b0b8b64d6b2))
* the prober stops collecting when its window ends, and dropped close and registration errors say why ([a0a2bea](https://github.com/bbmumford/reach/commit/a0a2bea2251309b1fdb0f812ec2771865fd1d356))
* the verify handler serves only an authorized caller, and DefaultVerifier dials only a public address ([65c3778](https://github.com/bbmumford/reach/commit/65c37784b3eef320541f8d939ece0f5cb9758fc9))
* Verify and VerifyDelta refuse a record whose NodeID is not the NodeID its signing key derives, so a record speaks only for the node whose key signed it ([be7c0d1](https://github.com/bbmumford/reach/commit/be7c0d181124a15bff7bd599e608f7c0e1a890eb))


### Code Refactoring

* JSON field names of the reach records are lowerCamelCase ([2db2a8b](https://github.com/bbmumford/reach/commit/2db2a8be0f538f93870ef2b211cd136cdcc51d45))
* key the record on its partition and seal private addresses to a group ([bf4c7c9](https://github.com/bbmumford/reach/commit/bf4c7c94b1e0e46ab760a702eb6c2c8ce7e7e4f9))
