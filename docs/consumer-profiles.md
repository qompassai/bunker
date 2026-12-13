# Consumer profiles — wiring a fleet machine to bunker

How a machine consumes the estate bunker cache: as a Nix
substituter for binary paths, and (for artefact consumers)
through the `bunker` client's verified pull. The production
cache of record is **`qompass`** on `bunker.qompass.ai`.

> Landing note (2026-12-12): this document is written and
> staged beside the bunker readiness record. Its landing
> into this repo's `docs/` (signed commit from the primo
> mirror, git-SSH push, read-back) was blocked by primo's
> root filesystem reaching 0 bytes free during the
> deployment lane — an environment blocker, not a content
> one. The landing act is mechanical once primo has disk.

## The one law

**Only the cache's classical public key ever goes into
`trusted-public-keys`.** Every narinfo bunker serves is
triple-signed — the cache's classical (Ed25519) key, the
server hybrid key (`qompass-bunker-1`), and the server
SPHINCS+ key (`qompass-bunker-sphincs-1`) — but stock Nix
verifies Ed25519 signatures only. The hybrid and SPHINCS+
signatures are additive PQ arms for bunker-aware verifiers;
putting the hybrid key in a Nix trusted set does not add
verification — stock Nix rejects it as not a valid key
(proven by the readiness rig's poison control, and again
against the live service).

Production cache `qompass` classical public key (public
material, safe to publish):

```
qompass:xistnY/kUzUl00IqXKfOrdxUWfLRqIbY4ml/AtiC+aI=
```

## The easy route — `bunker use`

With the `bunker` client installed and a server configured
(`~/.config/bunker/config.toml`), one command wires a
machine:

```
bunker use <server>:qompass
```

`bunker use` writes the cache's substituter URL and its
**classical** public key into the machine's Nix
configuration (and manages the netrc entry for token'd
caches). It deliberately does not write the hybrid key.
Verified against the live service in the deployment rig
(leg S10: substituter + classical key written, hybrid key
absent).

## Manual nix.conf fragments

Endpoint (once DNS is live): `https://bunker.qompass.ai/qompass`.
Until DNS exists, the same fragments work with the box's
direct address or an SSH-tunnelled localhost endpoint
substituted — the cache name and key do not change.

### Prebuilt (default fleet profile)

Substitute from bunker alongside cache.nixos.org; fall back
to building what neither has.

```
extra-substituters = https://bunker.qompass.ai/qompass
extra-trusted-public-keys = qompass:xistnY/kUzUl00IqXKfOrdxUWfLRqIbY4ml/AtiC+aI=
```

### Source-only (never substitute from bunker)

Do not add the substituter at all. A machine that must
build everything itself simply omits both lines; no
negative configuration is needed or offered.

### Prebuilt-only (bunker or fail)

```
substituters = https://bunker.qompass.ai/qompass
trusted-public-keys = qompass:xistnY/kUzUl00IqXKfOrdxUWfLRqIbY4ml/AtiC+aI=
require-sigs = true
```

Under this profile a path that bunker does not carry is a
hard failure, not a build. Use it only on machines whose
role forbids local builds.

## Artefact consumers

Artefacts (non-store files with provenance) are pulled
through the client, which verifies both signature arms
fail-closed before writing anything:

```
bunker artifact pull <server>:qompass <name>[@<version>]
```

A tampered signature in the server's database makes the
pull refuse and write nothing (proven against the live
service, rig leg S7c/S7d).

## Tokens

The production cache is public for reads: substitution and
public artefact pulls need no token. Pushing requires a
publisher token; cache administration an operator token.
Tokens are issued on the host with
`bunkeradm make-token` and live in file custody on the
host — never in this document, never in a repo.
