# Artifact retention: the `latest` exemption's teeth are against age, not keep-last

Recorded 2026-12-08 during the A3 artifact-retention follow-on
(branch `pax/bunker-followons-20261208`).

Retention ranks a name's versions by recording order (highest
artifact id = newest). Uploads move the `latest` pointer in the
same transaction that records the artifact, so the pointer's
target is always the newest recorded version of its name —
always rank 1. The retention rule "never prune the artifact the
`latest` pointer names" therefore never fires against the
keep-last dimension: rank 1 is kept by the dimension itself.

The exemption's real teeth are against the max-age dimension:
a current release that is simply old (the normal case for a
stable artifact) would be age-eligible without it. The
exemption also guards the invariant if pointer semantics ever
change (e.g. a future operator-set pointer): retention reads
the pointer as data, not as an assumption about rank.

Do not "simplify" the exemption away as redundant — the age
dimension is exactly where it earns its keep.
