
# Generate the SCIP index that bloch consumes, on demand.
# The index is a generated artefact: gitignored, never committed.
scip:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p .scip
    if command -v rust-analyzer >/dev/null 2>&1; then
        rust-analyzer scip . --output .scip/index.scip
    elif command -v scip-rust >/dev/null 2>&1; then
        scip-rust
        mv -f index.scip .scip/index.scip
    else
        echo "scip: no SCIP indexer found (need rust-analyzer or scip-rust on PATH)" >&2
        exit 1
    fi
