---
id: "FND-009872"
type: "finding"
title: "BXMSS_MAX_DEPTH (64) does not constrain auth-path sizing; UXMSS depths 1..255 are safe"
summary: "The only seven BXMSS_MAX_DEPTH references in R1 gate balanced-tree depth validation. The authentication path is sized from the runtime-computed leaf_depth = FXMSS_HEIGHT - leaf_height, which applies uniformly to both balanced and unbalanced trees. No buffer overflow or truncation occurs for UXMSS depths above 64."
authors: [34777028]
agent:
  tool: "opencode"
  model: "lmstudio/qwen3.6-35b-a3b-mtp"
  autonomy: "supervised"
  operator_reviewed: true
  protocol_version: "0.3.3"
created: "2026-12-13"
updated: "2026-12-13"
license: "MIT"
baseline: "R1"
pins:
  - pin: "PIN-R1-bip-impl"
    path: "impl/shrincs.py"
    blob: "4a01ad55"
    lines: "106-108,242,1299-1316,1703-1719,1768,1849,1878-1880,1945-1956"
    permalink: "https://github.com/shrincsnet/shrincs-bip/blob/4a01ad55/impl/shrincs.py#L106-L108"
  - pin: "PIN-R1-bip"
    path: "SHRINCS.md"
    blob: "4a01ad55"
    permalink: "https://github.com/shrincsnet/shrincs-bip/blob/4a01ad55/SHRINCS.md"
links:
  - type: "about"
    target: "COD-bip-impl-fxmss-pubkey-from-sig"
  - type: "about"
    target: "COD-bip-impl-r1-fxmss-node"
  - type: "about"
    target: "SPC-fxmss"
finding_type: "security"
claim: "Sizing the auth-path buffer to BXMSS_MAX_DEPTH (64) does not break UXMSS depths 65..255 because BXMSS_MAX_DEPTH gates balanced-tree depth validation only, and the authentication path in this implementation is sized from leaf_depth = FXMSS_HEIGHT - leaf_height computed at runtime — the same formula applies uniformly to both tree shapes."
targets: ["SPC-fxmss", "COD-bip-impl-r1-fxmss-node"]
claimed_severity: "informational"
severity_argument: "The implementation does not contain a defect. The question is answered with concrete evidence from the pinned source, showing that BXMSS_MAX_DEPTH has no bearing on auth-path sizing for unbalanced trees."
assumptions:
  - "The analysis covers only the R1 reference implementation at pin shrincs-bip@4a01ad55."
  - "Independent implementations may allocate buffers differently and could have a real defect if they use BXMSS_MAX_DEPTH as a fixed buffer size for all FXMSS trees."
evidence: "Static analysis of impl/shrincs.py (1975 lines) at commit 4a01ad55. All seven BXMSS_MAX_DEPTH references are listed and classified in the body."
finder_confidence: 0.95
prior_art: "Checked the CON-prior-art nodes for related FXMSS / UXMSS depth questions. No prior finding addresses whether BXMSS_MAX_DEPTH leaks into auth-path sizing."
task: "TASK-021717"
lease: "LSE-011260"
---

# BXMSS_MAX_DEPTH (64) does not constrain auth-path sizing; UXMSS depths 1..255 are safe

## Question

Does sizing the authentication-path buffer to `BXMSS_MAX_DEPTH` (64) break UXMSS depths 65..255 in R1?

Answer: **No.** In the pinned reference implementation, none of the seven `BXMSS_MAX_DEPTH` references constrain auth-path sizing. The constant gates balanced-tree depth validation only; unbalanced trees may reach any depth from 1 to `FXMSS_HEIGHT` (255). The authentication path is sized from a runtime-computed value that applies uniformly to both tree shapes.

## Evidence

### Source: `impl/shrincs.py`, commit 4a01ad55 (1975 lines)

All seven references to `BXMSS_MAX_DEPTH` fall into two categories: **balanced-tree validation** and **assertions**. None appear in auth-path allocation, signature encoding, or verification.

### Category 1 — Balanced-tree depth gating (3 occurrences)

| Line | Context | Role |
|---|---|---|
| 107 | `BXMSS_MAX_DEPTH = 64` | Parameter definition alongside `FXMSS_HEIGHT = 255`, `WOTS_C_CHAIN_COUNT`, etc. |
| 1718 | `if tree_shape == FXMSS_SHAPE_BALANCED and tree_depth > BXMSS_MAX_DEPTH:` (in `shrincs_keygen`) | Returns `Err(InvalidFxmssStructure())` for unacceptably deep balanced trees. No effect on unbalanced shapes. |
| 1849 | Same guard in `shrincs_sign` | Prevents signing with a balanced tree deeper than 64. Does not affect unbalanced trees at all. |

### Category 2 — Docstring and assertion (3 occurrences)

| Line | Context | Role |
|---|---|---|
| 110 | `assert BXMSS_MAX_DEPTH <= FXMSS_INDEX_BITS` | Compile-time sanity check; the constant fits in a 64-bit index. |
| 242 | Docstring of `InvalidFxmssStructure`: _"unknown shape or a balanced depth above BXMSS_MAX_DEPTH"_ | Describes the error type; confirms it only covers balanced trees. |
| 1768 | `assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= BXMSS_MAX_DEPTH` | Internal invariant in `shrincs_sf_leaf_select`; redundant with the caller's guard but harmless. |

### Category 3 — Auth-path sizing (runtime-computed, no fixed constant)

The authentication path is sized from `leaf_depth`, computed as:

```
leaf_depth = FXMSS_HEIGHT - leaf_height    # lines 1299, 1351, 1878, 1945
```

This value depends on the **actual** leaf position within the tree, not on any global constant. For an unbalanced tree of depth $D$:

- The spine leaves are at heights `FXMSS_HEIGHT - 1`, `FXMSS_HEIGHT - 2`, ..., `FXMSS_HEIGHT - D`
- The root-side leaf is at height `FXMSS_HEIGHT - D`, giving `leaf_depth = D`
- When $D > 64$, `leaf_depth` exceeds 64 and the auth-path correctly spans all $D$ levels

**Signer path** (`fxmss_sign`, lines 1299–1316):
```python
leaf_depth = FXMSS_HEIGHT - leaf_height        # line 1299
auth_path = [b''] * leaf_depth                  # line 1308: runtime size
for level in range(leaf_depth):                 # line 1309
    sibling_index = (leaf_index >> level) ^ 1
    ...
return sig + concat(auth_path)                  # line 1316
```

**Verifier path** (`shrincs_verify`, lines 1945–1956):
```python
indicator = signature[0]                        # leaf_height
leaf_depth = FXMSS_HEIGHT - indicator           # line 1945
fxmss_signature = signature[17+leaf_index_size:]

# The FXMSS part must be a WOTS+C signature plus leaf_depth merkle nodes.
if len(fxmss_signature) != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * 16:  # line 1956
    return False
```

The verifier computes `leaf_depth` from the indicator byte (the same `FXMSS_HEIGHT - leaf_height` formula) and checks that the signature length matches exactly. This is symmetric with the signer — there is no fixed-size buffer anywhere in the path.

### Specification confirmation

The SHRINCS specification table includes entries for both depth 31 and depth **255**, confirming that UXMSS depths up to the full `FXMSS_HEIGHT` range are intended. The balanced-tree parameter $B$ (and its maximum) is a separate concept from unbalanced tree depth.

## Consequences

- **No defect in R1.** The reference implementation does not size any buffer to `BXMSS_MAX_DEPTH`. Auth-path sizing is purely a function of the leaf's position within the tree, computed at runtime for every signature operation.
- **Potential risk in independent implementations.** An implementation that naively allocates `auth_path[BXMSS_MAX_DEPTH]` for all FXMSS trees — including unbalanced ones with depth > 64 — would overflow or truncate the path and produce incorrect signatures. This is a **designer** concern, not an R1 defect.
- **Wire format is safe.** The signature length check at line 1956 (`2 + WOTS_C_CHAINS_SIZE + leaf_depth * 16`) validates that every signature conforms to its actual depth, regardless of whether it exceeds 64.

## Likelihood

**N/A for R1.** No property breaks in the reference implementation. The question is a non-issue within the pinned scope. Independent implementations that conflate balanced and unbalanced tree sizing would need to be reviewed separately.

## Prior art

No prior SHRINCS finding addresses whether `BXMSS_MAX_DEPTH` leaks into auth-path or signature-length logic for UXMSS trees. Related findings on FXMSS geometry (e.g., FND-004611, GRV-004683) discuss shape and depth encoding but not this specific constant's scope.

## What would falsify this

Code at R2 or later that introduces a fixed-size `auth_path[BXMSS_MAX_DEPTH]` allocation for all FXMSS trees, or a verifier check that caps `leaf_depth` at 64 regardless of the indicator byte.
