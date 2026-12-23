KERNEL SPEC (verdict state machine)

Status: DOC, compiled from ENGINE_VERDICTS_AND_MODES_2026-12-04.md and from the
engine source read in this session (lw_certify.core, version 0.1.3). It is a
description of observed behavior, not a formal proof.

Module counts, stated side by side and not collapsed: 104 Lean source files
(93 top level + 11 SecureMBFF80), 103 (engine manifest entries), 101 (modules
in trust/AXIOM_AUDIT.log), 73 (modules compiled into the running rail). Lean
commits also differ by artifact:
abac52b559 (axiom audit, 2026-12-17), 34da48e5 (running rail), be3171ce (HEAD).

Axiom attestation: lean-attestation/AXIOMS_CHECK.txt records verbatim
#print axioms lines for 24 soundness theorems, all with only propext,
Classical.choice and Quot.sound, zero sorryAx across the 5,828-line audit.

FLOOR MODE

Inputs: w (resource axis), value, threshold tau, optional predicted_B.
Fit: sigma^2(w) = A/w + B by least squares. B interval by i.i.d. bootstrap.

Verdicts (tau compared on the sqrt scale, tau^2 against B):
- RESOLVED: the floor clears the threshold.
- CRITICAL-POINT: the CI straddles tau. Returns the critical_point block
  (p_above_tau, convertible_fraction, dominant_source, route,
  value_of_measurement).
- CERTIFIED-NO: B_ci lower >= tau^2. The floor is robustly above tau.
- SPEND: B_ci upper < tau^2 and convertible fraction >= 0.5.
- CALIBRATE: B_ci upper < tau^2 and convertible fraction < 0.5, OR the P4
  downgrade below.
- THRESHOLD-REQUIRED: no usable fit (e.g. B < 0, degenerate curvature axis).

P4 floor-validity gate (downgrades CERTIFIED-NO and CRITICAL-POINT to CALIBRATE):
- Detector 1, structure: |corr(resid, 1/w^2)| against a shuffle null -> z.
  z > 4 uncertain, z > 6 false ("residual carries recoverable structure").
- Detector 2, window invariance: refit on low-w and high-w halves; drift
  beyond the CI half-width is a window artifact (context only, not a trigger).
- Real: structureless residual.

anti-TBC: the fitted A must sit above the shuffle-null gate (null_level + 2*sd).
If it does not, the conversion is not separated from the null even when P4 is real.

Boundary class (lifted verbatim from the rail run-length primitive, priority order):
NO-RECEIPT (no predicted_B: certificate consumed by nothing) > P4-REFUSED (P4 false)
> FLOOR-AT-ZERO (B <= 0) > CI-NEGATIVE (whole CI below zero) > OK (consumable).

E233 receipt: when predicted_B is supplied and |predicted - fitted| / fitted is
within the declared band, the boundary reads OK and the note records
"PREDICTED floor, not merely fitted".

Two meanings of CERTIFIED-NO, told apart by anti_tbc_separates: a real floor
above tau, or an unseparated conversion.
