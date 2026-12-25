---
name: algevm-neuro-symbolic
description: Use when auditing a Solidity/EVM protocol with algevm, alone or as a swarm. Covers how to turn bytecode anomalies into your own conjectures, test them with the engine, and report only findings that pass the receipt and V14 steering gates.
---

# Auditing with algevm

You choose the questions. The engine answers them exactly. An audit needs both: your guess is not a finding until the engine confirms it, and engine output is not a finding until you can explain it.

Two ways of working fail:

- **Reading Solidity first.** You find what every other reader finds, then use the engine to agree with yourself.
- **Running every module.** You get a pile of receipts and no idea what they mean. More calls do not make up for a missing question.

## The loop

Repeat this for each seam. Look up calls in [REFERENCE.md](REFERENCE.md) when you need them.

1. **Observe.** Run discovery, then read `algevm_engine_anomalies.json` and lift the functions involved. Do not open the source yet.
2. **Explain.** Say what quantity the contracts are trying to conserve and which functions move it. Register that as a `ConservationSpec`.
3. **Ask something the engine did not.** Combine anomalies, follow a value into a function that was not flagged, or question why a guard is enough. Re-running an anomaly's own functions does not count.
4. **Commit before you look.** Call `propose_conjecture` with:
   - `targets`: the functions involved, as `Contract.fn(args)`. Lift each one.
   - `prediction`: the specific result you expect, such as "SAT when supply is 1 and assets exceed 1e18".
   - `kill_condition`: the result that would make you drop the idea.
5. **Test it.** Pick the one engine call that could prove you wrong, and say why it can. Then run it.
6. **Update.** Compare the result with your prediction and call `record_conjecture_verdict`, citing the receipts. If you were wrong, write down what you had misunderstood and use that for the next conjecture. If you were right, attack the assumption you relied on most with `challenge_safe_assumption`.

Example: discovery flags `deposit` for rounding and `redeem` for a swallowed call. Testing each one again repeats the engine. Asking whether a deposit's rounding error survives a redeem whose fee call failed is a new question, because it depends on both.

Open the source after step 4 to understand names and intent. If source and bytecode disagree, trust the bytecode.

## When to stop

- **`UNKNOWN` or a timeout is not "safe".** Simplify the question, split it, or widen to another engine primitive.
- **`UNSAT` covers only the narrow model you gave the solver — NEVER protocol cleanliness.** Declaring a seam or protocol `"clean"`, `"safe"`, `"bug-free"`, or `PROVED_SOUND` is **forbidden** (`V14_CLEANLINESS_CLAIM_FORBIDDEN`). Bounded `UNSAT` (`HYPOTHESIS_UNSAT_IN_MODEL`) is a symptom of a narrow conjecture, missing external dependency, or low depth — treat it as a search blindspot, immediately run `challenge_safe_assumption(!A)`, and pivot wider/deeper (cross-contract holonomy, real external deps, depth `k >= 3` compositions, read-only reentrancy, utilization shocks, Groebner/2-adic/spectral checks).
- **"Not found" covers only what you sampled.** Every negative receipt lists each axis (time, instance, item, caller, market, ordering, chain) and names the ones nobody varied. While any axis is unsampled the absence is `UNDERSAMPLED`. Pick the unsampled axis most likely to change the answer and test it next. If the condition can vary in a way the list misses, add it with `register_axis`. Pass `coverage=[AxisCoverage(...)]` only for axes you really varied, and give the source of each count in `basis`.
- **Never fabricate or inflate a weak lead either.** If your search budget genuinely exhausts without a verified break, close with `UNRESOLVED_SEARCH_BOUNDARY` and explicitly state the model bounds, unmodeled external contracts, un-lifted functions, and untested couplings where a bug could still live.
- **If you are choosing a call to get a receipt, stop** and go back to step 3.

## What counts as a finding

All of these must hold:

- An unprivileged caller can trigger it. Admin, owner, keeper and counterparty-only setups do not count.
- It replays exactly on the local EVM with real contract dependencies, not mocks.
- A live instance meets the exploit condition. `ARMING_NOT_EVALUATED` means nobody has checked; nonzero storage is not evidence.
- If arming is a function of time or a keeper cadence (a window that opens and closes), one block cannot decide it. A single cold read is `ARMING_UNDERSAMPLED`, never "latent" or clean. Mine the arming onsets from historical logs (`cadence_from_logs`) and report the recurring `PERIODICALLY_ARMED_CADENCE` with its period, window and duty cycle. A schedule that has since stopped does not count as live. Logs from one contract that serves several tokens are mixed together, so check each token's cadence separately.
- The profit or loss is material after gas, fees and liquidity.
- It is not just a known bug pattern with extra maths. Check `mdl_sentence` and prior audits.
- You can explain the cause in plain words and name the smallest fix.

## Boundaries

- Live chains are read-only. Never broadcast a transaction. Replay locally with `fork_url=None`.
- Load real bytecode. Empty `contracts={}` is rejected.
- After a run, save lessons with `algevm-learn`.

## The gate

Run `python -m algevm gate --manifold <DIR>`. The V14 check blocks a run when:

| Code | Meaning |
|---|---|
| `V14_NO_ENGINE_DISCOVERY` | Discovery never ran |
| `V14_CONJECTURE_BEFORE_ENGINE` | A conjecture was posed before discovery |
| `V14_NO_STEERING` | A seam mathematician closed no conjecture of their own with later evidence |
| `V14_CONJECTURE_REWRITTEN` | The statement, targets, prediction or kill condition changed after sealing |
| `V14_FINDING_WITHOUT_CONJECTURE` | A payable witness is not cited by a conjecture posed before it |
| `V14_CLEANLINESS_CLAIM_FORBIDDEN` | Any `PROVED_SOUND`, `CLEAN`, `SAFE`, or `fast_kill` receipt claiming no bugs |
| `V14_UNSCOPED_ABSENCE` | A negative receipt does not state which axes it left unsampled |
| `V14_LAZY_UNSAT_WITHOUT_PIVOT` | A worker exited with 0 breaches after bounded UNSAT without both `!A` challenge and a wider/deeper pivot conjecture |

`undersampled_absences` in the gate output lists the axes still open. It does not block the run, but report them with your results.

The gate checks order and links. It cannot tell whether your reasoning is good, so passing it is the minimum and not the goal. Never write a conjecture or receipt just to satisfy it.
