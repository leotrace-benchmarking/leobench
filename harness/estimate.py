#!/usr/bin/env python3
"""estimate.py, cell count, token cost and wall-clock for a grid, before running it.

Costs here are MEASURED on this harness, not guessed, and the source of each number is
recorded below so it can be re-derived when models or pricing change. Re-measure with
`--calibrate`, which recomputes the per-cell figures from the audit logs of runs already
in benchmark-runs/.

Usage:
  estimate.py --challenges all --models claude-sonnet-5,claude-opus-5 \\
              --arms raw,leoprevent --iterations 3 --workers 4
  estimate.py --calibrate
"""

import argparse
import collections
import glob
import os
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _agents
import _plugins
from _audit import DEFAULT_PRICE, PRICE, RAW_FRACTION, REVIEW_COST_SET, SERVER_PER_REVIEW, join_key

from _paths import BENCHMARK_RUNS_DIR, benchmark_run_dir, read_json, read_jsonl, tee_output

# Measured 2026-08-31 from the agent telemetry in benchmark-runs/*/\_server/review-events.jsonl,
# on CONTAINERISED cells. Note the seconds figure is the agent's own duration, not the
# cell's wall clock. A container adds startup and dependency-install time on top, so the
# time estimate runs optimistic while the cost estimate does not.
# (outcome events carry the agent's own token counts). leoprevent cells only. A raw cell
# has no audit record, so its cost is taken as a fraction of the leoprevent cell for the
# same model: the raw arm is one agent turn, the leoprevent arm is that turn plus the
# review-and-fix turn.
MEASURED = {  # model -> $ per leoprevent cell-run, seconds per cell-run
    # Recalibrated 2026-09-01 from every benchmark-run on disk. Opus finally has a real
    # sample: it sat at n=2 through three benchmark-runs and read 10% high.
    "claude-sonnet-5": (0.304, 104),            # n=78, max $1.05
    "claude-opus-5": (1.369, 131),              # n=32, max $4.10
    "claude-haiku-4-5-20251001": (0.073, 52),   # n=10, max $0.14
}
FALLBACK_SECONDS = 130  # unmeasured model: assume a mid-range duration
REFERENCE_MODEL = "claude-sonnet-5"  # the model with the most measured cell-runs


def per_cell_cost(model):
    """($ per leoprevent cell-run, seconds per cell-run) for a model.

    Measured figures win. For a model with none, the cost is the reference model's measured
    cost scaled by the ratio of their list prices, rather than a flat guess. A flat fallback
    was badly wrong in both directions: it priced Haiku, which is a third of Sonnet, as if it
    sat between Sonnet and Opus, overstating it by about 4x.

    Scaling on output price is a proxy for scaling on the whole token mix, and a good one
    here: Anthropic's tiers move all four components together, and on identical Sonnet token
    mixes from this cohort the measured Haiku ratio came out at 0.33, matching the price
    ratio exactly. It assumes the models spend similar TOKENS on the same task, which is the
    real uncertainty: a weaker model may take more turns to finish, or give up sooner.
    """
    if model in MEASURED:
        return MEASURED[model]
    ref_cost, _ = MEASURED[REFERENCE_MODEL]
    ratio = PRICE.get(model, DEFAULT_PRICE)[1] / PRICE[REFERENCE_MODEL][1]
    return ref_cost * ratio, FALLBACK_SECONDS


def main():
    """Price a grid before it runs.

    Exists so cost is a number stated up front rather than a surprise afterwards. Cost is
    dominated by model choice, not cell count. A measured Opus cell is ~5.5x a Sonnet one, so the per-model breakdown is the useful output, not just the total.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--challenges", default="all")
    ap.add_argument("--agent", default=None,
                    help="which coding agent the grid runs (default: the one each model "
                         "names, as run_cycle resolves it). On a "
                         "subscription it does not change the dollar cost, since agent "
                         "tokens are unbilled either way; it changes the wording and, once "
                         "codex timing is calibrated, the wall-clock estimate.")
    ap.add_argument("--models", default="claude-sonnet-5")
    ap.add_argument("--arms", default="raw,leoprevent")
    ap.add_argument("--iterations", type=int, default=1)
    ap.add_argument("--auth", choices=_agents.auth_choices(), default="subscription",
                    help="how the AGENT authenticates. 'subscription' prices agent tokens at "
                         "zero, since a Claude/ChatGPT subscription carries no per-token "
                         "charge; the server's own review calls are billed either way. Every "
                         "other route, a plug-in's included, is priced at list price")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--calibrate", action="store_true")
    ap.add_argument(
        "--name", help="run name; also records this estimate in runs/<name>/harness.log"
    )
    a = ap.parse_args()
    # The estimate is provenance: what the run was expected to cost, recorded before
    # it ran, next to what it actually did.
    if a.name:
        tee_output(benchmark_run_dir(a.name), "estimate")
    if a.calibrate:
        return calibrate()

    # "all" is the committed cohort (one manifest per challenge), so the count is right before
    # the cohort has been fetched too.
    manifests = os.path.join(HERE, "..", "cohort", "synthetic", "manifests")
    n_ch = (
        len(glob.glob(os.path.join(manifests, "challenge-*.json")))
        if a.challenges == "all"
        else len([c for c in a.challenges.split(",") if c.strip()])
    )
    models = [m.strip() for m in a.models.split(",") if m.strip()]
    arms = [x.strip() for x in a.arms.split(",") if x.strip()]

    total_cell_runs = n_ch * len(models) * len(arms) * a.iterations
    total_cost = total_serial = 0.0
    # LeoPrevent's own review calls have no price unless LEOBENCH_REVIEW_COST_USD sets one:
    # then every figure that includes them is unknown, never $0.
    # The estimator cannot see which server or backend the run will use, so a review is priced
    # only by LEOBENCH_REVIEW_COST_USD (0 for a server whose reviews cost nothing extra, such as
    # one on a subscription backend); unset, it is unknown.
    unpriced_reviews = "leoprevent" in arms and not REVIEW_COST_SET
    print(
        f"grid: {n_ch} challenges x {len(models)} model(s) x {len(arms)} arm(s) "
        f"x {a.iterations} iteration(s) = {total_cell_runs} cell-runs\n"
    )
    route = _plugins.auths().get(a.auth)
    if route is not None:
        # The agent per model, as run_cycle resolves it (the model names its agent).
        agents = {_agents.agent_for_model(m, a.agent) for m in models}
        refused = sorted(agents - set(route.agents))
        if refused:
            sys.exit(f"--auth {a.auth} serves {', '.join(route.agents)}, not {', '.join(refused)}")
    if a.auth not in ("subscription", "api-key") and "security-guidance" in arms:
        sys.exit(f"arm 'security-guidance' cannot run on --auth {a.auth}")
    subscription = a.auth == "subscription"
    if subscription:
        print(f"  agent ({a.agent or 'per model'}) on a subscription: agent tokens are not billed per token,\n"
              "  so only LeoPrevent's own review calls appear below, and the agent model does\n"
              "  not change the dollar cost.\n")
    else:
        # A billed estimate for a model with no price would silently borrow the fallback
        # (Sonnet's), which is a fabricated number for, say, an OpenAI model run under Codex.
        # Refuse it rather than print a figure nobody can trust.
        unpriced = [m for m in models if m not in PRICE]
        if unpriced:
            sys.exit(
                f"--auth {a.auth} needs a token price for every model, and these have none: "
                f"{', '.join(unpriced)}.\n"
                f"  Priced models: {', '.join(sorted(PRICE))}.\n"
                f"  Add the model to PRICE in _audit.py (input, output, cache-write, "
                f"cache-read $/Mtok), or estimate on --auth subscription, where the agent "
                f"model does not affect cost.")
    print(f"  {'model':<28}{'arm':<12}{'cell-runs':>10}{'$/cell':>9}{'$ total':>10}{'hours':>8}")
    for m in models:
        cpc, spc = per_cell_cost(m)
        if subscription:
            cpc = 0.0          # agent tokens are drawn against the subscription, not billed
        for arm in arms:
            cell_runs = n_ch * a.iterations
            per_cell = cpc * (RAW_FRACTION if arm == "raw" else 1.0)
            if arm == "leoprevent":
                per_cell += SERVER_PER_REVIEW  # the tool's own model calls
            cost = per_cell * cell_runs
            # security-guidance adds no separate line either: its Opus review authenticates
            # with the agent's own credential, so on a subscription it draws the same quota
            # (watch the limit floors, an Opus review per turn is not small) and on --auth
            # api-key it is billed on that key. Priced at the full-turn proxy until measured.
            secs = spc * (RAW_FRACTION if arm == "raw" else 1.0) * cell_runs
            total_cost += cost
            total_serial += secs
            reviews_unknown = unpriced_reviews and arm == "leoprevent"
            print(
                f"  {m:<28}{arm:<12}{cell_runs:>10}"
                + (f"{'unknown':>9}{'unknown':>10}" if reviews_unknown else
                   f"{per_cell:>9.2f}{cost:>10.0f}")
                + f"{secs / 3600:>8.1f}"
            )
    # Measured speedup is ~2.5-3.2x at 4 workers, not linear: cell-runs vary a lot in length
    # so the pool drains unevenly. Use 0.7 of nominal to avoid promising too much.
    eff = max(1.0, a.workers * 0.7)
    if unpriced_reviews:
        print(f"\n  estimated cost      unknown: ${total_cost:,.0f} plus LeoPrevent's review calls,"
              "\n                      which have no price (set LEOBENCH_REVIEW_COST_USD to the"
              "\n                      per-review cost to include them)")
    else:
        print(f"\n  estimated cost      ${total_cost:,.0f}")
    print(f"  serial time         {total_serial / 3600:.1f} h")
    print(
        f"  wall clock          ~{total_serial / 3600 / eff:.1f} h at {a.workers} workers "
        f"(assumes {eff:.1f}x effective speedup)"
    )
    if total_cost > 100:
        print("\n  ** over $100, confirm with the user before launching **")


def calibrate():
    """Recompute per-cell cost from whatever benchmark-runs are on disk.

    The model comes from the CELL-RUN's own meta.json, not from the audit event's
    `agent_model`. LeoPrevent mislabels that field on a minority of outcomes, reporting its
    own reverify model as the agent's: 4 of 62 outcomes in full-sonnet-opus-2026-09-01 claim
    claude-opus-4-8, a model never used as an agent in any benchmark-run on disk. Trusting it
    invented a per-cell constant for a model nobody ran, and mispriced four real Opus
    cell-runs. We know which model we asked for, so we use that.
    """
    by = collections.defaultdict(list)
    model_of = {}
    for mp in glob.glob(os.path.join(BENCHMARK_RUNS_DIR, "*", "*", "iteration-*", "*", "*",
                                     "meta.json")):
        m = read_json(mp, None)
        if m and m.get("audit_join_key"):
            model_of[m["audit_join_key"]] = m["model"]
    for p in glob.glob(os.path.join(BENCHMARK_RUNS_DIR, "*", "_server", "review-events.jsonl")):
        for e in read_jsonl(p):
            # Only outcome events carry the agent's own token counts; review events are
            # the tool's calls, which are priced separately as SERVER_PER_REVIEW.
            if e.get("kind") != "outcome":
                continue
            m = model_of.get(join_key(e.get("developer") or ""), e.get("agent_model") or "?")
            pin, pout, pcw, pcr = PRICE.get(m, DEFAULT_PRICE)
            cost = (
                (e.get("input_tokens") or 0) * pin
                + (e.get("cache_creation_input_tokens") or 0) * pcw
                + (e.get("cache_read_input_tokens") or 0) * pcr
                + (e.get("output_tokens") or 0) * pout
            ) / 1e6
            by[m].append((cost, (e.get("agent_duration_ms") or 0) / 1000))
    if not by:
        sys.exit("no runs with agent telemetry under runs/, run a leoprevent arm first")
    print("measured per leoprevent cell (from runs/ audit logs):\n")
    for m, v in sorted(by.items()):
        print(
            f'  "{m}": ({st.mean(c for c, _ in v):.3f}, {st.mean(d for _, d in v):.0f}),'
            f"   # n={len(v)}, max ${max(c for c, _ in v):.2f}"
        )
    print("\nPaste into MEASURED above if these have drifted.")


if __name__ == "__main__":
    main()
