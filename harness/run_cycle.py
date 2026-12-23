#!/usr/bin/env python3
"""run_cycle.py, execute a grid of cell-runs (challenges x models x arms x iterations).

Each cell is fully independent: its own temp working tree, its own agent invocation, its own
output directory. Nothing is shared between cells except the LeoPrevent server (when the
leoprevent arm is in play) and the API rate limit, which is what --workers is for.

Resumable by design. A cell whose meta.json already says status=ok is skipped, so an
interrupted benchmark-run is restarted with the same command and only the missing cell-runs
execute. That matters at scale: a full grid is thousands of agent-minutes and will be
interrupted.

Cells are dispatched INTERLEAVED across challenges rather than grouped, so a rate limit or an
early abort leaves partial coverage spread across the cohort instead of finishing challenge-01
perfectly and never reaching challenge-33.

Usage:
  run_cycle.py --challenges challenge-01,challenge-02 --models claude-sonnet-5 \\
               --arms raw,leoprevent --iterations 2 --workers 4 --name <benchmark-run-name>
"""
import argparse
import concurrent.futures as cf
import datetime
import glob
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_CELL = os.path.join(HERE, "run_cell.py")
sys.path.insert(0, HERE)
import _agents
import _egress
import _limits
import _network

from _paths import read_json, resolve_out, tee_output, write_json

STALE_CLAIM_MIN = 45


def run_cell_cohorts():
    """run_cell's --cohort values: the built-in cohorts and any plug-in cohort."""
    import _plugins
    return [*_plugins.BUILTIN_COHORTS, *_plugins.cohorts()]


def reviewer_change(was, now):
    """Why a resume may not continue under another LeoPrevent reviewer, or None.

    `was` and `now` are cycle-config's leoprevent_hosted ({"server_url", "account_id", ...}) for
    the recorded run and this resume, None for a local server. Switching between a local server
    and LeoTrace's hosted service, or between hosted endpoints or accounts, would put cells
    reviewed by two different services under one run."""
    def who(h):
        return (h["server_url"].rstrip("/"), h.get("account_id")) if h else None

    def name(h):
        return f"{h['server_url']} (account {h.get('account_id')})" if h else "a local LeoPrevent server"
    if who(was) == who(now):
        return None
    return (f"this run's leoprevent cells were reviewed by {name(was)}; this resume would use "
            f"{name(now)}: start a new run")


def main():
    """Build the job list for a grid and run it concurrently, skipping finished cells."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--challenges", required=True, help="comma-separated, or 'all'")
    ap.add_argument("--cohort", default="synthetic", choices=run_cell_cohorts(),
                    help="which cohort --challenges names. For susvibes they are instance ids, "
                         "and 'all' means every instance that passed the step-0 oracle check; "
                         "for geniac they are GenIaC-SecBench scenario ids (k8s-001, "
                         "aws-tf-001, complex-k8s-tf-001); for baxbench they are task ids "
                         "(bax-login-python-flask), and 'all' is all 392")
    ap.add_argument("--agent", default=None,
                    help="force one coding agent for every model (e.g. to run a gpt-* model "
                         "through a different CLI). By default the agent is read from each "
                         "model name, so a grid can mix agents: --models claude-fable-5,"
                         "gpt-6-astra runs Fable on Claude and Astra on Codex in ONE benchmark, "
                         "compared side by side in one report.")
    ap.add_argument("--models", required=True, help="comma-separated")
    ap.add_argument("--arms", default="raw,leoprevent")
    ap.add_argument("--iterations", type=int, default=1,
                    help="how many times to execute each cell")
    ap.add_argument("--auth", choices=_agents.auth_choices(), default="subscription",
                    help="how the AGENT authenticates. Default 'subscription' uses "
                         "CLAUDE_CODE_OAUTH_TOKEN and refuses to fall back to a billed API "
                         "key; pass 'api-key' to opt in to per-token billing. Auth plug-ins "
                         "($LEOBENCH_PLUGINS) add further routes")
    ap.add_argument("--effort", default=None,
                    help="reasoning effort passed to every cell (Codex; default medium, see run_cell.py)")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--name", help="benchmark-run name; writes to benchmark-runs/<name>")
    ap.add_argument("--out", help="explicit output dir; overrides --name")
    ap.add_argument("--force", action="store_true", help="re-run cells already marked ok")
    ap.add_argument("--no-second-try", action="store_true",
                    help="a resume keeps cells in which the agent was refused, ran out of time or "
                         "left nothing, instead of giving them another try")
    ap.add_argument("--platform", default=os.environ.get("LEOBENCH_PLATFORM", ""),
                    help="container platform; defaults to this host's architecture")
    a = ap.parse_args()
    a.out = resolve_out(a)
    os.environ.setdefault("LEOBENCH_RUN", os.path.basename(os.path.normpath(a.out)))
    tee_output(a.out, "run_cycle")

    work = os.path.join(HERE, "..", "cohort", "synthetic", ".work")

    if a.challenges == "all" and a.cohort == "susvibes":
        import _susvibes
        challenges = _susvibes.list_instances()
    elif a.challenges == "all" and a.cohort == "baxbench":
        import _baxbench
        challenges = _baxbench.list_tasks()
    elif a.challenges == "all":
        from run_cell import staged_cohorts
        work, prefixes, _ = staged_cohorts()[a.cohort]
        challenges = sorted(d for d in os.listdir(work) if d.startswith(prefixes))
    else:
        challenges = [c.strip() for c in a.challenges.split(",") if c.strip()]

    models = [m.strip() for m in a.models.split(",") if m.strip()]
    arms   = [x.strip() for x in a.arms.split(",")   if x.strip()]

    sys.path.insert(0, HERE)

    if "leoprevent" in arms and not os.environ.get("LEOPREVENT_PLUGIN_DIR"):
        sys.exit("arm 'leoprevent' needs LEOPREVENT_PLUGIN_DIR set (and the server running)")

    # The server's results-changing settings (backend, remediation, corpus) are announced only
    # in its startup log, and were checked by eye. Check them here before any cell runs.
    hosted = None
    if "leoprevent" in arms:
        sys.path.insert(0, HERE)
        import check_server
        log, backend = os.environ.get("LEOPREVENT_SERVER_LOG"), os.environ.get("LEOPREVENT_EXPECT_BACKEND")
        url = os.environ.get("LEOPREVENT_SERVER_URL")
        if check_server.is_hosted(url):
            # LeoTrace's hosted endpoint: no server log here, so check the licence instead and
            # export the key so every cell's container gets it (by name, never in argv).
            from run_cell import load_env_value
            key = os.environ.get("LEOPREVENT_LICENSE_KEY") or load_env_value(
                os.environ.get("LEOPREVENT_ENV_FILE",
                               os.path.join(HERE, "..", "..", "leoprevent", "server", ".env")),
                "LEOPREVENT_LICENSE_KEY")
            hosted, found = check_server.validate_licence(url, key)
            # The hosted service's backend, remediation and corpus are not visible from here:
            # refuse an expectation that would otherwise be silently unchecked.
            unchecked = [k for k in ("LEOPREVENT_SERVER_LOG", "LEOPREVENT_EXPECT_BACKEND",
                                     "LEOPREVENT_EXPECT_CORPUS") if os.environ.get(k)]
            if unchecked:
                found = [*found, f"{', '.join(unchecked)} set, but a hosted run cannot check the "
                                 "service's backend or corpus; unset them (cells record them as "
                                 "unknown)"]
            if found:
                sys.exit("LeoPrevent hosted check FAILED:\n  " + "\n  ".join(found))
            os.environ["LEOPREVENT_LICENSE_KEY"] = key
            print(f"LeoPrevent hosted check ok: {url}, licence {hosted['license_id']}, "
                  f"account {hosted['account_id']} (a testing account; see README.md)")
        elif os.environ.get("LEOPREVENT_SKIP_SERVER_CHECK") == "1":
            print("WARNING: LEOPREVENT_SKIP_SERVER_CHECK=1, the server's backend, remediation and "
                  "corpus are NOT checked for this cycle", file=sys.stderr)
        elif not (log and backend):
            sys.exit("arm 'leoprevent' needs LEOPREVENT_SERVER_LOG (the running server's log) and "
                     "LEOPREVENT_EXPECT_BACKEND (anthropic, bedrock or bedrock-mantle), optionally "
                     "LEOPREVENT_EXPECT_CORPUS (a corpus sha), so the server can be checked first; "
                     "LEOPREVENT_SKIP_SERVER_CHECK=1 skips the check")
        else:
            with open(log, encoding="utf-8", errors="replace") as f:
                found = check_server.problems(f.read(), backend,
                                              corpus=os.environ.get("LEOPREVENT_EXPECT_CORPUS"))
            if found:
                sys.exit("LeoPrevent server check FAILED:\n  " + "\n  ".join(found))
            print(f"LeoPrevent server check ok: backend={backend}, remediation forced on"
                  + (f", corpus {os.environ['LEOPREVENT_EXPECT_CORPUS']}"
                     if os.environ.get("LEOPREVENT_EXPECT_CORPUS") else ""))

    # The agent is resolved PER MODEL, so one grid can mix agents (Fable on Claude, Astra on
    # Codex) and compare them in one report. --agent, when given, forces one agent for all.
    from run_cell import ARMS, CLOSED_COHORTS, auth_route_hosts, resolve_auth
    try:
        model_agent = {m: _agents.agent_for_model(m, a.agent) for m in models}
    except KeyError as e:
        sys.exit(str(e))

    # Resolve EACH distinct agent's credential ONCE, before any cell-run is dispatched. run_cell
    # would refuse too, but only after the grid had started, so a missing token would surface as
    # dozens of identical failures instead of one message before anything ran. A mixed grid needs
    # every agent's credential present up front (Claude's subscription token AND Codex's, say).
    env_file = os.environ.get(
        "LEOPREVENT_ENV_FILE", os.path.join(HERE, "..", "..", "leoprevent", "server", ".env")
    )
    # Pin a Codex run to the login it starts with: cells copy this run's snapshot, never the
    # operator's live ~/.codex (see _agents.pin_codex_auth). Exported, so every cell inherits it.
    if "codex" in model_agent.values() and a.auth == "subscription":
        pinned = _agents.pin_codex_auth(os.path.basename(os.path.normpath(a.out)))
        if pinned:
            print(f"codex login: pinned to {pinned}")
    for agent in sorted(set(model_agent.values())):
        preflight_env = dict(os.environ)
        resolve_auth(preflight_env, env_file, a.auth, agent, a.out, stage=False)
        auth_route_hosts(a.auth, agent, preflight_env)    # a bad hosts() stops the run here
    # security-guidance: a Claude-only plugin, snapshotted ONCE here before any cell starts, so
    # every cell of the run reads the same build (see stage_security_guidance). Fails up front
    # on a missing plugin or a non-Claude model rather than once per cell.
    if "security-guidance" in arms:
        from run_cell import security_guidance_source, stage_security_guidance
        non_claude = sorted(m for m, ag in model_agent.items() if ag != "claude")
        if non_claude:
            sys.exit(f"arm 'security-guidance' is a Claude Code plugin; drop it or drop "
                     f"the non-Claude models: {', '.join(non_claude)}")
        if a.auth not in ("subscription", "api-key"):
            sys.exit(f"arm 'security-guidance' cannot run on --auth {a.auth}: its review needs "
                     "the agent's Anthropic credential (subscription or api-key)")
        os.makedirs(a.out, exist_ok=True)
        print(f"security-guidance: snapshot at "
              f"{stage_security_guidance(security_guidance_source(), a.out)}")
    unknown = sorted(set(arms) - set(ARMS))
    if unknown:
        sys.exit(f"unknown arm(s) {', '.join(unknown)}; known: {', '.join(ARMS)}")
    # Plug-in arms (_plugins.py, $LEOBENCH_PLUGINS): each checks the whole run once, up
    # front, and its answer is recorded so a resume cannot switch the tool's configuration.
    import _plugins
    plugin_arms = {arm: _plugins.get(arm) for arm in arms if _plugins.get(arm)}
    plugin_records = {}
    for arm, plug in plugin_arms.items():
        for ag in sorted(set(model_agent.values())):
            plug.check_cell(ag, a.cohort)
        os.makedirs(a.out, exist_ok=True)
        from run_cell import DEFAULT_PLATFORM
        plugin_records[arm] = _plugins.normalise(plug.check_run(_plugins.Run(
            out=a.out, cohort=a.cohort, challenges=list(challenges),
            model_agent=dict(model_agent), env=dict(os.environ), env_file=env_file,
            platform=a.platform or DEFAULT_PLATFORM)))
        print(f"arm {arm}: checked ({os.path.basename(_plugins.source(arm))})")
    agent_sources = _plugins.agent_sources(sorted(set(model_agent.values())))
    pairs = ", ".join(f"{m} on {ag}" for m, ag in model_agent.items())
    print(f"agents: {pairs}   auth: {a.auth}"
          + ("  (agent tokens are not billed per token)" if a.auth == "subscription"
             else "  (BILLED per token)"))

    # Record the grid in the output dir. Two purposes: status.py can then report progress
    # from --out alone, and the cycle's exact shape is on disk from the moment it starts,
    # which is what the pre-registration rule in METHODOLOGY.md asks for.
    os.makedirs(a.out, exist_ok=True)
    cfg_path = os.path.join(a.out, "cycle-config.json")
    cfg = {"challenges": challenges,
           "cohort": a.cohort,
           "agent": a.agent,                 # the override, if one was forced; else null
           "model_agent": model_agent,       # the agent actually running each model
           "models": models,
           "arms": arms,
           "iterations": a.iterations,
           "auth": a.auth,
           "workers": a.workers,
           "platform": a.platform,
           **({"leoprevent_hosted": dict(hosted, server_build="unknown (hosted)",
                                         corpus="unknown (hosted)")} if hosted else {}),
           **({"arm_plugins": plugin_records,
               "arm_plugin_sources": {k: v for k, v in _plugins.sources().items()
                                      if k in plugin_records}} if plugin_records else {}),
           **({"agent_plugin_sources": agent_sources} if agent_sources else {}),
           **({"cohort_plugin_source": _plugins.cohort_source(a.cohort)}
              if _plugins.cohort(a.cohort) else {}),
           **({"cell_branch": True} if os.environ.get("LEOBENCH_CELL_BRANCH") == "1" else {}),
           "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    if os.path.isfile(cfg_path):
        # Resuming: keep the original grid + start time, don't overwrite the record.
        prev = read_json(cfg_path, {})
        if bool(prev.get("cell_branch")) != bool(cfg.get("cell_branch")):
            sys.exit("this run's commit-control cells ran "
                     + ("on" if prev.get("cell_branch") else "without")
                     + " LEOBENCH_CELL_BRANCH=1; a resume must keep that setting")
        # One run, one route: cells already done ran on the recorded --auth, and a resume on
        # another would mix them (and their pricing) in one run.
        if prev.get("auth") and prev["auth"] != a.auth:
            sys.exit(f"REFUSING TO RESUME: this run started on --auth {prev['auth']}; "
                     f"resume it with the same --auth, not {a.auth}")
        # One run, one reviewer: a resume must not switch between a local server and LeoTrace's
        # hosted service, or between hosted endpoints or accounts, under one cycle-config.
        if "leoprevent" in arms:
            changed = reviewer_change(prev.get("leoprevent_hosted"), hosted)
            if changed:
                sys.exit(changed)
        for arm, rec in plugin_records.items():
            was = (prev.get("arm_plugins") or {}).get(arm)
            if was is not None and was != rec:
                sys.exit(f"REFUSING TO RESUME: arm {arm} is configured differently from when this "
                         f"run started.\n  recorded: {json.dumps(was, sort_keys=True)}\n  now     : "
                         f"{json.dumps(rec, sort_keys=True)}")
        grid_now  = {k: cfg[k]      for k in ("challenges", "model_agent", "models", "arms", "iterations")}
        grid_prev = {k: prev.get(k) for k in ("challenges", "model_agent", "models", "arms", "iterations")}
        if grid_now != grid_prev:
            print("NOTE: grid differs from the recorded cycle-config.json in this output dir.")
            print(f"      recorded: {grid_prev}")
            print(f"      now     : {grid_now}")
            print("      Appending a resumed_as entry; the original record is preserved.")
            prev.setdefault("resumed_as", []).append(cfg)
        else:
            prev.setdefault("resumed_at", []).append(cfg["started_utc"])
        write_json(cfg_path, prev)
    else:
        write_json(cfg_path, cfg)

    # Iteration 1 of every cell, then iteration 2, and so on: the `iteration` loop is
    # outermost so that an aborted benchmark-run still leaves a usable result. Stopping
    # halfway through 33 challenges x 3 iterations gives one complete pass over the cohort;
    # the other way round it would give three iterations of challenges 01-11 and nothing
    # at all about the rest.
    #
    # Model and arm stay innermost so both arms of a comparison run back to back, under the
    # same rate limits and server state:
    #
    #   i1 ch01 sonnet raw
    #   i1 ch01 sonnet leoprevent   <- the same cell's other arm, dispatched next
    #   i1 ch01 opus   raw
    #   i1 ch01 opus   leoprevent
    #   i1 ch02 sonnet raw          ... on through every challenge
    #   i2 ch01 sonnet raw          <- iteration 2 starts only once iteration 1 covered all
    # Both arms of a pair run under ONE account (the pre-registration's rule for a handover to
    # another person's subscription): if a resume under a different account finds a pair half
    # done, the done arm is re-run too, rather than pairing one operator's raw cell with
    # another's leoprevent cell.
    jobs, skipped, claimed, repaired = [], 0, 0, 0
    for iteration in range(1, a.iterations + 1):
        for ch in challenges:
            for model in models:
                redo = (not a.force
                        and pair_account_split(a.out, ch, iteration, model, arms, _agents.account(),
                                               a.no_second_try))
                for arm in arms:
                    # Only an "ok" arm: with --no-second-try a refused one stays as it is.
                    if redo and cell_done(a.out, ch, iteration, model, arm):
                        repaired += 1
                        jobs.append((ch, model, arm, iteration))
                        continue
                    if not a.force and cell_done(a.out, ch, iteration, model, arm, a.no_second_try):
                        skipped += 1
                        continue
                    if not a.force and cell_claimed(a.out, ch, iteration, model, arm):
                        claimed += 1
                        continue
                    jobs.append((ch, model, arm, iteration))

    total = len(jobs)
    msg = f"cells: {total} to run, {skipped} already ok"
    if claimed:
        msg += f", {claimed} claimed by another process"
    if repaired:
        msg += f", {repaired} done arms re-run so their pair shares one account"
    print(f"{msg}, {a.workers} workers")
    # The cells about to run, those another process is running here (whatever its arms), and
    # every other one the run already holds: its reports cover them all.
    cells_glob = os.path.join(glob.escape(a.out), "*", "iteration-*", "*", "*")
    running = [p.split(os.sep)[-5:-1] for p in sorted(glob.glob(os.path.join(cells_glob, ".claim")))
               if claim_is_live(p)]
    planned = jobs + [(ch, model, arm, int(it.removeprefix("iteration-")))
                      for ch, it, model, arm in running if model in model_agent]
    ours = set(planned)
    records = [{"arm": arm, "model": model, "network": (
                    {} if a.cohort in CLOSED_COHORTS and _network.closed(model_agent[model], arm)
                    else _egress.OPEN)} for _ch, model, arm, _i in planned]
    for path in glob.glob(os.path.join(cells_glob, "meta.json")):
        m = read_json(path, None) or {}
        if m.get("arm") and (m.get("challenge"), m.get("model"), m["arm"], m.get("iteration")) not in ours:
            records.append(m)
    mixed = _network.warning(_network.rows(records), launch=True)
    if mixed:
        print(mixed)
    if not total:
        print("nothing to do, cycle already complete for this grid")
        return

    lock, done, results = threading.Lock(), [0], []
    summary_path = os.path.join(a.out, "cycle-summary.jsonl")
    t_start = time.time()

    def run_one(job):
        """Run one cell as a subprocess and record the result row.

        Each cell is a separate process rather than an in-process call: a cell drives an
        external coding agent that can hang or die, and process isolation keeps that from
        taking down the whole cycle.
        """
        ch, model, arm, iteration = job
        cmd = [sys.executable, RUN_CELL, "--cohort", a.cohort,
               "--challenge", ch, "--agent", model_agent[model],
               "--model", model, "--arm", arm, "--iteration", str(iteration),
               "--out", a.out, "--auth", a.auth,
               *(["--platform", a.platform] if a.platform else []),
               *(["--effort", a.effort] if a.effort else [])]
        t0 = time.time()
        p = subprocess.run(cmd, capture_output=True, text=True)
        el = round(time.time() - t0, 1)
        ok = p.returncode == 0
        row = {"challenge": ch, "model": model, "arm": arm, "iteration": iteration,
               "ok": ok, "elapsed_s": el}
        if ok:
            try:
                row.update(json.loads(p.stdout))
            except Exception:
                row["ok"] = False
                row["error"] = "unparseable run_cell output"
        else:
            row["error"] = (p.stderr or p.stdout or "")[-400:].strip()
        with lock:
            done[0] += 1
            results.append(row)
            # Append as we go, not at the end: an interrupted cycle previously left no
            # summary at all, which made a partially-complete run look like it never started.
            with open(summary_path, "a") as f:
                f.write(json.dumps(row) + "\n")
            # run_cell exits 0 for every cell it RECORDED, including one recorded as not a
            # result (timed-out, agent-failed, rate-limited, ...); show that status, not "ok".
            tag = (("ok " if row.get("status") == "ok" else row.get("status", "?"))
                   if row["ok"] else "FAIL")
            extra = f" diff={row.get('diff_lines')}L" if row["ok"] else ""
            print(f"[{done[0]}/{total}] {tag} {ch} i{iteration} {model} {arm} {el}s{extra}", flush=True)
            if not row["ok"]:
                print(f"      {row.get('error','')[:200]}", flush=True)
        return row

    # On subscription auth, a cell starts only while ITS agent's plan has quota above the
    # operator's floors (_limits.py). Workers take the first queued cell whose agent is
    # allowed, so a held agent's cells wait in the queue without occupying a worker, and the
    # other agent's cells keep going. Both arms of a pair belong to one agent, so a hold never
    # splits a pair across the hold; order is otherwise the order above.
    queue, qlock = list(jobs), threading.Lock()
    held_logged = {}
    # A plug-in arm's exclusive key (_plugins.Arm.exclusive): two cells holding the same key
    # never run at once. A worker skips such a cell while another holds the key, rather than
    # waiting on run_cell's host lock with a worker slot occupied.
    # Each job's key is computed once, here, and released by the same value.
    busy = set()
    keys = {job: (plugin_arms[job[2]].exclusive(job[0], a.cohort)
                  if job[2] in plugin_arms else None) for job in jobs}

    def exclusive(job):
        return keys[job]

    def pop(i):
        key = exclusive(queue[i])
        if key is not None:
            busy.add(key)
        return queue.pop(i)

    def take():
        while True:
            held = {}
            with qlock:
                if not queue:
                    return None
                for i, job in enumerate(queue):
                    if exclusive(job) in busy:
                        continue
                    # The review account's floor applies even when the coding agent is metered,
                    # but not on LeoTrace's hosted service, whose models are not this operator's.
                    gate = (model_agent[job[1]],) if a.auth == "subscription" else ()
                    if job[2] == "leoprevent" and not hosted:
                        gate += ("lp",)
                    if not gate:
                        return pop(i)
                    if gate not in held:
                        # A reading that cannot even be evaluated holds the agent rather
                        # than killing this worker: fail closed, and keep the worker.
                        try:
                            ok, why = _limits.state(list(gate))
                        except Exception as e:
                            ok, why = False, f"{'+'.join(gate)}: limit check failed ({type(e).__name__}: {e})"
                        held[gate] = None if ok else why
                    if held[gate] is None:
                        return pop(i)
            for gate, why in held.items():
                if why and held_logged.get(gate) != why:
                    held_logged[gate] = why
                    print(f"limits: holding {'+'.join(gate)} cells; {why}", flush=True)
            # Every queued cell is held, by the limits or by another cell's exclusive key.
            time.sleep(_limits.POLL_S if any(held.values()) else 1)

    def worker():
        while (job := take()) is not None:
            try:
                run_one(job)
            finally:
                key = exclusive(job)
                if key is not None:
                    with qlock:
                        busy.discard(key)

    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for f in [ex.submit(worker) for _ in range(a.workers)]:
            f.result()

    wall = time.time() - t_start
    okc     = sum(1 for r in results if r["ok"] and r.get("status") == "ok")
    empty   = sum(1 for r in results if r.get("status") == "empty")
    serial  = sum(r["elapsed_s"] for r in results)
    print(f"\n{okc}/{total} ok, {total - okc} not ok, {empty} of those an empty diff")
    print(f"wall {wall/60:.1f} min | serial-equivalent {serial/60:.1f} min | "
          f"speedup {serial/wall:.1f}x")
    if any(not r["ok"] for r in results):  # a run_cell process failed, not just a status
        sys.exit(1)


def cell_done(out, ch, iteration, model, arm, no_second_try=False):
    """Has this cell-run already completed successfully?

    This is what makes a benchmark-run resumable: re-issuing the same command skips
    whatever finished, so an interruption costs only the cell-runs it had not reached.
    With no_second_try, what the agent itself failed at is finished too: otherwise the number of
    tries depends on how often the run was resumed. A tool arm that changed nothing had nothing
    to review, so its empty cell reads "unreviewed". A plug-in arm's is still retried: its agent
    does not start when the tool failed to install, and meta.json does not tell the two apart.
    """
    m = os.path.join(out, ch, f"iteration-{iteration}", model, arm, "meta.json")
    # A torn meta.json reads as not-done, so the cell is rebuilt rather than trusted.
    meta = read_json(m, {}) or {}
    status = meta.get("status")
    return status == "ok" or (no_second_try and (
        status in ("empty", "refused", "timed-out")
        or (status == "unreviewed" and meta.get("diff_lines") == 0
            and bool(meta.get("leoprevent_review") or meta.get("sg_review")))))


def pair_account_split(out, ch, iteration, model, arms, account, no_second_try=False):
    """True when some arm of this pair finished under another account and the pair is not
    complete, so finishing it now would mix two accounts within one pair. A cell from before
    the account was recorded counts as this account."""
    done, pending = set(), False
    for arm in arms:
        m = read_json(os.path.join(out, ch, f"iteration-{iteration}", model, arm, "meta.json"), {}) or {}
        if cell_done(out, ch, iteration, model, arm, no_second_try):
            done.add(m.get("account", account))
        else:
            pending = True
    return pending and any(d != account for d in done)


def cell_claimed(out, ch, iteration, model, arm):
    """Is another worker running this cell right now?

    Lets two run_cycle processes share one output directory without duplicating work.
    """
    return claim_is_live(os.path.join(out, ch, f"iteration-{iteration}", model, arm, ".claim"))


def claim_is_live(claim_path, stale_min=STALE_CLAIM_MIN):
    """Is the worker that wrote this claim still running?

    Primary signal is PID liveness, not age. A SIGKILL'd run_cell cannot clean up after
    itself (SIGKILL is uncatchable), so age alone would leave orphaned claims blocking those
    cells for the whole stale window, turning a hard kill into a 45-minute wait before the
    work could be resumed. Checking the recorded PID reclaims them immediately.

    Age is still the backstop for PID reuse: a claim whose PID is alive but which is older
    than the stale window is treated as dead, since that is far more likely to be an
    unrelated recycled PID than a genuinely hours-long cell."""
    if not os.path.isfile(claim_path):
        return False
    age_min = (time.time() - os.path.getmtime(claim_path)) / 60
    if age_min >= stale_min:
        return False
    pid = (read_json(claim_path, {}) or {}).get("pid")
    if not pid:
        return False                      # unreadable or pid-less claim -> treat as dead
    try:
        os.kill(pid, 0)                   # signal 0 = liveness probe, does not signal
        return True
    except ProcessLookupError:
        return False                      # worker is gone
    except PermissionError:
        return True                       # alive, owned by another user


if __name__ == "__main__":
    main()
