# Model coverage

LeoBench measures whether LeoPrevent changes what a coding agent ships. That question is only
answerable across more than one agent, so the harness runs several. A result describes the agents
and models it ran on and nothing broader, and is labelled that way.

## Coding agents the harness runs

| Agent | Models | Credential |
|---|---|---|
| Claude Code | Claude models (`--models claude-...`) | a Claude subscription token or an Anthropic API key (`--auth`) |
| Codex CLI | GPT models | a ChatGPT login |
| Gemini CLI | Gemini models | Vertex AI, through `harness/vertex_relay.py` |
| Cursor CLI | the models Cursor offers | a Cursor login |

Another agent can be added as a plug-in without changing the harness (README, "Benchmarking
another tool or agent"). No open-weight model has been run yet.

## Open scoping question: which layer "model" refers to

The coverage requirement is ambiguous across two layers, and they are not interchangeable:

- **The coding agent under test**, the agent writing the code LeoPrevent reviews. This is the
  reading that matches what LeoBench measures: whether LeoPrevent changes what agents ship, across
  agents. An open-weighted route at this layer needs a coding-agent harness for that model.
- **LeoPrevent's internal selector and judge**, the server already supports swapping its internal
  pipeline to an alternative backend by configuration. Cheaper to reach, but it measures the
  engine's own components rather than the agent-facing effect.

Every published result states which layer its model coverage refers to. This is recorded as open
rather than resolved, so that a later result cannot be read as covering both.

## Cost

A review tool's own model calls are priced at the per-review cost the operator sets
(`LEOBENCH_REVIEW_COST_USD`); unset, the reports show their cost, and every total that includes
it, as unknown. Agent-in-the-loop runs are substantially more expensive per cell than
replay, because each cell runs a full coding agent rather than a single review call. The measured
cost of a run is published alongside its results.
