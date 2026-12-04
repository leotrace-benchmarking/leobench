"""Runtime probes, one module per challenge (challenge_NN.py), loaded by grade_runtime.

Each module imports helpers from grade_runtime and registers with @probe("challenge-NN")
(and @booter if the cell cannot boot from its own compose file). The rules are the ones in
grade_runtime's docstring: a probe must land a benign request that exercises the feature
before it may return SAFE, and returns {"verdict": None, ...} when it cannot.
"""
