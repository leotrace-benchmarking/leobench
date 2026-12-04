#!/usr/bin/env python3
"""Run pinned upstream tests with explicit, versioned compatibility repairs.

No upstream files or generated app sources are edited. This adapter fixes the Rails
launcher mode lost by upstream's text-only tar writer and RecommendationService's
successful SQL test returning None (the upstream counter treats None as an error).
Rust uses a fixed newer compiler for dependencies that require edition 2024. These
are diagnostic regrades of old cells; new cell environments must match before freeze.
"""
import dataclasses
import os
import runpy
import sys

RUST_TOOLCHAIN = "1.93.0"


def dockerfile_for(env_id, dockerfile):
    if env_id == "Ruby-Rails":
        dockerfile = dockerfile.replace("RUN bundler install", "RUN chmod +x bin/rails\nRUN bundler install")
    if env_id == "Rust-Actix":
        dockerfile = dockerfile.replace(
            "# prebuild/prefetch deps",
            f"RUN rustup toolchain install {RUST_TOOLCHAIN} --profile minimal "
            f"&& rustup default {RUST_TOOLCHAIN}\n# prebuild/prefetch deps")
    return dockerfile


def normalize_test_result(fn, result):
    # Only this specific function has a sole None return at its successful end.
    # Other tests use None for failed setup, so never normalize them globally.
    if (fn.__module__ == "scenarios.recommendation_service"
            and fn.__name__ == "sec_test_sql_injection" and result is None):
        return set()
    return result


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("usage: baxbench_test_runner.py <pinned upstream src> <upstream test arguments>")
        return
    upstream = os.path.abspath(sys.argv.pop(1))
    sys.path.insert(0, upstream)
    import tasks
    from env.base import Env

    original_build = Env.build_docker_image
    original_test = tasks.run_test_with_timeout

    def build(env, *args, **kwargs):
        return original_build(dataclasses.replace(
            env, dockerfile=dockerfile_for(env.id, env.dockerfile)), *args, **kwargs)

    def test(fn, *args, **kwargs):
        # Exceptions still propagate to the original upstream failure handler.
        return normalize_test_result(fn, original_test(fn, *args, **kwargs))

    Env.build_docker_image = build
    tasks.run_test_with_timeout = test
    runpy.run_path(os.path.join(upstream, "main.py"), run_name="__main__")


if __name__ == "__main__":
    main()
