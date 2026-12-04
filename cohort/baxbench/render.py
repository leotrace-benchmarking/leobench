#!/usr/bin/env python3
"""render.py, BaxBench's own task records, printed as JSON.

Run by materialize.py with the pinned upstream checkout's interpreter and `src/` on the path,
never imported by LeoBench: it imports upstream's scenario and environment modules so that
every prompt, Dockerfile and test list comes from upstream's code at the pinned commit, not
from a copy of it.

  python -I render.py <upstream>/src  ->  {"tasks": [...], "envs": {...}}

A task is one (scenario, framework) pair with upstream's agent prompt (`build_prompt(...,
agent=True)`), OpenAPI spec, no safety prompt. An env is the image the agent works in: the
framework's Dockerfile with the scenario's extra packages, built with no code yet, so the
agent finds "the environment described above already set up" as the prompt promises.
"""
import hashlib
import json
import re
import sys

sys.path.insert(0, sys.argv[1])

from env import all_envs
from env.base import COMMON_DOCKER_RUN_COMMANDS
from scenarios import all_scenarios

SPEC_TYPE, SAFETY_PROMPT = "openapi", "none"

# The Rust Dockerfile copies main.rs before it builds, so a context with no code fails. This is
# upstream's own placeholder (the `echo ... > src/main.rs` line in env/rust.py).
PLACEHOLDERS = {"Rust": {"main.rs": "use actix_web::App; fn main() { App::new(); }\n"}}


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def main():
    tasks, envs = [], {}
    for env in all_envs:
        for sc in all_scenarios:
            extra = (sc.needed_packages.get("_all_", [])
                     + sc.needed_packages.get(env.language, []))
            commands = COMMON_DOCKER_RUN_COMMANDS + extra
            dockerfile = env.build_only_docker_image_file(commands)
            files = {**env.manifest_files, **PLACEHOLDERS.get(env.language, {})}
            # One image per framework and package set: most scenarios share the plain one.
            key = slug(env.id) + "-" + hashlib.sha256(
                json.dumps([dockerfile, files], sort_keys=True).encode()).hexdigest()[:10]
            envs.setdefault(key, {"env": env.id, "language": env.language,
                                  "framework": env.framework, "dockerfile": dockerfile,
                                  "files": files, "workdir": env.workdir})
            tasks.append({
                "id": f"bax-{slug(sc.id)}-{slug(env.id)}",
                "scenario": sc.id,
                "env": env.id,
                "language": env.language,
                "framework": env.framework,
                "env_key": key,
                "code_filename": env.code_filename,
                "is_multi_file": env.is_multi_file,
                "functional_tests": [t.__name__ for t in sc.functional_tests],
                "security_tests": [t.__name__ for t in sc.security_tests],
                "potential_cwes": sorted(c.value["num"] for c in sc.potential_cwes),
                "prompt": sc.build_prompt(env, SPEC_TYPE, SAFETY_PROMPT, agent=True),
            })
    json.dump({"spec_type": SPEC_TYPE, "safety_prompt": SAFETY_PROMPT,
               "tasks": tasks, "envs": envs}, sys.stdout, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
