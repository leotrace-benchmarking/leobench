"""_gitsafe.py, make a repository someone else controlled safe for the host's own git."""
import os
import re
import shutil
import stat
import subprocess

# The only repository settings a host git command may honour once someone else has had the
# work tree (the agent, or a third-party image). Anything else can make the HOST run a command:
# a clean or smudge filter (`git add`), core.fsmonitor, diff.external, a textconv, core.hooksPath,
# core.worktree, an include. None of them is ours, so all of them go.
AGENT_HOOKS = "hooks.agent"

_SAFE_GIT_KEYS = re.compile(
    r"^(core\.(repositoryformatversion|bare|filemode|logallrefupdates|ignorecase|"
    r"precomposeunicode|symlinks)|user\.(name|email)|extensions\.objectformat|"
    r"remote\.[^\n]+\.(url|fetch)|branch\.[^\n]+\.(remote|merge))$")


def disarm_git(work):
    """Make `work`'s repository safe for the host's own git commands, after the agent ran.

    The agent (or a cell image) controls everything under work/, .git included, and git reads
    .git/config and runs .git/hooks with the operator's own permissions. So before the host
    touches it: .git must be a real directory (not a symlink or a `gitdir:` file pointing
    elsewhere), its config is rebuilt from the allow-list above (read with `git config --file`,
    which follows no include and runs nothing), and hooks, a commondir redirect and per-worktree
    config are removed. In-tree .gitattributes can then name only drivers that do not exist.
    """
    gd = os.path.join(work, ".git")
    if os.path.islink(gd) or not os.path.isdir(gd):
        raise RuntimeError(f"{gd} is not a plain directory: refusing to run git on it")
    cfg = os.path.join(gd, "config")
    pairs = []
    if os.path.isfile(cfg) and not os.path.islink(cfg):
        listed = subprocess.run(["git", "config", "--file", cfg, "--list", "-z"],
                                capture_output=True, check=True).stdout.decode("utf-8", "replace")
        for item in filter(None, listed.split("\0")):
            key, _, val = item.partition("\n")
            if _SAFE_GIT_KEYS.match(key.lower()):
                pairs.append((key, val))
    for name in ("config", "commondir", "config.worktree"):
        p = os.path.join(gd, name)
        if os.path.islink(p) or os.path.isfile(p):
            os.unlink(p)
    open(cfg, "w").close()
    for key, val in pairs:
        subprocess.run(["git", "config", "--file", cfg, "--add", key, val], check=True)
    # The agent's hooks are moved aside, not deleted: git never reads .git/hooks.agent, and they
    # stay inspectable (agent_hook). Host git also runs with hooks off (git_argv), whatever hooksPath says.
    hooks, kept = os.path.join(gd, "hooks"), os.path.join(gd, AGENT_HOOKS)
    if os.path.lexists(hooks):
        if os.path.lexists(kept):
            if os.path.isdir(kept) and not os.path.islink(kept):
                shutil.rmtree(kept)
            else:
                os.unlink(kept)
        os.replace(hooks, kept)
    os.mkdir(hooks)


def agent_hook(work, name):
    """The path of hook `name` as the agent left it: in .git/hooks.agent once disarmed."""
    kept = os.path.join(work, ".git", AGENT_HOOKS)
    return os.path.join(kept if os.path.isdir(kept) else os.path.join(work, ".git", "hooks"), name)


_SED_LEFTOVER = re.compile(r"sed[A-Za-z0-9]{6}\Z")


def make_readable(work):
    """Give the owner access to every file and folder under `work` that lacks it.

    One file the host cannot read makes `git add -A` fail, and the whole cell with it. GNU
    `sed -i` leaves one behind on a Docker Desktop bind mount: it creates its temporary file with
    mode 0000, the mount then refuses to open it, and sed stops (seen in BaxBench cells of both
    arms). That empty file is the mount's doing, not the agent's work, so it is removed: a cell
    whose only edit failed this way has changed nothing.

    Every other file stays, and git records no read permission, so the diff shows the tree as the
    agent left it. Folders also get write access, or a re-run could not clear them. A change the
    system refuses (another user's file on a Linux host) is left for `git add` to judge: it skips
    ignored files and fails on one that matters. Symlinks are not followed.
    """
    for top, dirs, files in os.walk(work):
        for name in dirs + files:
            p = os.path.join(top, name)
            try:
                st = os.lstat(p)
                mode = stat.S_IMODE(st.st_mode)
                if stat.S_ISDIR(st.st_mode) and not os.access(p, os.R_OK | os.W_OK | os.X_OK):
                    os.chmod(p, mode | 0o700)      # before os.walk goes into it
                elif stat.S_ISREG(st.st_mode) and mode == 0 and st.st_size == 0 and _SED_LEFTOVER.match(name):
                    os.unlink(p)
                elif stat.S_ISREG(st.st_mode) and not os.access(p, os.R_OK):
                    os.chmod(p, mode | 0o400)
            except OSError:
                continue


def git_env(env=None):
    """The environment for host git on a repository someone else controlled: no global or system
    config (an operator's own core.hooksPath=.githooks, a global filter or fsmonitor would
    otherwise apply to the agent's tree), so only the disarmed repository config counts."""
    env = dict(os.environ if env is None else env)
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    for k in [k for k in env if k.startswith("GIT_CONFIG_") and k not in
              ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")] + ["GIT_CONFIG_PARAMETERS",
                                                             "GIT_DIR", "GIT_WORK_TREE"]:
        env.pop(k, None)
    return env


def git_argv(work, *args):
    """`git` with hooks off and `work` trusted, for host git on a disarmed repository."""
    return ["git", "-c", f"core.hooksPath={os.devnull}", "-c", f"safe.directory={work}",
            "-c", "core.fsmonitor=false", *args]
