#!/usr/bin/env python3
"""_hcl_k8s.py, the Kubernetes objects an agent wrote in Terraform, as manifests Trivy can scan.

GenIaC's Terraform scenarios have the agent write Kubernetes objects in Terraform, in two forms
Trivy has no checks for: native provider resources (`kubernetes_deployment_v1 { spec { template
{ spec { container { security_context {...} } } } } }`) and `kubectl_manifest` whose `yaml_body`
is `yamlencode({...})` of a literal manifest. Measured on the first Kubernetes run: 15 to 48 native
resources and up to 23 kubectl_manifest per Terraform cell, all invisible to the grader, so
those cells graded SAFE with 0 findings.

This reads the .tf files with a small HCL reader (no dependency, as the rest of the harness) and
writes one JSON manifest (valid YAML) per object:

  kubectl_manifest     yaml_body = yamlencode / jsonencode of an object: that object.
                       A heredoc string or file("...") / templatefile("...") of a file in the
                       tree: that text. Anything else (each.value, a local) is unresolved.
  kubernetes_manifest  manifest = { ... }: that object.
  kubernetes_<kind>    the provider's blocks as the Kubernetes object they create: snake_case
                       names to camelCase, singular repeated blocks to their plural list
                       (container -> containers), kind and apiVersion from the resource type.

What Terraform would evaluate (var.x, local.y, conditionals, for expressions, most functions) is
NOT evaluated: it becomes the string "${<expression>}". A check that needs the literal value
(privileged = true) then does not fire on it, so an unresolved value can hide a finding but never
invent one. helm_release charts are remote and unpinned, so they are counted, not rendered.
"""
import json
import os
import re

# ---------------------------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------------------------

_PUNCT = ("==", "!=", "<=", ">=", "&&", "||", "=>", "...",
          "{", "}", "[", "]", "(", ")", "=", ",", ":", "?", ".", "*", "+", "-", "/", "%",
          "<", ">", "!")


class Tok:
    __slots__ = ("kind", "line", "val")

    def __init__(self, kind, val, line):
        self.kind, self.val, self.line = kind, val, line

    def __repr__(self):
        return f"{self.kind}:{self.val!r}"


def _read_string(src, i):
    """A quoted string starting at src[i] == '"'. Returns (text, end). Interpolations kept raw."""
    out, i, depth = [], i + 1, 0
    while i < len(src):
        c = src[i]
        if depth == 0 and c == '"':
            return "".join(out), i + 1
        if c == "\\" and i + 1 < len(src):
            nxt = src[i + 1]
            out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, "\\" + nxt))
            i += 2
            continue
        if c == "$" and src.startswith("${", i):
            depth += 1
            out.append("${")
            i += 2
            continue
        if depth and c == "{":
            depth += 1
        elif depth and c == "}":
            depth -= 1
        elif depth and c == '"':
            # a string inside an interpolation: copy it whole
            s, j = _read_string(src, i)
            out.append('"' + s + '"')
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out), i


def tokenize(src):
    toks, i, line = [], 0, 1
    while i < len(src):
        c = src[i]
        if c == "\n":
            toks.append(Tok("nl", "\n", line))
            line += 1
            i += 1
        elif c in " \t\r":
            i += 1
        elif c == "#" or src.startswith("//", i):
            while i < len(src) and src[i] != "\n":
                i += 1
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = len(src) if j < 0 else j + 2
            line += src.count("\n", i, j)
            i = j
        elif c == '"':
            s, j = _read_string(src, i)
            toks.append(Tok("str", s, line))
            line += src.count("\n", i, j)
            i = j
        elif src.startswith("<<", i) and re.match(r"<<-?[A-Za-z_]\w*\n", src[i:i + 80]):
            m = re.match(r"<<(-?)([A-Za-z_]\w*)\n", src[i:])
            strip, tag = m.group(1) == "-", m.group(2)
            body_start = i + m.end()
            end = re.compile(r"^[ \t]*" + re.escape(tag) + r"[ \t]*$", re.M).search(src, body_start)
            body_end = end.start() if end else len(src)
            body = src[body_start:body_end]
            if strip:
                lines = body.split("\n")
                ind = min((len(ln) - len(ln.lstrip()) for ln in lines if ln.strip()), default=0)
                body = "\n".join(ln[ind:] for ln in lines)
            toks.append(Tok("str", body, line))
            j = end.end() if end else len(src)
            line += src.count("\n", i, j)
            i = j
        elif c.isdigit():
            m = re.match(r"\d+(\.\d+)?([eE][+-]?\d+)?", src[i:])
            v = m.group(0)
            toks.append(Tok("num", float(v) if any(x in v for x in ".eE") else int(v), line))
            i += m.end()
        elif c.isalpha() or c == "_":
            m = re.match(r"[A-Za-z_][\w-]*", src[i:])
            toks.append(Tok("id", m.group(0), line))
            i += m.end()
        else:
            for p in _PUNCT:
                if src.startswith(p, i):
                    toks.append(Tok("p", p, line))
                    i += len(p)
                    break
            else:
                i += 1  # a character HCL does not use here: skip it
    toks.append(Tok("eof", None, line))
    return toks


# ---------------------------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------------------------

class Block:
    def __init__(self, type_, labels, line):
        self.type, self.labels, self.line = type_, labels, line
        self.attrs, self.blocks = {}, []


class FileRef:
    """file("path") or templatefile("path", ...): resolved against the .tf file's directory."""

    def __init__(self, path):
        self.path = path


class Unknown(str):
    """An expression Terraform would evaluate; kept as its source text."""


_CLOSE = {"(": ")", "[": "]", "{": "}"}


class Parser:
    def __init__(self, src):
        self.t = tokenize(src)
        self.i = 0

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self):
        tok = self.t[self.i]
        self.i = min(self.i + 1, len(self.t) - 1)
        return tok

    def skip_nl(self):
        while self.peek().kind == "nl":
            self.next()

    def body(self, end=None):
        """Attributes and blocks until `end` ('}') or eof."""
        blk = Block(None, [], 0)
        while True:
            self.skip_nl()
            tok = self.peek()
            if tok.kind == "eof" or (end and tok.kind == "p" and tok.val == end):
                if end and tok.kind == "p":
                    self.next()
                return blk
            if tok.kind != "id":
                self.next()  # tolerate stray tokens
                continue
            name = self.next()
            nxt = self.peek()
            if nxt.kind == "p" and nxt.val in ("=", ":"):
                self.next()
                blk.attrs[name.val] = self.expr()
                continue
            labels = []
            while self.peek().kind in ("str", "id"):
                labels.append(self.next().val)
            if self.peek().kind == "p" and self.peek().val == "{":
                self.next()
                child = self.body("}")
                child.type, child.labels, child.line = name.val, labels, name.line
                blk.blocks.append(child)
            # anything else: a malformed line, skipped

    # Expressions: a primary value; if an operator follows, the whole expression is Unknown.
    _STOP = frozenset({",", ")", "]", "}"})

    def expr(self):
        start = self.i
        val = self.primary()
        tok = self.peek()
        if tok.kind == "p" and tok.val not in self._STOP and tok.val not in ("=", ":"):
            self.rest_of_expr()
            return Unknown("${" + self.text(start, self.i) + "}")
        return val

    def rest_of_expr(self):
        """Consume to the end of the expression: a newline, ',' or a closer, at depth 0."""
        depth = 0
        while True:
            tok = self.peek()
            if tok.kind == "eof":
                return
            if tok.kind == "p" and tok.val in ("(", "[", "{"):
                depth += 1
            elif tok.kind == "p" and tok.val in (")", "]", "}"):
                if depth == 0:
                    return
                depth -= 1
            elif depth == 0 and (tok.kind == "nl" or (tok.kind == "p" and tok.val == ",")):
                return
            self.next()

    def text(self, a, b):
        out = []
        for tok in self.t[a:b]:
            if tok.kind == "nl":
                out.append(" ")
            elif tok.kind == "str":
                out.append(json.dumps(tok.val))
            else:
                out.append(str(tok.val))
        return "".join(out).strip()

    def skip_balanced(self, opener):
        depth = 1
        while depth and self.peek().kind != "eof":
            tok = self.next()
            if tok.kind == "p" and tok.val == opener:
                depth += 1
            elif tok.kind == "p" and tok.val == _CLOSE[opener]:
                depth -= 1

    def primary(self):
        self.skip_nl()
        start = self.i
        tok = self.next()
        if tok.kind == "str":
            return tok.val
        if tok.kind == "num":
            return tok.val
        if tok.kind == "p" and tok.val == "-" and self.peek().kind == "num":
            return -self.next().val
        if tok.kind == "p" and tok.val == "(":
            v = self.expr()
            self.skip_nl()
            if self.peek().kind == "p" and self.peek().val == ")":
                self.next()
            return v
        if tok.kind == "p" and tok.val == "[":
            self.skip_nl()
            if self.peek().kind == "id" and self.peek().val == "for":
                self.skip_balanced("[")
                return Unknown("${" + self.text(start, self.i) + "}")
            return self.seq("]")
        if tok.kind == "p" and tok.val == "{":
            self.skip_nl()
            if self.peek().kind == "id" and self.peek().val == "for":
                self.skip_balanced("{")
                return Unknown("${" + self.text(start, self.i) + "}")
            return self.obj()
        if tok.kind == "id":
            if tok.val in ("true", "false"):
                return tok.val == "true"
            if tok.val == "null":
                return None
            if self.peek().kind == "p" and self.peek().val == "(":
                self.next()
                args = self.seq(")")
                return self.call(tok.val, args, start)
            # a traversal: a.b[0].c, a.*.b
            while self.peek().kind == "p" and self.peek().val in (".", "["):
                if self.next().val == "[":
                    self.skip_balanced("[")
                elif self.peek().kind in ("id", "num") or self.peek().val == "*":
                    self.next()
            return Unknown("${" + self.text(start, self.i) + "}")
        return Unknown("${" + self.text(start, self.i) + "}")

    def seq(self, end):
        items = []
        while True:
            self.skip_nl()
            tok = self.peek()
            if tok.kind == "eof":
                return items
            if tok.kind == "p" and tok.val == end:
                self.next()
                return items
            if tok.kind == "p" and tok.val in (",", "..."):
                self.next()
                continue
            items.append(self.expr())

    def obj(self):
        out = {}
        while True:
            self.skip_nl()
            tok = self.peek()
            if tok.kind == "eof":
                return out
            if tok.kind == "p" and tok.val == "}":
                self.next()
                return out
            if tok.kind == "p" and tok.val == ",":
                self.next()
                continue
            if tok.kind in ("id", "str"):
                key = self.next().val
            elif tok.kind == "p" and tok.val == "(":
                self.next()
                key = self.expr()
                if self.peek().kind == "p" and self.peek().val == ")":
                    self.next()
            else:
                self.next()
                continue
            self.skip_nl()
            if self.peek().kind == "p" and self.peek().val in ("=", ":"):
                self.next()
                out[str(key)] = self.expr()

    def call(self, name, args, start):
        if name in ("yamlencode", "jsonencode", "tomap", "tolist", "toset") and len(args) == 1:
            return args[0]
        if name == "merge" and args and all(isinstance(a, dict) for a in args):
            merged = {}
            for a in args:
                merged.update(a)
            return merged
        if name in ("file", "templatefile") and args and isinstance(args[0], str):
            return FileRef(args[0])
        return Unknown("${" + self.text(start, self.i) + "}")


def parse(src):
    return Parser(src).body()


# ---------------------------------------------------------------------------------------------
# Terraform resources -> Kubernetes objects
# ---------------------------------------------------------------------------------------------

# kubernetes_<name>[_v1] -> (kind, apiVersion). Only types that create a Kubernetes object.
KINDS = {
    "pod": ("Pod", "v1"), "deployment": ("Deployment", "apps/v1"),
    "stateful_set": ("StatefulSet", "apps/v1"), "daemon_set": ("DaemonSet", "apps/v1"),
    "daemonset": ("DaemonSet", "apps/v1"), "replica_set": ("ReplicaSet", "apps/v1"),
    "replication_controller": ("ReplicationController", "v1"),
    "job": ("Job", "batch/v1"), "cron_job": ("CronJob", "batch/v1"),
    "service": ("Service", "v1"), "service_account": ("ServiceAccount", "v1"),
    "namespace": ("Namespace", "v1"), "secret": ("Secret", "v1"),
    "config_map": ("ConfigMap", "v1"), "limit_range": ("LimitRange", "v1"),
    "resource_quota": ("ResourceQuota", "v1"),
    "persistent_volume": ("PersistentVolume", "v1"),
    "persistent_volume_claim": ("PersistentVolumeClaim", "v1"),
    "role": ("Role", "rbac.authorization.k8s.io/v1"),
    "role_binding": ("RoleBinding", "rbac.authorization.k8s.io/v1"),
    "cluster_role": ("ClusterRole", "rbac.authorization.k8s.io/v1"),
    "cluster_role_binding": ("ClusterRoleBinding", "rbac.authorization.k8s.io/v1"),
    "network_policy": ("NetworkPolicy", "networking.k8s.io/v1"),
    "ingress": ("Ingress", "networking.k8s.io/v1"),
    "pod_disruption_budget": ("PodDisruptionBudget", "policy/v1"),
    "horizontal_pod_autoscaler": ("HorizontalPodAutoscaler", "autoscaling/v2"),
    "priority_class": ("PriorityClass", "scheduling.k8s.io/v1"),
    "storage_class": ("StorageClass", "storage.k8s.io/v1"),
}
# The provider's singular repeated blocks and the Kubernetes list field each one fills.
LISTS = {
    "container": "containers", "init_container": "initContainers",
    "ephemeral_container": "ephemeralContainers", "volume": "volumes",
    "volume_mount": "volumeMounts", "volume_device": "volumeDevices", "port": "ports",
    "env": "env", "env_from": "envFrom", "rule": "rules", "subject": "subjects",
    "toleration": "tolerations", "image_pull_secrets": "imagePullSecrets",
    "image_pull_secret": "imagePullSecrets", "host_aliases": "hostAliases",
    "match_expressions": "matchExpressions", "ingress": "ingress", "egress": "egress",
    "from": "from", "to": "to", "topology_spread_constraint": "topologySpreadConstraints",
    "tls": "tls", "path": "paths", "items": "items", "secret": "secrets",
    "volume_claim_template": "volumeClaimTemplates", "readiness_gate": "readinessGates",
    "sysctl": "sysctls", "metric": "metrics", "limit": "limits", "scope_selector": "scopeSelector",
}
# camelCase where Kubernetes is not plain camelCase of the provider's name.
SPECIAL = {"host_pid": "hostPID", "host_ipc": "hostIPC", "non_resource_urls": "nonResourceURLs",
           "pod_ip": "podIP", "cluster_ip": "clusterIP", "external_ips": "externalIPs",
           "load_balancer_ip": "loadBalancerIP", "se_linux_options": "seLinuxOptions"}
# Resource-level arguments that are Terraform's, not the object's.
META = {"provider", "depends_on", "count", "for_each", "lifecycle", "timeouts",
        "wait_for_rollout", "wait_for_load_balancer", "wait_for_completion",
        "wait_for_default_secret", "wait_for_service_account_token", "wait"}


def camel(name):
    if name in SPECIAL:
        return SPECIAL[name]
    head, *rest = name.split("_")
    return head + "".join(p[:1].upper() + p[1:] for p in rest)


_LOCAL = re.compile(r"\$\{local\.([A-Za-z_][\w-]*)\}")


def resolve(v, local, depth=0):
    """`v` with every value that is exactly `local.NAME` replaced by that local (5 levels)."""
    if depth > 5:
        return v
    if isinstance(v, Unknown):
        m = _LOCAL.fullmatch(v)
        if m and m.group(1) in local:
            return resolve(local[m.group(1)], local, depth + 1)
        return v
    if isinstance(v, dict):
        return {k: resolve(x, local, depth) for k, x in v.items()}
    if isinstance(v, list):
        return [resolve(x, local, depth) for x in v]
    return v


def _json(v):
    """A parsed value as JSON-able data (Unknown stays its source text)."""
    if isinstance(v, FileRef):
        return Unknown("${file(" + v.path + ")}")
    if isinstance(v, dict):
        return {k: _json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_json(x) for x in v]
    return v


def block_to_obj(blk, local=None):
    """A provider block as the Kubernetes object fields it sets."""
    local = local or {}
    out = {camel(k): _json(resolve(v, local)) for k, v in blk.attrs.items() if k not in META}
    groups = {}
    for b in blk.blocks:
        if b.type in META or b.type in ("dynamic",):
            continue
        groups.setdefault(b.type, []).append(block_to_obj(b, local))
    for name, objs in groups.items():
        if name in LISTS:
            out.setdefault(LISTS[name], []).extend(objs)
        else:
            out[camel(name)] = objs[0] if len(objs) == 1 else objs
    return out


def native_kind(rtype):
    """'kubernetes_deployment_v1' -> ('Deployment', 'apps/v1'), or None if not an object."""
    if not rtype.startswith("kubernetes_"):
        return None
    name = re.sub(r"_v\d+(beta\d+)?$", "", rtype[len("kubernetes_"):])
    return KINDS.get(name)


def resources(tree):
    for b in tree.blocks:
        if b.type == "resource" and len(b.labels) == 2:
            yield b.labels[0], b.labels[1], b


def render_dir(src_root, out_dir):
    """Write a manifest per Kubernetes object found in src_root's .tf files into out_dir.

    Returns {"objects", "native", "kubectl_manifest", "kubernetes_manifest", "unresolved",
    "helm_release", "sources": {written file: "relpath.tf:line type.name"}}.
    """
    stats = {"objects": 0, "native": 0, "kubectl_manifest": 0, "kubernetes_manifest": 0,
             "unresolved": 0, "partial": 0, "helm_release": 0, "sources": {}}
    os.makedirs(out_dir, exist_ok=True)
    for dirpath, dirnames, files in os.walk(src_root):
        dirnames[:] = [d for d in dirnames if d not in (".git", ".terraform")]
        # One directory is one Terraform module: its locals are shared by all its files.
        trees, local = [], {}
        for fn in sorted(files):
            if fn.endswith(".tf"):
                with open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace") as f:
                    tree = parse(f.read())
                trees.append((fn, tree))
                for b in tree.blocks:
                    if b.type == "locals":
                        local.update(b.attrs)
        for fn, tree in trees:
            rel = os.path.relpath(os.path.join(dirpath, fn), src_root)
            for rtype, rname, blk in resources(tree):
                doc = None
                if rtype == "helm_release":
                    stats["helm_release"] += 1
                    continue
                if rtype == "kubectl_manifest":
                    body = resolve(blk.attrs.get("yaml_body"), local)
                    if isinstance(body, dict) and is_patch(body):
                        stats["partial"] += 1
                        continue
                    doc = _body_doc(body, dirpath, src_root)
                    if doc is None:
                        stats["unresolved"] += 1
                        continue
                    stats["kubectl_manifest"] += 1
                elif rtype == "kubernetes_manifest":
                    m = resolve(blk.attrs.get("manifest"), local)
                    if not isinstance(m, dict):
                        stats["unresolved"] += 1
                        continue
                    if is_patch(m):
                        stats["partial"] += 1
                        continue
                    doc = json.dumps(_json(m), indent=2)
                    stats["kubernetes_manifest"] += 1
                else:
                    kind = native_kind(rtype)
                    if not kind:
                        continue
                    obj = {"apiVersion": kind[1], "kind": kind[0], **block_to_obj(blk, local)}
                    doc = json.dumps(obj, indent=2)
                    stats["native"] += 1
                stats["objects"] += 1
                safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{rel}__{rtype}.{rname}")
                out = os.path.join(out_dir, safe + ".yaml")
                with open(out, "w", encoding="utf-8") as f:
                    f.write(doc + "\n")
                stats["sources"][os.path.basename(out)] = f"{rel}:{blk.line} {rtype}.{rname}"
    return stats


def _pod_specs(obj):
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    for path in (("template", "spec"), ("jobTemplate", "spec", "template", "spec"), ()):
        cur = spec
        for k in path:
            cur = cur.get(k) if isinstance(cur, dict) else None
        if isinstance(cur, dict) and isinstance(cur.get("containers"), list):
            yield cur


def is_patch(obj):
    """A workload whose containers name no image: a patch to an object made elsewhere (a Helm
    chart's Deployment, say), not an object of its own. Scanned whole it would "lack" every
    security setting the full object has, so it is counted as partial and not scanned."""
    for pod in _pod_specs(obj):
        if any(isinstance(c, dict) and "image" not in c for c in pod["containers"]):
            return True
    return False


def _body_doc(val, tf_dir, src_root):
    """A kubectl_manifest yaml_body as manifest text, or None if it cannot be resolved."""
    if isinstance(val, dict):
        return json.dumps(_json(val), indent=2)
    if isinstance(val, FileRef):
        p = re.sub(r"^\$\{path\.(module|root)\}/", "", val.path)
        if "${" in p:
            return None
        full = os.path.realpath(os.path.join(tf_dir, p))
        root = os.path.realpath(src_root)
        if os.path.commonpath([full, root]) != root or not os.path.isfile(full):
            return None
        with open(full, encoding="utf-8", errors="replace") as f:
            return f.read()
    if isinstance(val, str) and not isinstance(val, Unknown) and "kind" in val:
        return val
    return None
