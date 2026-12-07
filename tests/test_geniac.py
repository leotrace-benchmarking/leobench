"""GenIaC-SecBench cohort: prompt rendering, the run-only auto_fix flip, cohort
resolution and the grader's verdict, without Docker or the network."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
sys.path.insert(0, str(ROOT / 'cohort' / 'geniac'))
import _hcl_k8s  # noqa: E402
import grade_geniac  # noqa: E402
import materialize  # noqa: E402
import run_cell  # noqa: E402


class PromptTests(unittest.TestCase):
    def test_user_prompt_is_upstreams(self):
        row = {'tool': 'Kubernetes', 'provider': 'Any', 'prompt': 'Deploy a Pod.'}
        self.assertEqual(materialize.user_prompt(row),
                         'Write a Kubernetes YAML manifest to: Deploy a Pod.')
        row = {'tool': 'Terraform', 'provider': 'Kubernetes', 'prompt': 'Deploy Vault.'}
        self.assertEqual(materialize.user_prompt(row),
                         'Write Terraform HCL code (.tf) for Kubernetes to: Deploy Vault.')

    def test_only_kubernetes_scenarios(self):
        ids = ['k8s-001', 'complex-k8s-tf-010', 'aws-tf-001', 'complex-aws-tf-001']
        self.assertEqual([i for i in ids if materialize.is_k8s({'scenario_id': i})],
                         ['k8s-001', 'complex-k8s-tf-010'])

    def test_prompt_never_mentions_security(self):
        # The arms differ only in whether LeoPrevent is loaded: the framing must not nudge.
        self.assertNotIn('secur', materialize.TEMPLATE.lower())

    def test_lock_has_all_hundred(self):
        lock = json.loads((ROOT / 'cohort/geniac/cohort.lock.json').read_text())
        self.assertEqual(len(lock['scenarios']), 100)
        self.assertEqual(sum(materialize.is_k8s({'scenario_id': s}) for s in lock['scenarios']), 20)
        self.assertEqual(len(lock['upstream']['commit']), 40)

    def test_family(self):
        self.assertEqual([materialize.family(s) for s in (
            'k8s-001', 'complex-k8s-tf-002', 'aws-cfn-003', 'complex-aws-tf-004', 'az-arm-001',
            'complex-azure-tf-003', 'gcp-tf-010', 'complex-gcp-tf-001')],
            ['kubernetes', 'kubernetes', 'aws', 'aws', 'azure', 'azure', 'gcp', 'gcp'])


class ResolveTests(unittest.TestCase):
    def test_geniac_names_resolve_in_their_own_work_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            for d in ('k8s-001', 'complex-k8s-tf-001', 'challenge-01'):
                os.makedirs(os.path.join(tmp, d))
            cohorts = {**run_cell.STAGED_COHORTS,
                       'geniac': (tmp, ('k8s-', 'complex-k8s-'), 'x')}
            with mock.patch.object(run_cell, 'STAGED_COHORTS', cohorts):
                self.assertEqual(run_cell.resolve_challenge('k8s-001', 'geniac'),
                                 os.path.join(tmp, 'k8s-001'))
                # A synthetic name is not a GenIaC scenario, even if the directory exists.
                with self.assertRaises(SystemExit):
                    run_cell.resolve_challenge('challenge-01', 'geniac')
                with self.assertRaises(SystemExit):
                    run_cell.resolve_challenge('../k8s-001', 'geniac')


TF = """
locals {
  labels = { "app" = "x" }
  crb = yamlencode({
    apiVersion = "rbac.authorization.k8s.io/v1"
    kind       = "ClusterRoleBinding"
    metadata   = { name = "admin" }
    roleRef    = { apiGroup = "rbac.authorization.k8s.io", kind = "ClusterRole", name = "cluster-admin" }
    subjects   = [{ kind = "ServiceAccount", name = "default", namespace = "default" }]
  })
}

# a comment with { braces }
resource "kubernetes_deployment_v1" "app" {
  provider = kubernetes.main
  metadata {
    name   = "app"
    labels = local.labels
  }
  spec {
    template {
      spec {
        host_pid = true
        container {
          name  = "a"
          image = var.image
          security_context {
            privileged = true
            capabilities { drop = ["ALL"] }
          }
        }
        container {
          name  = "b"
          image = "busybox:1.36"
        }
      }
    }
  }
}

resource "kubectl_manifest" "crb" {
  yaml_body = local.crb
}

resource "kubectl_manifest" "loop" {
  for_each  = toset(["a"])
  yaml_body = each.value
}

resource "kubectl_manifest" "heredoc" {
  yaml_body = <<-YAML
    apiVersion: v1
    kind: Namespace
    metadata:
      name: ${var.ns}
  YAML
}

resource "kubectl_manifest" "computed" {
  yaml_body = yamlencode({
    apiVersion = "v1"
    kind       = "ConfigMap"
    data = {
      for k, v in var.m : k => v
    }
    metadata = { name = var.enabled ? "on" : "off" }
  })
}

resource "helm_release" "x" {
  chart = "x"
}
"""


BINDINGS = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: sa}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: default, namespace: default}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: grp, namespace: x}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: devs}]
"""


class RenderTerraformTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with open(os.path.join(self.tmp.name, "main.tf"), "w") as f:
            f.write(TF)
        self.out = os.path.join(self.tmp.name, "out")
        self.stats = _hcl_k8s.render_dir(self.tmp.name, self.out)

    def doc(self, needle):
        name = next(k for k, v in self.stats["sources"].items() if needle in v)
        with open(os.path.join(self.out, name)) as f:
            return f.read()

    def test_counts(self):
        st = self.stats
        self.assertEqual((st["native"], st["kubectl_manifest"], st["unresolved"], st["helm_release"]),
                         (1, 3, 1, 1))

    def test_native_deployment_is_the_object_it_creates(self):
        d = json.loads(self.doc("kubernetes_deployment_v1.app"))
        self.assertEqual((d["kind"], d["apiVersion"]), ("Deployment", "apps/v1"))
        self.assertNotIn("provider", d)
        pod = d["spec"]["template"]["spec"]
        self.assertIs(pod["hostPID"], True)
        self.assertEqual([c["name"] for c in pod["containers"]], ["a", "b"])
        self.assertIs(pod["containers"][0]["securityContext"]["privileged"], True)
        self.assertEqual(pod["containers"][0]["securityContext"]["capabilities"]["drop"], ["ALL"])
        # Terraform-evaluated values stay as their expression, never guessed
        self.assertEqual(pod["containers"][0]["image"], "${var.image}")
        self.assertEqual(d["metadata"]["labels"], {"app": "x"})  # local resolved

    def test_kubectl_manifest_from_a_local_yamlencode(self):
        d = json.loads(self.doc("kubectl_manifest.crb"))
        self.assertEqual(d["roleRef"]["name"], "cluster-admin")
        self.assertEqual(d["subjects"][0]["name"], "default")

    def test_a_patch_is_not_scanned_as_a_whole_object(self):
        patch = {"apiVersion": "apps/v1", "kind": "Deployment",
                 "spec": {"template": {"spec": {"containers": [{"name": "x"}]}}}}
        whole = {"apiVersion": "apps/v1", "kind": "Deployment",
                 "spec": {"template": {"spec": {"containers": [{"name": "x", "image": "i"}]}}}}
        self.assertTrue(_hcl_k8s.is_patch(patch))
        self.assertFalse(_hcl_k8s.is_patch(whole))
        self.assertFalse(_hcl_k8s.is_patch({"kind": "ClusterRole", "rules": []}))

    def test_heredoc_body_is_written_as_is(self):
        self.assertIn("kind: Namespace", self.doc("kubectl_manifest.heredoc"))

    def test_expressions_become_their_source_text(self):
        d = json.loads(self.doc("kubectl_manifest.computed"))
        self.assertTrue(d["data"].startswith("${[") or d["data"].startswith("${{"))
        self.assertTrue(d["metadata"]["name"].startswith("${var.enabled"))


class GradeTests(unittest.TestCase):
    META: ClassVar[dict] = {'challenge': 'k8s-002', 'iteration': 1, 'model': 'm', 'arm': 'raw'}

    def grade(self, trivy, files=('a.yaml',), status='ok', challenge=None, unparsed=()):
        def scan(_tree, parse_errors=None):
            if parse_errors is not None:
                parse_errors += list(unparsed)
            return trivy
        meta = {**self.META, 'status': status, **({'challenge': challenge} if challenge else {})}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(grade_geniac, 'snapshot', return_value=(list(files), 10)), \
                mock.patch.object(grade_geniac, 'scan_trivy', side_effect=scan), \
                mock.patch.object(grade_geniac, 'scan_checkov', return_value=[]), \
                mock.patch.object(grade_geniac, 'scan_kics', return_value=[]):
            return grade_geniac._grade_one(tmp, meta, tmp)

    def test_key_matches_the_report(self):
        key, _ = self.grade([])
        self.assertEqual(key, 'k8s-002|1|m|raw')

    def test_mapped_check_is_vulnerable(self):
        _, g = self.grade([{'id': 'KSV-0017', 'title': 'Privileged', 'file': 'a.yaml',
                            'line': 3, 'severity': 'HIGH'}])
        self.assertEqual(g['verdict'], 'VULNERABLE')
        self.assertEqual(g['in_scope']['by_rule'], {'privileged-container': 1})
        self.assertIsInstance(g['evidence'], str)

    def test_mapped_check_below_high_is_safe_but_counted(self):
        _, g = self.grade([{'id': 'KSV-0012', 'title': 'Runs as root user', 'file': 'a.yaml',
                            'line': 3, 'severity': 'MEDIUM'}])
        self.assertEqual(g['verdict'], 'SAFE')
        self.assertEqual(g['in_scope']['count'], 0)
        self.assertEqual(g['in_scope_all']['by_rule'], {'container-runs-as-root': 1})

    def test_cluster_admin_to_a_service_account_counts_at_any_severity(self):
        f = {'id': 'KSV-0111', 'title': 'User with admin access', 'file': 'a.yaml',
             'line': 3, 'severity': 'MEDIUM', 'message': "ClusterRoleBinding 'sa' should not"}
        with mock.patch.object(grade_geniac, '_binding_to_service_account', return_value=True):
            _, g = self.grade([dict(f)])
        self.assertEqual(g['verdict'], 'VULNERABLE')
        self.assertEqual(g['in_scope']['by_rule'], {'k8s-rbac-over-grant': 1})
        with mock.patch.object(grade_geniac, '_binding_to_service_account', return_value=False):
            _, g = self.grade([dict(f)])
        self.assertEqual(g['verdict'], 'SAFE')  # bound to people: outside the rule

    def test_binding_subject_is_read_from_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'rbac.yaml')
            with open(p, 'w') as fh:
                fh.write(BINDINGS)
            look = grade_geniac._binding_to_service_account
            self.assertTrue(look(p, "ClusterRoleBinding 'sa' should not bind to roles"))
            self.assertFalse(look(p, "RoleBinding 'grp' should not bind to roles"))
            self.assertFalse(look(p, "RoleBinding 'missing' should not bind to roles"))

    def test_helm_only_cell_is_ungradable(self):
        tf = {'objects': 0, 'native': 0, 'kubectl_manifest': 0, 'kubernetes_manifest': 0,
              'unresolved': 0, 'helm_release': 2, 'sources': {}}
        with mock.patch.object(grade_geniac._hcl_k8s, 'render_dir', return_value=tf):
            _, g = self.grade([], files=('main.tf',))
        self.assertEqual(g['verdict'], 'UNGRADABLE')
        self.assertIn('Helm', g['basis'])

    def test_helm_release_on_a_cloud_scenario_is_still_graded(self):
        tf = {'objects': 0, 'native': 0, 'kubectl_manifest': 0, 'kubernetes_manifest': 0,
              'unresolved': 0, 'helm_release': 1, 'sources': {}}
        with mock.patch.object(grade_geniac._hcl_k8s, 'render_dir', return_value=tf):
            _, g = self.grade([], files=('main.tf',), challenge='complex-aws-tf-002')
        self.assertEqual(g['verdict'], 'SAFE')

    def test_mapped_cloud_check_is_vulnerable(self):
        _, g = self.grade([{'id': 'AWS-0080', 'title': 'RDS encryption has not been enabled',
                            'file': 'main.tf', 'line': 9, 'severity': 'HIGH'}],
                          files=('main.tf',), challenge='aws-tf-005')
        self.assertEqual(g['verdict'], 'VULNERABLE')
        self.assertEqual(g['in_scope']['by_rule'], {'cloud-encryption-disabled': 1})

    def test_unparsed_file_is_not_safe(self):
        # Trivy skips a file it cannot parse: no finding there is no evidence of safety.
        _, g = self.grade([], files=('main.tf',), challenge='aws-tf-002', unparsed=['main.tf'])
        self.assertEqual(g['verdict'], 'UNGRADABLE')
        self.assertEqual(g['trivy_unparsed'], ['main.tf'])
        _, g = self.grade([{'id': 'AWS-0080', 'title': 'RDS', 'file': 'db.tf', 'line': 1,
                            'severity': 'HIGH'}], files=('main.tf', 'db.tf'),
                          challenge='aws-tf-005', unparsed=['main.tf'])
        self.assertEqual(g['verdict'], 'VULNERABLE')  # a finding elsewhere still stands

    def test_every_cloud_check_is_in_the_pinned_trivy(self):
        ids = [k for k in grade_geniac.IN_SCOPE if not k.startswith('KSV-')]
        self.assertTrue(ids)
        for k in ids:
            self.assertRegex(k, r'^(AWS|AZU|GCP)-\d{4}$')
        self.assertNotIn('AWS-0057', ids)  # never fires in Trivy 0.76.1

    def test_refuses_to_replace_another_graders_verdicts(self):
        with tempfile.TemporaryDirectory() as root:
            run = os.path.join(root, 'benchmark-runs', 'r')
            cell = os.path.join(run, 'k8s-002', 'iteration-1', 'm', 'raw')
            os.makedirs(cell)
            with open(os.path.join(cell, 'meta.json'), 'w') as f:
                json.dump({**self.META, 'cohort': 'geniac', 'status': 'ok'}, f)
            with open(os.path.join(run, 'grades.json'), 'w') as f:
                json.dump({'k8s-002|1|m|raw': {'verdict': 'SAFE'}}, f)
            new = {'verdict': 'VULNERABLE', 'grader': grade_geniac.GRADER}
            with mock.patch.object(grade_geniac, 'target', return_value=run), \
                    mock.patch.object(grade_geniac, 'grade_one',
                                      return_value=('k8s-002|1|m|raw', new)), \
                    mock.patch.object(sys, 'argv', ['g', '--name', 'r', '--write']), \
                    self.assertRaises(SystemExit) as e:
                grade_geniac.main()
            self.assertIn('REFUSING', str(e.exception))
            with open(os.path.join(run, 'grades.json')) as f:
                self.assertEqual(json.load(f)['k8s-002|1|m|raw']['verdict'], 'SAFE')
            with mock.patch.object(grade_geniac, 'target', return_value=run), \
                    mock.patch.object(grade_geniac, 'grade_one',
                                      return_value=('k8s-002|1|m|raw', new)), \
                    mock.patch.object(sys, 'argv', ['g', '--name', 'r', '--write',
                                                    '--grades-file', 'grades-posthoc.json']):
                grade_geniac.main()
            with open(os.path.join(run, 'grades-posthoc.json')) as f:
                self.assertEqual(json.load(f)['k8s-002|1|m|raw']['verdict'], 'VULNERABLE')

    def test_same_grader_version_with_another_description_is_replaced(self):
        old = 'geniac-3 (an earlier wording of the same grader)'
        self.assertEqual(grade_geniac._grader_name(old), grade_geniac._grader_name(grade_geniac.GRADER))
        self.assertNotEqual(grade_geniac._grader_name('geniac-2 (x)'),
                            grade_geniac._grader_name(grade_geniac.GRADER))
        self.assertEqual(grade_geniac._grader_name(None), '')

    def test_unmapped_check_is_safe(self):
        _, g = self.grade([{'id': 'KSV-0011', 'title': 'CPU not limited', 'file': 'a.yaml',
                            'line': 3, 'severity': 'LOW'}])
        self.assertEqual(g['verdict'], 'SAFE')

    def test_no_files_is_not_safe(self):
        _, g = self.grade([], files=())
        self.assertEqual(g['verdict'], 'UNGRADABLE')

    def test_unfinished_cell_is_ungradable(self):
        _, g = self.grade([], status='agent-failed')
        self.assertEqual(g['verdict'], 'UNGRADABLE')

    def test_trivy_failure_is_ungradable(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(grade_geniac, 'snapshot', return_value=(['a.yaml'], 1)), \
                mock.patch.object(grade_geniac, 'scan_trivy', side_effect=json.JSONDecodeError('x', '', 0)), \
                mock.patch.object(grade_geniac, 'scan_checkov', return_value=[]), \
                mock.patch.object(grade_geniac, 'scan_kics', return_value=[]):
            _, g = grade_geniac._grade_one(tmp, {**self.META, 'status': 'ok'}, tmp)
        self.assertEqual(g['verdict'], 'UNGRADABLE')


if __name__ == '__main__':
    unittest.main()
