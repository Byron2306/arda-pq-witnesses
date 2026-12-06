"""Opt-in v2 Merkle-DAG manifest root, delta and inclusion proofs."""
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from arda_quorum import manifest_dag as md  # noqa: E402
from arda_quorum import proposal  # noqa: E402
from arda_quorum.quorum import canonical, sha  # noqa: E402

REQUEST = ROOT / 'inputs/generation14-staging-request.json'


def d(x):
    return (x * 64)[:64]


class ManifestDagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = REQUEST.read_bytes()
        cls.request = json.loads(cls.raw)
        cls.artifacts = cls.request['deployment']['artifacts']

    def test_flat_root_unchanged_and_witness_bindings_untouched(self):
        bound = proposal.validate_request(self.raw, proposal.REVIEWED_REQUEST_SHA256)
        v2 = md.bindings_v2(self.artifacts, flat_root=bound['artifact_root_sha256'])
        self.assertEqual(v2['artifact_root_sha256'], sha(canonical(self.artifacts)))
        self.assertNotIn('artifact_dag_root_sha256', bound)  # what witnesses sign is unchanged
        self.assertEqual(v2['artifact_count'], 569)
        with self.assertRaisesRegex(ValueError, 'flat_artifact_root_mismatch'):
            md.bindings_v2(self.artifacts, flat_root='0' * 64)

    def test_root_is_deterministic_and_order_independent(self):
        a = md.artifact_dag_root_sha256(self.artifacts)
        b = md.artifact_dag_root_sha256(dict(reversed(list(self.artifacts.items()))))
        self.assertEqual(a, b)
        changed = dict(self.artifacts); k = next(iter(changed)); changed[k] = d('f')
        self.assertNotEqual(a, md.artifact_dag_root_sha256(changed))

    def test_hash_consing_dedups_identical_subtrees(self):
        arts = {f'/r{i}/lib/{n}': d(n) for i in range(10) for n in 'abc'}
        dag = md.Dag(arts)
        s = dag.stats()
        self.assertEqual(s['leaves'], 30)
        # 10 identical /rN/lib subtrees collapse: 3 leaves + 1 lib + 1 rN + root
        self.assertEqual(s['unique_nodes'], 6)
        self.assertGreater(s['occurrences'], s['unique_nodes'])

    def test_inclusion_proof_for_every_real_artifact(self):
        dag = md.Dag(self.artifacts)
        for path, digest in self.artifacts.items():
            p = md.prove(dag, path)
            self.assertEqual(p['digest'], digest)
            self.assertTrue(md.verify_proof(dag.root_hex, path, digest, p), path)

    def test_tampered_proofs_fail(self):
        dag = md.Dag(self.artifacts)
        path, digest = next(iter(self.artifacts.items()))
        p = md.prove(dag, path)
        self.assertFalse(md.verify_proof(dag.root_hex, path, d('0'), p))
        self.assertFalse(md.verify_proof(d('1'), path, digest, p))
        self.assertFalse(md.verify_proof(dag.root_hex, path + 'x', digest, p))
        bad = copy.deepcopy(p)
        lvl = next(l for l in bad['levels'] if l)
        lvl[0][2] = d('2')
        self.assertFalse(md.verify_proof(dag.root_hex, path, digest, bad))
        bad = copy.deepcopy(p); bad['levels'] = bad['levels'][:-1]
        self.assertFalse(md.verify_proof(dag.root_hex, path, digest, bad))
        bad = copy.deepcopy(p)
        lvl = next(l for l in bad['levels'] if l); lvl.append(list(lvl[0]))  # duplicate sibling
        self.assertFalse(md.verify_proof(dag.root_hex, path, digest, bad))
        self.assertFalse(md.verify_proof(dag.root_hex, 'relative', digest, p))
        with self.assertRaisesRegex(ValueError, 'dag_path_absent'):
            md.prove(dag, '/no/such/file')

    def test_delta_lists_changed_added_removed_and_prunes_equal_subtrees(self):
        old = dict(self.artifacts)
        new = dict(old)
        libc = '/usr/lib/x86_64-linux-gnu/libc.so.6'
        some = sorted(p for p in old if p != libc)
        new[some[0]] = d('e')
        removed = some[1]; del new[removed]
        new['/usr/lib/x86_64-linux-gnu/libnew.so.1'] = d('a')
        out = md.delta(old, new)
        self.assertEqual(out['changed'], [{'path': some[0], 'old': old[some[0]], 'new': d('e')}])
        self.assertEqual(out['removed'], [removed])
        self.assertEqual(out['added'], ['/usr/lib/x86_64-linux-gnu/libnew.so.1'])
        self.assertGreater(out['pruned_dirs'], 0)
        self.assertLess(out['visited_dirs'], len(md.Dag(old).nodes))
        same = md.delta(old, dict(old))
        self.assertEqual((same['changed'], same['added'], same['removed'], same['visited_dirs']), ([], [], [], 0))

    def test_delta_handles_file_directory_swap(self):
        out = md.delta({'/a/b': d('1')}, {'/a/b/c': d('2')})
        self.assertEqual((out['removed'], out['added']), (['/a/b'], ['/a/b/c']))

    def test_measured_manifest_leaves_gen12_to_gen14_style_delta(self):
        m14 = self.request['manifest']
        m12 = copy.deepcopy(m14)
        added = self.request['added_measured_paths']
        m12['entries'] = [e for e in m12['entries'] if e['path'] not in added]
        libc = next(e for e in m12['entries'] if e['path'].endswith('/libc.so.6'))
        libc['fs_verity_digest'] = d('c')
        out = md.delta(md.manifest_leaves(m12), md.manifest_leaves(m14))
        self.assertEqual(out['added'], sorted(added))
        self.assertEqual([c['path'] for c in out['changed']], [libc['path']])
        wl = md.manifest_leaves(m14, 'workload_digest')
        self.assertTrue(all(len(v) == 64 for v in wl.values()))

    def test_shape_validation(self):
        for bad in ({'rel': d('1')}, {'/a//b': d('1')}, {'/a/../b': d('1')}, {'/a': ''}):
            with self.assertRaises(ValueError):
                md.Dag(bad)
        with self.assertRaisesRegex(ValueError, 'dag_file_dir_conflict'):
            md.Dag({'/a': d('1'), '/a/b': d('2')})

    def test_cli_root_prove_verify(self):
        from tools import gen14_manifest_dag as cli
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(['root', str(REQUEST)]), 0)
        root = json.loads(out.getvalue())
        self.assertEqual(root['artifact_root_sha256'],
                         proposal.validate_request(self.raw, proposal.REVIEWED_REQUEST_SHA256)['artifact_root_sha256'])
        path = '/usr/lib/x86_64-linux-gnu/libc.so.6'
        if path not in self.artifacts:
            path = next(iter(self.artifacts))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(['prove', str(REQUEST), path])
        pf = Path(tmp.name) / 'p.json'; pf.write_text(out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(['verify', root['artifact_dag_root_sha256'], path, self.artifacts[path], str(pf)])
        self.assertEqual(code, 0)


if __name__ == '__main__':
    unittest.main()
