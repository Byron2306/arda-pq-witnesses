"""Pre-commit canary admission: typed verdicts against faked host reality."""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'reviewed-runtime'))
sys.path.insert(0, str(ROOT))
from backend.services import canary_admission as ca  # noqa: E402

LIBS = ('/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2', '/usr/lib/x86_64-linux-gnu/libc.so.6',
        '/usr/lib/x86_64-linux-gnu/libm.so.6', '/usr/lib/x86_64-linux-gnu/libzstd.so.1.5.7')


def h(tag):
    return hashlib.sha256(tag.encode()).hexdigest()


def entry(path, content='v1'):
    return {'path': path, 'workload_digest': 'sha256:' + h(path + content),
            'fs_verity_algorithm_id': 1, 'fs_verity_digest': h('verity' + path + content)}


def manifest(paths, generation=14, manifest_id='measured-fixture'):
    return {'schema_version': 'arda.measured_manifest.v1', 'manifest_id': manifest_id,
            'generation': generation, 'node_id': 'debian', 'entries': [entry(p) for p in paths]}


class FakeReality:
    """path -> Observation; default: present, verity enabled, content == v1."""

    def __init__(self, overrides=None):
        self.overrides = overrides or {}
        self.seen = []

    def observe(self, path):
        self.seen.append(path)
        if path in self.overrides:
            return self.overrides[path]
        return ca.Observation(path, 'present', inode=100 + len(path), device=66309, sha256=h(path + 'v1'),
                              verity='enabled', verity_algorithm=1, verity_digest=h('verity' + path + 'v1'))


def drifted(path, verity='disabled'):
    return ca.Observation(path, 'present', inode=999, device=66309, sha256=h(path + 'v2'), verity=verity,
                          verity_algorithm=1 if verity == 'enabled' else None,
                          verity_digest=h('verity' + path + 'v2') if verity == 'enabled' else None)


def unverified(path):
    return ca.Observation(path, 'present', inode=7, device=66309, sha256=h(path + 'v1'), verity='disabled')


def census(occupied=990, capacity=8192):
    return ca.MapCensus({m: capacity for m in ca.ROW_MAPS}, {m: occupied for m in ca.ROW_MAPS}, 'fixture')


PATHS = [f'/usr/bin/tool{i}' for i in range(133)] + list(LIBS)


class CanaryAdmissionTests(unittest.TestCase):
    def test_all_rows_current_with_headroom_admits(self):
        r = ca.CanaryAdmission(FakeReality()).evaluate(manifest(PATHS), census())
        self.assertEqual(r['verdict'], ca.ADMIT, r['reasons'])
        self.assertEqual(r['checked_rows'], 137)
        self.assertIs(ca.require_admit(r), r)
        self.assertFalse(r['production_authorized'])

    def test_live_gen14_shape_revalidates_three_drifted_libs_and_libm_needs_only_verity(self):
        remeasured = {'entries': [dict(entry(p, 'v2'), fs_verity_digest=h('new' + p)) for p in LIBS[:2] + LIBS[3:]]}
        reality = FakeReality({LIBS[0]: drifted(LIBS[0]), LIBS[1]: drifted(LIBS[1]),
                               LIBS[2]: unverified(LIBS[2]), LIBS[3]: drifted(LIBS[3])})
        adm = ca.CanaryAdmission(reality, [ca.ManifestExplainer(remeasured)])
        r = adm.evaluate(manifest(PATHS), census())
        self.assertEqual(r['verdict'], ca.REVALIDATE)
        self.assertEqual(r['revalidate_paths'], list(LIBS))
        self.assertEqual(r['restage_paths'], [LIBS[0], LIBS[1], LIBS[3]])
        self.assertEqual(sorted(r['enable_verity_paths']), sorted(LIBS))
        libm = next(f for f in r['findings'] if f['path'] == LIBS[2])
        self.assertEqual(libm['actions'], ['enable_verity'])
        self.assertEqual(libm['reason'], 'verity_not_enabled_content_matches')
        libc = next(f for f in r['findings'] if f['path'] == LIBS[1])
        self.assertEqual(libc['explanation']['new_fs_verity_digest'], h('new' + LIBS[1]))
        with self.assertRaisesRegex(ca.CanaryRefused, 'canary_admission_revalidate'):
            ca.require_admit(r)

    def test_unexplained_drift_refuses_with_exact_path(self):
        r = ca.CanaryAdmission(FakeReality({LIBS[1]: drifted(LIBS[1])})).evaluate(manifest(PATHS), census())
        self.assertEqual(r['verdict'], ca.REFUSE)
        self.assertEqual(r['refuse_paths'], [LIBS[1]])
        self.assertIn('drift_unexplained:' + LIBS[1], r['reasons'])
        with self.assertRaisesRegex(ca.CanaryRefused, 'canary_admission_refuse'):
            ca.require_admit(r)

    def test_deb_prestaged_digest_explains_drift(self):
        deb = {LIBS[3].replace('/usr', '', 1): {'sha256': h(LIBS[3] + 'v2'), 'package': 'libzstd1',
                                               'version': '1.5.7+dfsg-1+deb13u1'}}
        r = ca.CanaryAdmission(FakeReality({LIBS[3]: drifted(LIBS[3], 'enabled')}),
                               [ca.DigestSetExplainer(deb)]).evaluate(manifest(PATHS), census())
        self.assertEqual(r['verdict'], ca.REVALIDATE)
        f = r['findings'][0]
        self.assertEqual(f['explanation']['package'], 'libzstd1')
        self.assertEqual(f['actions'], ['restage_new_digest'])

    def test_missing_symlink_and_unreadable(self):
        p = PATHS
        r = ca.CanaryAdmission(FakeReality({p[0]: ca.Observation(p[0], 'missing')})).evaluate(manifest(p), census())
        self.assertEqual((r['verdict'], r['findings'][0]['reason']), (ca.REFUSE, 'path_missing'))
        r = ca.CanaryAdmission(FakeReality({p[0]: ca.Observation(p[0], 'not_regular', detail='symlink')})).evaluate(manifest(p), census())
        self.assertEqual(r['verdict'], ca.REFUSE)
        r = ca.CanaryAdmission(FakeReality({p[0]: ca.Observation(p[0], 'unreadable')})).evaluate(manifest(p), census())
        self.assertEqual((r['verdict'], r['escalate_paths']), (ca.ESCALATE, [p[0]]))

    def test_refuse_dominates_escalate_dominates_revalidate(self):
        p = PATHS
        o = {p[0]: ca.Observation(p[0], 'unreadable'), p[1]: unverified(p[1])}
        self.assertEqual(ca.CanaryAdmission(FakeReality(o)).evaluate(manifest(p), census())['verdict'], ca.ESCALATE)
        o[p[2]] = drifted(p[2])
        self.assertEqual(ca.CanaryAdmission(FakeReality(o)).evaluate(manifest(p), census())['verdict'], ca.REFUSE)

    def test_same_bytes_different_verity_parameters_escalates(self):
        p = PATHS[0]
        o = ca.Observation(p, 'present', inode=1, device=2, sha256=h(p + 'v1'), verity='enabled',
                           verity_algorithm=2, verity_digest='ab' * 64)
        r = ca.CanaryAdmission(FakeReality({p: o})).evaluate(manifest(PATHS), census())
        self.assertEqual((r['verdict'], r['findings'][0]['reason']), (ca.ESCALATE, 'verity_parameters_differ'))

    def test_inode_or_device_moved_under_same_bytes_revalidates(self):
        p = PATHS[5]
        refs = {p: {'inode': 1, 'device': 66309}}
        r = ca.CanaryAdmission(FakeReality(), reference_identities=refs).evaluate(manifest(PATHS), census())
        self.assertEqual(r['verdict'], ca.REVALIDATE)
        self.assertEqual(r['findings'][0]['actions'], ['restage_identity'])
        refs = {p: {'inode': 100 + len(p), 'device': 66309}}
        r = ca.CanaryAdmission(FakeReality(), reference_identities=refs).evaluate(manifest(PATHS), census())
        self.assertEqual(r['verdict'], ca.ADMIT)

    def test_headroom(self):
        adm = ca.CanaryAdmission(FakeReality())
        m = manifest(PATHS)
        self.assertEqual(adm.evaluate(m, None)['verdict'], ca.ESCALATE)
        self.assertIn('map_census_unavailable:*', adm.evaluate(m, None)['reasons'])
        self.assertEqual(adm.evaluate(m, census(occupied=8192 - 137 - 256))['verdict'], ca.ADMIT)
        r = adm.evaluate(m, census(occupied=8192 - 137 - 255))
        self.assertEqual(r['verdict'], ca.ESCALATE)
        self.assertTrue(any('run_retire_plan' in x for x in r['reasons']))
        self.assertEqual(adm.evaluate(m, census(occupied=0, capacity=4096))['verdict'], ca.REFUSE)
        self.assertEqual(ca.CanaryAdmission(FakeReality(), headroom_required=False).evaluate(m, None)['verdict'], ca.ADMIT)

    def test_map_dump_census(self):
        dump = {'measured_exec_map': [{'key': '00', 'value': '01'}] * 4000, 'verity_identity_map': []}
        c = ca.MapCensus.from_dump(dump, 8192)
        self.assertEqual(c.occupied, {'measured_exec_map': 4000, 'verity_identity_map': 0})

    def test_malformed_manifests_refuse(self):
        adm = ca.CanaryAdmission(FakeReality())
        self.assertEqual(adm.evaluate({'nope': 1}, census())['verdict'], ca.REFUSE)
        m = manifest(PATHS[:2]); m['entries'].append(dict(m['entries'][0]))
        self.assertEqual(adm.evaluate(m, census())['reasons'], ['manifest_duplicate_path'])
        m = manifest(['relative/path'])
        self.assertEqual(adm.evaluate(m, census())['verdict'], ca.REFUSE)
        m = manifest(PATHS[:1]); m['entries'][0]['workload_digest'] = 'md5:x'
        self.assertEqual(adm.evaluate(m, census())['verdict'], ca.REFUSE)

    def test_require_admit_never_coerces(self):
        for bad in (None, {}, {'verdict': 'ADMIT'}, {'schema': ca.SCHEMA, 'verdict': 'admit'}):
            with self.assertRaises(ca.CanaryRefused):
                ca.require_admit(bad)

    def test_accepts_request_and_ledger_record_shapes(self):
        m = manifest(PATHS)
        adm = ca.CanaryAdmission(FakeReality())
        self.assertEqual(adm.evaluate({'manifest': m}, census())['verdict'], ca.ADMIT)
        self.assertEqual(adm.evaluate({'payload': m}, census())['verdict'], ca.ADMIT)

    def test_gate_binds_plan_to_manifest_and_reads_census_from_adapter(self):
        class M:
            def __init__(self, n): self.info, self.n = {'capacity': 8192}, n
            def rows(self): return {i: 1 for i in range(self.n)}
        adapter = type('A', (), {'maps': {'measured_exec_map': M(10), 'verity_identity_map': M(10)}})()
        gate = ca.CanaryGate(manifest(PATHS), ca.CanaryAdmission(FakeReality()))
        r = gate({'manifest_id': 'measured-fixture', 'generation': 14}, adapter)
        self.assertEqual(r['verdict'], ca.ADMIT)
        self.assertEqual(r['headroom'][0]['occupied'], 10)
        r = gate({'manifest_id': 'other', 'generation': 14}, adapter)
        self.assertEqual((r['verdict'], r['reasons']), (ca.REFUSE, ['canary_manifest_plan_mismatch']))
        s = ca.summary(gate({'manifest_id': 'measured-fixture', 'generation': 14}, adapter))
        self.assertEqual(set(s), {'schema', 'verdict', 'reasons', 'checked_rows', 'row_counts',
                                  'revalidate_paths', 'evidence_sha256'})

    def test_real_staging_request_fixture_evaluates_all_137_rows(self):
        request = json.loads((ROOT / 'inputs/generation14-staging-request.json').read_text())
        entries = request['manifest']['entries']
        over = {}
        for e in entries:
            p = e['path']
            over[p] = ca.Observation(p, 'present', inode=1, device=1, sha256=e['workload_digest'][7:],
                                     verity='enabled', verity_algorithm=e['fs_verity_algorithm_id'],
                                     verity_digest=e['fs_verity_digest'])
        over[LIBS[2]] = unverified(LIBS[2])
        over[LIBS[2]].sha256 = next(e for e in entries if e['path'] == LIBS[2])['workload_digest'][7:]
        r = ca.CanaryAdmission(FakeReality(over)).evaluate(request, census())
        self.assertEqual(r['checked_rows'], 137)
        self.assertEqual((r['verdict'], r['revalidate_paths']), (ca.REVALIDATE, [LIBS[2]]))


class HostRealityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def test_regular_file_symlink_missing(self):
        f = self.d / 'f'; f.write_bytes(b'hello')
        o = ca.HostReality().observe(str(f))
        self.assertEqual((o.state, o.sha256), ('present', hashlib.sha256(b'hello').hexdigest()))
        self.assertIn(o.verity, {'disabled', 'unsupported', 'unknown'})
        self.assertEqual((o.inode, o.device), (f.stat().st_ino, f.stat().st_dev))
        (self.d / 'l').symlink_to(f)
        self.assertEqual(ca.HostReality().observe(str(self.d / 'l')).state, 'not_regular')
        self.assertEqual(ca.HostReality().observe(str(self.d / 'nope')).state, 'missing')
        self.assertEqual(ca.HostReality().observe(str(self.d)).state, 'not_regular')

    def test_encode_dev_matches_projection_key_layout(self):
        dev = os.makedev(259, 5)
        self.assertEqual(ca.encode_dev(dev), (259 << 20) | 5)


class ExplainerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def test_dpkg_md5sums_explains_only_matching_bytes(self):
        lib = self.d / 'lib.so'; lib.write_bytes(b'new-bytes')
        info = self.d / 'info'; info.mkdir()
        alias = str(lib)
        (info / 'libx1:amd64.list').write_text(alias + '\n')
        (info / 'libx1:amd64.md5sums').write_text(hashlib.md5(b'new-bytes').hexdigest() + '  ' + alias.lstrip('/') + '\n')
        status = self.d / 'status'
        status.write_text('Package: libx1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0-1\n\n')
        ex = ca.DpkgExplainer(info, status)
        obs = ca.HostReality().observe(alias)
        got = ex.explain(alias, obs)
        self.assertEqual((got['source'], got['package'], got['version']), ('dpkg_md5sums', 'libx1:amd64', '2.0-1'))
        lib.write_bytes(b'tampered')
        self.assertIsNone(ca.DpkgExplainer(info, status).explain(alias, ca.HostReality().observe(alias)))

    def test_deb_member_digests_without_installing(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w') as tar:
            data = b'libzstd-new'
            ti = tarfile.TarInfo('./usr/lib/x86_64-linux-gnu/libzstd.so.1.5.7'); ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))
        calls = []
        def run(argv):
            calls.append(argv)
            return buf.getvalue() if '--fsys-tarfile' in argv else b'Package: libzstd1\nVersion: 1.5.7+dfsg-1+deb13u1\n'
        got = ca.deb_member_digests('/x.deb', [LIBS[3]], run=run)
        self.assertEqual(got[LIBS[3]]['sha256'], hashlib.sha256(b'libzstd-new').hexdigest())
        self.assertEqual(got[LIBS[3]]['version'], '1.5.7+dfsg-1+deb13u1')
        self.assertTrue(all(a[0] == 'dpkg-deb' for a in calls))


class CliTests(unittest.TestCase):
    def test_cli_exit_codes_and_live_replay_refusal(self):
        from tools import gen14_canary_admission as cli
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        f = Path(tmp.name) / 'f'; f.write_bytes(b'x')
        m = {'manifest_id': 'm', 'generation': 12, 'entries': [
            {'path': str(f), 'workload_digest': 'sha256:' + hashlib.sha256(b'x').hexdigest(),
             'fs_verity_algorithm_id': 1, 'fs_verity_digest': '00' * 32}]}
        mp = Path(tmp.name) / 'm.json'; mp.write_text(json.dumps(m))
        dump = Path(tmp.name) / 'dump.json'; dump.write_text(json.dumps({'measured_exec_map': [], 'verity_identity_map': []}))
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(['--manifest', str(mp), '--no-dpkg', '--census-dump', str(dump)])
        self.assertIn(code, (10, 20))  # tmpfs: verity disabled (REVALIDATE) or unsupported (ESCALATE)
        self.assertIn('canary admission:', out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(['--manifest', str(mp), '--live-replay', 'yes'])
        self.assertEqual(code, 30)
        self.assertIn('live_replay_flag_absent', out.getvalue())


if __name__ == '__main__':
    unittest.main()
