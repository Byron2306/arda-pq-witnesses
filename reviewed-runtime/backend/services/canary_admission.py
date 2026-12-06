"""Pre-commit canary admission for a staged measured generation.

Modelled on the BEAST crystal lattice (``crystal_lattice_spine.admit_composite``):
every staged row is re-checked against current host reality *before* any
selector write, and the stage returns one typed verdict with reasons:

    ADMIT       every row matches reality and the maps have headroom
    REVALIDATE  reality moved in an explained way (package upgrade with a
                known new digest, fs-verity not yet enabled on an unchanged
                file, inode/dev moved under unchanged content). The exact
                paths and the new digests are returned; a fresh generation
                must be staged and reviewed. Never auto-applied.
    ESCALATE    the check could not be completed or needs an operator
                decision (unreadable path, map census unavailable, headroom
                below the reviewed floor, inconsistent verity parameters).
    REFUSE      unexplained drift, missing or non-regular file, malformed
                manifest. Fail closed.

Aggregation is fail-closed: REFUSE > ESCALATE > REVALIDATE > ADMIT.

This module is read-only. It never opens a BPF map for writing, never touches
/sys/fs/bpf, never enables fs-verity and never edits a manifest. The commit
path (``require_admit``) accepts ADMIT and nothing else.
"""
from dataclasses import dataclass, field
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

FS_IOC_MEASURE_VERITY = 0xc0046686  # same constant as proof_file_measurement

ADMIT, REFUSE, REVALIDATE, ESCALATE = 'ADMIT', 'REFUSE', 'REVALIDATE', 'ESCALATE'
_RANK = {ADMIT: 0, REVALIDATE: 1, ESCALATE: 2, REFUSE: 3}
SCHEMA = 'arda.canary_admission.v1'
ROW_MAPS = ('measured_exec_map', 'verity_identity_map')


class CanaryRefused(ValueError):
    pass


def worst(verdicts):
    result = ADMIT
    for v in verdicts:
        if _RANK[v] > _RANK[result]:
            result = v
    return result


# ---------------------------------------------------------------- reality probe

@dataclass
class Observation:
    path: str
    state: str                      # present | missing | not_regular | unreadable | error
    inode: int = None
    device: int = None
    sha256: str = None
    verity: str = 'unknown'          # enabled | disabled | unsupported | unknown
    verity_algorithm: int = None
    verity_digest: str = None
    detail: str = None


def encode_dev(device):
    """Kernel new_encode_dev(); the key layout projection_bpf.prepare uses."""
    return ((os.major(device) & 0xFFF) << 20) | (os.minor(device) & 0xFFFFF)


class HostReality:
    """Unprivileged, read-only probe of one path (O_NOFOLLOW, no writes)."""

    def __init__(self, chunk=1 << 20):
        self.chunk = chunk

    def observe(self, path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except FileNotFoundError:
            return Observation(path, 'missing')
        except PermissionError as exc:
            return Observation(path, 'unreadable', detail=exc.strerror)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return Observation(path, 'not_regular', detail='symlink')
            return Observation(path, 'error', detail=exc.strerror)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return Observation(path, 'not_regular', inode=st.st_ino, device=st.st_dev)
            obs = Observation(path, 'present', inode=st.st_ino, device=st.st_dev)
            buf = bytearray(struct.pack('=HH', 0, 64) + bytes(64))
            try:
                fcntl.ioctl(fd, FS_IOC_MEASURE_VERITY, buf, True)
                algorithm, size = struct.unpack('=HH', buf[:4])
                obs.verity, obs.verity_algorithm = 'enabled', algorithm
                obs.verity_digest = bytes(buf[4:4 + size]).hex()
            except OSError as exc:
                obs.verity = {errno.ENODATA: 'disabled', errno.ENOTTY: 'unsupported',
                              errno.EOPNOTSUPP: 'unsupported'}.get(exc.errno, 'unknown')
            h = hashlib.sha256()
            while True:
                block = os.read(fd, self.chunk)
                if not block:
                    break
                h.update(block)
            obs.sha256 = h.hexdigest()
            after = os.stat(path, follow_symlinks=False)
            if (after.st_ino, after.st_dev) != (st.st_ino, st.st_dev):
                obs.state, obs.detail = 'error', 'path_replaced_during_probe'
            return obs
        except PermissionError as exc:
            return Observation(path, 'unreadable', detail=exc.strerror)
        finally:
            os.close(fd)


# ------------------------------------------------------------ drift explainers

class ManifestExplainer:
    """Explains drift with a re-measured manifest (e.g. ~/arda-gen13-prep out/r12-staged.json)."""

    def __init__(self, manifest, label='remeasured_manifest'):
        self.label = label
        self.by_path = {e['path']: e for e in manifest_entries(manifest)}

    def explain(self, path, obs):
        e = self.by_path.get(path)
        if e and obs.sha256 and e.get('workload_digest') == 'sha256:' + obs.sha256:
            return {'source': self.label, 'new_workload_digest': e['workload_digest'],
                    'new_fs_verity_digest': e.get('fs_verity_digest'),
                    'new_fs_verity_algorithm_id': e.get('fs_verity_algorithm_id')}
        return None


class DigestSetExplainer:
    """Explains drift with sha256 digests pre-staged from .deb archives.

    ``digests`` maps path -> {'sha256': hex, 'package': name, 'version': v}.
    Build it offline with ``deb_member_digests`` (dpkg-deb --fsys-tarfile).
    """

    def __init__(self, digests, label='deb_archive'):
        self.digests, self.label = digests, label

    def explain(self, path, obs):
        for alias in path_aliases(path):
            d = self.digests.get(alias)
            if d and obs.sha256 and d['sha256'] == obs.sha256:
                return {'source': self.label, 'package': d.get('package'), 'version': d.get('version'),
                        'new_workload_digest': 'sha256:' + obs.sha256}
        return None


class DpkgExplainer:
    """Explains drift when the current bytes are what dpkg installed.

    Uses the md5sums dpkg recorded at unpack time plus the installed version.
    md5 is a provenance hint, not a security digest: the explanation only
    upgrades REFUSE to REVALIDATE (a new reviewed generation is still needed).
    """

    def __init__(self, info_dir='/var/lib/dpkg/info', status_path='/var/lib/dpkg/status'):
        self.info_dir, self.status_path = Path(info_dir), Path(status_path)
        self._owner = None
        self._versions = None

    def _index(self):
        if self._owner is None:
            self._owner = {}
            for listing in sorted(self.info_dir.glob('*.list')):
                pkg = listing.name[:-5]
                try:
                    for line in listing.read_text(errors='replace').splitlines():
                        self._owner.setdefault(line, pkg)
                except OSError:
                    continue
        return self._owner

    def _version(self, pkg):
        if self._versions is None:
            self._versions = {}
            try:
                block = {}
                for line in self.status_path.read_text(errors='replace').splitlines() + ['']:
                    if not line:
                        if 'Package' in block:
                            name = block['Package']
                            arch = block.get('Architecture')
                            self._versions[name] = block.get('Version')
                            if arch:
                                self._versions[f'{name}:{arch}'] = block.get('Version')
                        block = {}
                    elif not line.startswith(' ') and ':' in line:
                        k, v = line.split(':', 1)
                        block[k] = v.strip()
            except OSError:
                pass
        return self._versions.get(pkg)

    def explain(self, path, obs):
        if not obs.sha256:
            return None
        owner = self._index()
        for alias in path_aliases(path):
            pkg = owner.get(alias)
            if not pkg:
                continue
            sums = self.info_dir / f'{pkg}.md5sums'
            try:
                lines = sums.read_text(errors='replace').splitlines()
            except OSError:
                continue
            want = alias.lstrip('/')
            for line in lines:
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[1].strip() == want:
                    if _md5(path) == parts[0]:
                        return {'source': 'dpkg_md5sums', 'package': pkg, 'version': self._version(pkg),
                                'new_workload_digest': 'sha256:' + obs.sha256}
                    return None
        return None


def _md5(path):
    h = hashlib.md5(usedforsecurity=False)
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def path_aliases(path):
    """Merged-/usr aliases dpkg may list a path under."""
    out = [path]
    if path.startswith('/usr/'):
        out.append(path[4:])
    else:
        out.append('/usr' + path)
    return out


def deb_member_digests(deb_path, wanted_paths, *, run=None):
    """sha256 of selected members of a .deb, without installing it.

    Pure userspace: ``dpkg-deb --fsys-tarfile`` piped into tarfile. Lets the
    operator pre-stage the digests of an upgrade before apt replaces the file.
    """
    import subprocess
    import tarfile
    import io
    run = run or (lambda argv: subprocess.run(argv, check=True, capture_output=True, timeout=300).stdout)
    raw = run(['dpkg-deb', '--fsys-tarfile', str(deb_path)])
    info = run(['dpkg-deb', '-f', str(deb_path), 'Package', 'Version']).decode().splitlines()
    meta = dict(line.split(': ', 1) for line in info if ': ' in line)
    wanted = {alias: p for p in wanted_paths for alias in path_aliases(p)}
    found = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for member in tar:
            name = '/' + member.name.lstrip('./')
            if name in wanted and member.isreg():
                data = tar.extractfile(member).read()
                found[wanted[name]] = {'sha256': hashlib.sha256(data).hexdigest(),
                                       'package': meta.get('Package'), 'version': meta.get('Version'),
                                       'member': name}
    return found


# --------------------------------------------------------------- map headroom

@dataclass
class MapCensus:
    """Occupancy of the two allow maps. ``None`` means unreadable (unprivileged)."""
    capacity: dict = field(default_factory=dict)   # map -> max_entries
    occupied: dict = field(default_factory=dict)   # map -> current rows
    source: str = 'unavailable'

    @classmethod
    def from_adapter(cls, adapter):
        cap, occ = {}, {}
        for name in ROW_MAPS:
            m = adapter.maps[name]
            cap[name] = m.info['capacity']
            occ[name] = len(m.rows())
        return cls(cap, occ, 'live_pinned_maps_read_only')

    @classmethod
    def from_dump(cls, dump, capacity):
        occ = {name: len(dump.get(name) or []) for name in ROW_MAPS}
        return cls({name: capacity for name in ROW_MAPS}, occ, 'map_dump')


# ------------------------------------------------------------------ manifests

def manifest_entries(document):
    """Accept a bare measured manifest, a staging request, or a ledger record."""
    if isinstance(document, dict) and 'manifest' in document and isinstance(document['manifest'], dict):
        document = document['manifest']
    if isinstance(document, dict) and 'payload' in document and isinstance(document['payload'], dict):
        document = document['payload']
    if not isinstance(document, dict) or not isinstance(document.get('entries'), list):
        raise CanaryRefused('canary_manifest_shape')
    return document['entries']


def manifest_header(document):
    if isinstance(document, dict) and isinstance(document.get('manifest'), dict):
        document = document['manifest']
    return {k: document.get(k) for k in ('manifest_id', 'generation', 'node_id', 'cgroup_id', 'cgroup_kernel_id')}


# ------------------------------------------------------------------ the stage

def _row(path, verdict, reason, **extra):
    d = {'path': path, 'verdict': verdict, 'reason': reason}
    d.update({k: v for k, v in extra.items() if v is not None})
    return d


class CanaryAdmission:
    def __init__(self, reality=None, explainers=(), *, minimum_free_rows=256,
                 minimum_capacity=8192, reference_identities=None, headroom_required=True):
        self.reality = reality or HostReality()
        self.explainers = list(explainers)
        self.minimum_free_rows = minimum_free_rows
        self.minimum_capacity = minimum_capacity
        self.reference_identities = reference_identities or {}
        self.headroom_required = headroom_required

    def _explain(self, path, obs):
        for ex in self.explainers:
            got = ex.explain(path, obs)
            if got:
                return got
        return None

    def check_row(self, entry):
        path = entry.get('path')
        if not isinstance(path, str) or not path.startswith('/') or '..' in path.split('/'):
            return _row(str(path), REFUSE, 'manifest_path_invalid')
        wd = entry.get('workload_digest') or ''
        want_sha = wd[7:] if wd.startswith('sha256:') else None
        want_vd, want_alg = entry.get('fs_verity_digest'), entry.get('fs_verity_algorithm_id')
        if not want_sha or len(want_sha) != 64:
            return _row(path, REFUSE, 'manifest_workload_digest_invalid')
        obs = self.reality.observe(path)
        if obs.state == 'missing':
            return _row(path, REFUSE, 'path_missing')
        if obs.state == 'not_regular':
            return _row(path, REFUSE, 'path_not_regular', detail=obs.detail)
        if obs.state == 'unreadable':
            return _row(path, ESCALATE, 'path_unreadable', detail=obs.detail)
        if obs.state != 'present':
            return _row(path, ESCALATE, 'probe_error', detail=obs.detail)
        ident = {'inode': obs.inode, 'device': obs.device, 'device_key': encode_dev(obs.device)}
        ref = self.reference_identities.get(path)
        moved = bool(ref) and (ref.get('inode'), ref.get('device')) != (obs.inode, obs.device)
        if obs.sha256 != want_sha:
            why = self._explain(path, obs)
            current = {'old_workload_digest': wd, 'current_workload_digest': 'sha256:' + obs.sha256,
                       'current_verity': obs.verity, 'current_fs_verity_digest': obs.verity_digest}
            if why:
                actions = ['restage_new_digest']
                if obs.verity != 'enabled':
                    actions.insert(0, 'enable_verity')
                return _row(path, REVALIDATE, 'drift_explained', explanation=why, actions=actions,
                            **current, **ident)
            return _row(path, REFUSE, 'drift_unexplained', **current, **ident)
        # Content is exactly what was reviewed.
        if obs.verity == 'disabled':
            return _row(path, REVALIDATE, 'verity_not_enabled_content_matches', actions=['enable_verity'],
                        expected_fs_verity_digest=want_vd, **ident)
        if obs.verity != 'enabled':
            return _row(path, ESCALATE, 'verity_state_' + obs.verity, **ident)
        if (obs.verity_algorithm, obs.verity_digest) != (want_alg, want_vd):
            # Same bytes, different measurement: verity parameters differ
            # (block size / salt / algorithm). Needs a human, not a restage.
            return _row(path, ESCALATE, 'verity_parameters_differ', current_fs_verity_digest=obs.verity_digest,
                        expected_fs_verity_digest=want_vd, **ident)
        if moved:
            return _row(path, REVALIDATE, 'inode_or_device_moved', actions=['restage_identity'],
                        reference=ref, **ident)
        return _row(path, ADMIT, 'row_current', **ident)

    def check_headroom(self, rows_needed, census):
        if census is None or census.source == 'unavailable':
            v = ESCALATE if self.headroom_required else ADMIT
            return [{'map': '*', 'verdict': v, 'reason': 'map_census_unavailable'}]
        out = []
        for name in ROW_MAPS:
            cap, occ = census.capacity.get(name), census.occupied.get(name)
            if cap is None or occ is None:
                out.append({'map': name, 'verdict': ESCALATE, 'reason': 'map_census_incomplete'})
                continue
            free_after = cap - occ - rows_needed
            d = {'map': name, 'capacity': cap, 'occupied': occ, 'rows_needed': rows_needed,
                 'free_after': free_after, 'minimum_free_rows': self.minimum_free_rows}
            if cap < self.minimum_capacity:
                d.update(verdict=REFUSE, reason='map_capacity_below_reviewed_minimum')
            elif free_after < self.minimum_free_rows:
                # Not a refusal: the cure is a reviewed retire plan
                # (projection_residency), never clearing maps.
                d.update(verdict=ESCALATE, reason='map_headroom_insufficient_run_retire_plan')
            else:
                d.update(verdict=ADMIT, reason='headroom_ok')
            out.append(d)
        return out

    def evaluate(self, manifest, census=None):
        try:
            entries = manifest_entries(manifest)
        except CanaryRefused as exc:
            return self._result(manifest, [], [], [str(exc)], REFUSE)
        paths = [e.get('path') for e in entries]
        if len(set(paths)) != len(paths):
            return self._result(manifest, [], [], ['manifest_duplicate_path'], REFUSE)
        rows = [self.check_row(e) for e in entries]
        headroom = self.check_headroom(len(entries), census)
        verdict = worst([r['verdict'] for r in rows] + [h['verdict'] for h in headroom])
        reasons = sorted({f"{r['reason']}:{r['path']}" for r in rows if r['verdict'] != ADMIT}
                         | {f"{h['reason']}:{h['map']}" for h in headroom if h['verdict'] != ADMIT})
        return self._result(manifest, rows, headroom, reasons, verdict)

    def _result(self, manifest, rows, headroom, reasons, verdict):
        try:
            header = manifest_header(manifest)
        except Exception:
            header = {}
        counts = {v: sum(r['verdict'] == v for r in rows) for v in (ADMIT, REVALIDATE, ESCALATE, REFUSE)}
        result = {
            'schema': SCHEMA, 'verdict': verdict, 'reasons': reasons, 'manifest': header,
            'checked_rows': len(rows), 'row_counts': counts,
            'row_verdict': worst([r['verdict'] for r in rows]) if rows else REFUSE,
            'revalidate_paths': [r['path'] for r in rows if r['verdict'] == REVALIDATE],
            'enable_verity_paths': [r['path'] for r in rows if 'enable_verity' in (r.get('actions') or [])],
            'restage_paths': [r['path'] for r in rows if 'restage_new_digest' in (r.get('actions') or [])
                              or 'restage_identity' in (r.get('actions') or [])],
            'refuse_paths': [r['path'] for r in rows if r['verdict'] == REFUSE],
            'escalate_paths': [r['path'] for r in rows if r['verdict'] == ESCALATE],
            'findings': [r for r in rows if r['verdict'] != ADMIT],
            'headroom': headroom,
            'production_authorized': False,
        }
        result['evidence_sha256'] = hashlib.sha256(
            json.dumps(result, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return result


def summary(result):
    """Small journal-safe digest of a verdict (noted alongside admission evidence)."""
    return {k: result[k] for k in ('schema', 'verdict', 'reasons', 'checked_rows', 'row_counts',
                                    'revalidate_paths', 'evidence_sha256')}


def require_admit(result):
    """The commit path: anything but ADMIT is a refusal. Never coerces."""
    if not isinstance(result, dict) or result.get('schema') != SCHEMA:
        raise CanaryRefused('canary_admission_result_missing')
    verdict = result.get('verdict')
    if verdict != ADMIT:
        raise CanaryRefused('canary_admission_' + str(verdict).lower())
    return result


class CanaryGate:
    """Callable gate for a commit path: ``gate(plan, adapter) -> result``.

    ``manifest`` is the exact staged manifest the plan binds to; the census is
    taken from the caller's read-only adapter at gate time.
    """

    def __init__(self, manifest, admission=None, *, census_from_adapter=True):
        self.manifest = manifest
        self.admission = admission or CanaryAdmission()
        self.census_from_adapter = census_from_adapter

    def __call__(self, plan, adapter=None):
        header = manifest_header(self.manifest)
        if plan is not None and (plan.get('manifest_id') != header.get('manifest_id')
                                 or plan.get('generation') != header.get('generation')):
            return self.admission._result(self.manifest, [], [], ['canary_manifest_plan_mismatch'], REFUSE)
        census = None
        if self.census_from_adapter and adapter is not None:
            try:
                census = MapCensus.from_adapter(adapter)
            except Exception:
                census = None
        return self.admission.evaluate(self.manifest, census)
