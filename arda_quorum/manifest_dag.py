"""Opt-in v2: hash-consed Merkle DAG over artifact path components.

The flat ``artifact_root_sha256`` (proposal.validate_request: sha256 of the
canonical JSON of the whole artifact map) stays exactly as it is; witnesses
keep signing and pinning it. This module adds, *alongside* it:

  artifact_dag_root_sha256(artifacts)   Merkle root over the path tree
  delta(old, new)                       changed leaves, pruning equal subtrees
  prove(artifacts, path)                inclusion proof for one entry
  verify_proof(root, path, digest, p)   independent verifier

Model (BEAST FRACTALIS ``build``): a file is a leaf node; a directory is an
interior node over its sorted children. Identical subtrees hash to the same
node and are stored once (hash-consing), so N manifests that share most of
/usr cost one copy of the shared subtrees and a delta touches only the
differing paths.

Encoding (domain-separated, length-prefixed, no ambiguity):
  leaf = H(b"ARDA/DAG/LEAF/v1\\0" || u32(len name) || name || u32(len d) || d)
  dir  = H(b"ARDA/DAG/DIR/v1\\0"  || u32(n) || for each child sorted by name:
             u8(kind) || u32(len name) || name || child_hash[32])
  root = the hash of the dir node for "/" (hex)
kind: 0 = leaf, 1 = dir. ``d`` is the artifact digest as given (hex string,
ASCII bytes), so the same DAG can carry sha256 artifact digests or
fs-verity digests from a measured manifest.
"""
import hashlib
import struct

LEAF_TAG = b'ARDA/DAG/LEAF/v1\0'
DIR_TAG = b'ARDA/DAG/DIR/v1\0'
LEAF, DIR = 0, 1
SCHEMA = 'arda.manifest_dag.v2'


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def _lp(raw):
    return struct.pack('>I', len(raw)) + raw


def leaf_hash(name, digest):
    return hashlib.sha256(LEAF_TAG + _lp(name.encode()) + _lp(digest.encode())).digest()


def dir_hash(children):
    """children: iterable of (name, kind, hash32)."""
    items = sorted(children, key=lambda c: c[0].encode())
    body = b''.join(bytes([kind]) + _lp(name.encode()) + h for name, kind, h in items)
    return hashlib.sha256(DIR_TAG + struct.pack('>I', len(items)) + body).digest()


def split(path):
    need(isinstance(path, str) and path.startswith('/'), 'dag_path_absolute')
    parts = path.split('/')[1:]
    need(parts and all(p not in ('', '.', '..') for p in parts), 'dag_path_components')
    need(all('\0' not in p for p in parts), 'dag_path_nul')
    return parts


def _tree(artifacts):
    root = {}
    for path, digest in artifacts.items():
        need(isinstance(digest, str) and digest, 'dag_digest')
        node, parts = root, split(path)
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            need(isinstance(child, dict), 'dag_file_dir_conflict:' + path)
            node = child
        need(parts[-1] not in node, 'dag_file_dir_conflict:' + path)
        node[parts[-1]] = digest
    return root


class Dag:
    """Hash-consed node store. ``nodes[h] = ('leaf', name, digest) | ('dir', ((name,kind,h),...))``."""

    def __init__(self, artifacts):
        self.nodes = {}
        self.occurrences = 0
        self.leaves = len(artifacts)
        self.root = self._build(_tree(artifacts))

    def _build(self, tree):
        children = []
        for name, sub in tree.items():
            self.occurrences += 1
            if isinstance(sub, dict):
                h = self._build(sub)
                children.append((name, DIR, h))
            else:
                h = leaf_hash(name, sub)
                self.nodes.setdefault(h, ('leaf', name, sub))
                children.append((name, LEAF, h))
        h = dir_hash(children)
        self.nodes.setdefault(h, ('dir', tuple(sorted(children, key=lambda c: c[0].encode()))))
        return h

    @property
    def root_hex(self):
        return self.root.hex()

    def stats(self):
        return {'leaves': self.leaves, 'unique_nodes': len(self.nodes), 'occurrences': self.occurrences + 1}

    def children(self, h):
        node = self.nodes[h]
        need(node[0] == 'dir', 'dag_not_dir')
        return node[1]


def artifact_dag_root_sha256(artifacts):
    return Dag(artifacts).root_hex


def bindings_v2(artifacts, flat_root=None):
    """Opt-in v2 bindings. ``flat_root`` (if given) must be the existing v1 value."""
    from .quorum import canonical, sha
    flat = sha(canonical(artifacts))
    if flat_root is not None:
        need(flat_root == flat, 'flat_artifact_root_mismatch')
    dag = Dag(artifacts)
    return {'schema': SCHEMA, 'artifact_root_sha256': flat, 'artifact_dag_root_sha256': dag.root_hex,
            'artifact_count': len(artifacts), 'dag_stats': dag.stats()}


def manifest_leaves(manifest, field='fs_verity_digest'):
    """Measured-manifest entries as a path->digest map for the DAG."""
    if isinstance(manifest, dict) and isinstance(manifest.get('manifest'), dict):
        manifest = manifest['manifest']
    out = {}
    for e in manifest['entries']:
        need(e['path'] not in out, 'dag_duplicate_path')
        out[e['path']] = e[field] if field != 'workload_digest' else e[field].removeprefix('sha256:')
    return out


# ----------------------------------------------------------------------- delta

def delta(old, new):
    """Changed leaves between two artifact maps, pruning identical subtrees.

    Returns {'added': [...], 'removed': [...], 'changed': [{path, old, new}],
             'visited_dirs': n, 'pruned_dirs': n, 'old_root', 'new_root'}.
    """
    a, b = (old if isinstance(old, Dag) else Dag(old)), (new if isinstance(new, Dag) else Dag(new))
    out = {'added': [], 'removed': [], 'changed': [], 'visited_dirs': 0, 'pruned_dirs': 0,
           'old_root': a.root_hex, 'new_root': b.root_hex}

    def leaves_under(dag, h, prefix, sink):
        node = dag.nodes[h]
        if node[0] == 'leaf':
            sink.append(prefix)
            return
        for name, kind, ch in node[1]:
            leaves_under(dag, ch, prefix + '/' + name, sink)

    def walk(ha, hb, prefix):
        if ha == hb:
            out['pruned_dirs'] += 1
            return
        out['visited_dirs'] += 1
        ca = {n: (k, h) for n, k, h in a.children(ha)}
        cb = {n: (k, h) for n, k, h in b.children(hb)}
        for name in sorted(set(ca) | set(cb)):
            p = prefix + '/' + name
            if name not in cb:
                leaves_under(a, ca[name][1], p, out['removed'])
            elif name not in ca:
                leaves_under(b, cb[name][1], p, out['added'])
            else:
                (ka, xa), (kb, xb) = ca[name], cb[name]
                if xa == xb:
                    if ka == DIR:
                        out['pruned_dirs'] += 1
                    continue
                if ka == DIR and kb == DIR:
                    walk(xa, xb, p)
                elif ka == LEAF and kb == LEAF:
                    out['changed'].append({'path': p, 'old': a.nodes[xa][2], 'new': b.nodes[xb][2]})
                else:  # file <-> directory swap
                    leaves_under(a, xa, p, out['removed'])
                    leaves_under(b, xb, p, out['added'])

    walk(a.root, b.root, '')
    for k in ('added', 'removed'):
        out[k].sort()
    return out


# ------------------------------------------------------------ inclusion proofs

def prove(artifacts_or_dag, path):
    """Proof = for each directory from the leaf's parent up to the root, the
    *sibling* entries (name, kind, hash hex) at that level."""
    dag = artifacts_or_dag if isinstance(artifacts_or_dag, Dag) else Dag(artifacts_or_dag)
    parts = split(path)
    h = dag.root
    chain = []
    for i, part in enumerate(parts):
        kids = {n: (k, ch) for n, k, ch in dag.children(h)}
        need(part in kids, 'dag_path_absent:' + path)
        kind, ch = kids[part]
        need(kind == (LEAF if i == len(parts) - 1 else DIR), 'dag_path_kind:' + path)
        chain.append([[n, k, x.hex()] for n, (k, x) in sorted(kids.items(), key=lambda t: t[0].encode())
                      if n != part])
        h = ch
    digest = dag.nodes[h][2]
    levels = list(reversed(chain))  # leaf's parent first
    return {'schema': SCHEMA + '.proof', 'path': path, 'digest': digest, 'root': dag.root_hex,
            'levels': levels}


def verify_proof(root_hex, path, digest, proof):
    """Independent verifier: recomputes the root from the leaf and siblings."""
    try:
        parts = split(path)
        levels = proof['levels'] if isinstance(proof, dict) else proof
        if len(levels) != len(parts):
            return False
        h, kind = leaf_hash(parts[-1], digest), LEAF
        for depth, siblings in enumerate(levels):
            name = parts[len(parts) - 1 - depth]
            sib = []
            for n, k, x in siblings:
                if n == name or k not in (LEAF, DIR):
                    return False
                raw = bytes.fromhex(x)
                if len(raw) != 32:
                    return False
                sib.append((n, k, raw))
            if len({n for n, _, _ in sib}) != len(sib):
                return False
            h, kind = dir_hash(sib + [(name, kind, h)]), DIR
        return h.hex() == root_hex
    except (ValueError, TypeError, KeyError):
        return False
