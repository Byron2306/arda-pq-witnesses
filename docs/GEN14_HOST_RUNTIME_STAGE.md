# Gen14 isolated host checkpoint stage

Build and smoke-test this package as an ordinary user. It installs nothing,
does not access a host map or journal during smoke. The separate protected
activation entry is not available from the stage. Leave the signed Gen12
release alone.

```bash
/usr/bin/python3 -B -m tools.build_gen14_host_package \
  --sigstore-python "$HOME/.local/share/arda/venvs/shadow-sigstore-4.5.0/bin/python"
```

The build deliberately selects only the ARDA code required for checkpoint
and admission review, the existing pinned HSS **verifier** and its build
receipt, and the supplied fs-verity measurement helper with the exact hash
used in the passing rehearsal. It copies that Python ABI's Sigstore 4.5.0
site directory into the package. No fixture signer, venv scripts, .pth
startup hooks or Python cache files are shipped. Staging tests exercise the
native binary's build pin rather than trusting its filename.

The builder prints the stage path, the payload manifest SHA-256, and the
separate bootstrap SHA-256. The manifest records the interpreter ABI and
binary digest, and the exact regular file inventory of the payload. The
smoke run invokes the staged bootstrap with Python `-I -S -B` and the
fresh stage pin. It verifies the entire file tree before it imports the
packaged application modules or Sigstore. Expect
`GEN14_RUNTIME_STAGE_SMOKE_PASS`, with production still false.

The printed stage pin is a review input, **not an approved trust pin**.
For future installation the standard-library bootstrap itself must be
independently reviewed and installed at
`/usr/local/libexec/arda/gen14-host-bootstrap.py`. The root-only checkpoint
requires system Python in isolated mode, a root-owned approval pin under
`/etc/arda/gen14-admission/runtime.sha256`, the exact content-addressed
payload under `/usr/lib/arda/gen14-admission/releases/`, and a fixed,
independently reviewed request and context under the same approval directory.
It refuses to execute the smoke command under root. Do not run a staged
launcher with sudo or promote the stage by copying a freshly printed pin
into the approval directory.

The distribution's Python standard library, dynamic loader and system shared
libraries remain part of the platform trust base. Copying a venv exactly is
not a software supply-chain attestation. The smoke test verifies the copied
imports, not a successful real host checkpoint or a new live R13 capture.
Before enabling any writer, the approved package must also pin and exercise
native/operational verification dependencies in its protected context,
disable untrusted loader environment overrides before process start, and
bind its execution to the approved live host config and journaled stage.

## Protected activation wiring

The installed bootstrap recognizes `activate` only at the fixed system
path under isolated system Python. It requires separate root-protected
`activation-runtime.sha256` and `activation-bootstrap.sha256` approvals.
The ordinary runtime pin by itself does not enable the writer.

The activation module reads its reviewed request, context, context pin,
enrollment, public keys, PCR policy, Sigstore trust and Rekor policy only
from the protected approval directory. The certificate, signed permit,
raw live R13 capture and Rekor bundle are the fixed files in its
`evidence/` subdirectory. The approved OpenSSL binary digest is read from
`openssl.sha256`. No key or evidence is fetched by the launcher.
It checks the existing projection ledger, matching staged manifest and
current Gen12 checkpoint, and relies on the admission gate for quorum,
permit, proof, locks and the existing transaction protocol. Writable
projection handles open only in the verified writer callback. The staged
Sigstore subprocess runs isolated and offline, with a bounded environment.

The review journal is independently provisioned at
`/var/lib/arda/gen14-admission/review.sqlite3`. It is not blindly recreated
by the launcher, and it must not be reset on refusal. If an activation is
not confirmed, examine the existing journal before retrying. This patch
contains no installer, approval pins, signer enrollment, or live permit.
