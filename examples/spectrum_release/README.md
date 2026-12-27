# Local Spectrum source release

This example runs the separately supplied Spectrum finite-fixture checks of all
thirteen layers through the root launcher `tectonica.py`, packages the committed
source files of the root and **all** pinned layers (XIV, XV, Identity, PoA,
Person, DoubleFibre, NCNC, DeltaE and the three Crown 2 source works as
submodules, plus the Probe VI and Crown 2 companion trees that the root commit
pins as ordinary tracked trees), and releases those exact
ZIP bytes through the NC25OL local document gateway. The archive also contains
the original observation and a manifest. A committed regular file whose path
ends with an image, video, PDF or nested-archive suffix (`.gif`, `.png`,
`.jpg`, `.jpeg`, `.webp`, `.mp4`, `.webm`, `.mov`, `.pdf`, `.zip`), compared
without regard to case, is recorded in the manifest with reason
`IMAGE_SUFFIX` instead of packaged; no other filter exists, and every other
committed regular file of those trees is packaged, or the run is refused. A path is
read as Git lists it, without normalization, so an absolute path, a backslash, a
colon, a name that is not UTF-8, or an empty, `.`, `..` or `.git` part gives
`SOURCE_PATH`. The archive path
of a root file is its path; the archive path of a layer file has the prefix
`layers/<Name>/` (for example `layers/NCNC/`). Archive paths are compared without regard to case, and
two equal archive paths, or an archive path beginning with `release/`, give
`SOURCE_PATH_COLLISION`. A layer's own `release/` directory is therefore packaged
under its layer prefix.

## Scope and limits

A successful result means that these pinned source bytes, read from a checkout
that stayed quiescent during the run (see below), produced the expected
supplied-fixture output and that the resulting ZIP reached the authenticated
local document target under a separate synthetic owner decision. It does not
establish correctness of arbitrary Spectrum inputs, real-system exhaustion,
semantic identity, structural time, full Regime W, or a deployed witness network.

Coverage is the root (including the tracked Probe VI and Crown 2 trees under
their `layers/` prefixes) and all eleven submodule layers. Each known layer gitlink must
match the snapshot revision (`SOURCE_GITLINK`) and its tree is read from that
commit. Root gitlinks the Ledger does not know are accepted and listed in the
manifest under `pinned_layers_not_packaged` by path and commit only. The
inventory does not list, read or package their trees, the observation does not
run them, and nothing is claimed about their content. The example does not check
that the commit of such a gitlink exists in its own repository; the commit is
recorded as the root tree declares it. Every layer repository must be checked
out at the root's gitlink (`SOURCE_REVISION`).

Every committed regular file passes the same blob, size, path and
checkout-byte checks, including the files excluded by suffix, and every
non-excluded file is packaged, including the 16 MiB limit on every committed
blob, so a larger file is refused with `SOURCE_BLOB`. The exclusion rule reads
the path suffix only, not the content, and is the only filter. Excluded files
are not archive members, and nothing else is dropped.

The local source repositories and caller are trusted and must remain quiescent.
The inventory compares every tracked regular file to its committed blob without
newline normalization, as well as checking revisions, gitlinks and clean state.
Symlinks, gitlinks inside any layer tree, ignored files and hidden index flags are
refused. These comparisons are observations, not filesystem locks or protection
against a hostile process changing and restoring bytes during execution. The
inventory is collected three times, when the release is prepared, again right
after the observation, and again before submission; each collection checks every
file against its blob between two snapshots of the repositories. The observation
runs the stitch from the checkout by path between the first and the second
collection, because the runner and the modules it imports are read when the child process
starts. A file replaced after the first collection and restored before the second
is not detected, so a successful result is evidence about the committed bytes only
while the checkout stays quiescent.
Running the stitch from the committed Git objects instead of the checkout would
remove this assumption; this example does not do so. The selected commits are
operator inputs; a commit ID does not authenticate its publisher.

The observation engine is inactive. Its registry record must match the initially
inactive release engine's record exactly. This is equality of declared context,
not an assertion that the two engine instances are the same authority. The
example demonstrates denial before explicitly activating the release fixture
and issuing its grant. A green Spectrum observation grants no authority.

All boundaries of [the local gateway](../local_release/README.md) apply, namely synthetic
identities and a fixed clock, one serialized owner, separate SQLite stores,
trusted loopback target, and keys retained in the parent process. Reopening stores
is not a full process restart. After recovering the admitted operation the
example reads the target again and compares its ZIP bytes, the returned receipt,
both target row counts, the Ledger event history and the remaining budget with
the committed result. The checks cover the observed logical effect and do not
count physical writes. Pending operations do
not gain permission from this package. Source changes after collection,
including changes to image files or pinned-only gitlinks, require
recollection; no calendar-time validity guarantee is inferred from an unchanged
source snapshot.

The ZIP contains the packaged committed source files; Git history and Git
administrative files are not part of the committed trees. Original source
texts and licences are
unchanged. Their licences remain applicable; inclusion does not relicense them
under the Ledger code licence. The source manifest and observation are inside
`release/`; the final ZIP SHA-256 is outside to avoid self-reference. A report
hash is an integrity binding, not a signature or an independent proof that the
producer ran the code.

## Run

Use Python 3.11, 3.12 or 3.14 with Ledger's pinned dependencies installed. Supply a
clean Spectrum checkout with every submodule layer at the root's gitlink and an
explicitly chosen full root commit. Its working bytes must equal committed bytes, including
line endings. A checkout whose Git filters transform bytes is refused; use a
separate checkout with those transformations disabled, rather than changing a
working research tree. Output must be a new directory outside both source trees.

```text
python -B examples/spectrum_release/spectrum_release.py --spectrum-root /absolute/spectrum --spectrum-revision FULL_COMMIT --output /absolute/new-run
```

`result.json` records the pins of the Spectrum root and all thirteen layers, the archive
SHA-256, size, limit and remaining headroom (`archive_limit_bytes`,
`archive_headroom_bytes`), the number of files excluded by suffix, manifest
and observation hashes, both receipts, the denial before activation and the
successful recovery, together with the pinned-only layers. On the current
Spectrum composition the archive stays inside the gateway's 8 MiB document
limit; a tree whose archive outgrows it is refused with `ARCHIVE_SIZE`. The
limit is the gateway's own and is unchanged; the recorded headroom documents
the remaining room.
`spectrum-source-release.zip` is the exact document read back from the target.
The directory also holds three local SQLite stores; distribute the ZIP and
result, not the local database files. Running the command makes no public upload
and registers nothing in OTCS.

The final archive is limited to 8 MiB by the example gateway (the wire body
ceiling is 16 MiB; decoded documents and source archives take half). The exclusion rule
does not change that limit; a larger archive is refused with `ARCHIVE_SIZE`.
Identical source, manifest and observation bytes rebuild the same ZIP within one
Python/zlib runtime. A new observation has fresh timestamps and an identifier, so
a new run is expected to have a different ZIP hash. Cross-version compressor
identity is not promised.

## Checks

```text
python -B -m unittest discover -s examples/spectrum_release -p "test_*.py" -v
python -B examples/spectrum_release/mutate_spectrum_release.py --scratch /absolute/scratch
python -B -m unittest discover -s examples/local_release -p "test_*.py" -v
python -B examples/local_release/mutate_document_session.py --scratch /absolute/scratch
```

These checks are separate from Ledger's core acceptance suite. Synthetic test
sources exercise the adapter boundaries; the CLI additionally executes the real,
operator-selected Spectrum sources. Source mutations operate on copies and must
fail at their named test before any earlier test does.

## Compatibility

The manifest and result formats of this example changed from
`nc25ol-spectrum-source-release/v2` / `nc25ol-spectrum-local-release-result/v2`
to `.../v3`. The manifest and result now cover the root and all thirteen pinned
layers, and the result additionally records `archive_limit_bytes` and
`archive_headroom_bytes`. The suffix exclusion itself is unchanged from
v2, and excluded files stay recorded under `excluded_files` with reason
`IMAGE_SUFFIX`, which also covers the listed video, PDF and ZIP types. Tools reading v2 manifests or results must adapt.
`RESULT.md`/`result.json` in this directory record the v3 run of 30 November
2026 over all thirteen layers of Spectrum `v00.13.02`; the earlier v2
XIV/XV-only result is no longer shipped. The observation report keeps its
`nc25ol-spectrum-observation/v1` format string; its `facts` gained per-layer
results with per-connection byte counts and digests, and partial launches now
carry per-layer `VERIFIED`/`REFUSED`/`NOT_MEASURED` results instead of empty
facts.
