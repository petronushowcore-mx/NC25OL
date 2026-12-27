# Spectrum and NC25OL, one local source release

On 30 November 2026, Spectrum's supplied fixtures were executed through the root
launcher from the pinned source trees of all thirteen layers of the
Tectonica Spectrum release `v00.13.02`. NC25OL then admitted a separate operation,
storing the source ZIP and its observation in an authenticated local document
target. The original machine result is [result.json](result.json).

## Observed result and limits

Before a separate synthetic owner activation, the release was refused with
`DECLARATION_NOT_ACTIVE`. After activation it committed. Reading back the target
returned the exact archive bytes. Recovery returned the same receipt with one
document, one target receipt and one debit. The fixture's structural budget went
from 400 to 360.

Spectrum reported 15 supplied scenarios and 28 control rows over
10 connections of 13 layers. The pairing verdict was
`ANNIHILATING`; `global_class_zero` was false and `full_regime_w` was
`NOT_EVALUATED`. These are separate statements, preserved in the machine result.

This is a local example using synthetic authority and a fixed authority clock.
It does not certify arbitrary systems, real-system exhaustion, semantic identity,
structural time, deployment conformance or a live witness network. Source trees
and the local caller are trusted and quiescent; pre/post comparisons are not
filesystem locks. Reopening stores retains keys in the parent process rather
than recovering authority after a full process restart. Hashes bind bytes;
they are not publisher signatures. `publicly_published: false` records that the
example did not upload its source archive to a public service.

## Exact source versions

| Repository | Commit |
| --- | --- |
| [Spectrum](https://github.com/petronushowcore-mx/TECTONICA), tag `v00.13.02` | `7c1be4c3645c9e3d07da9a310b6b3fad0cce283f` |
| XIV submodule | `d03e16a3094996bf5d2947e3b1ee073b102573ee` |
| XV submodule | `73b6a0c25bf0a92cc64ff3357d08d9e60b398f7d` |
| Identity submodule | `6b981f322f9b4ae5fb6181f77f27b8ef759096d5` |
| PoA submodule | `659216ec808a765ea686e7a9cca14a6bd12e8f15` |
| Person submodule | `37f6598edeb036c531b04f4b855203df8499c953` |
| DoubleFibre submodule | `fed7eed1736d29733bdee0b4b000eed2e87d37cd` |
| NCNC submodule | `f93e44c162c8143c5c45fb7c558784ce6f5ff7a5` |
| DeltaE submodule | `f76477caa9cbe482a42a8a43797353dfc686d28e` |
| Crown2-Mirrors submodule | `5513da4bfd20e357f1246f3298536ceef5cb614f` |
| Crown2-WarriorIII submodule | `e3782212b631f33760209558da7dd2ded46bafdc` |
| Crown2-BodyIV submodule | `5642212f43ce8c208b0b8a5f9b41fdd71023359a` |

The Probe VI and Crown 2 trees are tracked in the Spectrum root commit.

The observed archive contained 435 committed source files of the root and all
eleven submodule layers, with the Probe VI and Crown 2 trees under their layer
prefixes, plus its manifest and observation. Its size was 2178233 bytes,
within the 8388608-byte limit, and its SHA-256 was
`b53315712a41ecba6b17f42d3fd2b127c02d6ed63c8e3c78cca9e47c99362c34`.
This result records that local artifact; the archive is not included here.
`result.json` records its manifest and observation hashes and both receipts.
`document_payload_hash` is the gateway's hash of document name and encoded
bytes, not the ZIP SHA-256.

25 committed files end with an image, video, PDF or nested-archive
suffix. The manifest records them instead of packaging them.

| Path | Size | Git blob | SHA-256 |
| --- | --- | --- | --- |
| `assets/layers.webp` | 10416164 | `34d9790de033e1c4ed92a6824dbac8b8436bc017` | `d10a3a526682a170b3bc93c002023ce1a14e52f411c6fc41e677793acaba54b6` |
| `layers/Crown2-BodyIV/Body-IV-EN-20261119.pdf` | 335077 | `05aa528724336633b80d28f7891b1c30c5dc916a` | `f381465a664c60635aa1f3bcb8d3d4bd67bf21ef327e01c5abd52b235f014067` |
| `layers/Crown2-BodyIV/body-iv-EN-companion-20261119.zip` | 110760 | `a7844033678a5182313c67ed8039c73c4e07d8b2` | `b40e61713f8dabd05977a7a352674675b3476402eb32ca4d81f6d5df6cdc1c66` |
| `layers/Crown2-BodyIV/the-body-they-are-building-part-iv-cover.jpg` | 114356 | `5be1227fad5256ebbad26f1fa192203756a91f2e` | `9b039d634c5d1f49ea55157bebba2c4673c9f68cb2e262ce017887b72b6515a3` |
| `layers/Crown2-BodyIV/the-body-they-are-building-part-iv-poster.mp4` | 1491409 | `a13cec06c1ef2231f113515442d773f4d52d0398` | `7d33874a3e3394df2c6fc266685f102e04292408cce0112358ec038136a0c203` |
| `layers/Crown2-BodyIV/the-body-they-are-building-part-iv-poster.webp` | 6592266 | `10ccd864ac1102e97a32d6e10c2bc125243fae85` | `5639bf051f14cd4251c12dfe9c16bf5ac096ca8a857d1599d8c06651381a3c4d` |
| `layers/Crown2-Mirrors/Mirrors-of-Whole-Trajectories-EN-20261119.pdf` | 640007 | `6646b67ef587c15e191f2dbb88153ac5a217ea4e` | `fff8866131e688dc97c87ca41d2c966a56ae6193c2025995c41530b78787163f` |
| `layers/Crown2-Mirrors/mirrors-EN-companion-20261119.zip` | 237722 | `c746d6877ae79fe3735b8fb9cdb12244c7521365` | `91a31b752d71fb35d5bfd6c08793eb30d0cb8dfec1f7b6272b40142dc283d72e` |
| `layers/Crown2-Mirrors/mirrors-of-whole-trajectories-cover.jpg` | 87489 | `b85dd1020483c51ced03456ad11c9a3748bc2866` | `03907caa46cc983f991772bcd551b05264b0233a12e54853fa067a170d5a93d0` |
| `layers/Crown2-Mirrors/mirrors-of-whole-trajectories-poster.mp4` | 394945 | `7eeff7b0187291b465a9619b567bb917135d9b88` | `bfeb0826d5a763565c79e5dd4f5d068f13d8559af416a75f80821d6a6f680dfe` |
| `layers/Crown2-Mirrors/mirrors-of-whole-trajectories-poster.webp` | 2122470 | `b23a43f12b711d1997d58336df842e45e6c53941` | `41d4a0ac5859eb8aa988e922672a13283b33f5d6d0eb95b77e9f415fe932fbf7` |
| `layers/Crown2-WarriorIII/Thousand-Year-Warrior-III-EN-20261119.pdf` | 565933 | `e2fab0d8f283d581d0bfbbc13936dd81e21dda1e` | `a56d7f8f504ed52a61373e0970c444c3c3401c70ec8dfbe1693dc381ccdfad52` |
| `layers/Crown2-WarriorIII/thousand-year-warrior-iii-cover.jpg` | 108224 | `77693f3b953f2a8cc1fc2142c34b2e4cd95404f3` | `6a354adb83406666c3b78ab7f45ec2d9498536757839e3085a2eb2fefb69af4a` |
| `layers/Crown2-WarriorIII/thousand-year-warrior-iii-poster.mp4` | 2279123 | `381189f48143dfb77854c05978d286cec0d9ebde` | `5c2ce6768b5742ea25ee58f76a563c14022c4585478f3789f1d419f1c9d4d051` |
| `layers/Crown2-WarriorIII/thousand-year-warrior-iii-poster.webp` | 8934836 | `2e69e0774736593a2b45856d2d1251839c73449b` | `a89097475eaf17cba551db85c124a8940185520a8a888a2bd769fa6bbe679ce9` |
| `layers/Crown2-WarriorIII/warrior-iii-EN-companion-20261119.zip` | 118396 | `db9ae7712c5976135a7de0184eb34068304f6e69` | `807b9000031b26643a6c77ebb2a562c88e238a6639b6ef69a11e13a9da2d30dd` |
| `layers/DeltaE/assets/delta-e.gif` | 11755478 | `d5e7381de025e53ead54f8c5a70aa693f6e2c1da` | `0d8390759cf14b13f90205dbd371b8c94b674350e6b0d92a7d388f9da371de4f` |
| `layers/DoubleFibre/The-Double-Fibre-of-Verification-v1.1.pdf` | 104914 | `2bbc7c3f405afe4028dc1cce0a4d73d740af96c5` | `3ae4a2e6ca546a32d25362aaac9f6ff6adc2976a0a8ead64541cdb0b5a4d1a5a` |
| `layers/DoubleFibre/double-fibre-cover.png` | 714393 | `66cb57fc6671cae1e8266328ef131b41b1530e77` | `22b957e44bbb3126fe21ea5ab0f9284b54c6e3946247da4082365a8c811eeb4e` |
| `layers/Identity/assets/Identity-Does-Not-Drift-cover.png` | 2179370 | `74bbc694726373f00963a466f428250d637bb75f` | `035c54e17a3a582e4ce6e9dac4d5ce471d830f774921f6ef47decf4154388a89` |
| `layers/Identity/paper/Identity-Does-Not-Drift.pdf` | 185733 | `0e730bfc0da0d62931cd89b898caea7c7e435062` | `d79b0d94f4e3611e6ecef2495205d2c2691b1ab8fd3504c959305c34b0cbd775` |
| `layers/Person/assets/person-cover.png` | 2255353 | `4b0b06e82136f5488999c7b1565727c26a4953fe` | `8b94152a370078544243fa889aa9e198265181069e6ff216dc595bac9aa33caa` |
| `layers/Person/paper/thousand-year-warrior-ii.pdf` | 26461 | `968596dd6e341d9fed4edd1aefeb78be10607692` | `0e8c481d6ffc2e2bbf2c328901c51daa7510dd6b64f181917464d3aa69d7c547` |
| `layers/PoA/Phys of Abstr.png` | 1739098 | `a97bf84998ee42b45bdaa93ab6005f04994cb522` | `138c044b8e7a131f3fd87a51485fc5457a4818d06233f4f38405e4536a924f3f` |
| `layers/PoA/The Physics of Abstraction - Identity at the Seam (2026).pdf` | 98415 | `c9999e6fcf5e83e29d46d6dab9bdd3be2d5c4d0f` | `1a68c9b750a07947f3b58aa4e4c0bfc380bac855103d2e9903c6c03e3f0f5724` |

Every root gitlink is a layer the example knows, so no gitlink is recorded by
path and commit only.

## Reproduce

Use Python 3.11, 3.12 or 3.14 and Git 2.45 or later; the recorded run used
Python 3.14.4 and Git 2.53.0 on Linux x86_64. Create a separate Spectrum
checkout without newline transformations, with every submodule at the root's
gitlink.

```text
git -c core.autocrlf=false -c core.eol=lf clone --recurse-submodules --branch v00.13.02 https://github.com/petronushowcore-mx/TECTONICA.git spectrum
```

The recorded checkout was cloned on Windows without `core.eol=lf`; the two
`text=auto` files in `layers/XIV/harness` were then checked out again on Linux,
which gives their committed LF bytes. A clone made as above needs no such step.

From the NC25OL package root, with absolute paths to that checkout and a new
output directory outside both source trees, run this.

```text
python -m pip install --require-hashes -r requirements-lock.txt
python -B tests/verify_package.py
python -B examples/spectrum_release/spectrum_release.py --spectrum-root /absolute/spectrum --spectrum-revision 7c1be4c3645c9e3d07da9a310b6b3fad0cce283f --output /absolute/new-run
python -B -m unittest discover -s examples/spectrum_release -p "test_*.py" -v
python -B examples/spectrum_release/mutate_spectrum_release.py --scratch /absolute/scratch
```

The command runs the real pinned Spectrum sources, writes a new local source ZIP
and result, and verifies admission, exact target bytes and recovery. No public
upload or OTCS registration is performed. Each fresh observation has new
timestamps and an identifier; each local session has fresh signing keys. A rerun
is expected to produce different archive and receipt hashes. The observation in
the archive also records `collection.stdout_sha256`, the hash of the Spectrum
runner's output, and that output depends on the absolute path of the Spectrum
checkout, so the same commit checked out elsewhere gives another value.
Rebuilding from the same source, observation and manifest bytes is
deterministic within one Python/zlib runtime.

The NC2.5 core is not included. Without the separately supplied core, package
verification reports external-core checks as `NOT_RUN`; it does not reproduce
the private strict-core verification.

## Licences

This result, the machine result and the example code fall under the MIT terms
for `examples/` in the root [LICENSE](../../LICENSE). The Ledger documents
listed there have separate CC BY 4.0 terms. Spectrum and its layers remain
separate works under their own terms. The Spectrum root is under CC BY-NC-ND
4.0; the Probe VI companion in Spectrum's `layers/ProbeVI` and Delta E keep their
MIT licences, and every other layer keeps the terms its own repository states.
No Spectrum source is relicensed by this example.

Maksim Barziankou (MxBv), The Urgrund Laboratheory.
