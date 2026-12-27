"""Pure-Python inference for the Weights Propose ladder models (L0, G0): a one-block decoder with pointer heads.

The model reads an instruction and a numbered list of candidates and, per head, scores slot 0 ("none fits") and every
candidate. Only the standard library is used, so the bytes of the scores are the same wherever IEEE-754 binary64 is:
every reduction is an explicit left-to-right loop (built-in sum() compensates from Python 3.12 on), powers are
products, and exp and tanh are computed here from +, -, *, / and ldexp, never from libm. Weights come from a
safetensors file parsed with struct; the configuration and the vocabulary come from a JSON file. No pickle is read.
"""
import hashlib
import json
import re
import struct
from math import ldexp, sqrt

PAD, BOS, ANSWER, EOS = range(256, 260)
TEXT_START = EOS + 1
PIECE = re.compile(r"\w+|[^\w\s]|\s")
HEX64 = re.compile(r"[a-fA-F0-9]{64}")
HEAD_WIDTH = 128
LN_EPS = 1e-5

# exp: x = k*ln2 + r with |r| <= ln2/2, then a degree-13 Taylor polynomial for e^r and ldexp for 2^k.
LN2_HI = 0.6931471803691238          # high bits of ln 2 (k*LN2_HI is exact for |k| < 2**20)
LN2_LO = 1.9082149292705877e-10      # ln 2 - LN2_HI
INV_LN2 = 1.4426950408889634
EXP_COEF = (1.0, 1.0, 0.5, 0.16666666666666666, 0.041666666666666664, 0.008333333333333333, 0.001388888888888889,
            0.0001984126984126984, 2.48015873015873e-05, 2.7557319223985893e-06, 2.755731922398589e-07,
            2.505210838544172e-08, 2.08767569878681e-09, 1.6059043836821613e-10)
GELU_C = 0.7978845608028654          # sqrt(2/pi)
GELU_K = 0.044715
INV_SQRT_HEAD = 0.08838834764831845  # 1/sqrt(128)


def exp_le0(x):
    """e**x for x <= 0, deterministic. Below -745 the true value underflows to 0."""
    if x > 0.0:
        raise ValueError("exp_le0 takes x <= 0")
    if x < -745.0:
        return 0.0
    t = x * INV_LN2
    k = int(t - 0.5) if t < 0.0 else int(t + 0.5)
    r = (x - k * LN2_HI) - k * LN2_LO
    p = EXP_COEF[13]
    for c in EXP_COEF[12::-1]:
        p = p * r + c
    return ldexp(p, k)


def tanh_det(y):
    """tanh(y) through e^(-2|y|), deterministic."""
    if y >= 0.0:
        e = exp_le0(-2.0 * y)
        return (1.0 - e) / (1.0 + e)
    e = exp_le0(2.0 * y)
    return (e - 1.0) / (1.0 + e)


def gelu_tanh(x):
    return 0.5 * x * (1.0 + tanh_det(GELU_C * (x + GELU_K * (x * x * x))))


def dot(a, b):
    s = 0.0
    for i in range(len(a)):
        s += a[i] * b[i]
    return s


def linear(w, x, bias=None):
    """W has shape [out][in]; y[o] = (bias[o] +) sum over i of W[o][i]*x[i], left to right."""
    out = []
    for o, row in enumerate(w):
        s = 0.0
        for i in range(len(row)):
            s += row[i] * x[i]
        out.append(s + bias[o] if bias is not None else s)
    return out


def layer_norm(x, w, b):
    n = len(x)
    m = 0.0
    for v in x:
        m += v
    m = m / n
    var = 0.0
    for v in x:
        d = v - m
        var += d * d
    inv = 1.0 / sqrt(var / n + LN_EPS)
    return [(x[i] - m) * inv * w[i] + b[i] for i in range(n)]


def read_safetensors(data):
    """{name: (shape, flat list of float)} from the bytes of an F32 safetensors file, standard library only."""
    (n,) = struct.unpack_from("<Q", data, 0)
    header = json.loads(data[8:8 + n].decode("utf-8"))
    base = 8 + n
    out = {}
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        if meta["dtype"] != "F32":
            raise ValueError("%s: dtype %s, expected F32" % (name, meta["dtype"]))
        start, end = meta["data_offsets"]
        count = (end - start) // 4
        out[name] = (meta["shape"], list(struct.unpack_from("<%df" % count, data, base + start)))
    return out


def rows_of(shape, flat):
    if len(shape) == 1:
        return flat
    cols = shape[1]
    return [flat[r * cols:(r + 1) * cols] for r in range(shape[0])]


def lexical_pieces(text):
    for token in PIECE.findall(text):
        if HEX64.fullmatch(token):
            yield from (token[i:i + 2] for i in range(0, 64, 2))
        else:
            yield token


class Model:
    """One ladder checkpoint: configuration and vocabulary from JSON, tensors from safetensors."""

    def __init__(self, config_bytes, weight_bytes):
        meta = json.loads(config_bytes.decode("utf-8"))
        self.config_sha256 = hashlib.sha256(config_bytes).hexdigest()
        self.weights_sha256 = hashlib.sha256(weight_bytes).hexdigest()
        cfg = meta["config"]
        self.width, self.layers, self.heads = cfg["width"], cfg["layers"], cfg["heads"]
        self.context, self.vocab = cfg["context"], cfg["vocab"]
        self.pieces = meta["pieces"]
        if TEXT_START + len(self.pieces) != self.vocab:
            raise ValueError("vocabulary size differs from the configuration")
        self.codes = {p: TEXT_START + i for i, p in enumerate(self.pieces)}
        t = {k: rows_of(*v) for k, v in read_safetensors(weight_bytes).items()}
        self.token, self.pos = t["backbone.token.weight"], t["backbone.pos.weight"]
        self.blocks = [dict((name, t["backbone.blocks.%d.%s" % (i, name)])
                            for name in ("attn_norm.weight", "attn_norm.bias", "qkv.weight", "proj.weight",
                                         "ff_norm.weight", "ff_norm.bias", "up.weight", "down.weight"))
                       for i in range(self.layers)]
        self.norm_w, self.norm_b = t["backbone.norm.weight"], t["backbone.norm.bias"]
        self.query_w, self.query_b, self.key_w = t["query.weight"], t["query.bias"], t["key.weight"]
        self.missing = t["missing"]
        self.n_heads_out = len(self.missing)

    def encode(self, text):
        result = []
        for piece in lexical_pieces(text):
            if piece in self.codes:
                result.append(self.codes[piece])
            else:
                for char in piece:
                    if char in self.codes:
                        result.append(self.codes[char])
                    else:
                        result.extend(char.encode("utf-8"))
        return result

    def tokens(self, instruction, candidates):
        """The model input: BOS, instruction, ANSWER, then '<i>. <candidate>' EOS per candidate, then ANSWER."""
        ids = [BOS, *self.encode(instruction), ANSWER]
        ends = []
        for index, text in enumerate(candidates, 1):
            ids.extend(self.encode(str(index) + ". " + text))
            ids.append(EOS)
            ends.append(len(ids) - 1)
        ids.append(ANSWER)
        if len(ids) > self.context:
            raise ValueError("input of %d tokens exceeds the context of %d" % (len(ids), self.context))
        return ids, ends

    def _block(self, blk, xs, wanted):
        """One block over all positions XS; the output is computed at the positions in WANTED only."""
        width, heads = self.width, self.heads
        hd = width // heads
        scale = 1.0 / sqrt(hd)
        qkv = [linear(blk["qkv.weight"], layer_norm(x, blk["attn_norm.weight"], blk["attn_norm.bias"])) for x in xs]
        out = {}
        for p in wanted:
            attended = []
            for h in range(heads):
                q = qkv[p][h * hd:(h + 1) * hd]
                scores = []
                for j in range(p + 1):
                    k = qkv[j][width + h * hd:width + (h + 1) * hd]
                    scores.append(dot(q, k) * scale)
                top = scores[0]
                for s in scores:
                    if s > top:
                        top = s
                weights = [exp_le0(s - top) for s in scores]
                total = 0.0
                for w in weights:
                    total += w
                acc = [0.0] * hd
                for j in range(p + 1):
                    v = qkv[j][2 * width + h * hd:2 * width + (h + 1) * hd]
                    w = weights[j]
                    for d in range(hd):
                        acc[d] += w * v[d]
                attended.extend(a / total for a in acc)
            proj = linear(blk["proj.weight"], attended)
            x = [xs[p][i] + proj[i] for i in range(width)]
            up = linear(blk["up.weight"], layer_norm(x, blk["ff_norm.weight"], blk["ff_norm.bias"]))
            down = linear(blk["down.weight"], [gelu_tanh(u) for u in up])
            out[p] = [x[i] + down[i] for i in range(width)]
        return out

    def scores(self, instruction, candidates):
        """Per output head, the scores of slot 0 ("none fits") and of candidates 1..n, as binary64 floats."""
        ids, ends = self.tokens(instruction, candidates)
        xs = [[self.token[t][i] + self.pos[p][i] for i in range(self.width)] for p, t in enumerate(ids)]
        query_pos = len(ids) - 1
        for li, blk in enumerate(self.blocks):
            last = li == self.layers - 1
            wanted = sorted(set(ends) | {query_pos}) if last else range(len(xs))
            done = self._block(blk, xs, wanted)
            xs = [done.get(p) for p in range(len(xs))] if last else [done[p] for p in range(len(xs))]
        hq = layer_norm(xs[query_pos], self.norm_w, self.norm_b)
        q_all = linear(self.query_w, hq, self.query_b)
        keys = [linear(self.key_w, layer_norm(xs[e], self.norm_w, self.norm_b)) for e in ends]
        result = []
        for head in range(self.n_heads_out):
            q = q_all[head * HEAD_WIDTH:(head + 1) * HEAD_WIDTH]
            row = [dot(q, self.missing[head]) * INV_SQRT_HEAD]
            row.extend(dot(q, k) * INV_SQRT_HEAD for k in keys)
            result.append(row)
        return result


def scores_hex(scores):
    """The exact bytes of a score table as text: float.hex of every value, heads joined by ';'."""
    return ";".join(",".join(v.hex() for v in row) for row in scores)
