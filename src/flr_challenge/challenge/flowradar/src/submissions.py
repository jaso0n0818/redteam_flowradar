import math


EPS = 1e-9
MAX_FLOAT = 1.0e18

IDENTITY_TOKENS = (
    "ip",
    "addr",
    "host",
    "hostname",
    "domain",
    "dns",
    "asn",
    "as_",
    "provider",
    "isp",
    "org",
    "country",
    "city",
    "region",
    "timestamp",
    "datetime",
    "date",
    "time_stamp",
    "flow_id",
    "session",
    "src",
    "dst",
    "source",
    "destination",
)

PROTOCOL_HINTS = {
    "udp": 1.0,
    "17": 1.0,
    "wireguard": 1.0,
    "wg": 0.8,
    "tailscale": 0.9,
    "openvpn": 0.8,
    "ipsec": 0.7,
    "ike": 0.6,
    "esp": 0.6,
    "quic": 0.45,
}


def _unwrap(features):
    if isinstance(features, dict):
        products = features.get("products")
        if isinstance(products, dict):
            return products
        return features
    return {}


def _bad_key(key):
    low = str(key).lower()
    return any(token in low for token in IDENTITY_TOKENS)


def _num(value, default=0.0):
    try:
        if value is None:
            return default
        if isinstance(value, bool):
            return 1.0 if value else 0.0
        if isinstance(value, (int, float)):
            out = float(value)
        else:
            text = str(value).strip().replace(",", "")
            if not text:
                return default
            lower = text.lower()
            if lower in ("nan", "none", "null", "inf", "+inf", "-inf"):
                return default
            out = float(text)
        if not math.isfinite(out):
            return default
        if out > MAX_FLOAT:
            return MAX_FLOAT
        if out < -MAX_FLOAT:
            return -MAX_FLOAT
        return out
    except Exception:
        return default


def _get(data, *names):
    lowered = {}
    for key, value in data.items():
        lowered[str(key).lower()] = value
    for name in names:
        if name in lowered:
            return _num(lowered[name])
    return 0.0


def _get_contains(data, include, exclude=()):
    best = 0.0
    for key, value in data.items():
        low = str(key).lower()
        if all(token in low for token in include) and not any(
            token in low for token in exclude
        ):
            val = _num(value)
            if abs(val) > abs(best):
                best = val
    return best


def _protocol_score(data):
    score = 0.0
    for key, value in data.items():
        low_key = str(key).lower()
        if (
            "proto" not in low_key
            and "transport" not in low_key
            and "tunnel" not in low_key
        ):
            continue
        low_val = str(value).strip().lower()
        score = max(score, PROTOCOL_HINTS.get(low_val, 0.0))
        if "udp" in low_val:
            score = max(score, 1.0)
        elif "wireguard" in low_val or "tailscale" in low_val:
            score = max(score, 1.0)
        elif "openvpn" in low_val:
            score = max(score, 0.8)
        elif "quic" in low_val:
            score = max(score, 0.45)
    proto_num = _get(data, "protocol", "proto", "ip_proto", "transport_protocol")
    if int(proto_num) == 17:
        score = max(score, 1.0)
    return score


def _clip(value, lo, hi):
    if value < lo:
        return lo
    if value > hi:
        return hi
    return value


def _logc(value):
    value = _num(value)
    if value >= 0:
        return math.log1p(value)
    return -math.log1p(abs(value))


def _ratio(a, b):
    return (_num(a) + EPS) / (_num(b) + EPS)


def _symmetry(a, b):
    a = max(0.0, _num(a))
    b = max(0.0, _num(b))
    total = a + b
    if total <= EPS:
        return 0.0
    return 1.0 - abs(a - b) / (total + EPS)


def _band_score(value, low, high, soft_low=None, soft_high=None):
    value = _num(value)
    if low <= value <= high:
        return 1.0
    if soft_low is None:
        soft_low = low * 0.5
    if soft_high is None:
        soft_high = high * 2.0
    if soft_low <= value < low:
        return (value - soft_low) / (low - soft_low + EPS)
    if high < value <= soft_high:
        return (soft_high - value) / (soft_high - high + EPS)
    return 0.0


def _numeric_pool(data):
    vals = []
    for key, value in data.items():
        if _bad_key(key):
            continue
        val = _num(value, None)
        if val is not None and math.isfinite(val):
            vals.append(_clip(abs(val), 0.0, MAX_FLOAT))
    return vals


def _robust_shape(vals):
    if not vals:
        return 0.0, 0.0
    logs = [_logc(v) for v in vals]
    mean = sum(logs) / len(logs)
    var = sum((v - mean) * (v - mean) for v in logs) / max(1, len(logs))
    std = math.sqrt(var)
    if std <= EPS:
        return 0.0, 0.0
    skew = sum(((v - mean) / std) ** 3 for v in logs) / len(logs)
    kurt = sum(((v - mean) / std) ** 4 for v in logs) / len(logs)
    return _clip(abs(skew), 0.0, 8.0), _clip(kurt, 0.0, 20.0)


def _extract_stats(data):
    fpkts = _get(
        data,
        "fwd_num_pkts",
        "fwd_pkts",
        "tot_fwd_pkts",
        "total_fwd_packets",
        "fwd_packet_count",
        "forward_packets",
    )
    bpkts = _get(
        data,
        "bwd_num_pkts",
        "bwd_pkts",
        "tot_bwd_pkts",
        "total_bwd_packets",
        "bwd_packet_count",
        "backward_packets",
    )
    fbytes = _get(
        data,
        "fwd_sum_pkt_len",
        "fwd_bytes",
        "totlen_fwd_pkts",
        "total_fwd_bytes",
        "fwd_total_bytes",
        "forward_bytes",
    )
    bbytes = _get(
        data,
        "bwd_sum_pkt_len",
        "bwd_bytes",
        "totlen_bwd_pkts",
        "total_bwd_bytes",
        "bwd_total_bytes",
        "backward_bytes",
    )
    duration = _get(
        data,
        "flow_duration",
        "duration",
        "duration_ms",
        "flow_duration_ms",
        "elapsed",
    )

    if fpkts <= 0:
        fpkts = _get_contains(data, ("fwd", "pkt"), ("len", "size", "byte"))
    if bpkts <= 0:
        bpkts = _get_contains(data, ("bwd", "pkt"), ("len", "size", "byte"))
    if fbytes <= 0:
        fbytes = _get_contains(data, ("fwd", "byte")) or _get_contains(
            data, ("fwd", "len")
        )
    if bbytes <= 0:
        bbytes = _get_contains(data, ("bwd", "byte")) or _get_contains(
            data, ("bwd", "len")
        )
    if duration <= 0:
        duration = _get_contains(data, ("duration",), ())

    total_pkts = _get(data, "total_packets", "tot_pkts", "num_pkts", "packet_count")
    total_bytes = _get(data, "total_bytes", "tot_bytes", "bytes", "flow_bytes")
    if total_pkts <= 0:
        total_pkts = max(0.0, fpkts) + max(0.0, bpkts)
    if total_bytes <= 0:
        total_bytes = max(0.0, fbytes) + max(0.0, bbytes)
    if fpkts <= 0 and bpkts <= 0 and total_pkts > 0:
        fpkts = total_pkts * 0.5
        bpkts = total_pkts * 0.5
    if fbytes <= 0 and bbytes <= 0 and total_bytes > 0:
        fbytes = total_bytes * 0.5
        bbytes = total_bytes * 0.5

    duration = abs(duration)
    if duration > 1.0e7:
        duration_s = duration / 1000000.0
    elif duration > 10000.0:
        duration_s = duration / 1000.0
    else:
        duration_s = duration

    duration_s = max(duration_s, EPS)
    avg_pkt = total_bytes / (total_pkts + EPS)
    bps = total_bytes / duration_s
    pps = total_pkts / duration_s

    vals = _numeric_pool(data)
    skew, kurt = _robust_shape(vals)

    return {
        "fpkts": max(0.0, fpkts),
        "bpkts": max(0.0, bpkts),
        "fbytes": max(0.0, fbytes),
        "bbytes": max(0.0, bbytes),
        "duration_s": duration_s,
        "total_pkts": max(0.0, total_pkts),
        "total_bytes": max(0.0, total_bytes),
        "avg_pkt": avg_pkt,
        "bps": bps,
        "pps": pps,
        "byte_sym": _symmetry(fbytes, bbytes),
        "pkt_sym": _symmetry(fpkts, bpkts),
        "byte_ratio": _ratio(max(fbytes, bbytes), min(fbytes, bbytes) + EPS),
        "pkt_ratio": _ratio(max(fpkts, bpkts), min(fpkts, bpkts) + EPS),
        "shape_skew": skew,
        "shape_kurt": kurt,
        "proto": _protocol_score(data),
    }


def _risk_score(s):
    score = 0.0

    score += 1.15 * _band_score(s["total_pkts"], 8.0, 5000.0, 3.0, 30000.0)
    score += 0.95 * _band_score(s["total_bytes"], 900.0, 8000000.0, 250.0, 50000000.0)
    score += 1.05 * _band_score(s["avg_pkt"], 55.0, 1350.0, 25.0, 1700.0)
    score += 0.85 * _band_score(s["duration_s"], 0.08, 900.0, 0.01, 3600.0)
    score += 0.75 * _band_score(s["bps"], 40.0, 5000000.0, 5.0, 50000000.0)
    score += 0.55 * _band_score(s["pps"], 0.05, 4000.0, 0.005, 20000.0)

    score += 1.25 * _clip(s["byte_sym"], 0.0, 1.0)
    score += 1.05 * _clip(s["pkt_sym"], 0.0, 1.0)
    score += 0.65 * _band_score(s["byte_ratio"], 1.0, 5.5, 1.0, 20.0)
    score += 0.55 * _band_score(s["pkt_ratio"], 1.0, 5.0, 1.0, 18.0)
    score += 0.65 * _clip(s["proto"], 0.0, 1.0)

    intensity = math.log1p(s["total_bytes"]) * math.log1p(s["total_pkts"]) / 120.0
    score += 0.55 * _clip(intensity, 0.0, 1.0)

    stable_tunnel = min(s["byte_sym"], s["pkt_sym"]) * _band_score(
        s["avg_pkt"], 70.0, 1250.0, 35.0, 1600.0
    )
    score += 0.9 * stable_tunnel

    if s["duration_s"] >= 0.5 and s["total_pkts"] >= 12 and s["total_bytes"] >= 1500:
        score += 0.45
    if s["proto"] >= 0.9 and s["total_pkts"] >= 4 and s["avg_pkt"] >= 45.0:
        score += 0.45
    if s["byte_sym"] >= 0.55 and s["pkt_sym"] >= 0.45 and s["total_bytes"] >= 1200:
        score += 0.5
    if s["shape_kurt"] >= 1.2 and s["shape_skew"] <= 4.5:
        score += 0.25

    if s["total_pkts"] <= 1.0:
        score -= 1.2
    if s["total_bytes"] < 180.0:
        score -= 0.9
    if s["avg_pkt"] < 24.0 or s["avg_pkt"] > 1800.0:
        score -= 0.75
    if s["byte_sym"] < 0.05 and s["pkt_sym"] < 0.05:
        score -= 0.8
    if s["duration_s"] < 0.003 and s["total_pkts"] < 6.0:
        score -= 0.7

    return score


def detect_vpn(features: dict) -> bool:
    try:
        data = _unwrap(features)
        stats = _extract_stats(data)
        score = _risk_score(stats)
        threshold = 5.35
        if stats["proto"] >= 0.9:
            threshold -= 0.25
        if stats["total_pkts"] >= 20.0 and stats["byte_sym"] >= 0.45:
            threshold -= 0.15
        if stats["total_bytes"] < 600.0:
            threshold += 0.35
        return bool(score >= threshold)
    except Exception:
        return False


__all__ = ["detect_vpn"]
