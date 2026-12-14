"""Offline v6 calibration from independently labelled reports. Never open a PE or update the DB."""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict
from itertools import product
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from decompai import heuristics as h

SOURCES = ("static", "emulation", "external_telemetry")
LABELS = ("malicious", "benign")
FP_BUDGETS = (0.10, 0.05, 0.01)
CUTOFFS = (range(15, 41, 5), range(35, 66, 5), range(60, 91, 5))
THRESHOLDS = [cuts for cuts in product(*CUTOFFS)
              if cuts[0] + 10 <= cuts[1] and cuts[1] + 10 <= cuts[2]]


def without_reputation(report):
    if report.get("heuristic", {}).get("version") != "6" or h.VERSION != "6":
        raise ValueError("Нужен исходный отчёт v6.")
    return dict(report, findings=[f for f in report["findings"]
                                  if f["kind"] != "known_sample" and f["rule"] != "DATABASE_HEURISTIC_SHA256"])


def extract(report):
    """Rescore each origin before cross-source suppression. Reputation is excluded."""
    report = without_reputation(report)
    events = {e["id"]: e for e in report["evidence"] if e.get("type") == "event"}
    by_source = defaultdict(list)
    for finding in report["findings"]:
        origins = {events[ref].get("provenance") for ref in finding["evidence_ids"] if ref in events}
        if len(origins) > 1 or origins - set(SOURCES[1:]):
            raise ValueError("Неоднозначное происхождение событий.")
        if finding["rule"] == "OBSERVED_WRITE_LAUNCH" and origins != {finding.get("provenance")}:
            raise ValueError("Происхождение находки и её событий различается.")
        by_source[next(iter(origins), "static")].append(finding)

    result = {}
    for source in SOURCES:
        selected = dict(report, findings=by_source[source])
        if source != "static":
            # Keep the unsigned-image precondition but isolate all static points.
            signed = report.get("signature_check", {}).get("status")
            selected.update(properties={}, signature_check={"status": "unsigned" if signed == "unsigned" else None})
            if not by_source[source] and not (
                    source == "emulation" and report.get("sandbox", {}).get("execution_started")):
                result[source] = None
                continue
        rating = h.score(selected)
        result[source] = {bucket["key"]: bucket["points"] for bucket in rating["contributions"]}
    result["static_complete"] = (report.get("input_status") == "supported"
                                 and report["stages"].get("static") == "completed")
    sandbox = report.get("sandbox", {})
    result["sandbox_status"] = sandbox.get("status", "skipped")
    result["sandbox_limited"] = bool(sandbox.get("partial") or sandbox.get("evidence_truncated"))
    result["static_interrupted"] = bool(report.get("static_error"))
    return result


def read_rows(path):
    """One labelled report per SHA. Reject ambiguous repeated runs instead of choosing the best."""
    records = {}
    groups = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        digest = item["sha256"].lower()
        group, label, split = item["group"], item["label"], item.get("split", "train")
        if (not re.fullmatch("[0-9a-f]{64}", digest) or label not in LABELS or split not in ("train", "test")
                or not isinstance(group, str) or not group.strip()):
            raise ValueError("Проверьте SHA-256, группу, метку и разбиение выборки.")
        group = group.strip().casefold()
        if groups.setdefault(group, (label, split)) != (label, split):
            raise ValueError("Одна группа попала в разные классы или части выборки.")
        if "report" in item:
            report = json.loads((path.parent / item["report"]).read_text(encoding="utf-8"))
            if report["sha256"].lower() != digest:
                raise ValueError("Метка и отчёт относятся к разным SHA-256.")
            features = extract(report)
        else:
            features = item["features"]
            if (not isinstance(features.get("sandbox_status"), str)
                    or any(type(features.get(key)) is not bool
                           for key in ("static_complete", "static_interrupted", "sandbox_limited"))):
                raise ValueError("В выборке нет данных о покрытии анализа.")
            for source in SOURCES:
                values = features[source]
                if values is None and source != "static":
                    continue
                if not isinstance(values, dict) or any(not valid_bucket(source, k, v) for k, v in values.items()):
                    raise ValueError("Некорректные вклады рейтинга v6.")
        row = dict(sha256=digest, group=group, label=label, split=split, features=features)
        if records.setdefault(digest, row) != row:
            raise ValueError("У одного SHA-256 несколько меток или разных запусков.")
    return [records[k] for k in sorted(records)]


def valid_bucket(source, key, value):
    if type(value) is not int or key not in h.WEIGHTS or key == "malwarebazaar":
        return False
    if key == "write_launch":
        return value == h.WRITE_LAUNCH_WEIGHTS.get(source)
    if key in h.TRACE_WEIGHTS:
        return source == "external_telemetry" and value == h.WEIGHTS[key]
    return source == "static" and (30 <= value <= 100 if key == "yara" else value == h.WEIGHTS[key])


def points(row, profile=h.BASELINE, sources=SOURCES):
    data = row["features"]
    buckets = {}
    for source in sources:
        for key, value in (data[source] or {}).items():
            buckets[key] = max(value, buckets.get(key, value))
    if "static" in sources:
        if not data["static_complete"] and not any(value > 0 for value in buckets.values()):
            return None
    elif not any(data[source] is not None for source in sources):
        return None
    h.resolve_overlaps(buckets)
    return max(0, min(100, sum(profile.weight(k, v) for k, v in buckets.items())))


def ratio(num, den):
    return round(num / den, 5) if den else None


def metrics(predictions):
    """Each prediction is (label, score or abstention, cutoffs fitted without this fold)."""
    counts = Counter(label for label, score, _ in predictions if score is not None)
    pos, neg = (counts[label] for label in LABELS)
    result = {"total": len(predictions), "scored": pos + neg, "abstain": {
        label: sum(y == label and value is None for y, value, _ in predictions) for label in LABELS}}
    for i, level in enumerate(h.LEVELS):
        calls = Counter(label for label, score, cuts in predictions if score is not None and score >= cuts[i])
        tp, fp = (calls[label] for label in LABELS)
        result[level] = dict(tp=tp, fp=fp, fn=pos - tp, tn=neg - fp, recall=ratio(tp, pos),
                             precision=ratio(tp, tp + fp), fpr=ratio(fp, neg),
                             fpr_target_met=fp <= int(neg * FP_BUDGETS[i]) if neg else None)
    return result


def evaluate(rows, profile=h.BASELINE, sources=SOURCES):
    return metrics([(r["label"], points(r, profile, sources), profile.thresholds) for r in rows])


def fit(rows):
    """Small grid, constrained per level. Ties prefer fewer false alerts and less change."""
    best = None
    for api, yara in product((100, 75, 50), (30, 25, 20, 15)):
        profile = h.RatingProfile(api, yara)
        values = [(r["label"], points(r, profile)) for r in rows]
        scored = [(y, x) for y, x in values if x is not None]
        neg = sum(y == "benign" for y, _ in scored)
        if not 0 < neg < len(scored):
            raise ValueError("Для обучения нужны оценки обоих классов.")
        table = {}
        for cutoff in set().union(*CUTOFFS):
            calls = Counter(y for y, x in scored if x >= cutoff)
            table[cutoff] = (calls["malicious"], calls["benign"])
        for cuts in THRESHOLDS:
            hits = [table[t] for t in cuts]
            # If no candidate meets every budget, report the smallest excess explicitly.
            excess = sum(max(0, fp - int(neg * cap)) for (_, fp), cap in zip(hits, FP_BUDGETS))
            distance = sum(abs(a - b) for a, b in zip(cuts, h.BASELINE.thresholds))
            loss = (excess, -sum(tp for tp, _ in hits), sum(fp for _, fp in hits),
                    (100 - api) // 25 + (30 - yara) // 5, distance, cuts)
            if best is None or loss < best[0]:
                best = (loss, h.RatingProfile(api, yara, cuts))
    return best[1]


def folds(rows):
    """Keep all variants of a family or control product together, including abstentions."""
    groups = defaultdict(list)
    for row in rows:
        groups[row["group"]].append(row)
    by_label = {label: [g for g, items in groups.items() if items[0]["label"] == label] for label in LABELS}
    sizes_scored = {g: sum(points(r) is not None for r in group) for g, group in groups.items()}
    count = min(4, *(sum(sizes_scored[g] > 0 for g in names) for names in by_label.values()))
    if count < 2:
        raise ValueError("Нужны минимум две независимые группы с оценками каждого класса.")
    parts = [[] for _ in range(count)]
    for names in by_label.values():
        sizes = [0] * count
        for g in sorted(names, key=lambda g: (not sizes_scored[g], -len(groups[g]), g)):
            index = sizes.index(min(sizes))
            parts[index].extend(groups[g])
            sizes[index] += len(groups[g])
    return parts


def ablation(rows, profile):
    result = {}
    for source in SOURCES:
        subset = [r for r in rows if r["features"][source] is not None]
        if not subset:
            result[source] = dict(observed=0, measured=False)
            continue
        rest = tuple(s for s in SOURCES if s != source)
        pairs = [(points(r, profile, rest), points(r, profile)) for r in subset]
        comparable = [(a, b) for a, b in pairs if a is not None and b is not None]
        result[source] = dict(
            observed=len(subset), measured=True, by_label=Counter(r["label"] for r in subset),
            nonzero=sum(any(r["features"][source].values()) for r in subset),
            additional_scored=sum(a is None and b is not None for a, b in pairs),
            paired=len(comparable), score_changed=sum(a != b for a, b in comparable),
            level_changed=sum(profile.level(a) != profile.level(b) for a, b in comparable),
            alone=evaluate(subset, profile, (source,)), combined=evaluate(subset, profile),
            without=evaluate(subset, profile, rest))
    return result


def coverage(rows):
    features = [r["features"] for r in rows]
    return dict(samples=len(rows), groups=len({r["group"] for r in rows}),
                sandbox=Counter(f["sandbox_status"] for f in features),
                sandbox_limited=sum(f["sandbox_limited"] for f in features),
                static_interrupted=sum(f["static_interrupted"] for f in features))


def calibrate(rows):
    train = [r for r in rows if r["split"] == "train"]
    test = [r for r in rows if r["split"] == "test"]
    out_of_fold, fitted = [], []
    for held in folds(train):
        groups = {r["group"] for r in held}
        model = fit([r for r in train if r["group"] not in groups])
        fitted.append(dict(groups=sorted(groups), profile=asdict(model)))
        out_of_fold.extend((r["label"], points(r, model), model.thresholds) for r in held)
    model = fit(train)
    return dict(version=h.VERSION, fpr_targets=dict(zip(h.LEVELS, FP_BUDGETS)),
                baseline=evaluate(train), cross_validation=metrics(out_of_fold), folds=fitted,
                fitted_profile=asdict(model), in_sample=evaluate(train, model),
                holdout=dict(baseline=evaluate(test), fitted=evaluate(test, model)) if test else None,
                sources=ablation(rows, h.BASELINE), fitted_sources=ablation(rows, model),
                coverage={label: coverage([r for r in rows if r["label"] == label]) for label in LABELS})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Размеченный JSONL либо отчёт v6 для --compare")
    parser.add_argument("--compare", action="store_true", help="Сравнить v6 и пилотный профиль без репутации SHA-256")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.out and args.out.resolve() == args.input.resolve():
        parser.error("Укажите другой путь для результата.")
    try:
        if args.compare:
            report = without_reputation(json.loads(args.input.read_text(encoding="utf-8")))
            data = dict(sha256=report["sha256"], reputation_excluded=True,
                        baseline=h.score(report), pilot=h.score(report, profile=h.PILOT))
        else:
            data = calibrate(read_rows(args.input))
    except (ValueError, KeyError, OSError) as exc:
        parser.error(str(exc))
    result = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
    if args.out:
        args.out.write_text(result + "\n", encoding="utf-8")
    else:
        print(result)


if __name__ == "__main__":
    main()
