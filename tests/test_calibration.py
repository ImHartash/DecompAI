"""Reproduce the v6 calibration path using only synthetic reports."""
import json
import tempfile
import unittest
from pathlib import Path

from decompai import heuristics as h
from decompai.classifier import add_evidence, add_finding
from scripts import calibrate as c


def report():
    return dict(sha256="a" * 64, heuristic={"version": "6"}, evidence=[], findings=[],
                input_status="supported", stages={"static": "completed"})


def row(index, label, group, static, split="train"):
    features = c.extract(report())
    features.update(static=static)
    return dict(sha256=f"{index:064x}", group=group, label=label, split=split, features=features)


class CalibrationTests(unittest.TestCase):
    def test_pilot_is_opt_in_and_only_reweights_selected_points(self):
        r = report()
        imp = add_evidence(r, "pe.import", "api")
        for bucket in ("api_staging", "memory_loader", "anti_debug"):
            add_finding(r, "CAP", "capability", "", [imp], source="DecompAI static threat rules v1",
                        capability_bucket=bucket)
        match = add_evidence(r, "yara", "rule")
        add_finding(r, "RULE", "family_hint", "", [match])
        self.assertEqual(h.score(r)["score"], 55)
        self.assertEqual(h.score(r)["level"], "high")
        pilot = h.score(r, profile=h.PILOT)
        self.assertEqual((pilot["score"], pilot["level"]), (38, "low"))
        self.assertEqual(c.points(dict(features=c.extract(r)), h.PILOT), 38)
        self.assertEqual(h.score(r), h.score(r, profile=h.BASELINE))
        add_finding(r, "STRONGER", "family_hint", "", [match], metadata={"score": "55"})
        self.assertEqual(h.score(r, profile=h.PILOT)["score"], 68)
        for profile in (h.PILOT, h.BASELINE):
            self.assertEqual([profile.level(x) for x in profile.thresholds], list(h.LEVELS))
            self.assertEqual(profile.level(None), "unavailable")

    def test_reputation_does_not_count_as_static_or_ground_truth(self):
        r = report()
        r["database"] = {"hash_source": "MalwareBazaar"}
        add_finding(r, "DATABASE_SHA256", "known_sample", "", [])
        self.assertEqual(h.score(r)["score"], 100)
        self.assertEqual(c.extract(r)["static"], {})
        self.assertEqual(h.score(c.without_reputation(r))["score"], 0)
        r["heuristic"]["version"] = "5"
        with self.assertRaises(ValueError):
            c.extract(r)

    def test_sources_recompute_overlaps_and_apply_largest_weight_once(self):
        r = report()
        ref = add_evidence(r, "static.context", "string")
        add_finding(r, "PS", "context", "", [ref], context_bucket="encoded_command")
        ref = add_evidence(r, "sensor", "event", type="event", record_id="1",
                           behavior="encoded_powershell_launch")
        add_finding(r, "TRACE_EVENT", "observation", "", [ref])
        for source in ("emulation", "external_telemetry"):
            refs = [add_evidence(r, "test", "event", type="event", provenance=source,
                                 record_id=str(i), pid=10) for i in (2, 3)]
            add_finding(r, "OBSERVED_WRITE_LAUNCH", "behavior", "", refs, provenance=source,
                        subject="example.exe")
        data = dict(features=c.extract(r))
        self.assertEqual(c.points(data, sources=("static", "emulation")), 45)
        self.assertEqual(c.points(data, sources=("external_telemetry",)), 55)
        self.assertEqual(c.points(data), 55)
        self.assertEqual(c.points(data, h.PILOT), h.score(r, profile=h.PILOT)["score"])
        r["findings"][-1]["provenance"] = "emulation"
        with self.assertRaises(ValueError):
            c.extract(r)

    def test_missing_data_is_distinct_from_zero(self):
        r = report()
        r["stages"]["static"] = "partial"
        missing = dict(label="malicious", features=c.extract(r))
        self.assertIsNone(c.points(missing))
        self.assertIsNone(c.points(missing, sources=("emulation",)))
        r["sandbox"] = dict(execution_started=True, status="limit", partial=True)
        observed = dict(label="benign", features=c.extract(r))
        self.assertEqual(c.points(observed, sources=("emulation",)), 0)
        self.assertIsNone(c.points(observed))
        summary = c.ablation([missing, observed], h.BASELINE)
        self.assertEqual(summary["emulation"]["observed"], 1)
        self.assertFalse(summary["external_telemetry"]["measured"])
        self.assertIsNone(summary["static"]["alone"]["high"]["fpr"])
        self.assertEqual(summary["static"]["alone"]["abstain"], {"malicious": 1, "benign": 1})

    def test_manifest_deduplicates_and_checks_group_label_hash_and_origin(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "rows.jsonl"
            original = row(0, "benign", "product", {})
            path.write_text((json.dumps(original) + "\n") * 2)
            self.assertEqual(c.read_rows(path), [original])
            (path.parent / "r.json").write_text(json.dumps(report()))
            for other in (dict(original, group="other", label="malicious"),
                          row(1, "benign", " Product ", {}, split="test"),
                          dict(original, report="r.json"),
                          row(2, "benign", "other", {"malwarebazaar": 100}),
                          row(2, "benign", "other", {"write_launch": 10})):
                path.write_text(json.dumps(original) + "\n" + json.dumps(other))
                with self.assertRaises(ValueError):
                    c.read_rows(path)

    def test_grouped_cv_and_holdout_are_separate(self):
        train = [row(i, "malicious", "m" + str(i // 2), {"yara": 50}) for i in range(4)]
        train += [row(i, "benign", "b" + str(i), {}) for i in range(4, 8)]
        holdout = [row(8, "benign", "independent", {"yara": 90}, "test")]
        first = c.calibrate(train)
        second = c.calibrate(train + holdout)
        for key in ("folds", "cross_validation", "fitted_profile"):
            self.assertEqual(first[key], second[key])
        self.assertEqual(first["cross_validation"]["scored"], 8)
        self.assertEqual(first["cross_validation"]["high"]["tp"], 4)
        self.assertEqual(second["holdout"]["fitted"]["high"]["fp"], 1)
        self.assertFalse(second["holdout"]["fitted"]["high"]["fpr_target_met"])
        self.assertIsNone(second["holdout"]["fitted"]["high"]["recall"])
        names = [name for fold in first["folds"] for name in fold["groups"]]
        self.assertCountEqual(names, {r["group"] for r in train})
        with self.assertRaises(ValueError):
            c.calibrate(train[2:])
