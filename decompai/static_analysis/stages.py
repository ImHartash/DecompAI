"""Atomic handoff of the static worker's cumulative, report-safe results."""
import json
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class StageResult:
    stage: str
    next_stage: Optional[str]
    report: dict

    def publish(self, path):
        # Serialize before the next stage can mutate evidence or add findings.
        temp = path.with_name(path.name + ".tmp")
        temp.write_text(json.dumps(vars(self)), encoding="utf-8")
        temp.replace(path)

    @classmethod
    def read(cls, path, digest):
        try:
            result = cls(**json.loads(path.read_text(encoding="utf-8")))
            report = result.report
            stages = report["stages"]
            if (not digest or report["sha256"] != digest
                    or not isinstance(report["pe"], dict)
                    or not isinstance(report["input_reason"], str)
                    or report["input_status"] not in ("unread", "supported", "unsupported", "invalid")
                    or not isinstance(stages, dict) or result.stage not in stages
                    or (result.next_stage is not None and
                        (not isinstance(result.next_stage, str) or result.next_stage in stages))
                    or not all(isinstance(report[key], list)
                               for key in ("warnings", "limits", "findings", "evidence"))):
                raise ValueError
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ValueError("Некорректный результат этапа статического анализа или другой SHA-256.") from exc
        return result

    @classmethod
    def recover(cls, path, digest):
        """A missing or invalid checkpoint must not mask the original failure."""
        try:
            return cls.read(path, digest)
        except (OSError, ValueError):
            return None
