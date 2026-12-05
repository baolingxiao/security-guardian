"""Policy loading and validation. Fails closed on unknown keys or wrong types."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .scope_validator import Limits

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "policy.json"

_SCHEMA: dict[str, Any] = {
    "_comment": str,
    "version": int,
    "mode": {"read_only": bool, "static_network": str},
    "limits": {"max_file_bytes": int, "max_files": int, "max_depth": int, "max_total_bytes": int,
               "scan_timeout_seconds": int},
    "sandbox": {"require_network_isolation": bool, "allow_unisolated_tools": bool, "cpu_seconds": int,
                "memory_mb": int, "output_file_mb": int},
    "website": {"authorized_targets": list, "max_requests": int, "requests_per_second": (int, float),
                "max_runtime_seconds": int, "max_response_bytes": int, "default_level": str, "user_agent": str},
    "gate": {"block_on_severity_confirmed": list, "block_on_severity_suspected": list,
             "block_rule_prefixes": list, "warn_on_severity": list, "required_checks": dict},
    "skill_discovery": {"extra_dirs": list},
}

HARD_CAPS = {"max_requests": 500, "requests_per_second": 10, "max_runtime_seconds": 1800}


class PolicyError(ValueError):
    pass


def _validate(obj: Any, schema: Any, path: str) -> None:
    if isinstance(schema, dict):
        if not isinstance(obj, dict):
            raise PolicyError(f"{path}: expected object")
        for k, v in obj.items():
            if k not in schema:
                raise PolicyError(f"{path}.{k}: unknown policy key (fail closed)")
            _validate(v, schema[k], f"{path}.{k}")
    else:
        if isinstance(obj, bool) and schema in (int, (int, float)):
            raise PolicyError(f"{path}: expected number")
        if not isinstance(obj, schema):
            raise PolicyError(f"{path}: wrong type")


class Policy:
    def __init__(self, data: dict[str, Any]):
        _validate(data, _SCHEMA, "policy")
        self.data = data
        if data["mode"]["read_only"] is not True:
            raise PolicyError("mode.read_only must be true: the scanner core never writes to targets")
        if data["mode"]["static_network"] != "deny":
            raise PolicyError("mode.static_network must be 'deny'")
        w = data["website"]
        for k, cap in HARD_CAPS.items():
            if w[k] > cap:
                raise PolicyError(f"website.{k}={w[k]} exceeds hard cap {cap}")
        for k in ("max_requests", "requests_per_second", "max_runtime_seconds", "max_response_bytes"):
            if w[k] <= 0:
                raise PolicyError(f"website.{k} must be > 0")
        for k, v in data["limits"].items():
            if v <= 0:
                raise PolicyError(f"limits.{k} must be > 0")
        if w["default_level"] not in ("passive", "safe-probe"):
            raise PolicyError("website.default_level must be passive or safe-probe")

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        p = Path(path) if path else DEFAULT_POLICY_PATH
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise PolicyError(f"cannot load policy {p}: {e}") from e
        if path:  # merge user policy over defaults so partial files work
            base = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
            data = _merge(base, data)
        return cls(data)

    def limits(self) -> Limits:
        l = self.data["limits"]
        return Limits(l["max_file_bytes"], l["max_files"], l["max_depth"], l["max_total_bytes"])

    def __getitem__(self, k: str) -> Any:
        return self.data[k]


def _merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out
