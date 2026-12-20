#!/usr/bin/env python3
"""Validate the Sigma rule set and lint the written deliverables.

Checks performed on every file in rules/:
  * the file parses as YAML
  * required top level keys are present
  * the id is a lower case UUID and is unique across the set
  * level is one of the Sigma severity values
  * for detection rules: the condition only references selections that exist
  * for correlation rules: the referenced rule ids exist in the set, the type is
    supported and the timespan is well formed
  * at least one tag maps to MITRE ATT&CK

Lint performed on every markdown file in the repository:
  * no em dash characters
  * no trailing whitespace

Exit code is 0 when every check passes, 1 otherwise.
"""

import re
import sys
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULE_DIR = ROOT / "rules"

REQUIRED_COMMON = ["title", "id", "status", "description", "level"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
CONDITION_KEYWORDS = {"and", "or", "not", "of", "them", "all", "1", "any"}
CORRELATION_TYPES = {"event_count", "value_count", "temporal", "temporal_ordered"}
TIMESPAN_RE = re.compile(r"^\d+[smhd]$")

failures = []
rule_ids = {}
loaded = []


def fail(path, message):
    failures.append(f"{path.name}: {message}")


def load_rules():
    for path in sorted(RULE_DIR.glob("*.yml")):
        try:
            doc = yaml.safe_load(path.read_text())
        except yaml.YAMLError as exc:
            fail(path, f"YAML parse error: {exc}")
            continue
        if not isinstance(doc, dict):
            fail(path, "top level document is not a mapping")
            continue
        loaded.append((path, doc))
        rid = doc.get("id")
        if isinstance(rid, str):
            try:
                parsed = uuid.UUID(rid)
            except ValueError:
                fail(path, f"id is not a UUID: {rid}")
            else:
                if str(parsed) != rid:
                    fail(path, f"id is not a canonical lower case UUID: {rid}")
                if rid in rule_ids:
                    fail(path, f"duplicate id shared with {rule_ids[rid].name}")
                rule_ids[rid] = path


def check_common(path, doc):
    for key in REQUIRED_COMMON:
        if key not in doc:
            fail(path, f"missing required key: {key}")
    level = doc.get("level")
    if level is not None and level not in LEVELS:
        fail(path, f"level not in {sorted(LEVELS)}: {level}")
    tags = doc.get("tags") or []
    if not any(str(t).startswith("attack.") for t in tags):
        fail(path, "no attack.* tag")
    for field in ("title", "description"):
        value = doc.get(field)
        if isinstance(value, str) and not value.strip():
            fail(path, f"empty {field}")


def check_detection(path, doc):
    if "logsource" not in doc:
        fail(path, "missing logsource")
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        fail(path, "missing detection block")
        return
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        fail(path, "missing detection condition")
        return
    selections = {k for k in detection if k != "condition"}
    tokens = re.findall(r"[A-Za-z0-9_*]+", condition)
    for token in tokens:
        if token in CONDITION_KEYWORDS:
            continue
        if token in selections:
            continue
        fail(path, f"condition references unknown selection: {token}")
    for name in selections:
        block = detection[name]
        if not isinstance(block, dict) or not block:
            fail(path, f"selection {name} is empty or not a mapping")
    if not doc.get("falsepositives"):
        fail(path, "missing falsepositives")


def check_correlation(path, doc):
    block = doc.get("correlation")
    if not isinstance(block, dict):
        fail(path, "missing correlation block")
        return
    ctype = block.get("type")
    if ctype not in CORRELATION_TYPES:
        fail(path, f"unsupported correlation type: {ctype}")
    rules = block.get("rules") or []
    if not rules:
        fail(path, "correlation lists no rules")
    for rid in rules:
        if rid not in rule_ids:
            fail(path, f"correlation references unknown rule id: {rid}")
    group_by = block.get("group-by") or block.get("group_by")
    if not group_by:
        fail(path, "correlation has no group-by field")
    timespan = block.get("timespan")
    if not isinstance(timespan, str) or not TIMESPAN_RE.match(timespan):
        fail(path, f"timespan is not <n><s|m|h|d>: {timespan}")
    if ctype in {"event_count", "value_count"}:
        if not isinstance(block.get("condition"), dict):
            fail(path, "count correlation needs a condition block")


def check_text():
    for path in sorted(ROOT.rglob("*.md")):
        text = path.read_text()
        if "\u2014" in text:
            fail(path, "contains an em dash")
        for number, line in enumerate(text.splitlines(), start=1):
            if line != line.rstrip():
                fail(path, f"trailing whitespace at line {number}")


def main():
    load_rules()
    for path, doc in loaded:
        check_common(path, doc)
        if "correlation" in doc:
            check_correlation(path, doc)
        else:
            check_detection(path, doc)
    check_text()

    print(f"rules loaded: {len(loaded)}")
    for path, doc in loaded:
        kind = "correlation" if "correlation" in doc else "detection"
        print(f"  {path.name:45s} {kind:12s} {doc.get('level')}")
    if failures:
        print(f"\nFAILED ({len(failures)} problems)")
        for item in failures:
            print(f"  {item}")
        return 1
    print("\nPASS: all structural checks and text lint passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
