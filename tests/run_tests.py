#!/usr/bin/env python3
"""Run the recorded event corpus against the rule set.

Each case in events.json names a rule id, a synthetic event in Sysmon field names, and the
expected outcome. The script evaluates the rule's detection block against the event: it
supports the field modifiers the rules use (endswith, startswith, contains, cidr, all) and the
boolean operators and, or, not and parentheses. Correlation rules are skipped, because they
are evaluated over a window rather than over a single event.

Usage: python3 tests/run_tests.py
Exit code 0 when every case passes.
"""

import ipaddress
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
CASES = Path(__file__).resolve().parent / "events.json"


def load_rules():
    rules = {}
    for path in sorted(RULES.glob("*.yml")):
        doc = yaml.safe_load(path.read_text())
        rules[doc["id"]] = (path.name, doc)
    return rules


def as_text(value):
    return str(value).lower()


def match_value(actual, expected, mods):
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected))
        except ValueError:
            return False
    if "endswith" in mods:
        return as_text(actual).endswith(as_text(expected))
    if "startswith" in mods:
        return as_text(actual).startswith(as_text(expected))
    if "contains" in mods:
        return as_text(expected) in as_text(actual)
    if isinstance(expected, (int, float)) or isinstance(actual, (int, float)):
        return str(actual) == str(expected)
    return as_text(actual) == as_text(expected)


def match_selection(selection, event):
    for key, expected in selection.items():
        parts = key.split("|")
        field, mods = parts[0], parts[1:]
        if field not in event:
            return False
        actual = event[field]
        values = expected if isinstance(expected, list) else [expected]
        results = [match_value(actual, value, mods) for value in values]
        if "all" in mods:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True


TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_]+")


class Parser:
    def __init__(self, text, detection, event):
        self.tokens = TOKEN.findall(text)
        self.pos = 0
        self.detection = detection
        self.event = event

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def parse(self):
        return self.parse_or()

    def parse_or(self):
        value = self.parse_and()
        while self.peek() == "or":
            self.take()
            value = self.parse_and() or value
        return value

    def parse_and(self):
        value = self.parse_not()
        while self.peek() == "and":
            self.take()
            value = self.parse_not() and value
        return value

    def parse_not(self):
        if self.peek() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self):
        token = self.take()
        if token == "(":
            value = self.parse_or()
            if self.take() != ")":
                raise ValueError("unbalanced parentheses in condition")
            return value
        if token in self.detection:
            return match_selection(self.detection[token], self.event)
        raise ValueError(f"unknown selection in condition: {token}")


def evaluate(rule, event):
    detection = rule["detection"]
    return Parser(detection["condition"], detection, event).parse()


def main():
    rules = load_rules()
    cases = json.loads(CASES.read_text())
    failures = 0
    for case in cases:
        name, doc = rules[case["rule"]]
        if "detection" not in doc:
            continue
        matched = evaluate(doc, case["event"])
        expected = case["expect"] == "match"
        status = "PASS" if matched == expected else "FAIL"
        if matched != expected:
            failures += 1
        print(f"{status}  {case['id']:28s} {name:42s} expected {case['expect']:8s} got {'match' if matched else 'no_match'}")
    print()
    total = len([c for c in cases if "detection" in rules[c["rule"]][1]])
    if failures:
        print(f"{failures} of {total} cases failed")
        return 1
    print(f"all {total} cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
