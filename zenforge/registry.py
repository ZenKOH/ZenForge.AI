"""Load bundled workflow definitions and skills."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SLUG = re.compile(r"[a-z][a-z0-9-]*\Z")


def valid_slug(value):
    return isinstance(value, str) and bool(SLUG.fullmatch(value))


def skills():
    return sorted(p.parent.name for p in (ROOT / "skills").glob("*/SKILL.md"))


def skill(name):
    if not valid_slug(name) or name not in skills():
        raise ValueError("unknown skill: " + str(name))
    return (ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")


def workflows():
    return sorted(p.stem for p in (ROOT / "workflows").glob("*.json"))


def validate(definition):
    if not isinstance(definition, dict) or not valid_slug(definition.get("id")):
        raise ValueError("invalid workflow id")
    stages = definition.get("stages")
    if not isinstance(stages, list) or not stages:
        raise ValueError("workflow needs stages")
    seen = set()
    for stage in stages:
        if not isinstance(stage, dict):
            raise ValueError("invalid stage")
        sid = stage.get("id")
        if not valid_slug(sid) or sid in seen:
            raise ValueError("invalid or duplicate stage")
        seen.add(sid)
        if stage.get("skill") not in skills():
            raise ValueError("unknown stage skill")
        criteria = stage.get("criteria")
        if (not isinstance(criteria, list) or not criteria
                or not all(valid_slug(c) for c in criteria)
                or len(set(criteria)) != len(criteria)):
            raise ValueError("invalid criteria")
    return definition


def workflow(name):
    if not valid_slug(name) or name not in workflows():
        raise ValueError("unknown workflow: " + str(name))
    definition = validate(json.loads((ROOT / "workflows" / (name + ".json")).read_text()))
    if definition["id"] != name:
        raise ValueError("workflow filename/id mismatch")
    return definition
