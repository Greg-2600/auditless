"""Pylint plugin enforcing check-authoring metadata rules (ROADMAP item 147).

Every top-level ``check_*`` function must declare the metadata the catalog,
compliance and remediation layers rely on:

* a non-empty literal ``category = "..."`` assignment,
* a test ID, either through the canonical ``CHECK_TEST_IDS`` registry or a
  non-empty literal ``test_id = "..."`` assignment, and
* a non-empty remediation/recommendation argument on every result helper
  call (``_pass``, ``_warn``, ``_fail``, ``_unknown``).

The plugin is loaded through ``.pylintrc`` and is read-only: it inspects the
AST and never imports or executes the checked modules.
"""

from __future__ import annotations

from collections.abc import Iterator

from astroid import nodes  # type: ignore[import-untyped]
from pylint.checkers import BaseChecker
from pylint.lint import PyLinter

from .test_ids import CHECK_TEST_IDS

RESULT_HELPERS = frozenset({"_pass", "_warn", "_fail", "_unknown"})
NESTED_SCOPES = (
    nodes.FunctionDef,
    nodes.AsyncFunctionDef,
    nodes.ClassDef,
    nodes.Lambda,
)


def _iter_own_nodes(node: nodes.FunctionDef) -> Iterator[nodes.NodeNG]:
    """Walk a function body without descending into nested scopes."""
    stack = list(node.body)
    while stack:
        child = stack.pop()
        yield child
        if isinstance(child, NESTED_SCOPES):
            continue
        stack.extend(child.get_children())


def _assigned_values(node: nodes.FunctionDef, name: str) -> list[str]:
    """Non-empty literal string assignments to ``name`` in the function body."""
    values: list[str] = []
    for child in _iter_own_nodes(node):
        if isinstance(child, nodes.Assign):
            targets = child.targets
            value = child.value
        elif isinstance(child, nodes.AnnAssign) and child.value is not None:
            targets = [child.target]
            value = child.value
        else:
            continue
        if not any(
            isinstance(target, nodes.AssignName) and target.name == name
            for target in targets
        ):
            continue
        if (
            isinstance(value, nodes.Const)
            and isinstance(value.value, str)
            and value.value.strip()
        ):
            values.append(value.value)
    return values


def _result_helper_calls(node: nodes.FunctionDef) -> Iterator[nodes.Call]:
    """Every direct call to a result helper inside the function body."""
    for child in _iter_own_nodes(node):
        if (
            isinstance(child, nodes.Call)
            and isinstance(child.func, nodes.Name)
            and child.func.name in RESULT_HELPERS
        ):
            yield child


def _has_remediation(call: nodes.Call) -> bool:
    """Whether a helper call supplies a non-empty remediation argument."""
    value: nodes.NodeNG | None = None
    if len(call.args) >= 3:
        value = call.args[2]
    else:
        for keyword in call.keywords:
            if keyword.arg == "recommendation":
                value = keyword.value
                break
    if value is None:
        return False
    if isinstance(value, nodes.Const):
        return isinstance(value.value, str) and bool(value.value.strip())
    return True


class CheckAuthoringChecker(BaseChecker):
    """Enforce category, test-ID and remediation metadata on checks."""

    name = "check-authoring"
    msgs = {
        "W9701": (
            "check function %s is missing a non-empty literal category assignment",
            "check-authoring-missing-category",
            "Every check_* function must assign a literal category string so "
            "reports and the check catalog can group findings consistently.",
        ),
        "W9702": (
            "check function %s has no test ID (register it in CHECK_TEST_IDS "
            "or assign a literal test_id)",
            "check-authoring-missing-test-id",
            "Every check_* function needs a stable test ID from the canonical "
            "registry or an explicit literal assignment.",
        ),
        "W9703": (
            "check function %s calls a result helper without a remediation hint",
            "check-authoring-missing-remediation",
            "Every _pass/_warn/_fail/_unknown result must include a non-empty "
            "recommendation so operators know how to remediate the finding.",
        ),
    }

    def visit_functiondef(self, node: nodes.FunctionDef) -> None:
        """Validate one top-level check_* function definition."""
        if not node.name.startswith("check_"):
            return
        if not isinstance(node.parent, nodes.Module):
            return
        module_name = node.root().name.rsplit(".", 1)[-1]
        if not module_name.startswith("checks"):
            return
        if not _assigned_values(node, "category"):
            self.add_message(
                "check-authoring-missing-category", node=node, args=(node.name,)
            )
        has_registered_id = node.name in CHECK_TEST_IDS
        has_literal_id = bool(_assigned_values(node, "test_id"))
        if not has_registered_id and not has_literal_id:
            self.add_message(
                "check-authoring-missing-test-id", node=node, args=(node.name,)
            )
        for call in _result_helper_calls(node):
            if not _has_remediation(call):
                self.add_message(
                    "check-authoring-missing-remediation",
                    node=call,
                    args=(node.name,),
                )


def register(linter: PyLinter) -> None:
    """Register the checker with Pylint."""
    linter.register_checker(CheckAuthoringChecker(linter))


__all__ = [
    "RESULT_HELPERS",
    "CheckAuthoringChecker",
    "register",
]
