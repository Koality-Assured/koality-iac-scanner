"""Normalized IaC resource model and rule evaluation interface."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Protocol, runtime_checkable

from iac_scanner.paths import validate_relative_posix_path

RuleStatus = Literal["pass", "fail", "unknown"]
Severity = Literal["critical", "high", "medium", "low", "info"]

VALID_STATUSES: tuple[str, ...] = ("pass", "fail", "unknown")
VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class Resource:
    """Normalized representation of a single IaC resource block."""

    provider: str
    resource_type: str
    name: str
    address: str
    attributes: dict[str, Any]
    file_path: str
    start_line: int
    end_line: int

    def __post_init__(self) -> None:
        normalized_path = validate_relative_posix_path(self.file_path)
        object.__setattr__(self, "file_path", normalized_path)
        if not self.resource_type:
            raise ValueError("resource_type must be non-empty")
        if not self.name:
            raise ValueError("name must be non-empty")
        if not self.address:
            raise ValueError("address must be non-empty")
        if self.start_line < 1:
            raise ValueError(f"start_line must be >= 1, got {self.start_line}")
        if self.end_line < self.start_line:
            raise ValueError(
                f"end_line ({self.end_line}) must be >= start_line ({self.start_line})"
            )


@dataclass(frozen=True)
class IaCModel:
    """Normalized IaC model passed to rules for deterministic evaluation."""

    resources: tuple[Resource, ...] = field(default_factory=tuple)
    files_scanned: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        ordered_resources = tuple(
            sorted(
                self.resources,
                key=lambda r: (r.file_path, r.start_line, r.end_line, r.address),
            )
        )
        ordered_files = tuple(
            sorted(validate_relative_posix_path(p) for p in self.files_scanned)
        )
        object.__setattr__(self, "resources", ordered_resources)
        object.__setattr__(self, "files_scanned", ordered_files)

    def resources_of_types(
        self, resource_types: tuple[str, ...]
    ) -> tuple[Resource, ...]:
        """Return resources matching any of the given resource types, deterministically ordered."""
        allowed = set(resource_types)
        return tuple(r for r in self.resources if r.resource_type in allowed)


@runtime_checkable
class Rule(Protocol):
    """Protocol implemented by every IaC misconfiguration rule."""

    id: str
    provider: str
    resource_types: tuple[str, ...]
    severity: Severity
    version: str

    def evaluate(self, model: IaCModel) -> RuleStatus:
        """Evaluate the rule against the normalized IaC model."""


@dataclass(frozen=True)
class FunctionRule:
    """Dataclass-backed Rule implementation wrapping a pure evaluator callable."""

    id: str
    provider: str
    resource_types: tuple[str, ...]
    severity: Severity
    version: str
    evaluator: Callable[[IaCModel], RuleStatus]
    message: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("Rule id must be non-empty")
        if not self.provider:
            raise ValueError("Rule provider must be non-empty")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Rule severity must be one of {VALID_SEVERITIES}, got {self.severity!r}"
            )
        if not self.version:
            raise ValueError("Rule version must be non-empty")

    def evaluate(self, model: IaCModel) -> RuleStatus:
        status = self.evaluator(model)
        if status not in VALID_STATUSES:
            raise ValueError(
                f"Rule {self.id!r} returned invalid status {status!r}; expected one of {VALID_STATUSES}"
            )
        return status


@runtime_checkable
class ResourceRule(Protocol):
    """Protocol for rules evaluated independently against each matching resource."""

    id: str
    provider: str
    resource_types: tuple[str, ...]
    severity: Severity
    version: str

    def evaluate_resource(self, resource: Resource) -> RuleStatus:
        """Evaluate the rule against a single normalized resource."""

    def evaluate_resources(
        self, model: IaCModel
    ) -> tuple[tuple[Resource, RuleStatus], ...]:
        """Evaluate every matching resource in deterministic model order."""


@dataclass(frozen=True)
class DeclarativeRule:
    """Immutable per-resource rule wrapping a pure evaluator callable.

    Satisfies both ``ResourceRule`` (per-resource evaluation) and ``Rule``
    (model-level summary evaluation with precedence ``fail > unknown > pass``).
    """

    id: str
    provider: str
    resource_types: tuple[str, ...]
    severity: Severity
    version: str
    evaluator: Callable[[Resource], RuleStatus]
    message: str = ""
    title: str = ""
    cis_control: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("Rule id must be non-empty")
        if not self.provider:
            raise ValueError("Rule provider must be non-empty")
        if not self.resource_types:
            raise ValueError("Rule resource_types must be non-empty")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Rule severity must be one of {VALID_SEVERITIES}, got {self.severity!r}"
            )
        if not self.version:
            raise ValueError("Rule version must be non-empty")

    def evaluate_resource(self, resource: Resource) -> RuleStatus:
        """Evaluate this rule against a single resource."""
        status = self.evaluator(resource)
        if status not in VALID_STATUSES:
            raise ValueError(
                f"Rule {self.id!r} returned invalid status {status!r}; expected one of {VALID_STATUSES}"
            )
        return status

    def evaluate_resources(
        self, model: IaCModel
    ) -> tuple[tuple[Resource, RuleStatus], ...]:
        """Evaluate this rule against every matching resource in deterministic order."""
        return tuple(
            (resource, self.evaluate_resource(resource))
            for resource in model.resources_of_types(self.resource_types)
        )

    def evaluate(self, model: IaCModel) -> RuleStatus:
        """Model-level wrapper combining per-resource results (``fail > unknown > pass``)."""
        saw_unknown = False
        for _resource, status in self.evaluate_resources(model):
            if status == "fail":
                return "fail"
            if status == "unknown":
                saw_unknown = True
        return "unknown" if saw_unknown else "pass"
